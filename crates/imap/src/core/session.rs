/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{ImapSessionManager, Session, State};
use crate::{
    GREETING_CLEAR_TEXT, GREETING_WITH_TLS, GREETING_WITH_TLS_LOGIN_DISABLED, GREETING_WITHOUT_TLS,
    GREETING_WITHOUT_TLS_LOGIN_DISABLED,
};
use common::{
    BuildServer,
    network::{
        SessionData, SessionManager, SessionResult, SessionStream, stream::NullIo,
        write_stall::write_all_or_stall,
    },
};
use imap_proto::{
    protocol::{ProtocolVersion, SerializeResponse},
    receiver::{PRE_AUTH_MAX_REQUEST_SIZE, Receiver},
};
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio_rustls::server::TlsStream;

impl SessionManager for ImapSessionManager {
    #[allow(clippy::manual_async_fn)]
    fn handle<T: SessionStream>(
        self,
        session: SessionData<T>,
    ) -> impl std::future::Future<Output = ()> + Send {
        async move {
            if let Ok(mut session) = Session::new(session, self).await
                && session.handle_conn().await
                && session.instance.acceptor.is_tls()
                && let Ok(mut session) = session.into_tls().await
            {
                session.handle_conn().await;
            }
        }
    }

    #[allow(clippy::manual_async_fn)]
    fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send {
        async {}
    }
}

impl<T: SessionStream> Session<T> {
    pub async fn handle_conn(&mut self) -> bool {
        let mut buf = vec![0; 8192];
        let mut shutdown_rx = self.instance.shutdown_rx.clone();

        loop {
            tokio::select! {
                result = tokio::time::timeout(
                    if !matches!(self.state, State::NotAuthenticated {..}) {
                        self.server.core.imap.timeout_auth
                    } else {
                        self.server.core.imap.timeout_unauth
                    },
                    self.stream_rx.read(&mut buf)) => {
                    match result {
                        Ok(Ok(bytes_read)) => {
                            if bytes_read > 0 {
                                match self.ingest(&buf[..bytes_read]).await {
                                    SessionResult::Continue => (),
                                    SessionResult::UpgradeTls => {
                                        return true;
                                    }
                                    SessionResult::Close => {
                                        break;
                                    }
                                }
                            } else {
                                trc::event!(
                                    Network(trc::NetworkEvent::Closed),
                                    SpanId = self.session_id,
                                    CausedBy = trc::location!()
                                );
                                break;
                            }
                        },
                        Ok(Err(err)) => {
                            trc::event!(
                                Network(trc::NetworkEvent::ReadError),
                                SpanId = self.session_id,
                                Reason = err.to_string(),
                                CausedBy = trc::location!()
                            );
                            break;
                        },
                        Err(_) => {
                            trc::event!(
                                Network(trc::NetworkEvent::Timeout),
                                SpanId = self.session_id,
                                CausedBy = trc::location!()
                            );
                            self.write_bytes(&b"* BYE Connection timed out.\r\n"[..]).await.ok();
                            break;
                        }
                    }
                },
                _ = shutdown_rx.changed() => {
                    trc::event!(
                        Network(trc::NetworkEvent::Closed),
                        SpanId = self.session_id,
                        Reason = "Server shutting down",
                        CausedBy = trc::location!()
                    );
                    self.write_bytes(&b"* BYE Server shutting down.\r\n"[..]).await.ok();
                    break;
                }
            };
        }

        false
    }

    pub async fn new(
        mut session: SessionData<T>,
        manager: ImapSessionManager,
    ) -> Result<Session<T>, ()> {
        // Write greeting
        let is_tls = session.stream.is_tls();
        let server = manager.inner.build_server();
        let offer_tls = !is_tls && session.instance.acceptor.is_tls();
        let allow_auth = is_tls || server.core.imap.allow_plain_auth;
        let greeting = match (offer_tls, allow_auth) {
            (true, true) => &GREETING_WITH_TLS,
            (true, false) => &GREETING_WITH_TLS_LOGIN_DISABLED,
            (false, true) if is_tls => &GREETING_WITHOUT_TLS,
            (false, true) => &GREETING_CLEAR_TEXT,
            (false, false) => &GREETING_WITHOUT_TLS_LOGIN_DISABLED,
        };

        // inbuxa: a client that never reads its greeting is dropped once it
        // has stood still for the sign-in timeout
        if let Err(err) = write_all_or_stall(
            &mut session.stream,
            greeting,
            server.core.imap.timeout_unauth,
        )
        .await
        {
            trc::event!(
                Network(trc::NetworkEvent::WriteError),
                Reason = err.to_string(),
                SpanId = session.session_id,
                Details = "Failed to write to stream"
            );
            return Err(());
        }

        // Split stream into read and write halves
        let (stream_rx, stream_tx) = tokio::io::split(session.stream);

        Ok(Session {
            raw_input: Default::default(),
            // inbuxa: the full request size only applies after sign-in
            receiver: Receiver::with_max_request_size(
                server
                    .core
                    .imap
                    .max_request_size
                    .min(PRE_AUTH_MAX_REQUEST_SIZE),
            ),
            version: ProtocolVersion::Rev1,
            state: State::NotAuthenticated { auth_failures: 0 },
            is_tls,
            is_condstore: false,
            is_qresync: false,
            is_utf8: false,
            is_objectid: false,
            is_uidonly: false,
            server,
            instance: session.instance,
            session_id: session.session_id,
            in_flight: session.in_flight,
            remote_addr: session.remote_ip,
            op_gate: super::gate::OpGate::new(),
            stream_rx,
            stream_tx: Arc::new(tokio::sync::Mutex::new(stream_tx)),
        })
    }

    pub async fn into_tls(self) -> Result<Session<TlsStream<T>>, ()> {
        // Drop references to write half from state
        let state = if let Some(state) =
            self.state
                .try_replace_stream_tx(Arc::new(tokio::sync::Mutex::new(
                    tokio::io::split(NullIo::default()).1,
                ))) {
            state
        } else {
            trc::event!(
                Network(trc::NetworkEvent::SplitError),
                SpanId = self.session_id,
                Details = "Failed to obtain write half state"
            );
            return Err(());
        };

        // Take ownership of WriteHalf and unsplit it from ReadHalf
        let stream = if let Ok(stream_tx) =
            Arc::try_unwrap(self.stream_tx).map(|mutex| mutex.into_inner())
        {
            self.stream_rx.unsplit(stream_tx)
        } else {
            trc::event!(
                Network(trc::NetworkEvent::SplitError),
                SpanId = self.session_id,
                Details = "Failed to take ownership of write half"
            );

            return Err(());
        };

        // Upgrade to TLS
        let (stream_rx, stream_tx) =
            tokio::io::split(self.instance.tls_accept(stream, self.session_id).await?);
        let stream_tx = Arc::new(tokio::sync::Mutex::new(stream_tx));
        let receiver =
            Receiver::with_max_request_size(if matches!(state, State::NotAuthenticated { .. }) {
                self.server
                    .core
                    .imap
                    .max_request_size
                    .min(PRE_AUTH_MAX_REQUEST_SIZE)
            } else {
                self.server.core.imap.max_request_size
            });

        Ok(Session {
            raw_input: Default::default(),
            server: self.server,
            instance: self.instance,
            receiver,
            version: self.version,
            state: state.try_replace_stream_tx(stream_tx.clone()).unwrap(),
            is_tls: true,
            is_condstore: self.is_condstore,
            is_qresync: self.is_qresync,
            is_utf8: self.is_utf8,
            is_objectid: self.is_objectid,
            is_uidonly: self.is_uidonly,
            session_id: self.session_id,
            in_flight: self.in_flight,
            remote_addr: self.remote_addr,
            op_gate: self.op_gate,
            stream_rx,
            stream_tx,
        })
    }
}

impl<T: SessionStream> Session<T> {
    pub fn activate_objectid(&mut self) -> Option<&'static [u8]> {
        if self.is_objectid {
            None
        } else {
            self.is_objectid = true;
            Some(b"* ENABLED OBJECTID+\r\n")
        }
    }

    pub async fn write_bytes(&self, bytes: impl AsRef<[u8]>) -> trc::Result<()> {
        let bytes = bytes.as_ref();

        trc::event!(
            Imap(trc::ImapEvent::RawOutput),
            SpanId = self.session_id,
            Size = bytes.len(),
            Contents = trc::Value::from_maybe_string(bytes),
        );

        // inbuxa: a client that stops reading is dropped once the answer has
        // stood still for the session's read timeout
        let stall = if !matches!(self.state, State::NotAuthenticated { .. }) {
            self.server.core.imap.timeout_auth
        } else {
            self.server.core.imap.timeout_unauth
        };
        let mut stream = self.stream_tx.lock().await;
        write_all_or_stall(&mut *stream, bytes, stall)
            .await
            .map_err(|err| {
                trc::NetworkEvent::WriteError
                    .into_err()
                    .reason(err)
                    .details("Failed to write to stream")
            })
    }

    pub async fn write_error(&self, err: trc::Error) -> bool {
        if err.should_write_err() {
            let disconnect = err.must_disconnect();
            let bytes = err.serialize();
            trc::error!(err.span_id(self.session_id));

            if let Err(err) = self.write_bytes(bytes).await {
                trc::error!(err.span_id(self.session_id));
                false
            } else {
                !disconnect
            }
        } else {
            trc::error!(err);

            false
        }
    }
}

impl<T: SessionStream> super::SessionData<T> {
    pub async fn write_bytes(&self, bytes: impl AsRef<[u8]>) -> trc::Result<()> {
        let bytes = bytes.as_ref();

        trc::event!(
            Imap(trc::ImapEvent::RawOutput),
            SpanId = self.session_id,
            Size = bytes.len(),
            Contents = trc::Value::from_maybe_string(bytes),
        );

        // inbuxa: a client that stops reading is dropped once the answer has
        // stood still for the signed-in timeout
        let mut stream = self.stream_tx.lock().await;
        write_all_or_stall(&mut *stream, bytes, self.server.core.imap.timeout_auth)
            .await
            .map_err(|err| {
                trc::NetworkEvent::WriteError
                    .into_err()
                    .reason(err)
                    .details("Failed to write to stream")
            })
    }

    pub async fn write_error(&self, err: trc::Error) -> trc::Result<()> {
        if err.should_write_err() {
            let bytes = err.serialize();
            trc::error!(err.span_id(self.session_id));
            self.write_bytes(bytes).await
        } else {
            trc::error!(err.span_id(self.session_id));
            Ok(())
        }
    }
}
