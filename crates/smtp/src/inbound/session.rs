/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use common::{
    config::server::ServerProtocol,
    expr::{self, functions::ResolveVariable, *},
    network::{SessionStream, write_stall::write_all_or_stall},
};

use compact_str::ToCompactString;
use registry::schema::enums::ExpressionVariable;
use smtp_proto::{
    request::receiver::{
        BdatReceiver, DataReceiver, DummyDataReceiver, DummyLineReceiver, LineReceiver,
        MAX_LINE_LENGTH,
    },
    *,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use trc::{EventType, NetworkEvent, SecurityEvent, SmtpEvent};

use crate::core::{Session, State};
use crate::inbound::rcpt::rcpt_line_names_postmaster;

use super::auth::{AUTH_BEARER, SaslToken};

/// inbuxa: how long a reply may stand still before the session's own
/// timeout is known (a refusal at connect); the timeout's default
const WRITE_STALL_BEFORE_PARAMS: std::time::Duration = std::time::Duration::from_secs(5 * 60);

impl<T: SessionStream> Session<T> {
    /// inbuxa: TLS on this session, or between the sender and the relay
    /// that took it (RL-23).
    pub fn is_tls(&self) -> bool {
        self.stream.is_tls() || self.data.relayed.as_ref().is_some_and(|r| r.tls.is_some())
    }

    pub async fn ingest(&mut self, bytes: &[u8]) -> Result<bool, ()> {
        let mut iter = bytes.iter();
        let mut state = std::mem::replace(&mut self.state, State::None);
        // inbuxa: a line the parser refused is answered once; what it left
        // unread of the line (after AUTH and a tab, say) is dropped, not
        // read as another command
        let mut skip_rest = false;

        'outer: loop {
            match &mut state {
                State::Request(receiver) => loop {
                    if std::mem::take(&mut skip_rest) {
                        let mut rest = DummyLineReceiver::default();
                        if !rest.ingest(&mut iter) {
                            state = State::SkipLine(rest);
                            continue 'outer;
                        }
                    }
                    // inbuxa (#531): the start of a command split across reads,
                    // and where this read starts, so RCPT can read its line
                    let held = (!receiver.buf().is_empty()).then(|| receiver.buf().clone());
                    let line_start = iter.as_slice();
                    let result = receiver.ingest(&mut iter);
                    skip_rest = matches!(
                        &result,
                        Err(err) if !matches!(
                            err,
                            Error::NeedsMoreData { .. } | Error::ResponseTooLong
                        )
                    ) && line_start[..line_start.len() - iter.as_slice().len()].last()
                        != Some(&b'\n');
                    match result {
                        Ok(request) => match request {
                            Request::Rcpt { mut to } => {
                                if to.address.is_empty() {
                                    let tail =
                                        &line_start[..line_start.len() - iter.as_slice().len()];
                                    let line = match &held {
                                        Some(held) => [held.as_slice(), tail].concat(),
                                        None => tail.to_vec(),
                                    };
                                    if rcpt_line_names_postmaster(&line) {
                                        to.address = "postmaster".into();
                                    }
                                }
                                self.handle_rcpt_to(to).await?;
                            }
                            Request::Mail { from } => {
                                self.handle_mail_from(from).await?;
                            }
                            Request::Ehlo { host } => {
                                if self.instance.protocol == ServerProtocol::Smtp {
                                    self.handle_ehlo(host, true).await?;
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::LhloExpected),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"500 5.5.1 Invalid command.\r\n").await?;
                                }
                            }
                            Request::Data => {
                                if let Some(response) = self.can_send_data().await {
                                    self.write(response).await?;
                                } else {
                                    self.write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                                        .await?;
                                    self.data.message = Vec::with_capacity(1024);
                                    state = State::Data(DataReceiver::new());
                                    continue 'outer;
                                }
                            }
                            Request::Bdat {
                                chunk_size,
                                is_last,
                            } => {
                                state = if let Some(response) = self.can_send_data().await {
                                    State::SkipData(
                                        DummyDataReceiver::new_bdat(chunk_size),
                                        response,
                                    )
                                } else if chunk_size.saturating_add(self.data.message.len())
                                    < self.params.max_message_size
                                {
                                    // Reserve only what has already arrived, the buffer
                                    // grows with the rest of the chunk as it is received
                                    self.data.message.reserve(chunk_size.min(iter.len()));
                                    State::Bdat(BdatReceiver::new(chunk_size, is_last))
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::MessageTooLarge),
                                        SpanId = self.data.session_id,
                                        Size = chunk_size.saturating_add(self.data.message.len()),
                                        Limit = self.params.max_message_size,
                                    );

                                    // inbuxa: a refused chunk ends the transaction, so
                                    // chunks pipelined after it can't queue the message
                                    // with this part missing
                                    self.reset();
                                    State::SkipData(
                                        DummyDataReceiver::new_bdat(chunk_size),
                                        b"552 5.3.4 Message too big for system.\r\n",
                                    )
                                };
                                continue 'outer;
                            }
                            Request::Auth {
                                mechanism,
                                initial_response,
                            } => {
                                // inbuxa: no bearer token mechanism on clear text
                                let auth = self.sasl_mechanisms().await;
                                if auth == 0 {
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthNotAllowed),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"503 5.5.1 AUTH not allowed.\r\n").await?;
                                } else if let Some(authenticated_as) = self.authenticated_as() {
                                    // inbuxa: a session whose sign-in no longer
                                    // holds is closed rather than told it is in
                                    let authenticated_as = authenticated_as.to_string();
                                    self.assert_sign_in_current().await?;
                                    trc::event!(
                                        Smtp(SmtpEvent::AlreadyAuthenticated),
                                        SpanId = self.data.session_id,
                                        AccountName = authenticated_as.to_string(),
                                    );

                                    self.write(b"503 5.5.1 Already authenticated.\r\n").await?;
                                } else if self.data.mail_from.is_some() {
                                    // inbuxa: no AUTH during a mail transaction (RFC 4954,
                                    // Section 4): the sender was checked without it
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthNotAllowed),
                                        SpanId = self.data.session_id,
                                        Details = "During a mail transaction",
                                    );

                                    self.write(
                                        b"503 5.5.1 AUTH not permitted during a mail transaction.\r\n",
                                    )
                                    .await?;
                                } else if mechanism & AUTH_BEARER != 0 && !self.stream.is_tls() {
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthMechanismNotSupported),
                                        SpanId = self.data.session_id,
                                        Details = "Bearer tokens require TLS",
                                    );

                                    self.write(b"538 5.7.11 Bearer tokens require TLS.\r\n")
                                        .await?;
                                } else if let Some(mut token) =
                                    SaslToken::from_mechanism(mechanism & auth)
                                {
                                    if self
                                        .handle_sasl_response(
                                            &mut token,
                                            initial_response.as_bytes(),
                                        )
                                        .await?
                                    {
                                        state = State::Sasl(LineReceiver::new(token));
                                        continue 'outer;
                                    }
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthMechanismNotSupported),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(
                                        b"554 5.7.8 Authentication mechanism not supported.\r\n",
                                    )
                                    .await?;
                                }
                            }
                            Request::Noop { .. } => {
                                trc::event!(Smtp(SmtpEvent::Noop), SpanId = self.data.session_id,);

                                self.write(b"250 2.0.0 OK\r\n").await?;
                            }
                            Request::Vrfy { value } => {
                                self.handle_vrfy(value).await?;
                            }
                            Request::Expn { value } => {
                                self.handle_expn(value).await?;
                            }
                            Request::StartTls => {
                                if !self.stream.is_tls() {
                                    if self.instance.acceptor.is_tls() {
                                        trc::event!(
                                            Smtp(SmtpEvent::StartTls),
                                            SpanId = self.data.session_id,
                                        );

                                        self.write(b"220 2.0.0 Ready to start TLS.\r\n").await?;
                                        #[cfg(any(test, feature = "test_mode"))]
                                        if self.data.helo_domain.contains("badtls") {
                                            return Err(());
                                        }
                                        self.state = State::default();
                                        self.reset_tls();
                                        return Ok(false);
                                    } else {
                                        trc::event!(
                                            Smtp(SmtpEvent::StartTlsUnavailable),
                                            SpanId = self.data.session_id,
                                        );

                                        self.write(b"502 5.7.0 TLS not available.\r\n").await?;
                                    }
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::StartTlsAlready),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"504 5.7.4 Already in TLS mode.\r\n").await?;
                                }
                            }
                            Request::Rset => {
                                trc::event!(Smtp(SmtpEvent::Rset), SpanId = self.data.session_id,);

                                self.reset();
                                self.write(b"250 2.0.0 OK\r\n").await?;
                            }
                            Request::Quit => {
                                trc::event!(Smtp(SmtpEvent::Quit), SpanId = self.data.session_id,);

                                self.write(b"221 2.0.0 Bye.\r\n").await?;
                                return Err(());
                            }
                            Request::Help { .. } => {
                                trc::event!(Smtp(SmtpEvent::Help), SpanId = self.data.session_id,);

                                self.write(
                                    concat!(
                                        "250 2.0.0 Help can be found at ",
                                        types::brand_url!(),
                                        "\r\n"
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            }
                            Request::Helo { host } => {
                                if self.instance.protocol == ServerProtocol::Smtp {
                                    self.handle_ehlo(host, false).await?;
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::LhloExpected),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"500 5.5.1 Invalid command: LHLO expected.\r\n")
                                        .await?;
                                }
                            }
                            Request::Lhlo { host } => {
                                if self.instance.protocol == ServerProtocol::Lmtp {
                                    self.handle_ehlo(host, true).await?;
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::EhloExpected),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"502 5.5.1 Invalid command: EHLO expected.\r\n")
                                        .await?;
                                }
                            }
                            cmd @ (Request::Etrn { .. }
                            | Request::Atrn { .. }
                            | Request::Burl { .. }) => {
                                trc::event!(
                                    Smtp(SmtpEvent::CommandNotImplemented),
                                    SpanId = self.data.session_id,
                                    Details = format!("{cmd:?}"),
                                );

                                self.write(b"502 5.5.1 Command not implemented.\r\n")
                                    .await?;
                            }
                        },
                        Err(err) => match err {
                            Error::NeedsMoreData { .. } => break 'outer,
                            Error::UnknownCommand | Error::InvalidResponse { .. } => {
                                // Check for port scanners
                                if !self.is_authenticated() {
                                    match self
                                        .server
                                        .is_scanner_fail2banned(self.data.remote_ip)
                                        .await
                                    {
                                        Ok(true) => {
                                            trc::event!(
                                                Security(SecurityEvent::ScanBan),
                                                SpanId = self.data.session_id,
                                                RemoteIp = self.data.remote_ip,
                                                Reason = "Invalid SMTP command",
                                            );

                                            return Err(());
                                        }
                                        Ok(false) => {}
                                        Err(err) => {
                                            trc::error!(
                                                err.span_id(self.data.session_id)
                                                    .details("Failed to check for fail2ban")
                                            );
                                        }
                                    }
                                }

                                trc::event!(
                                    Smtp(SmtpEvent::InvalidCommand),
                                    SpanId = self.data.session_id,
                                );

                                self.write(b"500 5.5.1 Invalid command.\r\n").await?;
                            }
                            Error::InvalidSenderAddress => {
                                trc::event!(
                                    Smtp(SmtpEvent::InvalidSenderAddress),
                                    SpanId = self.data.session_id,
                                );

                                self.write(b"501 5.1.8 Bad sender's system address.\r\n")
                                    .await?;
                            }
                            Error::InvalidRecipientAddress => {
                                trc::event!(
                                    Smtp(SmtpEvent::InvalidRecipientAddress),
                                    SpanId = self.data.session_id,
                                );

                                self.write(
                                    b"501 5.1.3 Bad destination mailbox address syntax.\r\n",
                                )
                                .await?;
                            }
                            Error::SyntaxError { syntax } => {
                                trc::event!(
                                    Smtp(SmtpEvent::SyntaxError),
                                    SpanId = self.data.session_id,
                                    Details = syntax
                                );

                                if !self.params.ehlo_reject_non_fqdn && syntax.starts_with("EHLO ")
                                {
                                    self.handle_ehlo("null".into(), true).await?
                                } else {
                                    self.write(
                                        format!("501 5.5.2 Syntax error, expected: {syntax}\r\n")
                                            .as_bytes(),
                                    )
                                    .await?;
                                }
                            }
                            Error::InvalidParameter { param } => {
                                trc::event!(
                                    Smtp(SmtpEvent::InvalidParameter),
                                    SpanId = self.data.session_id,
                                    Details = param
                                );

                                self.write(
                                    format!("501 5.5.4 Invalid parameter {param:?}.\r\n")
                                        .as_bytes(),
                                )
                                .await?;
                            }
                            Error::UnsupportedParameter { param } => {
                                trc::event!(
                                    Smtp(SmtpEvent::UnsupportedParameter),
                                    SpanId = self.data.session_id,
                                    Details = param.clone()
                                );

                                self.write(
                                    format!("504 5.5.4 Unsupported parameter {param:?}.\r\n")
                                        .as_bytes(),
                                )
                                .await?;
                            }
                            Error::ResponseTooLong => {
                                state = State::RequestTooLarge(DummyLineReceiver::default());
                                continue 'outer;
                            }
                        },
                    }
                },
                State::Data(receiver) => {
                    if self.data.message.len() + bytes.len() < self.params.max_message_size {
                        if receiver.ingest(&mut iter, &mut self.data.message) {
                            let message = self.queue_message().await;
                            let num_responses = if self.instance.protocol == ServerProtocol::Smtp {
                                1
                            } else {
                                self.data.rcpt_oks
                            };
                            if !message.is_empty() {
                                for _ in 0..num_responses {
                                    self.write(message.as_ref()).await?;
                                }
                                self.reset();
                                state = State::default();
                            } else {
                                // Disconnect requested
                                return Err(());
                            }
                        } else {
                            break 'outer;
                        }
                    } else {
                        trc::event!(
                            Smtp(SmtpEvent::MessageTooLarge),
                            SpanId = self.data.session_id,
                            Size = self.data.message.len() + bytes.len(),
                            Limit = self.params.max_message_size,
                        );

                        state = State::SkipData(
                            DummyDataReceiver::new_data(receiver),
                            b"552 5.3.4 Message too big for system.\r\n",
                        );
                    }
                }
                State::Bdat(receiver) => {
                    if receiver.ingest(&mut iter, &mut self.data.message) {
                        if receiver.is_last {
                            let message = self.queue_message().await;
                            if !message.is_empty() {
                                let num_responses =
                                    if self.instance.protocol == ServerProtocol::Smtp {
                                        1
                                    } else {
                                        self.data.rcpt_oks
                                    };
                                for _ in 0..num_responses {
                                    self.write(message.as_ref()).await?;
                                }
                                self.reset();
                            } else {
                                // Disconnect requested
                                return Err(());
                            }
                        } else {
                            self.write(b"250 2.6.0 Chunk accepted.\r\n").await?;
                        }
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::Sasl(receiver) => {
                    if receiver.ingest(&mut iter) {
                        if receiver.buf.len() < MAX_LINE_LENGTH {
                            if self
                                .handle_sasl_response(&mut receiver.state, &receiver.buf)
                                .await?
                            {
                                receiver.buf.clear();
                                continue 'outer;
                            }
                        } else {
                            trc::event!(
                                Smtp(SmtpEvent::AuthExchangeTooLong),
                                SpanId = self.data.session_id,
                                Limit = MAX_LINE_LENGTH,
                            );

                            self.auth_error(
                                b"500 5.5.6 Authentication Exchange line is too long.\r\n",
                            )
                            .await?;
                        }
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::SkipData(receiver, response) => {
                    if receiver.ingest(&mut iter) {
                        self.data.message = Vec::with_capacity(0);
                        self.write(response).await?;
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::RequestTooLarge(receiver) => {
                    if receiver.ingest(&mut iter) {
                        trc::event!(
                            Smtp(SmtpEvent::RequestTooLarge),
                            SpanId = self.data.session_id,
                        );

                        self.write(b"554 5.3.4 Line is too long.\r\n").await?;
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::SkipLine(receiver) => {
                    if receiver.ingest(&mut iter) {
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::None | State::Accepted(_) => unreachable!(),
            }
        }
        self.state = state;

        Ok(true)
    }
}

impl<T: AsyncWrite + AsyncRead + Unpin> Session<T> {
    pub fn reset(&mut self) {
        self.data.mail_from = None;
        self.data.spf_mail_from = None;
        self.data.rcpt_to.clear();
        self.data.expanded_lists.clear();
        self.data.message = Vec::with_capacity(0);
        self.data.priority = 0;
        self.data.delivery_by = 0;
        self.data.future_release = 0;
        self.data.rcpt_oks = 0;
        // inbuxa: what mail flow rules decided was for the last message only
        self.data.mailflow_queue = None;
        self.data.journal_marks.clear();
        self.data.journal_added.clear();
        self.data.report_only_rcpts.clear();
    }

    pub fn reset_tls(&mut self) {
        self.reset();
        self.data.helo_domain.clear();
        self.data.spf_ehlo = None;
        self.data.authenticated_as = None;
        self.data.access_token = None;
    }

    #[inline(always)]
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), ()> {
        // inbuxa: a client that stops reading is dropped once the reply has
        // stood still for the session's read timeout (SMTP-3)
        let stall = if self.params.timeout.is_zero() {
            WRITE_STALL_BEFORE_PARAMS
        } else {
            self.params.timeout
        };
        match write_all_or_stall(&mut self.stream, bytes, stall).await {
            Ok(_) => {
                trc::event!(
                    Smtp(SmtpEvent::RawOutput),
                    SpanId = self.data.session_id,
                    Size = bytes.len(),
                    Contents = trc::Value::from_maybe_string(bytes),
                );

                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                trc::event!(
                    Network(NetworkEvent::Timeout),
                    SpanId = self.data.session_id,
                    Reason = err.to_string(),
                );
                Err(())
            }
            Err(err) => {
                trc::event!(
                    Network(NetworkEvent::WriteError),
                    SpanId = self.data.session_id,
                    Reason = err.to_string(),
                );

                Err(())
            }
        }
    }

    #[inline(always)]
    pub async fn read(&mut self, bytes: &mut [u8]) -> Result<usize, ()> {
        match self.stream.read(bytes).await {
            Ok(len) => {
                // inbuxa: without the credentials of AUTH and the SASL
                // responses that follow it
                if let Some(contents) = self.data.raw_input.contents(
                    EventType::Smtp(SmtpEvent::RawInput),
                    bytes.get(0..len).unwrap_or_default(),
                    matches!(self.state, State::Sasl(_)),
                ) {
                    trc::event!(
                        Smtp(SmtpEvent::RawInput),
                        SpanId = self.data.session_id,
                        Size = len,
                        Contents = match contents {
                            trc::Value::Bytes(bytes) =>
                                trc::Value::String(String::from_utf8_lossy(&bytes).as_ref().into()),
                            contents => contents,
                        },
                    );
                }

                Ok(len)
            }
            Err(err) => {
                trc::event!(
                    Network(NetworkEvent::ReadError),
                    SpanId = self.data.session_id,
                    Reason = err.to_string(),
                );

                Err(())
            }
        }
    }
}

impl<T: SessionStream> ResolveVariable for Session<T> {
    fn resolve_variable(&self, variable: ExpressionVariable) -> expr::Variable<'_> {
        match variable {
            ExpressionVariable::Rcpt => self
                .data
                .rcpt_to
                .last()
                .map(|r| r.address_lcase.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::RcptDomain => self
                .data
                .rcpt_to
                .last()
                .map(|r| r.domain.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::Recipients => self
                .data
                .rcpt_to
                .iter()
                .map(|r| Variable::from(r.address_lcase.as_str()))
                .collect::<Vec<_>>()
                .into(),
            ExpressionVariable::Sender => self
                .data
                .mail_from
                .as_ref()
                .map(|m| m.address_lcase.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::SenderDomain => self
                .data
                .mail_from
                .as_ref()
                .map(|m| m.domain.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::HeloDomain => self.data.helo_domain.as_str().into(),
            ExpressionVariable::AuthenticatedAs => {
                self.authenticated_as().unwrap_or_default().into()
            }
            ExpressionVariable::Listener => self.instance.id.as_str().into(),
            ExpressionVariable::RemoteIp => self.data.remote_ip_str.as_str().into(),
            ExpressionVariable::RemotePort => self.data.remote_port.into(),
            ExpressionVariable::LocalIp => self.data.local_ip_str.as_str().into(),
            ExpressionVariable::LocalPort => self.data.local_port.into(),
            ExpressionVariable::IsTls => self.is_tls().into(),
            ExpressionVariable::Priority => self.data.priority.to_compact_string().into(),
            ExpressionVariable::Protocol => self.instance.protocol.as_str().into(),
            ExpressionVariable::Asn => self
                .data
                .asn_geo_data
                .asn
                .as_ref()
                .map(|a| a.id)
                .unwrap_or_default()
                .into(),
            ExpressionVariable::Country => self
                .data
                .asn_geo_data
                .country
                .as_ref()
                .map(|c| c.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::Relay => self
                .data
                .relayed
                .as_ref()
                .map(|r| r.relay.as_str())
                .unwrap_or_default()
                .into(),
            _ => expr::Variable::default(),
        }
    }

    fn resolve_global(&self, _: &str) -> Variable<'_> {
        Variable::Integer(0)
    }
}
