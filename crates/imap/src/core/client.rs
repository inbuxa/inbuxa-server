/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{iter::Peekable, sync::Arc, vec::IntoIter};

use common::{
    KV_RATE_LIMIT_IMAP,
    network::{SessionResult, SessionStream},
};
use imap_proto::{
    Command, ResponseCode, ResponseType, StatusResponse,
    receiver::{self, Request},
};
use trc::SecurityEvent;

use super::{SelectedMailbox, Session, SessionData, State, gate::OpKind};

impl<T: SessionStream> Session<T> {
    pub async fn ingest(&mut self, bytes: &[u8]) -> SessionResult {
        // inbuxa: without the credentials of LOGIN, AUTHENTICATE and the
        // SASL responses that follow it
        if let Some(contents) = self.raw_input.contents(
            trc::EventType::Imap(trc::ImapEvent::RawInput),
            bytes,
            self.receiver.request.command == Command::Authenticate,
        ) {
            trc::event!(
                Imap(trc::ImapEvent::RawInput),
                SpanId = self.session_id,
                Size = bytes.len(),
                Contents = contents,
            );
        }

        let mut bytes = bytes.iter();
        let mut requests = Vec::with_capacity(2);
        let mut needs_literal = None;
        let mut has_expunge = false;

        loop {
            match self.receiver.parse(&mut bytes) {
                Ok(request) => {
                    has_expunge |= matches!(request.command, Command::Expunge(_) | Command::Close);
                    requests.push(request);
                }
                Err(receiver::Error::NeedsMoreData) => {
                    break;
                }
                Err(receiver::Error::NeedsLiteral { size }) => {
                    needs_literal = size.into();
                    break;
                }
                Err(receiver::Error::Error { response }) => {
                    // Check for port scanners
                    if matches!(
                        (&self.state, response.key(trc::Key::Code)),
                        (
                            State::NotAuthenticated { .. },
                            Some(trc::Value::String(v))
                        ) if v == "PARSE"
                    ) {
                        match self.server.is_scanner_fail2banned(self.remote_addr).await {
                            Ok(true) => {
                                trc::event!(
                                    Security(SecurityEvent::ScanBan),
                                    SpanId = self.session_id,
                                    RemoteIp = self.remote_addr,
                                    Reason = "Invalid IMAP command",
                                );

                                return SessionResult::Close;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                trc::error!(
                                    err.span_id(self.session_id)
                                        .details("Failed to check for fail2ban")
                                );
                            }
                        }
                    }

                    if !self.write_error(response).await {
                        return SessionResult::Close;
                    }
                    break;
                }
            }
        }

        let mut requests = requests.into_iter().peekable();
        while let Some(request) = requests.next() {
            // inbuxa: a session ends at its next command once the sign-in it
            // was opened with is no longer valid, or the account has lost
            // permissions or shares it holds
            if let State::Authenticated { data } | State::Selected { data, .. } = &self.state
                && let Err(err) = self
                    .server
                    .assert_session_current(&data.access_token, self.remote_addr)
                    .await
            {
                trc::error!(err.span_id(self.session_id));
                let _ = self
                    .write_bytes(&b"* BYE Session no longer authorized.\r\n"[..])
                    .await;
                return SessionResult::Close;
            }
            // inbuxa: each command is checked against the state it runs in,
            // not the one the buffer was read in, so a SELECT pipelined with
            // the FETCH or STORE after it lets them run (RFC 9051 5.5)
            let request = match self.is_allowed(request).await {
                Ok(request) => request,
                Err(err) => {
                    if !self.write_error(err).await {
                        return SessionResult::Close;
                    }
                    continue;
                }
            };
            // inbuxa: ST-6: commands that only read may be served by a read
            // replica; any write they make still goes to the primary
            let replica_accounts = match (&request.command, &self.state) {
                (
                    Command::List
                    | Command::Lsub
                    | Command::Status
                    | Command::Search(_)
                    | Command::Sort(_)
                    | Command::Fetch(_),
                    State::Authenticated { data } | State::Selected { data, .. },
                ) => data
                    .access_token
                    .all_ids()
                    .map(|account_id| (account_id, 0))
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            // inbuxa: a command handled here rather than in a spawned task
            // waits for every operation in flight and holds the whole gate
            // while it runs; the others take their permit in their handler
            // inbuxa: an error a handler returns before giving it the
            // command's tag (a permission denial) still completes the command
            let tag = request.tag.clone();
            let inline_permit = if takes_own_permit(&request.command) {
                None
            } else {
                Some(self.op_gate.acquire(OpKind::Write).await)
            };
            let dispatch = async {
                match request.command {
                    Command::List | Command::Lsub => self
                        .handle_list(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Select | Command::Examine => self
                        .handle_select(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Create => match self.group_allowed(&mut requests, request).await {
                        Some(requests) => self
                            .handle_create(requests)
                            .await
                            .map(|_| SessionResult::Continue),
                        None => Ok(SessionResult::Close),
                    },
                    Command::Delete => match self.group_allowed(&mut requests, request).await {
                        Some(requests) => self
                            .handle_delete(requests)
                            .await
                            .map(|_| SessionResult::Continue),
                        None => Ok(SessionResult::Close),
                    },
                    Command::Rename => self
                        .handle_rename(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Status => match self.group_allowed(&mut requests, request).await {
                        Some(requests) => self
                            .handle_status(requests)
                            .await
                            .map(|_| SessionResult::Continue),
                        None => Ok(SessionResult::Close),
                    },
                    Command::Append => self
                        .handle_append(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Close => self
                        .handle_close(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Unselect => self
                        .handle_unselect(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Expunge(is_uid) => self
                        .handle_expunge(request, is_uid)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Search(is_uid) => self
                        .handle_search(request, false, is_uid)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Fetch(_) => match self.group_allowed(&mut requests, request).await {
                        Some(requests) => self
                            .handle_fetch(requests)
                            .await
                            .map(|_| SessionResult::Continue),
                        None => Ok(SessionResult::Close),
                    },
                    Command::Store(is_uid) => self
                        .handle_store(request, is_uid, !has_expunge)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Copy(is_uid) => self
                        .handle_copy_move(request, false, is_uid)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Move(is_uid) => self
                        .handle_copy_move(request, true, is_uid)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Sort(is_uid) => self
                        .handle_search(request, true, is_uid)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Thread(is_uid) => self
                        .handle_thread(request, is_uid)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Idle => self
                        .handle_idle(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Subscribe => self
                        .handle_subscribe(request, true)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Unsubscribe => self
                        .handle_subscribe(request, false)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Namespace => self
                        .handle_namespace(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Authenticate => Box::pin(self.handle_authenticate(request))
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Login => Box::pin(self.handle_login(request))
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Capability => self
                        .handle_capability(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Enable => self
                        .handle_enable(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::StartTls => self
                        .write_bytes(
                            StatusResponse::ok("Begin TLS negotiation now")
                                .with_tag(request.tag)
                                .into_bytes(),
                        )
                        .await
                        .map(|_| SessionResult::UpgradeTls),
                    Command::Noop => self
                        .handle_noop(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Check => self
                        .handle_noop(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Logout => self
                        .handle_logout(request)
                        .await
                        .map(|_| SessionResult::Close),
                    Command::SetAcl => self
                        .handle_set_acl(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::DeleteAcl => self
                        .handle_set_acl(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::GetAcl => self
                        .handle_get_acl(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::ListRights => self
                        .handle_list_rights(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::MyRights => self
                        .handle_my_rights(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::GetQuota => self
                        .handle_get_quota(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::GetQuotaRoot => self
                        .handle_get_quota_root(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Unauthenticate => self
                        .handle_unauthenticate(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::Id => self
                        .handle_id(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::GetJmapAccess => self
                        .handle_jmap_access(request)
                        .await
                        .map(|_| SessionResult::Continue),
                    Command::UidBatches => self
                        .handle_uidbatches(request)
                        .await
                        .map(|_| SessionResult::Continue),
                }
            };
            let result = if replica_accounts.is_empty() {
                dispatch.await
            } else {
                Box::pin(store::backend::scaleout::replica::replica_read(
                    replica_accounts,
                    dispatch,
                ))
                .await
            };

            drop(inline_permit);

            match result {
                Ok(SessionResult::Continue) => (),
                Ok(result) => return result,
                Err(err) => {
                    let err = if err.key(trc::Key::Id).is_none() {
                        err.id(tag)
                    } else {
                        err
                    };
                    if !self.write_error(err).await {
                        return SessionResult::Close;
                    }
                }
            }
        }

        if let Some(needs_literal) = needs_literal
            && let Err(err) = self
                .write_bytes(format!("+ Ready for {} bytes.\r\n", needs_literal).into_bytes())
                .await
        {
            self.write_error(err).await;
            return SessionResult::Close;
        }

        SessionResult::Continue
    }
}

// inbuxa: commands whose handler takes a read or write permit itself and
// runs the operation in a spawned task
fn takes_own_permit(command: &Command) -> bool {
    matches!(
        command,
        Command::List
            | Command::Lsub
            | Command::Create
            | Command::Delete
            | Command::Rename
            | Command::Status
            | Command::Append
            | Command::Search(_)
            | Command::Sort(_)
            | Command::Fetch(_)
            | Command::Store(_)
            | Command::Copy(_)
            | Command::Move(_)
            | Command::Thread(_)
            | Command::Subscribe
            | Command::Unsubscribe
            | Command::SetAcl
            | Command::DeleteAcl
            | Command::GetAcl
            | Command::MyRights
            | Command::GetQuota
            | Command::GetQuotaRoot
    )
}

impl<T: SessionStream> Session<T> {
    // inbuxa: the commands of one kind that follow a command, run with it as
    // one batch; each is checked (and counted against the rate limit) on its
    // own, and one that isn't allowed is answered and left out. None when
    // that answer ends the session.
    async fn group_allowed(
        &self,
        requests: &mut Peekable<IntoIter<Request<Command>>>,
        first: Request<Command>,
    ) -> Option<Vec<Request<Command>>> {
        let command = first.command;
        let mut grouped = vec![first];
        while let Some(request) = requests.next_if(|request| request.command == command) {
            match self.is_allowed(request).await {
                Ok(request) => grouped.push(request),
                Err(err) => {
                    if !self.write_error(err).await {
                        return None;
                    }
                }
            }
        }
        Some(grouped)
    }

    async fn is_allowed(&self, request: Request<Command>) -> trc::Result<Request<Command>> {
        let state = &self.state;
        // Rate limit request
        if let State::Authenticated { data } | State::Selected { data, .. } = state
            && let Some(rate) = &self.server.core.imap.rate_requests
            && data
                .server
                .in_memory_store()
                .is_rate_allowed(
                    KV_RATE_LIMIT_IMAP,
                    &data.account_id.to_be_bytes(),
                    rate,
                    true,
                )
                .await?
                .is_some()
        {
            return Err(trc::LimitEvent::TooManyRequests.into_err());
        }

        match &request.command {
            Command::Capability | Command::Noop | Command::Logout | Command::Id => Ok(request),
            Command::StartTls => {
                if !self.is_tls {
                    if self.instance.acceptor.is_tls() {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("TLS is not available.")
                            .id(request.tag))
                    }
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Already in TLS mode.")
                        .id(request.tag))
                }
            }
            Command::Authenticate => {
                if let State::NotAuthenticated { .. } = state {
                    if self.is_tls || self.server.core.imap.allow_plain_auth {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Cannot authenticate over plain-text.")
                            .code(ResponseCode::PrivacyRequired)
                            .id(request.tag))
                    }
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Already authenticated.")
                        .id(request.tag))
                }
            }
            Command::Login => {
                if let State::NotAuthenticated { .. } = state {
                    if self.is_tls || self.server.core.imap.allow_plain_auth {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("LOGIN is disabled on the clear-text port.")
                            .id(request.tag))
                    }
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Already authenticated.")
                        .id(request.tag))
                }
            }
            Command::Enable
            | Command::Select
            | Command::Examine
            | Command::Create
            | Command::Delete
            | Command::Rename
            | Command::Subscribe
            | Command::Unsubscribe
            | Command::List
            | Command::Lsub
            | Command::Namespace
            | Command::Status
            | Command::Append
            | Command::Idle
            | Command::SetAcl
            | Command::DeleteAcl
            | Command::GetAcl
            | Command::ListRights
            | Command::MyRights
            | Command::Unauthenticate
            | Command::GetQuota
            | Command::GetQuotaRoot
            | Command::GetJmapAccess => {
                if let State::Authenticated { .. } | State::Selected { .. } = state {
                    Ok(request)
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Not authenticated.")
                        .id(request.tag))
                }
            }
            Command::Close
            | Command::Unselect
            | Command::Expunge(_)
            | Command::Search(_)
            | Command::Fetch(_)
            | Command::Store(_)
            | Command::Copy(_)
            | Command::Move(_)
            | Command::Check
            | Command::Sort(_)
            | Command::Thread(_)
            | Command::UidBatches => match state {
                State::Selected { data, mailbox } => {
                    // inbuxa: a shared mailbox whose share was revoked while
                    // it was selected can only be closed
                    if !matches!(
                        request.command,
                        Command::Close | Command::Unselect | Command::Check
                    ) && !data
                        .is_mailbox_readable(&mailbox.id)
                        .await
                        .map_err(|err| err.id(request.tag.clone()))?
                    {
                        return Err(trc::ImapEvent::Error
                            .into_err()
                            .details("You no longer have access to this mailbox.")
                            .code(ResponseCode::NoPerm)
                            .id(request.tag));
                    }

                    // RFC 9586 forbids message numbers once UIDONLY is enabled
                    if self.is_uidonly && request.command.requires_uid() {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Message numbers are not allowed once UIDONLY is enabled.")
                            .code(ResponseCode::UidRequired)
                            .ctx(trc::Key::Type, ResponseType::Bad)
                            .id(request.tag))
                    } else if mailbox.is_select
                        || !matches!(
                            request.command,
                            Command::Store(_) | Command::Expunge(_) | Command::Move(_),
                        )
                    {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Not permitted in EXAMINE state.")
                            .id(request.tag))
                    }
                }
                State::Authenticated { .. } => Err(trc::ImapEvent::Error
                    .into_err()
                    .details("No mailbox is selected.")
                    .ctx(trc::Key::Type, ResponseType::Bad)
                    .id(request.tag)),
                State::NotAuthenticated { .. } => Err(trc::ImapEvent::Error
                    .into_err()
                    .details("Not authenticated.")
                    .id(request.tag)),
            },
        }
    }
}

impl<T: SessionStream> State<T> {
    pub fn auth_failures(&self) -> u32 {
        match self {
            State::NotAuthenticated { auth_failures, .. } => *auth_failures,
            _ => unreachable!(),
        }
    }

    pub fn session_data(&self) -> Arc<SessionData<T>> {
        match self {
            State::Authenticated { data } => data.clone(),
            State::Selected { data, .. } => data.clone(),
            _ => unreachable!(),
        }
    }

    pub fn mailbox_state(&self) -> (Arc<SessionData<T>>, Arc<SelectedMailbox>) {
        match self {
            State::Selected { data, mailbox, .. } => (data.clone(), mailbox.clone()),
            _ => unreachable!(),
        }
    }

    pub fn session_mailbox_state(&self) -> (Arc<SessionData<T>>, Option<Arc<SelectedMailbox>>) {
        match self {
            State::Authenticated { data } => (data.clone(), None),
            State::Selected { data, mailbox, .. } => (data.clone(), mailbox.clone().into()),
            _ => unreachable!(),
        }
    }

    pub fn select_data(&self) -> (Arc<SessionData<T>>, Arc<SelectedMailbox>) {
        match self {
            State::Selected { data, mailbox } => (data.clone(), mailbox.clone()),
            _ => unreachable!(),
        }
    }

    pub fn spawn_task<F, R, P>(&self, params: P, fnc: F) -> trc::Result<()>
    where
        F: FnOnce(P, &super::SessionData<T>) -> R + Send + 'static,
        P: Send + Sync + 'static,
        R: std::future::Future<Output = trc::Result<()>> + Send + 'static,
    {
        let data = self.session_data();

        tokio::spawn(async move {
            if let Err(err) = fnc(params, &data).await {
                let _ = data.write_error(err).await;
            }
        });

        Ok(())
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self, State::Authenticated { .. } | State::Selected { .. })
    }

    pub fn close_mailbox(&self) -> bool {
        matches!(self, State::Selected { .. })
    }
}
