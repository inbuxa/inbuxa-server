/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    core::{SelectedMailbox, Session, SessionData, State},
    op::ImapContext,
};
use ahash::AHashSet;
use common::{auth::SESSION_RECHECK_INTERVAL, ipc::PushNotification, network::SessionStream};
use imap_proto::{
    Command, StatusResponse,
    protocol::{
        Sequence, fetch,
        list::{Attribute, ListItem},
        status::Status,
    },
    receiver::Request,
};
use registry::schema::enums::Permission;
use std::{sync::Arc, time::Instant};
use store::query::log::Query;
use tokio::io::AsyncReadExt;
use trc::AddContext;
use types::{collection::SyncCollection, type_state::DataType};
use utils::map::bitmap::Bitmap;

impl<T: SessionStream> Session<T> {
    pub async fn handle_idle(&mut self, request: Request<Command>) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapIdle)?;

        let op_start = Instant::now();
        let (data, mailbox, types) = match &self.state {
            State::Authenticated { data, .. } => {
                (data.clone(), None, Bitmap::from_iter([DataType::Mailbox]))
            }
            State::Selected { data, mailbox, .. } => (
                data.clone(),
                mailbox.clone().into(),
                Bitmap::from_iter([DataType::Email, DataType::Mailbox, DataType::EmailDelivery]),
            ),
            _ => unreachable!(),
        };
        let is_rev2 = self.version.is_rev2();
        let is_utf8 = self.is_utf8;
        let is_uidonly = self.is_uidonly;
        let use_vanished = self.is_qresync || is_uidonly;
        // inbuxa: with CONDSTORE on, unsolicited STATUS carries HIGHESTMODSEQ
        // (RFC 7162 3.1)
        let is_condstore = self.is_condstore;

        // Register with push manager
        let mut push_rx = self
            .server
            .subscribe_push_manager(&data.access_token, types)
            .await
            .imap_ctx(&request.tag, trc::location!())?;

        // Send continuation response
        self.write_bytes(b"+ Idling, send 'DONE' to stop.\r\n".to_vec())
            .await?;

        // inbuxa: changes found before IDLE started and not reported yet
        // are sent now rather than after the next change
        if mailbox.is_some() {
            data.write_changes(
                &mailbox,
                false,
                true,
                use_vanished,
                is_uidonly,
                is_rev2,
                is_utf8,
                is_condstore,
            )
            .await?;
        }

        trc::event!(
            Imap(trc::ImapEvent::IdleStart),
            SpanId = self.session_id,
            Elapsed = op_start.elapsed()
        );

        let op_start = Instant::now();
        let mut buf = [0u8; DONE.len()];
        let mut done = 0;
        // inbuxa: an idling session checks its sign-in now and then, and
        // before it reports a change
        let mut recheck = tokio::time::interval(SESSION_RECHECK_INTERVAL);
        recheck.tick().await;
        // inbuxa: one deadline for the whole IDLE, moved only by the client
        // sending something. Created inside the loop, the recheck and every
        // push started it over, so a client that had gone away was never
        // timed out.
        let timeout_idle = self.server.core.imap.timeout_idle;
        let deadline = tokio::time::sleep(timeout_idle);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = recheck.tick() => {
                    if let Err(err) = self.server.assert_session_current(&data.access_token, self.remote_addr).await {
                        return self.end_idle(err, request.tag).await;
                    }
                }
                _ = &mut deadline => {
                    self.write_bytes(&b"* BYE IDLE timed out.\r\n"[..]).await.ok();
                    return Err(trc::NetworkEvent::Timeout.into_err().details("IMAP IDLE timed out.").id(request.tag));
                }
                // inbuxa: read() is safe to cancel when another arm wins,
                // which read_exact() was not (the bytes it had were lost).
                // It reads no further than DONE could end, so a command
                // sent right after DONE stays for the session to read.
                result = self.stream_rx.read(&mut buf[..DONE.len() - done]) => {
                    match result {
                        Ok(0) => {
                            return Err(trc::NetworkEvent::Closed.into_err().details("IMAP connection closed by client.").id(request.tag));
                        }
                        Ok(bytes_read) => {
                            deadline.as_mut().reset(tokio::time::Instant::now() + timeout_idle);
                            if scan_done(&mut done, &buf[..bytes_read]) {
                                trc::event!(Imap(trc::ImapEvent::IdleStop), SpanId = self.session_id, Elapsed = op_start.elapsed());
                                return self.write_bytes(StatusResponse::completed(Command::Idle)
                                                                .with_tag(request.tag)
                                                                .into_bytes()).await;
                            }
                        },
                        Err(err) => {
                            return Err(trc::NetworkEvent::ReadError.into_err().reason(err).details("IMAP connection error.").id(request.tag));
                        },
                    }
                }
                push_notification = push_rx.recv() => {
                    // inbuxa: a session ended from elsewhere closes the channel
                    if let Err(err) = self.server.assert_session_current(&data.access_token, self.remote_addr).await {
                        return self.end_idle(err, request.tag).await;
                    }
                    if let Some(push_notification) = push_notification {
                        let mut has_mailbox_changes = false;
                        let mut has_email_changes = false;

                        match push_notification {
                            PushNotification::StateChange(state_change) => {
                                for type_state in state_change.types {
                                    match type_state {
                                        DataType::Email | DataType::EmailDelivery => {
                                            has_email_changes = true;
                                        }
                                        DataType::Mailbox => {
                                            has_mailbox_changes = true;
                                        }
                                        _ => {}
                                    }
                                }
                            },
                            PushNotification::EmailPush(_) => {
                                has_email_changes = true;
                                has_mailbox_changes = true;
                            },
                            PushNotification::CalendarAlert(_) => (),
                        }

                        if has_mailbox_changes || has_email_changes {
                            data.write_changes(&mailbox, has_mailbox_changes, has_email_changes, use_vanished, is_uidonly, is_rev2, is_utf8, is_condstore).await?;
                        }
                    } else {
                        self.write_bytes(&b"* BYE Server shutting down.\r\n"[..]).await.ok();
                        return Err(trc::NetworkEvent::Closed.into_err().details("IDLE channel closed.").id(request.tag));
                    }
                }
            }
        }
    }
}

/// What ends IDLE (RFC 9051 6.3.13).
const DONE: &[u8; 4] = b"DONE";

/// inbuxa: matches DONE across reads. `done` is how much of it the bytes so
/// far end with; true once all of it has come.
fn scan_done(done: &mut usize, bytes: &[u8]) -> bool {
    for &byte in bytes {
        *done = if byte == DONE[*done] {
            *done + 1
        } else {
            usize::from(byte == DONE[0])
        };
        if *done == DONE.len() {
            return true;
        }
    }
    false
}

impl<T: SessionStream> Session<T> {
    /// inbuxa: ends an IDLE whose sign-in is no longer valid.
    async fn end_idle(&self, err: trc::Error, tag: String) -> trc::Result<()> {
        trc::error!(err.span_id(self.session_id));
        self.write_bytes(&b"* BYE Session no longer authorized.\r\n"[..])
            .await
            .ok();
        Err(trc::NetworkEvent::Closed
            .into_err()
            .details("Session no longer authorized.")
            .id(tag))
    }
}

impl<T: SessionStream> SessionData<T> {
    #[allow(clippy::too_many_arguments)]
    pub async fn write_changes(
        &self,
        mailbox: &Option<Arc<SelectedMailbox>>,
        check_mailboxes: bool,
        check_emails: bool,
        use_vanished: bool,
        is_uidonly: bool,
        is_rev2: bool,
        is_utf8: bool,
        is_condstore: bool,
    ) -> trc::Result<()> {
        // Fetch all changed mailboxes
        if check_mailboxes {
            let changes = self
                .synchronize_mailboxes(true)
                .await
                .caused_by(trc::location!())?
                .unwrap();

            let mut buf = Vec::with_capacity(64);

            // List deleted mailboxes
            for mailbox_name in changes.deleted {
                ListItem {
                    mailbox_name,
                    attributes: vec![Attribute::NonExistent],
                    tags: vec![],
                }
                .serialize(&mut buf, is_rev2, is_utf8, false);
            }

            // List added mailboxes
            for mailbox_name in changes.added {
                ListItem {
                    mailbox_name,
                    attributes: vec![],
                    tags: vec![],
                }
                .serialize(&mut buf, is_rev2, is_utf8, false);
            }
            // Obtain status of changed mailboxes
            let items: &[Status] = if is_condstore {
                &[
                    Status::Messages,
                    Status::Unseen,
                    Status::UidNext,
                    Status::UidValidity,
                    Status::HighestModSeq,
                ]
            } else {
                &[
                    Status::Messages,
                    Status::Unseen,
                    Status::UidNext,
                    Status::UidValidity,
                ]
            };
            for mailbox_name in changes.changed {
                if let Ok(status) = self.status(mailbox_name, items).await {
                    status.serialize(&mut buf, is_utf8);
                }
            }

            if !buf.is_empty() {
                self.write_bytes(buf).await?;
            }
        }

        // Fetch selected mailbox changes
        if check_emails {
            // Synchronize emails
            // inbuxa: nothing is reported for a shared mailbox that can no
            // longer be read
            if let Some(mailbox) = mailbox
                && self
                    .is_mailbox_readable(&mailbox.id)
                    .await
                    .caused_by(trc::location!())?
            {
                // Obtain changes since last sync
                let modseq = mailbox.state.lock().modseq;
                let new_state = self
                    .write_mailbox_changes(mailbox, use_vanished)
                    .await
                    .caused_by(trc::location!())?;
                if new_state == modseq {
                    return Ok(());
                }

                // Obtain changed messages
                let changelog = self
                    .server
                    .store()
                    .changes(
                        mailbox.id.account_id,
                        SyncCollection::Email.into(),
                        Query::Since(modseq),
                    )
                    .await
                    .caused_by(trc::location!())?;
                let changed_ids = {
                    let state = mailbox.state.lock();
                    changelog
                        .changes
                        .into_iter()
                        .filter_map(|change| {
                            change.try_unwrap_item_id().and_then(|item_id| {
                                state
                                    .id_to_imap
                                    .get(&((item_id & u32::MAX as u64) as u32))
                                    .map(|id| id.uid)
                            })
                        })
                        .collect::<AHashSet<_>>()
                };

                if !changed_ids.is_empty() {
                    let op_start = Instant::now();
                    let synchronized = self
                        .synchronize_and_get_messages(mailbox)
                        .await
                        .caused_by(trc::location!())?;
                    return self
                        .fetch(
                            fetch::Arguments {
                                tag: "".into(),
                                sequence_set: Sequence::List {
                                    items: changed_ids
                                        .into_iter()
                                        .map(|uid| Sequence::Number { value: uid })
                                        .collect(),
                                },
                                // inbuxa: with CONDSTORE on, flag changes
                                // carry MODSEQ (RFC 7162 3.2)
                                attributes: if is_condstore {
                                    vec![
                                        fetch::Attribute::Flags,
                                        fetch::Attribute::Uid,
                                        fetch::Attribute::ModSeq,
                                    ]
                                } else {
                                    vec![fetch::Attribute::Flags, fetch::Attribute::Uid]
                                },
                                changed_since: None,
                                include_vanished: false,
                            },
                            mailbox.clone(),
                            synchronized,
                            true,
                            use_vanished,
                            is_uidonly,
                            false,
                            is_utf8,
                            u32::MAX,
                            op_start,
                        )
                        .await
                        .caused_by(trc::location!())
                        .map(|_| ());
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::scan_done;

    fn feed(reads: &[&[u8]]) -> bool {
        let mut done = 0;
        reads.iter().any(|read| scan_done(&mut done, read))
    }

    #[test]
    fn done_is_found_however_it_arrives() {
        assert!(feed(&[b"DONE"]));
        assert!(feed(&[b"D", b"O", b"N", b"E"]));
        assert!(feed(&[b"DO", b"NE"]));
        assert!(feed(&[b"xx", b"DON", b"E"]));
        assert!(feed(&[b"DDON", b"E"]));
        assert!(feed(&[b"DODONE"]));
        assert!(!feed(&[b"DON", b"x", b"E"]));
        assert!(!feed(&[b"done"]));
        assert!(!feed(&[b"\r\n"]));
    }
}
