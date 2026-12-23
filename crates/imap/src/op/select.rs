/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{ImapContext, ToModSeq};
use crate::core::{SavedSearch, SelectedMailbox, Session, State};
use common::network::SessionStream;
use imap_proto::{
    Command, ResponseCode, ResponseType, StatusResponse,
    protocol::{
        ImapResponse, ObjectId, Sequence, fetch,
        list::ListItem,
        select::{HighestModSeq, Response},
    },
    receiver::Request,
};
use registry::schema::enums::Permission;
use std::{sync::Arc, time::Instant};
use types::{acl::Acl, id::Id};

impl<T: SessionStream> Session<T> {
    pub async fn handle_select(&mut self, request: Request<Command>) -> trc::Result<()> {
        let op_start = Instant::now();
        let is_select = request.command == Command::Select;
        let command = request.command;
        let arguments = request.parse_select(self.is_utf8)?;

        // inbuxa: the selected mailbox is closed before anything that can
        // fail, so a SELECT or EXAMINE that fails leaves none selected
        // (RFC 9051 6.3.2, RFC 3501 6.3.1)
        if self.state.close_mailbox() {
            self.state = State::Authenticated {
                data: self.state.session_data(),
            };
            self.write_bytes(
                StatusResponse::ok("Closed previous mailbox")
                    .with_code(ResponseCode::Closed)
                    .into_bytes(),
            )
            .await?;
        }

        // Validate access
        self.assert_has_permission(if is_select {
            Permission::ImapSelect
        } else {
            Permission::ImapExamine
        })?;

        let data = self.state.session_data();

        // Activate OBJECTID+ when the OBJECTID parameter is supplied
        if arguments.objectid.is_some()
            && let Some(enabled) = self.activate_objectid()
        {
            self.write_bytes(enabled).await?;
        }

        // Once activated, every SELECT/EXAMINE returns the compound OBJECTID response code
        let want_objectid = self.is_objectid;

        // Refresh mailboxes
        data.synchronize_mailboxes(false)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;

        // Resolve the mailbox by its object identifiers, falling back to the name.
        // A missing ACCOUNTID means the personal account, and a mailbox the user
        // may not read is never matched by identifier, so the reply can't reveal it.
        let mut mailbox = None;
        if let Some(objectid) = &arguments.objectid
            && let Some(mailbox_id) = objectid.mailbox_id
            && let Some(by_id) = data.get_mailbox_by_id(
                objectid
                    .account_id
                    .map_or(data.account_id, |account_id| account_id.document_id()),
                mailbox_id.document_id(),
            )
            && data
                .check_mailbox_acl(by_id.account_id, by_id.mailbox_id, Acl::ReadItems)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?
        {
            mailbox = Some(by_id);
        }
        let mailbox = mailbox.or_else(|| data.get_mailbox_by_name(&arguments.mailbox_name));

        if let Some(mailbox) = mailbox {
            if !data
                .check_mailbox_acl(mailbox.account_id, mailbox.mailbox_id, Acl::ReadItems)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?
            {
                return Err(trc::ImapEvent::Error
                    .into_err()
                    .details("You do not have the required permissions to read this mailbox.")
                    .code(ResponseCode::NoPerm)
                    .id(arguments.tag));
            }

            // Try obtaining the mailbox from the cache
            let state = data
                .fetch_messages(&mailbox, None)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?
                .unwrap();

            let is_condstore = self.is_condstore || arguments.condstore;

            // Build new state
            let is_rev2 = self.version.is_rev2();
            let is_utf8 = self.is_utf8;
            let mailbox_state = data.mailbox_state(&mailbox).unwrap();
            let total_messages = state.total_messages;
            let highest_modseq = if is_condstore {
                HighestModSeq::new(state.modseq.to_modseq()).into()
            } else {
                None
            };
            let mailbox = Arc::new(SelectedMailbox {
                id: mailbox,
                state: parking_lot::Mutex::new(state),
                saved_search: parking_lot::Mutex::new(SavedSearch::None),
                is_select,
                is_condstore,
            });

            // Validate QRESYNC arguments
            if let Some(qresync) = arguments.qresync {
                // inbuxa: a protocol error, BAD (RFC 7162 3.2.5)
                if !self.is_qresync {
                    return Err(trc::ImapEvent::Error
                        .into_err()
                        .details("QRESYNC is not enabled.")
                        .ctx(trc::Key::Type, ResponseType::Bad)
                        .id(arguments.tag));
                }
                if self.is_uidonly && qresync.seq_match.is_some() {
                    return Err(trc::ImapEvent::Error
                        .into_err()
                        .details(concat!(
                            "The QRESYNC sequence matching parameter ",
                            "is not allowed once UIDONLY is enabled."
                        ))
                        .code(ResponseCode::UidRequired)
                        .ctx(trc::Key::Type, ResponseType::Bad)
                        .id(arguments.tag));
                }
                if qresync.uid_validity == mailbox_state.uid_validity as u32 {
                    // Send flags for changed messages
                    let synchronized = data
                        .synchronize_and_get_messages(&mailbox)
                        .await
                        .imap_ctx(&arguments.tag, trc::location!())?;
                    data.fetch(
                        fetch::Arguments {
                            tag: "".into(),
                            sequence_set: qresync
                                .known_uids
                                .or_else(|| qresync.seq_match.map(|(_, s)| s))
                                .unwrap_or(Sequence::Range {
                                    start: 1.into(),
                                    end: None,
                                }),
                            attributes: vec![fetch::Attribute::Flags],
                            changed_since: qresync.modseq.into(),
                            include_vanished: true,
                        },
                        mailbox.clone(),
                        synchronized,
                        true,
                        true,
                        self.is_uidonly,
                        false,
                        self.is_utf8,
                        u32::MAX,
                        Instant::now(),
                    )
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;
                }
            }

            trc::event!(
                Imap(trc::ImapEvent::Select),
                SpanId = self.session_id,
                MailboxName = arguments.mailbox_name.clone(),
                AccountId = mailbox.id.account_id,
                MailboxId = mailbox.id.mailbox_id,
                Total = total_messages,
                UidNext = mailbox_state.uid_next,
                UidValidity = mailbox_state.uid_validity,
                Elapsed = op_start.elapsed()
            );

            // Build response
            let response = Response {
                mailbox: ListItem::new(arguments.mailbox_name),
                total_messages,
                recent_messages: 0,
                unseen_seq: 0,
                uid_validity: mailbox_state.uid_validity as u32,
                uid_next: mailbox_state.uid_next as u32,
                closed_previous: false,
                is_rev2,
                is_utf8,
                highest_modseq,
                objectid: want_objectid.then(|| ObjectId {
                    mailbox_id: Some(Id::from(mailbox.id.mailbox_id)),
                    account_id: Some(Id::from(mailbox.id.account_id)),
                    ..Default::default()
                }),
            };

            // inbuxa: SELECT or EXAMINE with CONDSTORE turns CONDSTORE on for
            // the session, as ENABLE CONDSTORE does (RFC 7162 3.1)
            if arguments.condstore {
                self.is_condstore = true;
            }

            // Update state
            self.state = State::Selected { data, mailbox };

            self.write_bytes(
                StatusResponse::completed(command)
                    .with_tag(arguments.tag)
                    .with_code(if is_select {
                        ResponseCode::ReadWrite
                    } else {
                        ResponseCode::ReadOnly
                    })
                    .serialize(response.serialize()),
            )
            .await
        } else {
            Err(trc::ImapEvent::Error
                .into_err()
                .details("Mailbox does not exist.")
                .code(ResponseCode::NonExistent)
                .id(arguments.tag))
        }
    }

    pub async fn handle_unselect(&mut self, request: Request<Command>) -> trc::Result<()> {
        self.state.close_mailbox();
        self.state = State::Authenticated {
            data: self.state.session_data(),
        };
        self.write_bytes(
            StatusResponse::completed(Command::Unselect)
                .with_tag(request.tag)
                .into_bytes(),
        )
        .await
    }
}
