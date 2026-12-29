/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::time::Instant;

use common::network::SessionStream;
use email::{mailbox::INBOX_ID, message::delete::EmailDeletion};
use registry::schema::enums::Permission;
use store::{roaring::RoaringBitmap, write::BatchBuilder};
use trc::AddContext;

use crate::{Session, State};

impl<T: SessionStream> Session<T> {
    pub async fn handle_dele(&mut self, msgs: Vec<u32>) -> trc::Result<()> {
        // Validate access
        self.state
            .access_token()
            .enforce_permission(Permission::Pop3Dele)?;

        let op_start = Instant::now();
        let mailbox = self.state.mailbox_mut();
        let mut response = Vec::new();

        for msg in &msgs {
            if let Some(message) = mailbox.message_mut_any(*msg) {
                if !message.deleted {
                    response.extend_from_slice(format!("+OK message {msg} deleted\r\n").as_bytes());
                    message.deleted = true;
                } else {
                    response.extend_from_slice(
                        format!("-ERR message {msg} already deleted\r\n").as_bytes(),
                    );
                }
            } else {
                response.extend_from_slice("-ERR no such message\r\n".as_bytes());
            }
        }

        trc::event!(
            Pop3(trc::Pop3Event::Delete),
            SpanId = self.session_id,
            Total = msgs.len(),
            Elapsed = op_start.elapsed()
        );

        self.write_bytes(response).await
    }

    pub async fn handle_rset(&mut self) -> trc::Result<()> {
        let op_start = Instant::now();
        let mut count = 0;
        let mailbox = self.state.mailbox_mut();
        for message in &mut mailbox.messages {
            if message.deleted {
                count += 1;
                message.deleted = false;
            }
        }

        trc::event!(
            Pop3(trc::Pop3Event::Reset),
            SpanId = self.session_id,
            Total = count as u64,
            Elapsed = op_start.elapsed()
        );

        self.write_ok(format!("{count} messages undeleted")).await
    }

    pub async fn handle_quit(&mut self) -> trc::Result<()> {
        let op_start = Instant::now();
        let mut deleted_docs = Vec::new();

        if let State::Authenticated { mailbox, .. } = &self.state {
            let mut deleted = RoaringBitmap::new();
            for message in &mailbox.messages {
                if message.deleted {
                    deleted.insert(message.id);
                    deleted_docs.push(trc::Value::from(message.id));
                }
            }

            if !deleted.is_empty() {
                let num_deleted = deleted.len();
                let mut batch = BatchBuilder::new();
                // inbuxa: out of the Inbox, which is what POP3 shows: a message
                // that is in another folder too, or was moved to one meanwhile,
                // stays there
                let (destroyed, thread_ids) = self
                    .server
                    .emails_untag_or_delete(
                        mailbox.account_id,
                        self.state.access_token().account_tenant_ids(),
                        INBOX_ID,
                        &deleted,
                        &mut batch,
                    )
                    .await
                    .caused_by(trc::location!())?;
                self.server
                    .log_emptied_threads(mailbox.account_id, &mut batch, thread_ids, &destroyed)
                    .await
                    .caused_by(trc::location!())?;

                if !batch.is_empty() {
                    self.server
                        .commit_batch(batch)
                        .await
                        .caused_by(trc::location!())?;
                    self.server.notify_task_queue();
                }
                self.write_ok(format!(
                    concat!(
                        types::brand!(),
                        " POP3 bids you farewell ({} messages deleted)."
                    ),
                    num_deleted
                ))
                .await?;
            } else {
                self.write_ok(concat!(
                    types::brand!(),
                    " POP3 bids you farewell (no messages deleted)."
                ))
                .await?;
            }
        } else {
            self.write_ok(concat!(types::brand!(), " POP3 bids you farewell."))
                .await?;
        }

        trc::event!(
            Pop3(trc::Pop3Event::Quit),
            SpanId = self.session_id,
            DocumentId = deleted_docs,
            Elapsed = op_start.elapsed()
        );

        Ok(())
    }
}
