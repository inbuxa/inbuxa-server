/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::Session;
use common::network::SessionStream;
use email::{
    cache::{MessageCacheFetch, mailbox::MailboxCacheAccess},
    mailbox::INBOX_ID,
};
use std::collections::BTreeMap;
use trc::AddContext;
use types::special_use::SpecialUse;

#[derive(Default)]
pub struct Mailbox {
    pub messages: Vec<Message>,
    pub account_id: u32,
    pub uid_validity: u32,
    pub total: u32,
    // inbuxa: u64, the inbox as a whole can be larger than 4 GiB.
    pub size: u64,
}

pub struct Message {
    pub id: u32,
    pub uid: u32,
    pub size: u32,
    pub deleted: bool,
}

// inbuxa: RFC 1939 numbers messages from 1, and a message marked as deleted
// may not be listed, counted or retrieved again in the same session.
impl Mailbox {
    /// The message with this number, unless it is out of range or marked as
    /// deleted.
    pub fn message(&self, msg: u32) -> Option<&Message> {
        self.message_any(msg).filter(|message| !message.deleted)
    }

    /// The message with this number, whether or not it is marked as deleted.
    pub fn message_mut_any(&mut self, msg: u32) -> Option<&mut Message> {
        let index = msg.checked_sub(1)? as usize;
        self.messages.get_mut(index)
    }

    fn message_any(&self, msg: u32) -> Option<&Message> {
        let index = msg.checked_sub(1)? as usize;
        self.messages.get(index)
    }

    /// The messages not marked as deleted, with their message numbers.
    pub fn live_messages(&self) -> impl Iterator<Item = (u32, &Message)> {
        self.messages
            .iter()
            .zip(1u32..)
            .filter(|(message, _)| !message.deleted)
            .map(|(message, num)| (num, message))
    }

    /// Message count and total size for STAT, leaving out deleted messages.
    pub fn stat(&self) -> (u32, u64) {
        self.live_messages()
            .fold((0, 0), |(count, size), (_, message)| {
                (count + 1, size + u64::from(message.size))
            })
    }
}

impl<T: SessionStream> Session<T> {
    pub async fn fetch_mailbox(&self, account_id: u32) -> trc::Result<Mailbox> {
        // Obtain UID validity
        let cache = self
            .server
            .get_cached_messages(account_id)
            .await
            .caused_by(trc::location!())?;

        if cache.emails.items.is_empty() {
            return Ok(Mailbox::default());
        }

        let uid_validity = cache
            .mailbox_by_role(&SpecialUse::Inbox)
            .map(|x| x.uid_validity)
            .unwrap_or_default();

        // Sort by UID
        let message_map = cache
            .emails
            .items
            .iter()
            .filter_map(|message| {
                message
                    .mailboxes
                    .iter()
                    .find(|m| m.mailbox_id == INBOX_ID)
                    .map(|m| (m.uid, (message.document_id, message.size)))
            })
            .collect::<BTreeMap<u32, (u32, u32)>>();

        // Create mailbox
        let mut mailbox = Mailbox {
            messages: Vec::with_capacity(message_map.len()),
            uid_validity,
            account_id,
            ..Default::default()
        };
        for (uid, (id, size)) in message_map {
            mailbox.messages.push(Message {
                id,
                uid,
                size,
                deleted: false,
            });
            mailbox.total += 1;
            mailbox.size += u64::from(size);
        }

        Ok(mailbox)
    }
}

#[cfg(test)]
mod tests {
    use super::{Mailbox, Message};

    fn mailbox(sizes: &[u32]) -> Mailbox {
        Mailbox {
            messages: sizes
                .iter()
                .enumerate()
                .map(|(i, &size)| Message {
                    id: i as u32,
                    uid: i as u32 + 1,
                    size,
                    deleted: false,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn message_numbers_start_at_one() {
        let mailbox = mailbox(&[100, 200]);
        assert!(mailbox.message(0).is_none());
        assert_eq!(mailbox.message(1).unwrap().size, 100);
        assert_eq!(mailbox.message(2).unwrap().size, 200);
        assert!(mailbox.message(3).is_none());
        assert!(mailbox.message(u32::MAX).is_none());
    }

    #[test]
    fn deleted_messages_are_hidden() {
        let mut mailbox = mailbox(&[100, 200, 300]);
        assert!(mailbox.message_mut_any(0).is_none());
        mailbox.message_mut_any(2).unwrap().deleted = true;

        assert!(mailbox.message(2).is_none());
        assert_eq!(mailbox.message(3).unwrap().size, 300);
        assert_eq!(
            mailbox
                .live_messages()
                .map(|(num, message)| (num, message.size))
                .collect::<Vec<_>>(),
            vec![(1, 100), (3, 300)]
        );
        assert_eq!(mailbox.stat(), (2, 400));
    }

    #[test]
    fn stat_goes_past_4_gib() {
        assert_eq!(
            mailbox(&[u32::MAX, u32::MAX, 10]).stat(),
            (3, 2 * u32::MAX as u64 + 10)
        );
    }
}
