/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{Mailbox, MailboxId, MailboxState, NextMailboxState, SelectedMailbox, SessionData};
use crate::core::ImapId;
use ahash::AHashMap;
use common::{MessageStoreCache, network::SessionStream};
use email::cache::MessageCacheFetch;
use imap_proto::protocol::{Sequence, expunge, merge_ranges, select::Exists};
use std::{collections::BTreeMap, sync::Arc};
use store::{ValueKey, roaring::RoaringBitmap, write::ValueClass};
use trc::AddContext;
use types::{collection::Collection, field::MailboxField};

impl<T: SessionStream> SessionData<T> {
    pub async fn fetch_messages(
        &self,
        mailbox: &MailboxId,
        current_state: Option<u64>,
    ) -> trc::Result<Option<MailboxState>> {
        let cached_messages = self
            .server
            .get_cached_messages(mailbox.account_id)
            .await
            .caused_by(trc::location!())?;

        Ok(Self::mailbox_messages(
            &cached_messages,
            mailbox,
            current_state,
        ))
    }

    fn mailbox_messages(
        cached_messages: &MessageStoreCache,
        mailbox: &MailboxId,
        current_state: Option<u64>,
    ) -> Option<MailboxState> {
        if current_state.is_some_and(|state| state == cached_messages.emails.change_id) {
            return None;
        }

        // Obtain UID next and assign UIDs
        let uid_map = cached_messages
            .emails
            .items
            .iter()
            .filter_map(|item| {
                item.mailboxes.iter().find_map(|m| {
                    if m.mailbox_id == mailbox.mailbox_id {
                        Some((m.uid, item.document_id))
                    } else {
                        None
                    }
                })
            })
            .collect::<BTreeMap<u32, u32>>();
        let mut uid_max = 0;
        let mut id_to_imap = AHashMap::with_capacity(uid_map.len());
        let mut uid_to_id = AHashMap::with_capacity(uid_map.len());

        for (seqnum, (uid, message_id)) in uid_map.into_iter().enumerate() {
            if uid > uid_max {
                uid_max = uid;
            }
            id_to_imap.insert(
                message_id,
                ImapId {
                    uid,
                    seqnum: seqnum as u32 + 1,
                },
            );
            uid_to_id.insert(uid, message_id);
        }

        Some(MailboxState {
            total_messages: id_to_imap.len(),
            id_to_imap,
            uid_to_id,
            uid_max,
            modseq: cached_messages.emails.change_id,
            next_state: None,
        })
    }

    pub async fn synchronize_messages(&self, mailbox: &SelectedMailbox) -> trc::Result<u64> {
        self.synchronize_and_get_messages(mailbox)
            .await
            .map(|(modseq, _)| modseq)
    }

    // inbuxa: also returns the messages it compared with, as asking for them
    // again asks the store again whether anything changed
    pub async fn synchronize_and_get_messages(
        &self,
        mailbox: &SelectedMailbox,
    ) -> trc::Result<(u64, Arc<MessageStoreCache>)> {
        let cached_messages = self
            .server
            .get_cached_messages(mailbox.id.account_id)
            .await
            .caused_by(trc::location!())?;

        // Obtain current modseq
        let mut current_modseq = mailbox.state.lock().modseq;
        if let Some(new_state) =
            Self::mailbox_messages(&cached_messages, &mailbox.id, current_modseq.into())
        {
            // Synchronize messages
            let mut current_state = mailbox.state.lock();
            current_modseq = new_state.modseq;

            // Add missing uids
            let mut deletions = current_state
                .next_state
                .take()
                .map(|state| state.deletions)
                .unwrap_or_default();
            let mut id_to_imap = AHashMap::with_capacity(current_state.id_to_imap.len());
            for (id, imap_id) in std::mem::take(&mut current_state.id_to_imap) {
                if !new_state.uid_to_id.contains_key(&imap_id.uid) {
                    // Add to deletions
                    deletions.push(imap_id);

                    // Invalidate entries
                    current_state.uid_to_id.remove(&imap_id.uid);
                } else {
                    id_to_imap.insert(id, imap_id);
                }
            }
            current_state.id_to_imap = id_to_imap;

            // Update state
            current_state.modseq = new_state.modseq;
            current_state.next_state = Some(Box::new(NextMailboxState {
                next_state: new_state,
                deletions,
            }));
        }

        Ok((current_modseq, cached_messages))
    }

    pub async fn write_mailbox_changes(
        &self,
        mailbox: &SelectedMailbox,
        use_vanished: bool,
    ) -> trc::Result<u64> {
        // Resync mailbox
        let modseq = self.synchronize_messages(mailbox).await?;
        let mut buf = Vec::new();
        {
            let mut current_state = mailbox.state.lock();
            let deletions = current_state.apply_deletions();
            let has_new = current_state.fold_new_messages();
            if !deletions.is_empty() {
                let mut ids = deletions
                    .into_iter()
                    .map(|id| if use_vanished { id.uid } else { id.seqnum })
                    .collect::<Vec<u32>>();
                ids.sort_unstable();
                expunge::Response { use_vanished, ids }.serialize_to(&mut buf);
            }
            if !buf.is_empty() || has_new {
                Exists {
                    total_messages: current_state.total_messages,
                }
                .serialize(&mut buf);
            }
        }
        if !buf.is_empty() {
            self.write_bytes(buf).await?;
        }

        Ok(modseq)
    }

    // inbuxa: announces the messages found by the last synchronization with
    // EXISTS, so the replies that follow never use a number the client has
    // not been told about. EXPUNGE may not be sent during FETCH, STORE or
    // SEARCH (RFC 9051 7.5.1), so expunged messages keep their numbers until
    // a command that can report them (NOOP, IDLE, EXPUNGE), and new messages
    // are numbered after them.
    pub async fn write_new_messages(&self, mailbox: &SelectedMailbox) -> trc::Result<()> {
        let mut buf = Vec::new();
        {
            let mut current_state = mailbox.state.lock();
            if current_state.fold_new_messages() {
                Exists {
                    total_messages: current_state.total_messages,
                }
                .serialize(&mut buf);
            }
        }
        if !buf.is_empty() {
            self.write_bytes(buf).await?;
        }

        Ok(())
    }

    pub async fn announce_new_messages(
        &self,
        mailbox: &SelectedMailbox,
    ) -> trc::Result<(u64, Arc<MessageStoreCache>)> {
        let synchronized = self.synchronize_and_get_messages(mailbox).await?;
        self.write_new_messages(mailbox).await?;
        Ok(synchronized)
    }

    // inbuxa: the next UID of every mailbox given, asked for together
    pub async fn get_uids_next(
        &self,
        account_id: u32,
        mailbox_ids: impl IntoIterator<Item = u32>,
    ) -> trc::Result<AHashMap<u32, u32>> {
        let keys = mailbox_ids
            .into_iter()
            .map(|mailbox_id| ValueKey {
                account_id,
                collection: Collection::Mailbox.into(),
                document_id: mailbox_id,
                class: ValueClass::Property(MailboxField::UidCounter.into()),
            })
            .collect::<Vec<_>>();
        let counters = self.server.core.storage.data.get_counters(&keys).await?;
        Ok(keys
            .into_iter()
            .zip(counters)
            .map(|(key, counter)| (key.document_id, (counter + 1) as u32))
            .collect())
    }

    pub fn mailbox_state(&self, mailbox: &MailboxId) -> Option<Mailbox> {
        self.mailboxes
            .lock()
            .iter()
            .find(|m| m.account_id == mailbox.account_id)
            .and_then(|m| m.mailbox_state.get(&mailbox.mailbox_id))
            .cloned()
    }
}

impl SelectedMailbox {
    pub async fn sequence_to_ids(
        &self,
        sequence: &Sequence,
        is_uid: bool,
    ) -> trc::Result<AHashMap<u32, ImapId>> {
        if !sequence.is_saved_search() {
            let mut ids = AHashMap::new();
            let state = self.state.lock();
            // inbuxa: always the numbers the client was given. The next state
            // is numbered as if the pending expunges had been reported, and
            // using it here made a STORE or FETCH reach another message.
            let id_to_imap = &state.id_to_imap;
            let uid_max = state.uid_max;
            let total_messages = state.total_messages;

            if is_uid {
                if !id_to_imap.is_empty() {
                    for (id, imap_id) in id_to_imap {
                        if sequence.contains(imap_id.uid, uid_max) {
                            ids.insert(*id, *imap_id);
                        }
                    }
                }
            } else if !id_to_imap.is_empty() {
                for (id, imap_id) in id_to_imap {
                    if sequence.contains(imap_id.seqnum, total_messages as u32) {
                        ids.insert(*id, *imap_id);
                    }
                }
            }

            Ok(ids)
        } else {
            let saved_ids = self.get_saved_search().await.ok_or_else(|| {
                trc::ImapEvent::Error
                    .into_err()
                    .details("No saved search found.")
            })?;
            let mut ids = AHashMap::with_capacity(saved_ids.len());
            let state = self.state.lock();

            for imap_id in saved_ids.iter() {
                // inbuxa: the number may have moved since the search was saved
                if let Some(id) = state.uid_to_id.get(&imap_id.uid)
                    && let Some(imap_id) = state.id_to_imap.get(id)
                {
                    ids.insert(*id, *imap_id);
                }
            }

            Ok(ids)
        }
    }

    pub fn uids_in_range(&self, min: Option<u32>, max: Option<u32>) -> RoaringBitmap {
        let state = self.state.lock();

        RoaringBitmap::from_iter(state.id_to_imap.iter().filter_map(|(id, imap_id)| {
            (min.is_none_or(|min| imap_id.uid >= min) && max.is_none_or(|max| imap_id.uid <= max))
                .then_some(*id)
        }))
    }

    pub fn seqnum_to_uid(&self, seqnum: u32) -> Option<u32> {
        let state = self.state.lock();
        state
            .id_to_imap
            .values()
            .find(|imap_id| imap_id.seqnum == seqnum)
            .map(|imap_id| imap_id.uid)
    }

    pub fn uids_descending(&self) -> Vec<u32> {
        let mut uids = {
            let state = self.state.lock();
            state.uid_to_id.keys().copied().collect::<Vec<_>>()
        };
        uids.sort_unstable_by(|a, b| b.cmp(a));
        uids
    }

    pub async fn sequence_missing_ranges(
        &self,
        sequence: &Sequence,
        is_uid: bool,
    ) -> Vec<(u32, u32)> {
        if !sequence.is_saved_search() {
            let state = self.state.lock();
            if is_uid {
                sequence.missing_ranges(state.uid_max, |uid| state.uid_to_id.contains_key(&uid))
            } else {
                sequence.missing_ranges(state.total_messages as u32, |_| true)
            }
        } else if let Some(saved_ids) = self.get_saved_search().await {
            let state = self.state.lock();
            merge_ranges(
                saved_ids
                    .iter()
                    .filter(|id| !state.uid_to_id.contains_key(&id.uid))
                    .map(|id| {
                        let value = if is_uid { id.uid } else { id.seqnum };
                        (value, value)
                    })
                    .collect(),
            )
        } else {
            Vec::new()
        }
    }
}

// inbuxa: a client counts messages by the EXISTS and EXPUNGE replies it has
// been sent, so the numbers in a session's state change only through these two.
impl MailboxState {
    /// Numbers the messages found by the last synchronization after the ones
    /// the client knows. Returns whether there were any.
    fn fold_new_messages(&mut self) -> bool {
        let Some(next) = self.next_state.take() else {
            return false;
        };
        let mut added = next
            .next_state
            .id_to_imap
            .iter()
            .filter(|(_, imap_id)| !self.uid_to_id.contains_key(&imap_id.uid))
            .map(|(id, imap_id)| (imap_id.uid, *id))
            .collect::<Vec<_>>();
        added.sort_unstable();
        for (uid, id) in &added {
            self.total_messages += 1;
            self.uid_to_id.insert(*uid, *id);
            self.id_to_imap.insert(
                *id,
                ImapId {
                    uid: *uid,
                    seqnum: self.total_messages as u32,
                },
            );
            self.uid_max = self.uid_max.max(*uid);
        }

        // Expunges not reported yet stay pending
        if !next.deletions.is_empty() {
            self.next_state = Some(next);
        }

        !added.is_empty()
    }

    /// Takes the pending expunges and moves the messages after each one down.
    /// The deletions are returned with the numbers the client knows them by.
    fn apply_deletions(&mut self) -> Vec<ImapId> {
        let Some(next) = self.next_state.as_mut() else {
            return Vec::new();
        };
        let deletions = std::mem::take(&mut next.deletions);
        if !deletions.is_empty() {
            let mut seqnums = deletions.iter().map(|id| id.seqnum).collect::<Vec<_>>();
            seqnums.sort_unstable();
            for imap_id in self.id_to_imap.values_mut() {
                imap_id.seqnum -= seqnums.partition_point(|seqnum| *seqnum < imap_id.seqnum) as u32;
            }
            self.total_messages = self.total_messages.saturating_sub(deletions.len());
        }
        deletions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::NextMailboxState;

    // Document ids are the UIDs plus 100
    fn state(uids: &[u32]) -> MailboxState {
        MailboxState {
            uid_max: uids.iter().copied().max().unwrap_or(0),
            id_to_imap: uids
                .iter()
                .enumerate()
                .map(|(pos, uid)| {
                    (
                        uid + 100,
                        ImapId {
                            uid: *uid,
                            seqnum: pos as u32 + 1,
                        },
                    )
                })
                .collect(),
            uid_to_id: uids.iter().map(|uid| (*uid, uid + 100)).collect(),
            total_messages: uids.len(),
            modseq: 0,
            next_state: None,
        }
    }

    // What synchronize_messages leaves behind when the mailbox becomes `uids`
    fn sync(current: &mut MailboxState, uids: &[u32]) {
        let mut deletions = current
            .next_state
            .take()
            .map(|next| next.deletions)
            .unwrap_or_default();
        current.id_to_imap.retain(|_, imap_id| {
            let keep = uids.contains(&imap_id.uid);
            if !keep {
                deletions.push(*imap_id);
                current.uid_to_id.remove(&imap_id.uid);
            }
            keep
        });
        current.next_state = Some(Box::new(NextMailboxState {
            next_state: state(uids),
            deletions,
        }));
    }

    fn numbers(state: &MailboxState) -> Vec<(u32, u32)> {
        let mut numbers = state
            .id_to_imap
            .values()
            .map(|id| (id.seqnum, id.uid))
            .collect::<Vec<_>>();
        numbers.sort_unstable();
        numbers
    }

    #[test]
    fn numbers_hold_until_expunges_are_reported() {
        let mut current = state(&[1, 2, 3, 4]);

        // Another session expunges the first message: nothing moves yet
        sync(&mut current, &[2, 3, 4]);
        assert!(!current.fold_new_messages());
        assert_eq!(numbers(&current), [(2, 2), (3, 3), (4, 4)]);
        assert_eq!(current.total_messages, 4);

        // New mail is numbered after everything the client counts
        sync(&mut current, &[2, 3, 4, 5]);
        assert!(current.fold_new_messages());
        assert_eq!(numbers(&current), [(2, 2), (3, 3), (4, 4), (5, 5)]);
        assert_eq!(current.total_messages, 5);
        assert_eq!(current.uid_max, 5);

        // A second expunge joins the first, and both are reported together
        sync(&mut current, &[2, 4, 5]);
        assert!(!current.fold_new_messages());
        let mut reported = current
            .apply_deletions()
            .iter()
            .map(|id| id.seqnum)
            .collect::<Vec<_>>();
        reported.sort_unstable();
        assert_eq!(reported, [1, 3]);
        assert!(!current.fold_new_messages());
        assert_eq!(numbers(&current), [(1, 2), (2, 4), (3, 5)]);
        assert_eq!(current.total_messages, 3);
        assert!(current.next_state.is_none());
    }

    #[test]
    fn mail_that_came_and_went_unseen_is_not_reported() {
        let mut current = state(&[1, 2]);
        sync(&mut current, &[1, 2, 3]);
        sync(&mut current, &[1, 2]);
        assert!(current.apply_deletions().is_empty());
        assert!(!current.fold_new_messages());
        assert_eq!(numbers(&current), [(1, 1), (2, 2)]);
    }

    #[test]
    fn late_mail_with_a_lower_uid_moves_nothing() {
        let mut current = state(&[1, 2, 5]);
        sync(&mut current, &[1, 2, 4, 5]);
        assert!(current.fold_new_messages());
        assert_eq!(numbers(&current), [(1, 1), (2, 2), (3, 5), (4, 4)]);
        assert_eq!(current.uid_max, 5);
    }
}
