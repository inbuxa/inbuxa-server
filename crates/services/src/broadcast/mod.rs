/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use common::ipc::{
    BroadcastEvent, CacheInvalidation, CalendarAlert, EmailPush, PushNotification, RegistryChange,
};
use registry::{
    schema::prelude::ObjectType,
    types::{EnumImpl, id::ObjectId},
};
use std::{borrow::Borrow, io::Write};
use types::{id::Id, type_state::StateChange};
use utils::{
    codec::leb128::{Leb128Iterator, Leb128Writer},
    map::bitmap::Bitmap,
};

pub mod publisher;
pub mod subscriber;

#[derive(Debug)]
pub(crate) struct BroadcastBatch<T> {
    messages: T,
}

const MAX_BATCH_SIZE: usize = 100;
// inbuxa: no length or count in a cluster message can be larger than this
// (NATS's default largest message); one that claims more is malformed and
// is dropped before anything is allocated for it
const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
pub(crate) const BROADCAST_TOPIC: &str = "stwt.agora";

impl BroadcastBatch<Vec<BroadcastEvent>> {
    pub fn init() -> Self {
        Self {
            messages: Vec::with_capacity(MAX_BATCH_SIZE),
        }
    }

    pub fn insert(&mut self, message: BroadcastEvent) -> bool {
        self.messages.push(message);
        self.messages.len() < MAX_BATCH_SIZE
    }

    pub fn serialize(&self, node_id: u16) -> Vec<u8> {
        let mut serialized =
            Vec::with_capacity((self.messages.len() * 10) + std::mem::size_of::<u16>());
        let _ = serialized.write_leb128(node_id);
        for message in &self.messages {
            match message {
                BroadcastEvent::PushNotification(notification) => match notification {
                    PushNotification::StateChange(state_change) => {
                        serialized.push(0u8);
                        let _ = serialized.write_leb128(state_change.change_id);
                        let _ = serialized.write_leb128(*state_change.types.as_ref());
                        let _ = serialized.write_leb128(state_change.account_id);
                    }
                    PushNotification::CalendarAlert(calendar_alert) => {
                        serialized.push(1u8);
                        let _ = serialized.write_leb128(calendar_alert.account_id);
                        let _ = serialized.write_leb128(calendar_alert.event_id);
                        let _ = serialized
                            .write_leb128(calendar_alert.recurrence_id.unwrap_or_default() as u64);
                        let _ = serialized.write_leb128(calendar_alert.uid.len());
                        let _ = serialized.write(calendar_alert.uid.as_bytes());
                        let _ = serialized.write_leb128(calendar_alert.alert_id.len());
                        let _ = serialized.write(calendar_alert.alert_id.as_bytes());
                    }
                    PushNotification::EmailPush(email_push) => {
                        serialized.push(2u8);
                        let _ = serialized.write_leb128(email_push.account_id);
                        let _ = serialized.write_leb128(email_push.email_id);
                        let _ = serialized.write_leb128(email_push.change_id);
                    }
                },
                BroadcastEvent::PushServerUpdate(account_id) => {
                    serialized.push(3u8);
                    let _ = serialized.write_leb128(*account_id);
                }
                BroadcastEvent::RegistryChange(items) => match items {
                    RegistryChange::Insert(id) => {
                        serialized.push(4u8);
                        let _ = serialized.write_leb128(id.object().to_id());
                        let _ = serialized.write_leb128(id.id().id());
                    }
                    RegistryChange::Delete(id) => {
                        serialized.push(5u8);
                        let _ = serialized.write_leb128(id.object().to_id());
                        let _ = serialized.write_leb128(id.id().id());
                    }
                    RegistryChange::Reload(object) => {
                        serialized.push(6u8);
                        let _ = serialized.write_leb128(object.to_id());
                    }
                },
                BroadcastEvent::CacheInvalidate(items) => {
                    serialized.push(7u8);
                    let _ = serialized.write_leb128(items.len());
                    for item in items {
                        let (marker, id) = match item {
                            CacheInvalidation::AccessToken(id) => (0u8, *id),
                            CacheInvalidation::DavResources(id) => (1u8, *id),
                            CacheInvalidation::Domain(id) => (2u8, *id),
                            CacheInvalidation::Account(id) => (3u8, *id),
                            CacheInvalidation::DkimSignature(id) => (4u8, *id),
                            CacheInvalidation::Tenant(id) => (5u8, *id),
                            CacheInvalidation::Role(id) => (6u8, *id),
                            CacheInvalidation::List(id) => (7u8, *id),
                            CacheInvalidation::DomainLogo(id) => (8u8, *id),
                            CacheInvalidation::TenantLogo(id) => (9u8, *id),
                            CacheInvalidation::EmailNegative {
                                domain_id,
                                local_part_hash,
                            } => {
                                serialized.push(10u8);
                                let _ = serialized.write_leb128(*domain_id);
                                let _ = serialized.write_leb128(*local_part_hash);
                                continue;
                            }
                            CacheInvalidation::DomainNegative => (11u8, 0),
                            CacheInvalidation::AllAccessTokens => (12u8, 0),
                        };

                        serialized.push(marker);
                        let _ = serialized.write_leb128(id);
                    }
                }
                BroadcastEvent::CacheInvalidateAll => {
                    serialized.push(8u8);
                }
                BroadcastEvent::CacheInvalidateNegative => {
                    serialized.push(9u8);
                }
                BroadcastEvent::MtaQueueStatus { is_running } => {
                    if *is_running {
                        serialized.push(10u8);
                    } else {
                        serialized.push(11u8);
                    }
                }
                BroadcastEvent::QueueRefresh => {
                    serialized.push(12u8);
                }
                // inbuxa: AL-3
                BroadcastEvent::EndSessions(account_id) => {
                    serialized.push(13u8);
                    let _ = serialized.write_leb128(*account_id);
                }
                // inbuxa: DL-15
                BroadcastEvent::DeliverabilityCheck => {
                    serialized.push(14u8);
                }
            }
        }
        serialized
    }

    pub fn clear(&mut self) {
        self.messages.clear();
    }
}

impl<T, I> BroadcastBatch<T>
where
    T: Iterator<Item = I> + Leb128Iterator<I>,
    I: Borrow<u8>,
{
    pub fn node_id(&mut self) -> Option<u16> {
        self.messages.next_leb128::<u16>()
    }

    pub fn next_event(&mut self) -> Result<Option<BroadcastEvent>, ()> {
        if let Some(id) = self.messages.next() {
            match id.borrow() {
                0 => Ok(Some(BroadcastEvent::PushNotification(
                    PushNotification::StateChange(StateChange {
                        change_id: self.messages.next_leb128().ok_or(())?,
                        types: Bitmap::from(self.messages.next_leb128::<u64>().ok_or(())?),
                        account_id: self.messages.next_leb128().ok_or(())?,
                    }),
                ))),

                1 => {
                    let account_id = self.messages.next_leb128().ok_or(())?;
                    let event_id = self.messages.next_leb128().ok_or(())?;
                    let recurrence_id = self.messages.next_leb128::<u64>().ok_or(())? as i64;
                    let uid = String::from_utf8(self.next_bytes()?).map_err(|_| ())?;
                    let alert_id = String::from_utf8(self.next_bytes()?).map_err(|_| ())?;
                    Ok(Some(BroadcastEvent::PushNotification(
                        PushNotification::CalendarAlert(CalendarAlert {
                            account_id,
                            event_id,
                            recurrence_id: if recurrence_id == 0 {
                                None
                            } else {
                                Some(recurrence_id)
                            },
                            uid,
                            alert_id,
                        }),
                    )))
                }
                2 => Ok(Some(BroadcastEvent::PushNotification(
                    PushNotification::EmailPush(EmailPush {
                        account_id: self.messages.next_leb128().ok_or(())?,
                        email_id: self.messages.next_leb128().ok_or(())?,
                        change_id: self.messages.next_leb128().ok_or(())?,
                    }),
                ))),
                3 => {
                    let account_id = self.messages.next_leb128().ok_or(())?;
                    Ok(Some(BroadcastEvent::PushServerUpdate(account_id)))
                }
                4 => {
                    let object_id = self.messages.next_leb128().ok_or(())?;
                    let id = self.messages.next_leb128::<u64>().ok_or(())?;
                    Ok(Some(BroadcastEvent::RegistryChange(
                        RegistryChange::Insert(ObjectId::new(
                            ObjectType::from_id(object_id).ok_or(())?,
                            Id::new(id),
                        )),
                    )))
                }
                5 => {
                    let object_id = self.messages.next_leb128().ok_or(())?;
                    let id = self.messages.next_leb128::<u64>().ok_or(())?;
                    Ok(Some(BroadcastEvent::RegistryChange(
                        RegistryChange::Delete(ObjectId::new(
                            ObjectType::from_id(object_id).ok_or(())?,
                            Id::new(id),
                        )),
                    )))
                }
                6 => {
                    let object_id = self.messages.next_leb128().ok_or(())?;
                    Ok(Some(BroadcastEvent::RegistryChange(
                        RegistryChange::Reload(ObjectType::from_id(object_id).ok_or(())?),
                    )))
                }
                7 => {
                    let count = self.messages.next_leb128::<usize>().ok_or(())?;
                    // inbuxa: the count is the sender's word; size by what a
                    // batch holds, and let the items that are there grow it
                    if count > MAX_MESSAGE_SIZE {
                        return Err(());
                    }
                    let mut items = Vec::with_capacity(count.min(MAX_BATCH_SIZE));
                    for _ in 0..count {
                        let marker = self.messages.next().ok_or(())?.borrow().to_owned();
                        let id = self.messages.next_leb128::<u32>().ok_or(())?;
                        items.push(match marker {
                            0 => CacheInvalidation::AccessToken(id),
                            1 => CacheInvalidation::DavResources(id),
                            2 => CacheInvalidation::Domain(id),
                            3 => CacheInvalidation::Account(id),
                            4 => CacheInvalidation::DkimSignature(id),
                            5 => CacheInvalidation::Tenant(id),
                            6 => CacheInvalidation::Role(id),
                            7 => CacheInvalidation::List(id),
                            8 => CacheInvalidation::DomainLogo(id),
                            9 => CacheInvalidation::TenantLogo(id),
                            10 => {
                                let local_part_hash =
                                    self.messages.next_leb128::<u32>().ok_or(())?;
                                CacheInvalidation::EmailNegative {
                                    domain_id: id,
                                    local_part_hash,
                                }
                            }
                            11 => CacheInvalidation::DomainNegative,
                            12 => CacheInvalidation::AllAccessTokens,
                            _ => return Err(()),
                        });
                    }
                    Ok(Some(BroadcastEvent::CacheInvalidate(items)))
                }
                8 => Ok(Some(BroadcastEvent::CacheInvalidateAll)),
                9 => Ok(Some(BroadcastEvent::CacheInvalidateNegative)),
                10 => Ok(Some(BroadcastEvent::MtaQueueStatus { is_running: true })),
                11 => Ok(Some(BroadcastEvent::MtaQueueStatus { is_running: false })),
                12 => Ok(Some(BroadcastEvent::QueueRefresh)),
                // inbuxa: AL-3
                13 => {
                    let account_id = self.messages.next_leb128().ok_or(())?;
                    Ok(Some(BroadcastEvent::EndSessions(account_id)))
                }
                // inbuxa: DL-15
                14 => Ok(Some(BroadcastEvent::DeliverabilityCheck)),
                _ => Err(()),
            }
        } else {
            Ok(None)
        }
    }

    // inbuxa: a length-prefixed string's bytes, taken from what the message
    // holds rather than allocated up front from the length it claims
    fn next_bytes(&mut self) -> Result<Vec<u8>, ()> {
        let len = self.messages.next_leb128::<usize>().ok_or(())?;
        if len > MAX_MESSAGE_SIZE {
            return Err(());
        }
        let bytes = self
            .messages
            .by_ref()
            .take(len)
            .map(|byte| *byte.borrow())
            .collect::<Vec<u8>>();
        if bytes.len() == len {
            Ok(bytes)
        } else {
            Err(())
        }
    }
}

impl<T> BroadcastBatch<T> {
    pub fn new(messages: T) -> Self {
        Self { messages }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(payload: &[u8]) -> Result<Vec<BroadcastEvent>, ()> {
        let mut batch = BroadcastBatch::new(payload.iter());
        assert_eq!(batch.node_id(), Some(7));
        let mut events = Vec::new();
        while let Some(event) = batch.next_event()? {
            events.push(event);
        }
        Ok(events)
    }

    #[test]
    fn calendar_alert_round_trips() {
        let mut batch = BroadcastBatch::init();
        batch.insert(BroadcastEvent::PushNotification(
            PushNotification::CalendarAlert(CalendarAlert {
                account_id: 1,
                event_id: 2,
                recurrence_id: Some(3),
                uid: "uid-1".into(),
                alert_id: "alert-1".into(),
            }),
        ));
        batch.insert(BroadcastEvent::CacheInvalidate(vec![
            CacheInvalidation::Account(4),
            CacheInvalidation::DomainNegative,
        ]));
        let events = decode(&batch.serialize(7)).unwrap();
        assert_eq!(events.len(), 2);
        match &events[0] {
            BroadcastEvent::PushNotification(PushNotification::CalendarAlert(alert)) => {
                assert_eq!(alert.uid, "uid-1");
                assert_eq!(alert.alert_id, "alert-1");
                assert_eq!(alert.recurrence_id, Some(3));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(&events[1], BroadcastEvent::CacheInvalidate(items) if items.len() == 2));
    }

    // A length or count far past what the message holds is refused, not
    // allocated.
    #[test]
    fn huge_lengths_are_refused() {
        let header = |kind: u8| {
            let mut payload = Vec::new();
            let _ = payload.write_leb128(7u16);
            payload.push(kind);
            payload
        };

        // A calendar alert whose uid claims usize::MAX bytes.
        let mut payload = header(1);
        let _ = payload.write_leb128(1u32);
        let _ = payload.write_leb128(2u32);
        let _ = payload.write_leb128(0u64);
        let _ = payload.write_leb128(usize::MAX);
        payload.extend_from_slice(b"uid");
        assert!(decode(&payload).is_err());

        // One whose uid claims more bytes than follow.
        let mut payload = header(1);
        let _ = payload.write_leb128(1u32);
        let _ = payload.write_leb128(2u32);
        let _ = payload.write_leb128(0u64);
        let _ = payload.write_leb128(10usize);
        payload.extend_from_slice(b"uid");
        assert!(decode(&payload).is_err());

        // A cache invalidation that claims usize::MAX items.
        let mut payload = header(7);
        let _ = payload.write_leb128(usize::MAX);
        payload.extend_from_slice(&[3, 4]);
        assert!(decode(&payload).is_err());
    }
}
