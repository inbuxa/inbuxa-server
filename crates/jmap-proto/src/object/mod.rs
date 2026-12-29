/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::request::deserialize::DeserializeArguments;
use jmap_tools::{Element, JsonPointer, Null, Property};
use serde::Serialize;
use std::{cell::Cell, fmt::Debug, str::FromStr};
use types::{acl::Acl, blob::BlobId, id::Id};

pub mod addressbook;
pub mod blob;
pub mod calendar;
pub mod calendar_event;
pub mod calendar_event_notification;
pub mod contact;
pub mod email;
pub mod email_submission;
pub mod fastmail_masked_email; // inbuxa: masked email
pub mod file_node;
pub mod identity;
pub mod inbuxa_account_lock; // inbuxa: account lock with delegation
pub mod inbuxa_ai_limits; // inbuxa: AI spam classification
pub mod inbuxa_audit; // inbuxa: the audit log
pub mod inbuxa_blob_store_change; // inbuxa: a change of blob store
pub mod inbuxa_data_inventory; // inbuxa: personal-data catalog
pub mod inbuxa_deleted_account; // inbuxa: undelete
pub mod inbuxa_deliverability_report; // inbuxa: the deliverability check
pub mod inbuxa_deliverability_settings; // inbuxa: the deliverability check
pub mod inbuxa_dlp_settings; // inbuxa: DLP settings
pub mod inbuxa_explanation; // inbuxa: "Explain this" with the local model
pub mod inbuxa_front_ends; // inbuxa: C-4, where the front ends are
pub mod inbuxa_held_message; // inbuxa: mail held for review
pub mod inbuxa_hold_export; // inbuxa: legal hold exports
pub mod inbuxa_inventory_snapshot; // inbuxa: personal-data catalog
pub mod inbuxa_journal; // inbuxa: journaling
pub mod inbuxa_journal_entry; // inbuxa: journaling, search and export
pub mod inbuxa_legal_hold; // inbuxa: legal hold
pub mod inbuxa_log_settings; // inbuxa: personal-data catalog, D1
pub mod inbuxa_mail_rule; // inbuxa: DLP and mail flow rules
pub mod inbuxa_migration; // inbuxa: migrations into this server
pub mod inbuxa_passkey; // inbuxa: passkeys
pub mod inbuxa_protocol_policy; // inbuxa: legacy protocols off
pub mod inbuxa_relay; // inbuxa: inbuxa Relay
pub mod inbuxa_relay_message; // inbuxa: a relay's queues
pub mod inbuxa_report_export; // inbuxa: scheduled reports, RP-19
pub mod inbuxa_scheduled_report; // inbuxa: scheduled reports
pub mod inbuxa_scheduled_report_settings; // inbuxa: scheduled reports
pub mod inbuxa_security_acceptance; // inbuxa: accepted security to-do items
pub mod inbuxa_sharing_policy; // inbuxa: MA-C, who may share mail
pub mod inbuxa_store_check; // inbuxa: checking the store's blobs
pub mod inbuxa_store_snapshot; // inbuxa: a snapshot of the store
pub mod inbuxa_tenant_protocol_policy; // inbuxa: legacy protocols off, per tenant
pub mod mailbox;
pub mod participant_identity;
pub mod principal;
pub mod push_subscription;
pub mod quota;
pub mod registry;
pub mod search_snippet;
pub mod share_notification;
pub mod sieve;
pub mod thread;
pub mod vacation_response;

pub trait JmapObject: std::fmt::Debug {
    type Property: Property + JmapObjectId + FromStr + Debug + Sync + Send;
    type Element: Element<Property = Self::Property> + JmapObjectId + Debug + Sync + Send;
    type Id: FromStr
        + TryFrom<AnyId>
        + Into<Self::Element>
        + Serialize
        + Clone
        + Eq
        + std::hash::Hash
        + Debug
        + Sync
        + Send;

    type Filter: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type Comparator: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;

    type GetArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type SetArguments<'de>: Default + DeserializeArguments<'de> + Debug + Sync + Send;
    type QueryArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type CopyArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type ParseArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;

    const ID_PROPERTY: Self::Property;
}

pub trait JmapSharedObject: JmapObject {
    type Right: JmapRight + Into<Self::Property> + Debug + Clone + Copy + Sync + Send;

    const SHARE_WITH_PROPERTY: Self::Property;
}

pub trait JmapRight: Clone + Copy + Sized + 'static {
    fn all_rights() -> &'static [Self];
    fn to_acl(&self) -> &'static [Acl];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AnyId {
    Id(Id),
    BlobId(BlobId),
}

pub trait JmapObjectId {
    fn as_id(&self) -> Option<Id>;
    fn as_any_id(&self) -> Option<AnyId>;
    fn as_id_ref(&self) -> Option<&str>;
    fn try_set_id(&mut self, new_id: AnyId) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MaybeReference<T: FromStr> {
    Value(T),
    Reference(String),
    ParseError,
}

fn parse_ref<T: FromStr>(value: &str) -> MaybeReference<T> {
    if let Some(reference) = value.strip_prefix('#') {
        MaybeReference::Reference(reference.to_string())
    } else {
        T::from_str(value)
            .map(MaybeReference::Value)
            .unwrap_or(MaybeReference::ParseError)
    }
}

impl From<Id> for AnyId {
    fn from(value: Id) -> Self {
        AnyId::Id(value)
    }
}

impl From<BlobId> for AnyId {
    fn from(value: BlobId) -> Self {
        AnyId::BlobId(value)
    }
}

impl TryFrom<AnyId> for Id {
    type Error = ();

    fn try_from(value: AnyId) -> Result<Self, Self::Error> {
        if let AnyId::Id(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl TryFrom<AnyId> for BlobId {
    type Error = ();

    fn try_from(value: AnyId) -> Result<Self, Self::Error> {
        if let AnyId::BlobId(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl<'de> serde::Deserialize<'de> for AnyId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <&str>::deserialize(deserializer)?;
        if let Some(blob_id) = BlobId::from_base32(value) {
            Ok(AnyId::BlobId(blob_id))
        } else if let Ok(id) = Id::from_str(value) {
            Ok(AnyId::Id(id))
        } else {
            Err(serde::de::Error::custom(format!(
                "Invalid AnyId: {}",
                value
            )))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct NullObject;

impl JmapObject for NullObject {
    type Property = Null;
    type Element = Null;
    type Id = Null;

    type Filter = ();
    type Comparator = ();

    type GetArguments = ();
    type SetArguments<'de> = ();
    type QueryArguments = ();
    type CopyArguments = ();
    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = Null;
}

impl JmapRight for Null {
    fn all_rights() -> &'static [Self] {
        unreachable!()
    }

    fn to_acl(&self) -> &'static [Acl] {
        unreachable!()
    }
}

impl FromStr for NullObject {
    type Err = ();

    fn from_str(_: &str) -> Result<Self, Self::Err> {
        unreachable!()
    }
}

impl JmapObjectId for Null {
    fn as_id(&self) -> Option<Id> {
        unreachable!()
    }

    fn as_any_id(&self) -> Option<AnyId> {
        unreachable!()
    }

    fn as_id_ref(&self) -> Option<&str> {
        unreachable!()
    }

    fn try_set_id(&mut self, _: AnyId) -> bool {
        unreachable!()
    }
}

impl TryFrom<AnyId> for Null {
    type Error = ();

    fn try_from(_: AnyId) -> Result<Self, Self::Error> {
        unreachable!()
    }
}

// inbuxa: how deep a key's escaped "/" is parsed as a pointer inside a pointer.
// Each level can escape the one inside it, so without a limit a request could
// nest them thousands deep. Past this, the text is kept as a plain key.
const MAX_POINTER_NESTING: u32 = 8;

thread_local! {
    static POINTER_NESTING: Cell<u32> = const { Cell::new(0) };
}

struct PointerNesting;

impl Drop for PointerNesting {
    fn drop(&mut self) {
        POINTER_NESTING.with(|depth| depth.set(depth.get() - 1));
    }
}

pub(crate) fn parse_nested_pointer<P: Property>(value: &str) -> Option<JsonPointer<P>> {
    let level = POINTER_NESTING.with(Cell::get);
    if level >= MAX_POINTER_NESTING {
        return None;
    }
    POINTER_NESTING.with(|depth| depth.set(level + 1));
    let _nesting = PointerNesting;
    Some(JsonPointer::parse(value))
}

// inbuxa: a key holding an escaped "/" is parsed again as a pointer, and each
// level can escape the one inside it. On a 2 MiB stack, like a tokio worker's,
// a key nested a few thousand deep used to overflow it and abort the process.
#[cfg(test)]
mod pointer_nesting_tests {
    use super::email::EmailProperty;
    use jmap_tools::{JsonPointer, JsonPointerItem, Key};

    fn nesting(ptr: &JsonPointer<EmailProperty>) -> usize {
        match ptr.first() {
            Some(JsonPointerItem::Key(Key::Property(EmailProperty::Pointer(inner)))) => {
                1 + nesting(inner)
            }
            _ => 0,
        }
    }

    #[test]
    fn nested_pointers_are_bounded() {
        let mut key = "a/z".to_string();
        for _ in 0..2_000 {
            key = key.replace('~', "~0").replace('/', "~1") + "/z";
        }
        let depth = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || nesting(&JsonPointer::<EmailProperty>::parse(&key)))
            .unwrap()
            .join()
            .unwrap();
        assert!(depth <= 16, "{depth}");

        // One escaped level still parses as before
        let ptr = JsonPointer::<EmailProperty>::parse("a~1b/c");
        assert_eq!(nesting(&ptr), 1);
    }

    fn deep_key(levels: usize) -> String {
        let mut key = "a/z".to_string();
        for _ in 0..levels {
            key = key.replace('~', "~0").replace('/', "~1") + "/z";
        }
        key
    }

    fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    // inbuxa: CalendarEvent and ContactCard keys are parsed by calcard, which
    // recursed the same way with no limit
    #[test]
    fn nested_calendar_and_contact_pointers_are_bounded() {
        use calcard::{jscalendar::JSCalendarProperty, jscontact::JSContactProperty};
        use types::id::Id;

        fn calendar(ptr: &JsonPointer<JSCalendarProperty<Id>>) -> usize {
            match ptr.first() {
                Some(JsonPointerItem::Key(Key::Property(JSCalendarProperty::Pointer(inner)))) => {
                    1 + calendar(inner)
                }
                _ => 0,
            }
        }
        fn contact(ptr: &JsonPointer<JSContactProperty<Id>>) -> usize {
            match ptr.first() {
                Some(JsonPointerItem::Key(Key::Property(JSContactProperty::Pointer(inner)))) => {
                    1 + contact(inner)
                }
                _ => 0,
            }
        }

        let key = deep_key(2_000);
        let depth = on_worker_stack({
            let key = key.clone();
            move || calendar(&JsonPointer::parse(&key))
        });
        assert!(depth <= 16, "{depth}");
        let depth = on_worker_stack(move || contact(&JsonPointer::parse(&key)));
        assert!(depth <= 16, "{depth}");

        // One escaped level still parses as before
        assert_eq!(calendar(&JsonPointer::parse("a~1b/c")), 1);
        assert_eq!(contact(&JsonPointer::parse("a~1b/c")), 1);
    }

    // inbuxa: the same key in a whole CalendarEvent/set request, as the HTTP
    // handler parses it
    #[test]
    fn deep_calendar_key_in_a_request() {
        let key = deep_key(2_000);
        let body = format!(
            r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{{"accountId":"a","update":{{"b":{{"{key}":"x"}}}}}},"0"]]}}"#
        );
        on_worker_stack(move || {
            let _ = crate::request::Request::parse(body.as_bytes(), 16, 10_000_000);
        });
    }
}
