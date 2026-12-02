/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Store and coordinator backends this server no longer has.
//!
//! Settings saved before one was removed can still name it, and they no
//! longer read back. This says which backend a stored setting names, so the
//! error reports what to change instead of only that a setting is unreadable.
//! The removed variants' stored tags stay unused, so these stay true.

use crate::{
    pickle::{Pickle, PickledStream},
    schema::prelude::ObjectType,
    types::EnumImpl,
};

/// The removed backend a stored object names, if it names one.
pub fn retired_backend(object_type: ObjectType, stored: &[u8]) -> Option<&'static str> {
    let tag = PickledStream::new(stored).and_then(|mut stream| u16::unpickle(&mut stream))?;
    match (object_type, tag) {
        (ObjectType::BlobStore, 5)
        | (ObjectType::SearchStore, 3)
        | (ObjectType::TracingStore, 2)
        | (ObjectType::MetricsStore, 2) => Some("FoundationDB"),
        (ObjectType::Coordinator, 2) => Some("Kafka"),
        (ObjectType::Coordinator, 4) => Some("Zenoh"),
        _ => None,
    }
}

/// The error detail for a stored object that names a removed backend.
pub fn retired_backend_details(object_type: ObjectType, stored: &[u8]) -> Option<String> {
    retired_backend(object_type, stored).map(|backend| {
        format!(
            "{} uses {backend}, which this server no longer supports. Choose another backend for it.",
            object_type.as_str()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(tag: u16) -> Vec<u8> {
        let mut out = vec![0u8];
        tag.pickle(&mut out);
        out
    }

    #[test]
    fn names_removed_backends() {
        assert_eq!(
            retired_backend(ObjectType::BlobStore, &stored(5)),
            Some("FoundationDB")
        );
        assert_eq!(
            retired_backend(ObjectType::TracingStore, &stored(2)),
            Some("FoundationDB")
        );
        // the same tag on a type where it is still a backend
        assert_eq!(retired_backend(ObjectType::BlobStore, &stored(2)), None);
        assert_eq!(retired_backend(ObjectType::Coordinator, &stored(5)), None);
        assert_eq!(
            retired_backend(ObjectType::Coordinator, &stored(2)),
            Some("Kafka")
        );
        assert_eq!(
            retired_backend(ObjectType::Coordinator, &stored(4)),
            Some("Zenoh")
        );
        assert_eq!(retired_backend(ObjectType::BlobStore, &[]), None);
        assert!(
            retired_backend_details(ObjectType::SearchStore, &stored(3))
                .unwrap()
                .contains("FoundationDB")
        );
    }
}
