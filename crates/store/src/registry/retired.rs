/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Settings saved with a store or coordinator backend this server no longer
//! has. They don't read back, and every read says which backend they name
//! (`registry::retired`). At startup the store they set up is left unbuilt
//! with an error that names the backend, as when a backend was not compiled
//! in. An update may still replace them, so an operator can choose another
//! backend from the console.

use crate::{
    Deserialize, RegistryStore, ValueKey,
    registry::bootstrap::Bootstrap,
    write::{RegistryClass, ValueClass},
};
use registry::{
    retired::{retired_backend, retired_backend_details},
    schema::prelude::{Object, ObjectInner},
    types::{EnumImpl, ObjectImpl, id::ObjectId},
};
use trc::AddContext;

struct StoredBytes(Vec<u8>);

impl Deserialize for StoredBytes {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        Ok(StoredBytes(bytes.to_vec()))
    }
}

impl RegistryStore {
    async fn stored_bytes(&self, object_id: ObjectId) -> trc::Result<Option<Vec<u8>>> {
        self.0
            .store
            .get_value::<StoredBytes>(ValueKey::from(ValueClass::Registry(RegistryClass::Item {
                object_id: object_id.object().to_id(),
                item_id: object_id.id().id(),
            })))
            .await
            .map(|stored| stored.map(|StoredBytes(bytes)| bytes))
    }

    /// `get`, except that a stored object naming a removed backend comes
    /// back as the type's default carrying the stored revision, for an
    /// update to replace. Anything else unreadable is still an error.
    pub async fn get_replaceable(&self, object_id: ObjectId) -> trc::Result<Option<Object>> {
        match self.get(object_id).await {
            Err(err)
                if err.matches(trc::EventType::Registry(
                    trc::RegistryEvent::DeserializationError,
                )) =>
            {
                match self
                    .stored_bytes(object_id)
                    .await
                    .caused_by(trc::location!())?
                {
                    Some(bytes) if retired_backend(object_id.object(), &bytes).is_some() => {
                        Ok(Some(Object {
                            revision: xxhash_rust::xxh3::xxh3_64(&bytes),
                            inner: ObjectInner::from(object_id.object()),
                        }))
                    }
                    _ => Err(err),
                }
            }
            result => result,
        }
    }
}

impl Bootstrap {
    /// `setting_infallible`, except that a setting naming a removed backend
    /// is reported as a build error that names it, and comes back as `None`
    /// so the caller leaves its store unbuilt.
    pub async fn setting_unless_retired<T: ObjectImpl + From<Object>>(&mut self) -> Option<T> {
        let object_id = T::OBJECT.singleton();
        if let Ok(Some(bytes)) = self.registry.stored_bytes(object_id).await
            && let Some(details) = retired_backend_details(object_id.object(), &bytes)
        {
            self.build_error(object_id, details);
            return None;
        }
        Some(self.setting_infallible::<T>().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RegistryStoreInner, backend::ephemeral::EphemeralStore, write::BatchBuilder};
    use registry::{
        pickle::Pickle,
        schema::{prelude::ObjectType, structs},
    };
    use std::sync::Arc;
    use types::id::Id;

    #[tokio::test]
    async fn settings_naming_a_removed_backend() {
        let store = EphemeralStore::open();
        let mut inner =
            RegistryStoreInner::new(std::env::temp_dir().join("inbuxa-retired-backend-test.json"));
        inner.store = store.clone();
        let registry = RegistryStore(Arc::new(inner));

        // a blob store saved with FoundationDB (variant 5)
        let mut stored = vec![0u8];
        5u16.pickle(&mut stored);
        let mut batch = BatchBuilder::new();
        batch.set(
            ValueClass::Registry(RegistryClass::Item {
                object_id: ObjectType::BlobStore.to_id(),
                item_id: Id::singleton().id(),
            }),
            stored.clone(),
        );
        store.write(batch.build_all()).await.unwrap();
        let blob_store = ObjectType::BlobStore.singleton();

        // a read fails and says which backend
        let err = registry.get(blob_store).await.unwrap_err();
        assert!(format!("{err:?}").contains("uses FoundationDB"), "{err:?}");

        // an update can replace it
        let object = registry.get_replaceable(blob_store).await.unwrap().unwrap();
        assert_eq!(object.revision, xxhash_rust::xxh3::xxh3_64(&stored));
        assert!(matches!(
            object.inner,
            ObjectInner::BlobStore(structs::BlobStore::Default)
        ));

        // startup leaves the blob store unbuilt, with an error naming it
        let mut bp = Bootstrap::new_uninitialized(registry.clone());
        assert!(
            bp.setting_unless_retired::<structs::BlobStore>()
                .await
                .is_none()
        );
        assert_eq!(bp.errors.len(), 1);
        assert!(format!("{:?}", bp.errors[0]).contains("uses FoundationDB"));

        // a setting that reads back is unchanged (here, never saved)
        assert_eq!(
            bp.setting_unless_retired::<structs::SearchStore>().await,
            Some(structs::SearchStore::Default)
        );
        assert_eq!(bp.errors.len(), 1);
        assert!(
            registry
                .get_replaceable(ObjectType::SearchStore.singleton())
                .await
                .unwrap()
                .is_none()
        );
    }
}
