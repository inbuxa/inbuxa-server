/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{
    ACCOUNT_TURNS, CF_INDEXES, CF_LOGS, COUNTER_TURNS, CfHandle, RocksDbStore, into_error,
};
use crate::{
    Deserialize, IndexKey, Key, LogKey, SUBSPACE_BLOBS, SUBSPACE_COUNTER,
    SUBSPACE_IN_MEMORY_COUNTER, SUBSPACE_QUEUE_EVENT, SUBSPACE_QUOTA, SUBSPACE_SEARCH_INDEX,
    SUBSPACE_TASK_QUEUE,
    backend::deserialize_i64_le,
    write::{AssignedIds, Batch, MAX_COMMIT_TIME, MergeResult, Operation, ValueClass, ValueOp},
};
use rand::RngExt;
use rocksdb::{
    BottommostLevelCompaction, BoundColumnFamily, CompactOptions, ErrorKind, IteratorMode,
    OptimisticTransactionDB, OptimisticTransactionOptions, WriteBatchWithTransaction, WriteOptions,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::MutexGuard;

const BLOB_GC_MIN_GARBAGE: u64 = 256 * 1024 * 1024;
const BLOB_GC_GARBAGE_RATIO: f64 = 0.25;
const MAX_BACKOFF_DOUBLINGS: u32 = 6; // inbuxa: up to 64 ms, see `write`

impl RocksDbStore {
    pub(crate) async fn write(&self, mut batch: Batch<'_>) -> trc::Result<AssignedIds> {
        // inbuxa: a write that only sets and clears search index keys has
        // nothing to check: no write reads that index first
        if let Some(batch) = self.search_index_batch(&batch) {
            return self
                .run(|| self.db.write(batch).map_err(into_error))
                .await
                .map(|_| AssignedIds::default());
        }

        // inbuxa: every write to an account takes its next change id, so two
        // at once always collided and one had to start over. They wait here
        // for each other instead.
        let _turns = self.take_turns(&batch).await;

        // Begin write
        let mut retry_count = 0u32;
        let start = Instant::now();
        loop {
            match self.run(|| Ok(self.commit(&mut batch))).await? {
                Ok(result) => {
                    return Ok(result);
                }
                Err(CommitError::Internal(err)) => return Err(err),
                Err(CommitError::RocksDB(err)) => match err.kind() {
                    ErrorKind::Busy | ErrorKind::MergeInProgress | ErrorKind::TryAgain
                        if start.elapsed() < MAX_COMMIT_TIME =>
                    {
                        // inbuxa: the other write is done in well under a
                        // millisecond, so start short and double, and don't
                        // hold up the thread. The time is the only limit: ten
                        // short waits can all lose to a busy key.
                        let limit = 1000u64 << retry_count.min(MAX_BACKOFF_DOUBLINGS);
                        let backoff = rand::rng().random_range(limit / 2..=limit);
                        tokio::time::sleep(Duration::from_micros(backoff)).await;
                        retry_count += 1;
                    }
                    _ => return Err(into_error(err)),
                },
            }
        }
    }

    fn commit(&self, batch: &mut Batch<'_>) -> Result<AssignedIds, CommitError> {
        let mut txn = RocksDBTransaction {
            store: self,
            db: &self.db,
            cf_indexes: self.db.cf_handle(CF_INDEXES).unwrap(),
            cf_logs: self.db.cf_handle(CF_LOGS).unwrap(),
            txn_opts: OptimisticTransactionOptions::default(),
            batch,
        };
        txn.txn_opts.set_snapshot(true);
        txn.commit()
    }

    /// inbuxa: the turns of every account the batch writes to, and of every
    /// counter it adds to that accounts share, such as the size of the mail
    /// queue. Taken in one order, so two batches can't hold what the other
    /// waits for.
    async fn take_turns(&self, batch: &Batch<'_>) -> Vec<MutexGuard<'_, ()>> {
        let mut turns = Vec::new();
        let mut account_id = u32::MAX;
        let mut collection = u8::MAX;
        let mut document_id = u32::MAX;
        for op in batch.ops.iter() {
            match op {
                Operation::AccountId { account_id: id } => {
                    account_id = *id;
                    if account_id != u32::MAX {
                        turns.push(account_id as usize % ACCOUNT_TURNS);
                    }
                }
                Operation::Collection { collection: id } => collection = u8::from(*id),
                Operation::DocumentId { document_id: id } => document_id = *id,
                Operation::Value {
                    class,
                    op:
                        ValueOp::AtomicAdd(_) | ValueOp::AddAndGet(_) | ValueOp::AddAndGetExpiring(_, _),
                } if account_id == u32::MAX
                    || !matches!(
                        class,
                        ValueClass::Quota | ValueClass::DocumentId | ValueClass::ChangeId
                    ) =>
                {
                    let key = (
                        class.subspace(collection),
                        class.serialize(account_id, collection, document_id, 0),
                    );
                    turns.push(
                        ACCOUNT_TURNS + self.turn_hasher.hash_one(key) as usize % COUNTER_TURNS,
                    );
                }
                _ => (),
            }
        }
        turns.sort_unstable();
        turns.dedup();
        let mut guards = Vec::with_capacity(turns.len());
        for turn in turns {
            guards.push(self.turns[turn].lock().await);
        }
        guards
    }

    /// inbuxa: the batch as a plain write batch, if it only sets and clears
    /// search index keys
    fn search_index_batch(&self, batch: &Batch<'_>) -> Option<WriteBatchWithTransaction<true>> {
        let mut account_id = u32::MAX;
        let mut collection = u8::MAX;
        let mut document_id = u32::MAX;
        let mut has_values = false;

        if !batch.changes.is_empty() {
            return None;
        }
        for op in batch.ops.iter() {
            match op {
                Operation::Value {
                    class: ValueClass::SearchIndex(_),
                    op: ValueOp::Set(_) | ValueOp::Clear,
                } => has_values = true,
                Operation::AccountId { .. }
                | Operation::Collection { .. }
                | Operation::DocumentId { .. } => (),
                _ => return None,
            }
        }
        if !has_values {
            return None;
        }

        let cf = self.db.subspace_handle(SUBSPACE_SEARCH_INDEX);
        let mut writes = WriteBatchWithTransaction::<true>::default();
        for op in batch.ops.iter() {
            match op {
                Operation::AccountId { account_id: id } => account_id = *id,
                Operation::Collection { collection: id } => collection = u8::from(*id),
                Operation::DocumentId { document_id: id } => document_id = *id,
                Operation::Value { class, op } => {
                    let key = class.serialize(account_id, collection, document_id, 0);
                    match op {
                        ValueOp::Set(value) => writes.put_cf(&cf, key, value),
                        _ => writes.delete_cf(&cf, key),
                    }
                }
                _ => (),
            }
        }
        Some(writes)
    }

    pub(crate) async fn delete_range(&self, from: impl Key, to: impl Key) -> trc::Result<()> {
        let db = self.db.clone();
        let subspace = crate::subspace_name(from.subspace());
        let (from, to) = (from.serialize(0), to.serialize(0));
        self.run_blocking(move || {
            db.delete_range_cf(&db.cf_handle(subspace).unwrap(), from, to)
                .map_err(into_error)
        })
        .await
    }

    pub(crate) async fn purge_store(&self) -> trc::Result<()> {
        let db = self.db.clone();
        self.run_blocking(move || {
            for subspace in [SUBSPACE_QUOTA, SUBSPACE_COUNTER, SUBSPACE_IN_MEMORY_COUNTER] {
                let cf = db.cf_handle(crate::subspace_name(subspace)).unwrap();

                let mut delete_keys = Vec::new();

                for row in db.iterator_cf(&cf, IteratorMode::Start) {
                    let (key, value) = row.map_err(into_error)?;

                    if i64::deserialize(&value)? == 0 {
                        delete_keys.push(key);
                    }
                }

                let txn_opts = OptimisticTransactionOptions::default();
                for key in delete_keys {
                    let txn = db.transaction_opt(&WriteOptions::default(), &txn_opts);
                    if txn
                        .get_pinned_for_update_cf(&cf, &key, true)
                        .map_err(into_error)?
                        .map(|value| i64::deserialize(&value).map(|v| v == 0).unwrap_or(false))
                        .unwrap_or(false)
                    {
                        txn.delete_cf(&cf, key).map_err(into_error)?;
                        txn.commit().map_err(into_error)?;
                    } else {
                        txn.rollback().map_err(into_error)?;
                    }
                }
            }

            let cf = db.subspace_handle(SUBSPACE_BLOBS);
            let total = db
                .property_int_value_cf(&cf, "rocksdb.live-blob-file-size")
                .map_err(into_error)?
                .unwrap_or_default();
            let garbage = db
                .property_int_value_cf(&cf, "rocksdb.live-blob-file-garbage-size")
                .map_err(into_error)?
                .unwrap_or_default();

            if garbage >= BLOB_GC_MIN_GARBAGE
                && garbage as f64 >= total as f64 * BLOB_GC_GARBAGE_RATIO
            {
                db.set_options_cf(&cf, &[("enable_blob_garbage_collection", "true")])
                    .map_err(into_error)?;
                let mut opts = CompactOptions::default();
                opts.set_bottommost_level_compaction(BottommostLevelCompaction::Force);
                db.compact_range_cf_opt(&cf, None::<&[u8]>, None::<&[u8]>, &opts);
                db.set_options_cf(&cf, &[("enable_blob_garbage_collection", "false")])
                    .map_err(into_error)?;
            }

            Ok(())
        })
        .await
    }
}

struct RocksDBTransaction<'x, 'y> {
    store: &'x RocksDbStore,
    db: &'x OptimisticTransactionDB,
    cf_indexes: Arc<BoundColumnFamily<'x>>,
    cf_logs: Arc<BoundColumnFamily<'x>>,
    txn_opts: OptimisticTransactionOptions,
    batch: &'x mut Batch<'y>,
}

enum CommitError {
    Internal(trc::Error),
    RocksDB(rocksdb::Error),
}

impl RocksDBTransaction<'_, '_> {
    fn commit(&mut self) -> Result<AssignedIds, CommitError> {
        let mut account_id = u32::MAX;
        let mut collection = u8::MAX;
        let mut document_id = u32::MAX;
        let mut change_id = 0u64;
        let mut result = AssignedIds::default();
        // inbuxa: the keys this write adds to the mail and task queues
        let mut queued = [Vec::new(), Vec::new()];
        let has_changes = !self.batch.changes.is_empty();

        let txn = self
            .db
            .transaction_opt(&WriteOptions::default(), &self.txn_opts);

        if has_changes {
            let cf = self
                .db
                .cf_handle(crate::subspace_name(crate::SUBSPACE_COUNTER))
                .unwrap();
            for &account_id in self.batch.changes.keys() {
                let key = ValueClass::ChangeId.serialize(account_id, 0, 0, 0);
                let change_id = txn
                    .get_pinned_for_update_cf(&cf, &key, true)
                    .map_err(CommitError::from)
                    .and_then(|bytes| {
                        if let Some(bytes) = bytes {
                            deserialize_i64_le(&key, &bytes)
                                .map(|v| v + 1)
                                .map_err(CommitError::from)
                        } else {
                            Ok(1)
                        }
                    })?;
                txn.put_cf(&cf, &key, &change_id.to_le_bytes()[..])?;
                result.push_change_id(account_id, change_id as u64);
            }
        }

        for op in self.batch.ops.iter_mut() {
            match op {
                Operation::AccountId {
                    account_id: account_id_,
                } => {
                    account_id = *account_id_;
                    if has_changes {
                        change_id = result.set_current_change_id(account_id)?;
                    }
                }
                Operation::Collection {
                    collection: collection_,
                } => {
                    collection = u8::from(*collection_);
                }
                Operation::DocumentId {
                    document_id: document_id_,
                } => {
                    document_id = *document_id_;
                }
                Operation::Value { class, op } => {
                    let key = class.serialize(account_id, collection, document_id, 0);
                    let subspace = class.subspace(collection);
                    let cf = self.db.subspace_handle(subspace);

                    if !matches!(op, ValueOp::Clear) {
                        match subspace {
                            SUBSPACE_QUEUE_EVENT => queued[0].push(key.clone()),
                            SUBSPACE_TASK_QUEUE => queued[1].push(key.clone()),
                            _ => (),
                        }
                    }

                    match op {
                        ValueOp::Set(value) => {
                            txn.put_cf(&cf, &key, value)?;
                        }
                        ValueOp::SetFnc(set_op) => {
                            let value = (set_op.fnc)(&set_op.params, &result)?;

                            txn.put_cf(&cf, &key, value)?;
                        }
                        ValueOp::MergeFnc(merge_op) => {
                            let merge_result = (merge_op.fnc)(
                                &merge_op.params,
                                &result,
                                txn.get_pinned_for_update_cf(&cf, &key, true)?.as_deref(),
                            )?;

                            match merge_result {
                                MergeResult::Update(value) => {
                                    txn.put_cf(&cf, &key, value)?;
                                }
                                MergeResult::Delete => {
                                    txn.delete_cf(&cf, &key)?;
                                }
                                MergeResult::Skip => (),
                            }
                        }
                        ValueOp::AtomicAdd(by) => {
                            txn.merge_cf(&cf, &key, &by.to_le_bytes()[..])?;
                        }
                        ValueOp::AddAndGet(by) => {
                            let num = txn
                                .get_pinned_for_update_cf(&cf, &key, true)
                                .map_err(CommitError::from)
                                .and_then(|bytes| {
                                    if let Some(bytes) = bytes {
                                        deserialize_i64_le(&key, &bytes)
                                            .map(|v| v + *by)
                                            .map_err(CommitError::from)
                                    } else {
                                        Ok(*by)
                                    }
                                })?;
                            txn.put_cf(&cf, &key, &num.to_le_bytes()[..])?;
                            result.push_counter_id(num);
                        }
                        // inbuxa: SL-10 is SQL only
                        ValueOp::AddAndGetExpiring(..) => {
                            return Err(CommitError::from(
                                trc::StoreEvent::NotSupported.into_err().details("In-memory counters keep their expiry in a marker on this backend"),
                            ));
                        }
                        ValueOp::Clear => {
                            txn.delete_cf(&cf, &key)?;
                        }
                    }
                }
                Operation::Index { field, key, set } => {
                    let key = IndexKey {
                        account_id,
                        collection,
                        document_id,
                        field: *field,
                        key: &*key,
                    }
                    .serialize(0);

                    if *set {
                        txn.put_cf(&self.cf_indexes, &key, [])?;
                    } else {
                        txn.delete_cf(&self.cf_indexes, &key)?;
                    }
                }
                Operation::Log { collection, set } => {
                    let key = LogKey {
                        account_id,
                        collection: u8::from(*collection),
                        change_id,
                    }
                    .serialize(0);

                    txn.put_cf(&self.cf_logs, &key, set)?;
                }
                Operation::AssertValue {
                    class,
                    assert_value,
                } => {
                    let key = class.serialize(account_id, collection, document_id, 0);
                    let cf = self.db.subspace_handle(class.subspace(collection));

                    let matches = txn
                        .get_pinned_for_update_cf(&cf, &key, true)?
                        .map(|value| assert_value.matches(&value))
                        .unwrap_or_else(|| assert_value.is_none());

                    if !matches {
                        txn.rollback()?;
                        return Err(CommitError::Internal(
                            trc::StoreEvent::AssertValueFailed.into(),
                        ));
                    }
                }
            }
        }

        // inbuxa: queue scans that start past these keys stop doing so before
        // the keys can be seen
        let [mail, task] = queued;
        let _mail = (!mail.is_empty()).then(|| self.store.mail_queue_floor.write(mail));
        let _task = (!task.is_empty()).then(|| self.store.task_queue_floor.write(task));

        txn.commit().map(|_| result).map_err(Into::into)
    }
}

impl From<rocksdb::Error> for CommitError {
    fn from(err: rocksdb::Error) -> Self {
        CommitError::RocksDB(err)
    }
}

impl From<trc::Error> for CommitError {
    fn from(err: trc::Error) -> Self {
        CommitError::Internal(err)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        IterateParams, Store, ValueKey,
        backend::rocksdb::RocksDbStore,
        write::{
            BatchBuilder, QueueClass, QueueEvent, SearchIndex, SearchIndexClass, SearchIndexId,
            SearchIndexType, TaskQueueClass, ValueClass,
        },
    };
    use ::registry::schema::structs;
    use types::collection::Collection;

    async fn open(name: &str) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("inbuxa-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = RocksDbStore::open(structs::RocksDbStore {
            path: dir.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        (store, dir)
    }

    // Writers that all add to one shared counter, as every queued message
    // does to the size of the queue, and to a few accounts' own. None of them
    // may fail, and no add may be lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn writers_to_one_counter_all_succeed() {
        let (store, dir) = open("shared-counter").await;
        let shared = || ValueClass::Queue(QueueClass::QuotaCount(b"all".to_vec()));
        let mut tasks = Vec::new();
        for task in 0..32u32 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..200 {
                    let mut batch = BatchBuilder::new();
                    batch.add(shared(), 1);
                    store.write(batch.build_all()).await.unwrap();
                    let mut batch = BatchBuilder::new();
                    batch
                        .with_account_id(task % 3)
                        .with_collection(Collection::Email)
                        .add(ValueClass::Quota, 2)
                        .add(shared(), -1)
                        .log_container_insert(types::collection::SyncCollection::Email);
                    store.write(batch.build_all()).await.unwrap();
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            store.get_counter(ValueKey::from(shared())).await.unwrap(),
            0
        );
        let mut quota = 0;
        for account_id in 0..3 {
            quota += store
                .get_counter(ValueKey {
                    account_id,
                    collection: 0,
                    document_id: 0,
                    class: ValueClass::Quota,
                })
                .await
                .unwrap();
        }
        assert_eq!(quota, 32 * 200 * 2);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Search index batches skip the conflict checks, but still store and
    // remove what they say
    #[tokio::test]
    async fn search_index_batches_are_written() {
        let (store, dir) = open("search-index").await;
        let class = |document_id| {
            ValueClass::SearchIndex(SearchIndexClass {
                index: SearchIndex::Email,
                id: SearchIndexId::Account {
                    account_id: 7,
                    document_id,
                },
                typ: SearchIndexType::Document,
            })
        };
        let mut batch = BatchBuilder::new();
        batch.set(class(1), b"one".to_vec()).set(class(2), vec![]);
        store.write(batch.build_all()).await.unwrap();
        let mut batch = BatchBuilder::new();
        batch.clear(class(2)).set(class(3), vec![]);
        store.write(batch.build_all()).await.unwrap();
        for (document_id, exists) in [(1, true), (2, false), (3, true)] {
            assert_eq!(
                store
                    .key_exists(ValueKey::from(class(document_id)))
                    .await
                    .unwrap(),
                exists,
                "{document_id}"
            );
        }
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn event(is_task: bool, due: u64, id: u64) -> ValueClass {
        if is_task {
            ValueClass::TaskQueue(TaskQueueClass::Due { id, due })
        } else {
            ValueClass::Queue(QueueClass::MessageEvent(QueueEvent {
                due,
                queue_id: id,
                queue_name: *b"default\0",
            }))
        }
    }

    async fn queued(store: &Store, is_task: bool) -> Vec<u64> {
        let mut found = Vec::new();
        store
            .iterate(
                IterateParams::new(
                    ValueKey::from(event(is_task, 1, 0)),
                    ValueKey::from(event(is_task, u64::MAX, u64::MAX)),
                )
                .ascending()
                .no_values(),
                |key, _| {
                    found.push(u64::from_be_bytes(key[8..16].try_into().unwrap()));
                    Ok(true)
                },
            )
            .await
            .unwrap();
        found
    }

    // Both queues are scanned from their start again and again while events
    // are added, some due before those already there, and removed. Every event
    // must be seen by the first scan that starts after it was written. A task
    // also has a row of its own, as `schedule_task` writes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn queue_scans_see_every_event() {
        let (store, dir) = open("queue-scan").await;
        let mut tasks = Vec::new();
        for task in 0..16u64 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..100u64 {
                    let is_task = task % 2 == 0;
                    let id = task * 1000 + i;
                    let due = 1 + (id * 7919) % 5000;
                    let mut batch = BatchBuilder::new();
                    if is_task {
                        batch.set(
                            ValueClass::TaskQueue(TaskQueueClass::Task { id }),
                            b"task".to_vec(),
                        );
                    }
                    batch.set(event(is_task, due, id), vec![]);
                    store.write(batch.build_all()).await.unwrap();
                    assert!(queued(&store, is_task).await.contains(&id), "{due} {id}");
                    let mut batch = BatchBuilder::new();
                    batch.clear(event(is_task, due, id));
                    store.write(batch.build_all()).await.unwrap();
                    assert!(!queued(&store, is_task).await.contains(&id), "{due} {id}");
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(queued(&store, true).await.is_empty());
        assert!(queued(&store, false).await.is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
