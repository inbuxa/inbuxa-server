/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! inbuxa: writes to the mail queue, saved together.
//!
//! Every queued message adds to the counters behind the queue's limits, and
//! takes that away again when it leaves. A transaction holds the rows of its
//! counters until it is on disk, so with one overall limit, which every
//! install starts with, messages were saved one after another, each waiting
//! for the disk on its own.
//!
//! Writes that come in while one is being saved wait for it here, and are
//! then all saved in one transaction, with one update per counter. Each
//! caller hears back once the transaction with its own write is on disk. On
//! a cluster each node does this for its own writes, so a counter has as many
//! transactions waiting for it as there are nodes, not messages.

use super::{
    PostgresStore, bounded, into_error, into_pool_error,
    write::{CommitError, Params, Pipeline, is_retryable},
};
use crate::{
    SUBSPACE_COUNTER, SUBSPACE_IN_MEMORY_COUNTER, SUBSPACE_INDEXES, SUBSPACE_QUOTA,
    SUBSPACE_REGISTRY_IDX,
    write::{
        Batch, MAX_COMMIT_ATTEMPTS, MAX_COMMIT_TIME, Operation, QueueClass, ValueClass, ValueOp,
    },
};
use deadpool_postgres::{GenericClient, Object, Pool};
use parking_lot::Mutex;
use rand::RngExt;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use tokio_postgres::IsolationLevel;

/// The most writes saved in one transaction
const MAX_TOGETHER: usize = 128;

#[derive(Default)]
pub(crate) struct SharedWrites {
    waiting: Mutex<Vec<Waiting>>,
    /// Held while a transaction runs
    turn: Arc<tokio::sync::Mutex<()>>,
}

struct Waiting {
    write: Rows,
    done: oneshot::Sender<trc::Result<()>>,
}

/// What a write leaves behind, whatever is there now: rows with a value, rows
/// that are gone, and amounts added to counters. Sorted, so transactions of
/// different nodes take their rows in the same order.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct Rows {
    values: BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>>,
    added: BTreeMap<(u8, Vec<u8>), i64>,
}

impl Rows {
    /// The batch, if it adds to a counter of the mail queue and does nothing
    /// that needs an answer from the database.
    fn of(batch: &Batch<'_>) -> Option<Self> {
        if !batch.changes.is_empty()
            || !batch.ops.iter().any(|op| {
                matches!(
                    op,
                    Operation::Value {
                        class: ValueClass::Queue(
                            QueueClass::QuotaCount(_) | QueueClass::QuotaSize(_)
                        ),
                        op: ValueOp::AtomicAdd(_),
                    }
                )
            })
        {
            return None;
        }

        let mut rows = Rows::default();
        let mut account_id = u32::MAX;
        let mut collection = u8::MAX;
        let mut document_id = u32::MAX;
        for op in batch.ops.iter() {
            match op {
                Operation::AccountId { account_id: id } => account_id = *id,
                Operation::Collection { collection: id } => collection = u8::from(*id),
                Operation::DocumentId { document_id: id } => document_id = *id,
                Operation::Value { class, op } => {
                    let subspace = class.subspace(collection);
                    let key = (
                        subspace,
                        class.serialize(account_id, collection, document_id, 0),
                    );
                    let is_counter = matches!(
                        subspace,
                        SUBSPACE_QUOTA | SUBSPACE_COUNTER | SUBSPACE_IN_MEMORY_COUNTER
                    );
                    match op {
                        ValueOp::AtomicAdd(by) if is_counter => {
                            *rows.added.entry(key).or_default() += *by;
                        }
                        ValueOp::Set(value) if !is_counter && subspace != SUBSPACE_INDEXES => {
                            rows.values.insert(key, Some(value.clone()));
                        }
                        ValueOp::Clear if !is_counter => {
                            rows.values.insert(key, None);
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            }
        }
        Some(rows)
    }

    /// Adds a write that comes after this one
    fn then(&mut self, next: Rows) {
        self.values.extend(next.values);
        for (key, by) in next.added {
            *self.added.entry(key).or_default() += by;
        }
    }

    async fn save(&self, conn: &mut Object) -> Result<(), CommitError> {
        let trx = conn
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        let mut pipeline = Pipeline::new(&trx);
        if let Err(err) = self.queue(&mut pipeline).await {
            return Err(pipeline.cause(err).await);
        }
        drop(pipeline);
        trx.commit().await.map_err(Into::into)
    }

    async fn queue<'b, C: GenericClient>(
        &self,
        pipeline: &mut Pipeline<'b, C>,
    ) -> Result<(), CommitError> {
        let trx = pipeline.trx;

        // One statement per table for the rows set, and one for those removed
        let mut tables = BTreeMap::<u8, (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>)>::new();
        for ((subspace, key), value) in &self.values {
            let (keys, values, removed) = tables.entry(*subspace).or_default();
            match value {
                Some(value) => {
                    keys.push(key.clone());
                    values.push(value.clone());
                }
                None => removed.push(key.clone()),
            }
        }
        for (subspace, (keys, values, removed)) in tables {
            let table = crate::subspace_name(subspace);
            if !removed.is_empty() {
                let s = trx
                    .prepare_cached(&format!("DELETE FROM {table} WHERE k = ANY($1)"))
                    .await?;
                pipeline.execute(s, Params::Keys(removed), false).await?;
            }
            if keys.is_empty() {
                continue;
            }
            if subspace == SUBSPACE_REGISTRY_IDX {
                let s = trx
                    .prepare_cached(&format!(
                        "INSERT INTO {table} (k) SELECT unnest($1::bytea[]) \
                         ON CONFLICT (k) DO NOTHING"
                    ))
                    .await?;
                pipeline.execute(s, Params::Keys(keys), false).await?;
            } else {
                let s = trx
                    .prepare_cached(&format!(
                        "INSERT INTO {table} (k, v) \
                         SELECT * FROM unnest($1::bytea[], $2::bytea[]) \
                         ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v"
                    ))
                    .await?;
                pipeline
                    .execute(s, Params::KeysValues(keys, values), false)
                    .await?;
            }
        }

        // The counters last: from here on other transactions wait for them.
        // As in a write of its own, taking away never creates a counter.
        for ((subspace, key), by) in &self.added {
            let table = crate::subspace_name(*subspace);
            if *by >= 0 {
                let s = trx
                    .prepare_cached(&format!(
                        "INSERT INTO {table} (k, v) VALUES ($1, $2) \
                         ON CONFLICT (k) DO UPDATE SET v = {table}.v + EXCLUDED.v"
                    ))
                    .await?;
                pipeline
                    .execute(s, Params::KeyInt(key.clone(), *by), false)
                    .await?;
            } else {
                let s = trx
                    .prepare_cached(&format!("UPDATE {table} SET v = v + $1 WHERE k = $2"))
                    .await?;
                pipeline
                    .execute(s, Params::IntKey(*by, key.clone()), false)
                    .await?;
            }
        }

        pipeline.flush().await
    }

    /// Saves the rows, trying again after a collision. The second part of the
    /// error says whether the database refused them, so that none was saved.
    async fn save_retrying(&self, pool: &Pool, limit: Duration) -> Result<(), (trc::Error, bool)> {
        let mut conn = pool
            .get()
            .await
            .map_err(|err| (into_pool_error(err), false))?;
        let mut refused = false;
        let result = tokio::time::timeout(limit, async {
            let start = Instant::now();
            let mut retry_count = 0;
            loop {
                match self.save(&mut conn).await {
                    Ok(()) => return Ok(()),
                    Err(CommitError::Postgres(err)) => {
                        if !is_retryable(&err) {
                            refused = err.as_db_error().is_some();
                            return Err(into_error(err));
                        } else if retry_count >= MAX_COMMIT_ATTEMPTS
                            || start.elapsed() >= MAX_COMMIT_TIME
                        {
                            return Err(into_error(err));
                        }
                        let backoff = rand::rng().random_range(50..=300);
                        tokio::time::sleep(Duration::from_millis(backoff)).await;
                        retry_count += 1;
                    }
                    Err(CommitError::Internal(err)) => return Err(err),
                }
            }
        })
        .await;
        bounded(conn, result, limit).map_err(|err| (err, refused))
    }
}

impl PostgresStore {
    /// Saves the batch along with others like it, or returns `None` if it
    /// isn't one of those.
    pub(super) async fn write_shared(&self, batch: &Batch<'_>) -> Option<trc::Result<()>> {
        let write = Rows::of(batch)?;
        let shared = &self.shared_writes;
        let (done, mut saved) = oneshot::channel();
        shared.waiting.lock().push(Waiting { write, done });

        // Until this write has its answer: with many waiting, a turn may not
        // reach as far as the write of the caller that took it
        loop {
            let turn = tokio::select! {
                biased;
                result = &mut saved => return Some(answer(result)),
                turn = shared.turn.clone().lock_owned() => turn,
            };

            // Whoever gets the turn saves everything that waits, except for
            // callers that went away: they gave up on their write
            let together = {
                let mut waiting = shared.waiting.lock();
                waiting.retain(|waiting| !waiting.done.is_closed());
                let count = waiting.len().min(MAX_TOGETHER);
                waiting.drain(..count).collect::<Vec<_>>()
            };
            if !together.is_empty() {
                // In a task of its own, so that this caller going away
                // doesn't take the others' writes with it
                let pool = self.conn_pool.clone();
                let limit = self.timeouts.query;
                tokio::spawn(async move {
                    save_together(&pool, limit, together).await;
                    drop(turn);
                });
            }
        }
    }
}

async fn save_together(pool: &Pool, limit: Duration, together: Vec<Waiting>) {
    let mut all = Rows::default();
    for waiting in &together {
        all.then(waiting.write.clone());
    }
    match all.save_retrying(pool, limit).await {
        Ok(()) => {
            for waiting in together {
                let _ = waiting.done.send(Ok(()));
            }
        }
        // One of them may be what the database didn't take
        Err((_, true)) if together.len() > 1 => {
            for waiting in together {
                let result = waiting.write.save_retrying(pool, limit).await;
                let _ = waiting.done.send(result.map_err(|(err, _)| err));
            }
        }
        Err((err, _)) => {
            for waiting in together {
                let _ = waiting.done.send(Err(err.clone()));
            }
        }
    }
}

fn answer(result: Result<trc::Result<()>, oneshot::error::RecvError>) -> trc::Result<()> {
    result.unwrap_or_else(|err| {
        Err(trc::EventType::Server(trc::ServerEvent::ThreadError)
            .reason(err)
            .caused_by(trc::location!()))
    })
}

#[cfg(test)]
mod tests {
    use super::Rows;
    use crate::write::{
        BatchBuilder, QueueClass, QueueEvent, ValueClass, assert::AssertValue, now,
    };

    fn count(by: i64) -> (ValueClass, i64) {
        (
            ValueClass::Queue(QueueClass::QuotaCount(b"all".to_vec())),
            by,
        )
    }

    fn message(id: u64) -> ValueClass {
        ValueClass::Queue(QueueClass::Message(id))
    }

    fn rows(build: impl FnOnce(&mut BatchBuilder)) -> Option<Rows> {
        let mut batch = BatchBuilder::new();
        build(&mut batch);
        Rows::of(&batch.build_all())
    }

    fn add(batch: &mut BatchBuilder, by: i64) {
        let (class, by) = count(by);
        batch.add(class, by);
    }

    #[test]
    fn only_plain_queue_writes_are_shared() {
        let queued = rows(|batch| {
            batch.set(message(1), b"one".to_vec()).set(
                ValueClass::Queue(QueueClass::MessageEvent(QueueEvent {
                    due: now(),
                    queue_id: 1,
                    queue_name: *b"default\0",
                })),
                vec![],
            );
            add(batch, 1);
        })
        .unwrap();
        assert_eq!(queued.values.len(), 2);
        assert_eq!(queued.added.values().copied().collect::<Vec<_>>(), [1]);

        // Nothing shared in it, so nothing to wait for
        assert_eq!(
            rows(|batch| {
                batch.set(message(1), vec![]);
            }),
            None
        );
        // These need an answer from the database
        assert_eq!(
            rows(|batch| {
                batch.assert_value(message(1), AssertValue::None);
                add(batch, 1);
            }),
            None
        );
        assert_eq!(
            rows(|batch| {
                add(batch, 1);
                batch.add_and_get(ValueClass::DocumentId, 1);
            }),
            None
        );
    }

    #[test]
    fn the_last_write_to_a_row_wins_and_amounts_add_up() {
        let mut all = rows(|batch| {
            batch.set(message(1), b"one".to_vec());
            batch.set(message(2), b"two".to_vec());
            add(batch, 1);
        })
        .unwrap();
        all.then(
            rows(|batch| {
                batch.clear(message(1));
                batch.set(message(2), b"new".to_vec());
                add(batch, -1);
                add(batch, 3);
            })
            .unwrap(),
        );
        assert_eq!(
            all.values.values().cloned().collect::<Vec<_>>(),
            [None, Some(b"new".to_vec())]
        );
        assert_eq!(all.added.values().copied().collect::<Vec<_>>(), [3]);
    }
}
