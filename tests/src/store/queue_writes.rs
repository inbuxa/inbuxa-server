/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Every queued message changes the same two counters, so PostgreSQL saves
//! such writes together (`postgres/shared_writes.rs`). Whatever the store
//! does, each write is there in full or not at all, and one that fails or
//! goes away takes no other with it.

use std::time::Duration;
use store::{
    IterateParams, Store, ValueKey,
    write::{BatchBuilder, QueueClass, QueueEvent, ValueClass},
};

const MESSAGES: u64 = 1000;
const SIZE: i64 = 1024;
const LIMIT: &[u8] = b"queue_writes";

pub async fn test(db: &Store) {
    println!("Queueing {MESSAGES} messages concurrently...");
    let queued = (0..MESSAGES)
        .map(|id| {
            let db = db.clone();
            tokio::spawn(async move { db.write(add(id).build_all()).await.map(|_| ()) })
        })
        .collect::<Vec<_>>();
    for queued in queued {
        queued.await.unwrap().unwrap();
    }
    assert_eq!(state(db).await, (MESSAGES, MESSAGES, all(MESSAGES)));

    // Half leave while others arrive
    let changes = (0..MESSAGES)
        .map(|id| {
            let db = db.clone();
            tokio::spawn(async move {
                let mut batch = if id % 2 == 0 {
                    remove(id)
                } else {
                    add(MESSAGES + id)
                };
                db.write(batch.build_all()).await.map(|_| ())
            })
        })
        .collect::<Vec<_>>();
    for change in changes {
        change.await.unwrap().unwrap();
    }
    assert_eq!(state(db).await, (MESSAGES, MESSAGES, all(MESSAGES)));

    // Callers that go away: their messages are counted if they are there
    let queued = (2 * MESSAGES..3 * MESSAGES)
        .map(|id| {
            let db = db.clone();
            tokio::spawn(async move { db.write(add(id).build_all()).await.map(|_| ()) })
        })
        .collect::<Vec<_>>();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut finished = MESSAGES;
    for (pos, queued) in queued.into_iter().enumerate() {
        if pos % 3 == 0 {
            queued.abort();
        }
        match queued.await {
            Ok(result) => {
                result.unwrap();
                finished += 1;
            }
            Err(err) => assert!(err.is_cancelled(), "{err}"),
        }
    }
    // What was being saved when its caller went away may still be on its way
    db.write(add(3 * MESSAGES).build_all()).await.unwrap();
    finished += 1;
    let (messages, events, counters) = state(db).await;
    assert!(messages >= finished, "{messages} < {finished}");
    assert_eq!((events, counters), (messages, all(messages)));

    // A crowd that goes away while it waits holds nobody up
    for round in 0..10u64 {
        let base = (5 + round) * MESSAGES;
        let crowd = (base..base + 600)
            .map(|id| {
                let db = db.clone();
                tokio::spawn(async move { db.write(add(id).build_all()).await.map(|_| ()) })
            })
            .collect::<Vec<_>>();
        tokio::time::sleep(Duration::from_millis(round / 3)).await;
        let last = tokio::spawn({
            let db = db.clone();
            async move { db.write(add(base + 600).build_all()).await.map(|_| ()) }
        });
        for one in &crowd {
            one.abort();
        }
        tokio::time::timeout(Duration::from_secs(20), last)
            .await
            .expect("a write is still waiting")
            .unwrap()
            .unwrap();
        for one in crowd {
            let _ = one.await;
        }
    }
    db.write(add(20 * MESSAGES).build_all()).await.unwrap();
    let (messages, events, counters) = state(db).await;
    assert_eq!((events, counters), (messages, all(messages)));

    // One the database refuses, among others
    #[cfg(feature = "postgres")]
    if matches!(db, Store::PostgreSQL(_)) {
        use store::rand::{self, RngExt};

        let queued = (4 * MESSAGES..4 * MESSAGES + 200)
            .map(|id| {
                let db = db.clone();
                tokio::spawn(async move {
                    let mut batch = add(id);
                    let refused = id % 50 == 0;
                    if refused {
                        // Too long for an index entry
                        let mut key = vec![0u8; 10_000];
                        rand::rng().fill(&mut key[..]);
                        batch.add(ValueClass::Queue(QueueClass::QuotaCount(key)), 1);
                    }
                    assert_eq!(db.write(batch.build_all()).await.is_err(), refused, "{id}");
                })
            })
            .collect::<Vec<_>>();
        for queued in queued {
            queued.await.unwrap();
        }
        assert_eq!(
            state(db).await,
            (messages + 196, events + 196, all(messages + 196))
        );
    }

    // Counters asked for together come back in order, 0 for a missing one
    let mut batch = BatchBuilder::new();
    for id in [3u8, 1, 2] {
        batch.add(
            ValueClass::Queue(QueueClass::QuotaCount(vec![b'q', id])),
            id as i64,
        );
    }
    db.write(batch.build_all()).await.unwrap();
    let keys = [2u8, 9, 1, 3, 2]
        .map(|id| ValueKey::from(ValueClass::Queue(QueueClass::QuotaCount(vec![b'q', id]))));
    assert_eq!(db.get_counters(&keys).await.unwrap(), [2, 0, 1, 3, 2]);
    assert!(db.get_counters(&[]).await.unwrap().is_empty());

    // Leave nothing behind
    let mut batch = BatchBuilder::new();
    for id in [3u8, 1, 2] {
        batch.add(
            ValueClass::Queue(QueueClass::QuotaCount(vec![b'q', id])),
            -(id as i64),
        );
    }
    db.write(batch.build_all()).await.unwrap();
    for id in 0..=20 * MESSAGES {
        if db.key_exists(ValueKey::from(message(id))).await.unwrap() {
            db.write(remove(id).build_all()).await.unwrap();
        }
    }
    assert_eq!(state(db).await, (0, 0, (0, 0)));
    db.purge_store().await.unwrap();
}

fn message(id: u64) -> ValueClass {
    ValueClass::Queue(QueueClass::Message(id))
}

fn event(id: u64) -> ValueClass {
    ValueClass::Queue(QueueClass::MessageEvent(QueueEvent {
        due: 1000 + id,
        queue_id: id,
        queue_name: *b"default\0",
    }))
}

fn count(batch: &mut BatchBuilder, by: i64) {
    batch
        .add(
            ValueClass::Queue(QueueClass::QuotaCount(LIMIT.to_vec())),
            by,
        )
        .add(
            ValueClass::Queue(QueueClass::QuotaSize(LIMIT.to_vec())),
            by * SIZE,
        );
}

fn add(id: u64) -> BatchBuilder {
    let mut batch = BatchBuilder::new();
    count(&mut batch, 1);
    batch
        .set(event(id), vec![])
        .set(message(id), id.to_be_bytes().to_vec());
    batch
}

fn remove(id: u64) -> BatchBuilder {
    let mut batch = BatchBuilder::new();
    count(&mut batch, -1);
    batch.clear(event(id)).clear(message(id));
    batch
}

fn all(messages: u64) -> (i64, i64) {
    (messages as i64, messages as i64 * SIZE)
}

/// Messages, events, and the counters
async fn state(db: &Store) -> (u64, u64, (i64, i64)) {
    let mut rows = [0, 0];
    for (rows, class) in rows.iter_mut().zip([message, event]) {
        db.iterate(
            IterateParams::new(
                ValueKey::from(class(0)),
                ValueKey::from(class(30 * MESSAGES)),
            )
            .no_values(),
            |_, _| {
                *rows += 1;
                Ok(true)
            },
        )
        .await
        .unwrap();
    }
    let counters = [
        QueueClass::QuotaCount(LIMIT.to_vec()),
        QueueClass::QuotaSize(LIMIT.to_vec()),
    ]
    .map(|class| ValueKey::from(ValueClass::Queue(class)));
    let counters = db.get_counters(&counters).await.unwrap();
    (rows[0], rows[1], (counters[0], counters[1]))
}
