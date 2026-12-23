/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::utils::{cleanup::store_assert_is_empty, server::TestServer};
use ahash::AHashSet;
use std::collections::HashSet;
use store::{
    ValueKey,
    rand::{self, RngExt},
    write::{AlignedBytes, Archive, Archiver, BatchBuilder, MergeResult, Params, ValueClass},
};
use types::collection::Collection;
use types::collection::SyncCollection;

// The large-value tests write values just under and over this size
const MAX_VALUE_SIZE: usize = 100000;

pub async fn test(test: &TestServer) {
    let db = test.server.store().clone();

    batched_reads(&db).await;
    batched_asserts(&db).await;

    // Merge values 1000 times concurrently
    let mut handles = Vec::new();
    println!("Merge values 1000 times concurrently...");
    for _ in 0..1000 {
        handles.push({
            let db = db.clone();
            tokio::spawn(async move {
                for _ in 0..5 {
                    let mut builder = BatchBuilder::new();
                    builder
                        .with_account_id(0)
                        .with_collection(Collection::Email)
                        .with_document(0)
                        .merge_fnc(
                            ValueClass::Property(3),
                            Params::with_capacity(0),
                            |_, _, bytes| {
                                if let Some(bytes) = bytes {
                                    Ok(MergeResult::Update(
                                        (u64::from_be_bytes(bytes.try_into().unwrap()) + 1)
                                            .to_be_bytes()
                                            .to_vec(),
                                    ))
                                } else {
                                    Ok(MergeResult::Update(0u64.to_be_bytes().to_vec()))
                                }
                            },
                        );

                    match db.write(builder.build_all()).await {
                        Ok(_) => {
                            break;
                        }
                        Err(e) if e.is_assertion_failure() => {
                            // Retry on assertion failures
                            continue;
                        }
                        Err(e) => {
                            panic!("Merge failed: {:?}", e);
                        }
                    }
                }
            })
        });
    }

    for handle in handles {
        handle.await.unwrap();
    }

    assert_eq!(
        999,
        db.get_value::<u64>(ValueKey {
            account_id: 0,
            collection: 0,
            document_id: 0,
            class: ValueClass::Property(3),
        })
        .await
        .unwrap()
        .unwrap()
    );

    // Increment a counter 1000 times concurrently
    let mut handles = Vec::new();
    let mut assigned_ids = HashSet::new();
    println!("Incrementing counter 1000 times concurrently...");
    for _ in 0..1000 {
        handles.push({
            let db = db.clone();
            tokio::spawn(async move {
                let mut builder = BatchBuilder::new();
                builder
                    .with_account_id(0)
                    .with_collection(Collection::Email)
                    .with_document(0)
                    .add_and_get(ValueClass::Quota, 1);
                db.write(builder.build_all())
                    .await
                    .unwrap()
                    .last_counter_id()
                    .unwrap()
            })
        });
    }

    for handle in handles {
        let assigned_id = handle.await.unwrap();
        assert!(
            assigned_ids.insert(assigned_id),
            "counter assigned {assigned_id} twice or more times."
        );
    }
    assert_eq!(assigned_ids.len(), 1000);
    assert_eq!(
        db.get_counter(ValueKey {
            account_id: 0,
            collection: 0,
            document_id: 0,
            class: ValueClass::Quota,
        })
        .await
        .unwrap(),
        1000
    );

    // Concurrent changelog
    let mut handles = Vec::new();
    let mut assigned_ids = AHashSet::new();
    print!("Incrementing changeId 1000 times concurrently...");
    let time = std::time::Instant::now();
    for document_id in 0..1000 {
        handles.push({
            let db = db.clone();
            tokio::spawn(async move {
                let mut builder = BatchBuilder::new();
                let value = if document_id != 0 {
                    (0..rand::rng().random_range(1..=100))
                        .map(|_| rand::rng().random_range(0..=255))
                        .collect::<Vec<u8>>()
                } else {
                    vec![0u8; 100000]
                };

                let (offset, archived_value) = Archiver::new(value).serialize_versioned().unwrap();

                builder
                    .with_account_id(0)
                    .with_collection(Collection::Email)
                    .with_document(document_id)
                    .set_fnc(
                        ValueClass::Property(5),
                        Params::with_capacity(2)
                            .with_bytes(archived_value)
                            .with_u64(offset),
                        |params, ids| {
                            let change_id = ids.current_change_id()?;
                            let archive = params.bytes(0);
                            let offset = params.u64(1);

                            let mut bytes = Vec::with_capacity(archive.len());
                            bytes.extend_from_slice(&archive[..offset as usize]);
                            bytes.extend_from_slice(&change_id.to_be_bytes()[..]);
                            bytes.push(archive.last().copied().unwrap()); // Marker
                            Ok(bytes)
                        },
                    )
                    .log_container_insert(SyncCollection::Email);
                db.write(builder.build_all())
                    .await
                    .unwrap()
                    .last_change_id(0)
                    .unwrap()
            })
        });
    }
    for handle in handles {
        let assigned_id = handle.await.unwrap();
        assert!(
            assigned_ids.insert(assigned_id),
            "counter assigned {assigned_id} twice or more times: {:?}.",
            assigned_ids
        );
    }
    assert_eq!(assigned_ids.len(), 1000);
    println!(" done in {:?}ms", time.elapsed().as_millis());
    let mut change_ids = AHashSet::new();
    for document_id in 0..1000 {
        let archive = db
            .get_value::<Archive<AlignedBytes>>(ValueKey {
                account_id: 0,
                collection: 0,
                document_id,
                class: ValueClass::Property(5),
            })
            .await
            .unwrap()
            .unwrap();
        change_ids.insert(archive.version.change_id().unwrap());
        archive.unarchive_untrusted::<Vec<u8>>().unwrap();
    }
    assert_eq!(change_ids, assigned_ids);

    println!("Running chunking tests...");
    for (test_num, value) in [
        vec![b'A'; 0],
        vec![b'A'; 1],
        vec![b'A'; 100],
        vec![b'A'; MAX_VALUE_SIZE],
        vec![b'B'; MAX_VALUE_SIZE + 1],
        vec![b'C'; MAX_VALUE_SIZE]
            .into_iter()
            .chain(vec![b'D'; MAX_VALUE_SIZE])
            .chain(vec![b'E'; MAX_VALUE_SIZE])
            .collect::<Vec<_>>(),
        vec![b'F'; MAX_VALUE_SIZE]
            .into_iter()
            .chain(vec![b'G'; MAX_VALUE_SIZE])
            .chain(vec![b'H'; MAX_VALUE_SIZE + 1])
            .collect::<Vec<_>>(),
    ]
    .into_iter()
    .enumerate()
    {
        // Write value
        let test_len = value.len();
        db.write(
            BatchBuilder::new()
                .with_account_id(0)
                .with_collection(Collection::Email)
                .with_document(0)
                .set(ValueClass::Property(1), value.as_slice())
                .set(ValueClass::Property(0), "check1".as_bytes())
                .set(ValueClass::Property(2), "check2".as_bytes())
                .build_all(),
        )
        .await
        .unwrap();

        // Fetch value
        assert_eq!(
            String::from_utf8(value).unwrap(),
            db.get_value::<String>(ValueKey {
                account_id: 0,
                collection: 0,
                document_id: 0,
                class: ValueClass::Property(1),
            })
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("no value for test {test_num} with value length {test_len}")),
            "failed for test {test_num} with value length {test_len}"
        );

        // Delete value
        db.write(
            BatchBuilder::new()
                .with_account_id(0)
                .with_collection(Collection::Email)
                .with_document(0)
                .clear(ValueClass::Property(1))
                .build_all(),
        )
        .await
        .unwrap();

        // Make sure value is deleted
        assert_eq!(
            None,
            db.get_value::<String>(ValueKey {
                account_id: 0,
                collection: 0,
                document_id: 0,
                class: ValueClass::Property(1),
            })
            .await
            .unwrap()
        );

        // Make sure other values are still there
        for (class, value) in [
            (ValueClass::Property(0), "check1"),
            (ValueClass::Property(2), "check2"),
        ] {
            assert_eq!(
                Some(value.to_string()),
                db.get_value::<String>(ValueKey {
                    account_id: 0,
                    collection: 0,
                    document_id: 0,
                    class,
                })
                .await
                .unwrap()
            );
        }

        // Delete everything
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(0)
            .with_collection(Collection::Email)
            .with_account_id(0)
            .with_document(0)
            .clear(ValueClass::Property(0))
            .clear(ValueClass::Property(2))
            .clear(ValueClass::Property(3))
            .clear(ValueClass::Quota)
            .clear(ValueClass::ChangeId);

        for document_id in 0..1000 {
            batch
                .with_document(document_id)
                .clear(ValueClass::Property(5));
        }

        db.write(batch.build_all()).await.unwrap();

        // Make sure everything is deleted
        store_assert_is_empty(&db, db.clone().into(), false).await;
    }
}

// inbuxa: `Store::get_values` answers in the keys' order, `None` for a
// missing key, and agrees with `get_value` key by key
async fn batched_reads(db: &store::Store) {
    println!("Running batched reads test...");
    const FIELD: u8 = 7;
    let key = |document_id: u32| ValueKey::property(0, Collection::Email, document_id, FIELD);
    let present = |document_id: u32| document_id % 7 != 3;

    let mut batch = BatchBuilder::new();
    batch.with_account_id(0).with_collection(Collection::Email);
    for document_id in 0..300u32 {
        if present(document_id) {
            batch.with_document(document_id).set(
                ValueClass::Property(FIELD),
                (document_id as u64).to_be_bytes().to_vec(),
            );
        }
    }
    db.write(batch.build_all()).await.unwrap();

    // A batch wider than READ_BATCH_SIZE, with gaps, a repeat and keys that
    // were never written
    let mut ids = (0..300u32).collect::<Vec<_>>();
    ids.push(42);
    ids.push(5000);
    ids.push(42);
    let keys = ids.iter().map(|id| key(*id)).collect::<Vec<_>>();
    let values = db.get_values::<u64>(&keys).await.unwrap();
    assert_eq!(values.len(), ids.len());
    for (id, value) in ids.iter().zip(&values) {
        let expected = db.get_value::<u64>(key(*id)).await.unwrap();
        assert_eq!(value, &expected, "document {id}");
        assert_eq!(value.is_some(), *id < 300 && present(*id), "document {id}");
    }

    assert!(
        db.get_values::<u64>(&[] as &[ValueKey<ValueClass>])
            .await
            .unwrap()
            .is_empty()
    );

    let mut batch = BatchBuilder::new();
    batch.with_account_id(0).with_collection(Collection::Email);
    for document_id in 0..300u32 {
        batch
            .with_document(document_id)
            .clear(ValueClass::Property(FIELD));
    }
    db.write(batch.build_all()).await.unwrap();
    assert!(
        db.get_values::<u64>(&keys)
            .await
            .unwrap()
            .iter()
            .all(Option::is_none)
    );
}

/// inbuxa: a batch that asserts many rows, which PostgreSQL reads together
async fn batched_asserts(db: &store::Store) {
    use store::write::assert::AssertValue;

    println!("Running batched asserts test...");

    const ROWS: u32 = 300;
    const ACCOUNT: u32 = 7;
    let class = || ValueClass::Property(9);
    let key = |document_id: u32| ValueKey {
        account_id: ACCOUNT,
        collection: Collection::Email.into(),
        document_id,
        class: class(),
    };
    let values = async || {
        let keys = (0..ROWS).map(key).collect::<Vec<_>>();
        db.get_values::<u64>(&keys).await.unwrap()
    };
    // Every row from `from` to `to`, all or none
    let change = |rows: Vec<u32>, from: AssertValue, to: Option<u64>| {
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(ACCOUNT)
            .with_collection(Collection::Email);
        for document_id in rows {
            batch.with_document(document_id).assert_value(class(), from);
            match to {
                Some(to) => batch.set(class(), to.to_be_bytes().to_vec()),
                None => batch.clear(class()),
            };
        }
        batch
    };

    // None of them exist yet
    db.write(change((0..ROWS).collect(), AssertValue::None, Some(1)).build_all())
        .await
        .unwrap();
    assert_eq!(values().await, vec![Some(1); ROWS as usize]);

    // One that isn't as expected leaves all of them alone
    db.write(change(vec![ROWS / 2], AssertValue::U64(1), Some(5)).build_all())
        .await
        .unwrap();
    for expected in [AssertValue::U64(1), AssertValue::None] {
        let err = db
            .write(change((0..ROWS).collect(), expected, Some(2)).build_all())
            .await
            .unwrap_err();
        assert!(err.is_assertion_failure(), "{err:?}");
    }
    let mut expected = vec![Some(1); ROWS as usize];
    expected[ROWS as usize / 2] = Some(5);
    assert_eq!(values().await, expected);
    db.write(change(vec![ROWS / 2], AssertValue::U64(5), Some(1)).build_all())
        .await
        .unwrap();

    // What the batch itself changed counts, whether asserted before or not
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(ACCOUNT)
        .with_collection(Collection::Email)
        .with_document(0)
        .set(class(), 2u64.to_be_bytes().to_vec())
        .assert_value(class(), AssertValue::U64(2))
        .with_document(1)
        .assert_value(class(), AssertValue::U64(1))
        .set(class(), 2u64.to_be_bytes().to_vec())
        .assert_value(class(), AssertValue::U64(2))
        .clear(class())
        .assert_value(class(), AssertValue::None)
        .set(class(), 2u64.to_be_bytes().to_vec());
    db.write(batch.build_all()).await.unwrap();
    assert_eq!(values().await[..3], [Some(2), Some(2), Some(1)]);
    db.write(change(vec![0, 1], AssertValue::U64(2), Some(1)).build_all())
        .await
        .unwrap();

    // Writers that want the same rows in opposite orders: one wins, the
    // others are told
    for round in 1..=20u64 {
        let writers = (0..8)
            .map(|writer| {
                let mut rows = (0..ROWS).collect::<Vec<_>>();
                if writer % 2 == 1 {
                    rows.reverse();
                }
                let mut batch = change(rows, AssertValue::U64(round), Some(round + 1));
                let db = db.clone();
                tokio::spawn(async move { db.write(batch.build_all()).await.map(|_| ()) })
            })
            .collect::<Vec<_>>();
        let mut won = 0;
        for writer in writers {
            match writer.await.unwrap() {
                Ok(()) => won += 1,
                Err(err) => assert!(err.is_assertion_failure(), "{err:?}"),
            }
        }
        assert_eq!(won, 1, "round {round}");
        assert_eq!(values().await, vec![Some(round + 1); ROWS as usize]);
    }

    db.write(change((0..ROWS).collect(), AssertValue::Some, None).build_all())
        .await
        .unwrap();
    assert_eq!(values().await, vec![None; ROWS as usize]);
}
