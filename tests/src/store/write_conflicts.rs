/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A write that meets another one in PostgreSQL ends the way it should, on a
//! new connection too: a row that someone else just added is a failed
//! assertion, and a deadlock is tried again. The statements of a write are
//! sent before the replies to earlier ones are read, so the collision used
//! to be hidden behind "current transaction is aborted", the answer to the
//! next statement the connection had to prepare.

use crate::utils::storage::build_data_store;
use registry::schema::structs::DataStore;
use std::time::Duration;
use store::{
    Key, Rows, SUBSPACE_PROPERTY, SUBSPACE_QUOTA, Store, ValueKey,
    write::{BatchBuilder, QueueClass, ValueClass, assert::AssertValue},
};
use types::{collection::Collection, field::EmailField};

const SCHEMA: &str = "write_conflicts_test";
const ACCOUNT_ID: u32 = 1;
/// Taken by the other transaction once it holds its first row
const HOLDS_ROW: i64 = 90_210;

#[tokio::test(flavor = "multi_thread")]
pub async fn postgres_write_conflicts() {
    println!("Running PostgreSQL write conflict test...");

    // Work in a schema of our own so the shared tables are untouched
    let admin = Store::build(build_data_store("PostgreSql", "").await)
        .await
        .expect("Failed to connect to PostgreSQL");
    for query in [
        format!("DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"),
        format!("CREATE SCHEMA {SCHEMA}"),
    ] {
        admin.sql_query::<usize>(&query, vec![]).await.unwrap();
    }
    let other = open().await;
    other.create_tables().await.unwrap();

    // Another write adds the row this one found missing: first on a new
    // connection, then on one that has every statement prepared
    let db = open().await;
    let add = |document_id| {
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(ACCOUNT_ID)
            .with_collection(Collection::Email)
            .with_document(document_id)
            .assert_value(value(0), AssertValue::None)
            .set(value(0), b"ours".to_vec())
            .clear(value(1));
        batch
    };
    for document_id in [1, 2] {
        let holder = hold(
            &other,
            &format!(
                "INSERT INTO {} (k, v) VALUES ({}, 'theirs')",
                store::subspace_name(SUBSPACE_PROPERTY),
                sql_key(document_id, value(0))
            ),
            "",
        )
        .await;
        let err = db
            .write(add(document_id).build_all())
            .await
            .map(|_| ())
            .expect_err("two writes added the same row");
        assert!(err.is_assertion_failure(), "{err:?}");
        holder.await.unwrap();
        assert_eq!(read(&db, document_id, 0).await.unwrap(), "theirs");
        db.write(add(document_id + 10).build_all()).await.unwrap();
    }

    // A deadlock, which this write loses
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(ACCOUNT_ID)
        .with_collection(Collection::Email)
        .with_document(3)
        .set(value(0), b"before".to_vec())
        .set(value(1), b"before".to_vec());
    db.write(batch.build_all()).await.unwrap();
    let theirs = |field| {
        format!(
            "UPDATE {} SET v = 'theirs' WHERE k = {}",
            store::subspace_name(SUBSPACE_PROPERTY),
            sql_key(3, value(field))
        )
    };
    let holder = hold(&other, &theirs(1), &theirs(0)).await;
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(ACCOUNT_ID)
        .with_collection(Collection::Email)
        .with_document(3)
        .set(value(0), b"ours".to_vec())
        .set(value(1), b"ours".to_vec())
        .index(EmailField::Threading, b"word".to_vec());
    open()
        .await
        .write(batch.build_all())
        .await
        .expect("a write that lost a deadlock wasn't tried again");
    holder.await.unwrap();
    for field in [0, 1] {
        assert_eq!(read(&db, 3, field).await.unwrap(), "ours");
    }

    // The same for the mail queue, whose writes are saved together
    let quota = |name: &[u8]| ValueClass::Queue(QueueClass::QuotaCount(name.to_vec()));
    let mut batch = BatchBuilder::new();
    batch
        .add(quota(b"a"), 1)
        .add(quota(b"b"), 1)
        .add(quota(b"c"), 5);
    db.write(batch.build_all()).await.unwrap();
    let theirs = |name| {
        format!(
            "UPDATE {} SET v = v + 10 WHERE k = {}",
            store::subspace_name(SUBSPACE_QUOTA),
            hex(ValueKey::from(quota(name)))
        )
    };
    let holder = hold(&other, &theirs(b"b"), &theirs(b"a")).await;
    let mut batch = BatchBuilder::new();
    batch
        .add(quota(b"a"), 1)
        .add(quota(b"b"), 1)
        .add(quota(b"c"), -1);
    open()
        .await
        .write(batch.build_all())
        .await
        .expect("a queue write that lost a deadlock wasn't tried again");
    holder.await.unwrap();
    let counters = [b"a", b"b", b"c"].map(|name| ValueKey::from(quota(name)));
    assert_eq!(db.get_counters(&counters).await.unwrap(), [12, 12, 4]);

    admin
        .sql_query::<usize>(&format!("DROP SCHEMA {SCHEMA} CASCADE"), vec![])
        .await
        .unwrap();
}

/// A store with connections of its own, which have nothing prepared yet
async fn open() -> Store {
    let DataStore::PostgreSql(mut config) = build_data_store("PostgreSql", "").await else {
        unreachable!()
    };
    config.options = Some(format!("-c search_path={SCHEMA}"));
    Store::build(DataStore::PostgreSql(config))
        .await
        .expect("Failed to connect to PostgreSQL")
}

/// Runs `first` in a transaction, waits there until another transaction
/// waits for it, then runs `then` and commits. Returns once `first` is done.
/// It never gives way in a deadlock, so the other transaction has to.
async fn hold(other: &Store, first: &str, then: &str) -> tokio::task::JoinHandle<()> {
    let query = format!(
        "DO $$ BEGIN \
         SET LOCAL deadlock_timeout = '60s'; \
         {first}; \
         PERFORM pg_advisory_xact_lock({HOLDS_ROW}); \
         FOR i IN 1..2000 LOOP \
           IF EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
             AND pg_backend_pid() = ANY (pg_blocking_pids(pid))) THEN \
             {then}; \
             RETURN; \
           END IF; \
           PERFORM pg_sleep(0.01); \
         END LOOP; \
         RAISE EXCEPTION 'nobody waits for this transaction'; \
         END $$",
        then = if then.is_empty() { "NULL" } else { then },
    );
    let holder = tokio::spawn({
        let other = other.clone();
        async move {
            other.sql_query::<usize>(&query, vec![]).await.unwrap();
        }
    });
    let is_held = format!(
        "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted AND objid = {HOLDS_ROW}"
    );
    for _ in 0..500 {
        if !other
            .sql_query::<Rows>(&is_held, vec![])
            .await
            .unwrap()
            .rows
            .is_empty()
        {
            return holder;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the other transaction didn't get its row");
}

fn value(field: u8) -> ValueClass {
    ValueClass::Property(field)
}

fn key(document_id: u32, class: ValueClass) -> ValueKey<ValueClass> {
    ValueKey {
        account_id: ACCOUNT_ID,
        collection: Collection::Email.into(),
        document_id,
        class,
    }
}

fn sql_key(document_id: u32, class: ValueClass) -> String {
    hex(key(document_id, class))
}

fn hex(key: ValueKey<ValueClass>) -> String {
    let key = key
        .serialize(0)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("decode('{key}', 'hex')")
}

async fn read(db: &Store, document_id: u32, field: u8) -> Option<String> {
    db.get_value::<String>(key(document_id, value(field)))
        .await
        .unwrap()
}
