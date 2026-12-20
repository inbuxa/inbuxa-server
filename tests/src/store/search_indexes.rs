/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! PostgreSQL search tables with an account column get only their
//! account-led sort indexes, and a single-column index an earlier release
//! made beside one is dropped at startup. The tracing table has no account
//! column and keeps its single-column indexes.

use crate::utils::storage::build_data_store;
use registry::schema::structs::DataStore;
use store::{Rows, SearchStore, Store};

const SCHEMA: &str = "search_indexes_test";

/// What earlier releases made beside each account-led index.
const OLD_INDEXES: &[(&str, &str)] = &[
    ("s_email", "rcvd"),
    ("s_email", "sent"),
    ("s_email", "size"),
    ("s_email", "hatt"),
    ("s_email", "s_fr"),
    ("s_email", "s_to"),
    ("s_email", "s_sj"),
    ("s_cal", "strt"),
    ("s_cal", "uid"),
    ("s_card", "kind"),
    ("s_card", "uid"),
];

#[tokio::test(flavor = "multi_thread")]
pub async fn postgres_search_indexes() {
    println!("Running PostgreSQL search index test...");

    // Work in a schema of our own so the shared search tables are untouched
    let admin = Store::build(build_data_store("PostgreSql", "").await)
        .await
        .expect("Failed to connect to PostgreSQL");
    for query in [
        format!("DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"),
        format!("CREATE SCHEMA {SCHEMA}"),
    ] {
        admin.sql_query::<usize>(&query, vec![]).await.unwrap();
    }
    let DataStore::PostgreSql(mut config) = build_data_store("PostgreSql", "").await else {
        unreachable!()
    };
    config.options = Some(format!("-c search_path={SCHEMA}"));
    let store = Store::build(DataStore::PostgreSql(config))
        .await
        .expect("Failed to connect to PostgreSQL");
    let search = SearchStore::Store(store.clone());

    // A fresh schema: account-led indexes only, and the tracing table's own
    search.create_indexes().await.unwrap();
    let fresh = btree_indexes(&admin).await;
    for (table, column) in OLD_INDEXES {
        let old = format!("idx_{table}_{column}");
        let account_led = format!("idx_{table}_accid_{column}");
        assert!(!fresh.contains(&old), "fresh schema has {old}: {fresh:?}");
        assert!(
            fresh.contains(&account_led),
            "fresh schema lacks {account_led}: {fresh:?}"
        );
    }
    assert!(
        fresh.iter().any(|name| name.starts_with("idx_s_trace_")),
        "the tracing table lost its indexes: {fresh:?}"
    );

    // A schema from an earlier release: the single-column indexes beside them
    for (table, column) in OLD_INDEXES {
        admin
            .sql_query::<usize>(
                &format!("CREATE INDEX idx_{table}_{column} ON {SCHEMA}.{table}({column})"),
                vec![],
            )
            .await
            .unwrap();
    }
    assert_eq!(
        btree_indexes(&admin).await.len(),
        fresh.len() + OLD_INDEXES.len()
    );

    // Startup drops them and leaves everything else
    search.create_indexes().await.unwrap();
    assert_eq!(btree_indexes(&admin).await, fresh);

    // And a second startup changes nothing
    search.create_indexes().await.unwrap();
    assert_eq!(btree_indexes(&admin).await, fresh);

    // The pooled connections kept the server's lock timeout
    let timeouts = store
        .sql_query::<Rows>("SHOW lock_timeout", vec![])
        .await
        .unwrap();
    for row in timeouts.rows {
        assert_eq!(row.values[0].to_str(), "0", "lock_timeout left set");
    }

    admin
        .sql_query::<usize>(&format!("DROP SCHEMA {SCHEMA} CASCADE"), vec![])
        .await
        .unwrap();
}

/// The btree indexes in the test schema other than primary keys, by name.
async fn btree_indexes(admin: &Store) -> Vec<String> {
    admin
        .sql_query::<Rows>(
            &format!(
                "SELECT c.relname::text \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 JOIN pg_am a ON a.oid = c.relam \
                 WHERE n.nspname = '{SCHEMA}' AND c.relkind = 'i' AND a.amname = 'btree' \
                 AND c.relname NOT LIKE '%_pkey' \
                 ORDER BY 1"
            ),
            vec![],
        )
        .await
        .unwrap()
        .rows
        .into_iter()
        .map(|row| row.values.into_iter().next().unwrap().to_str().into_owned())
        .collect()
}
