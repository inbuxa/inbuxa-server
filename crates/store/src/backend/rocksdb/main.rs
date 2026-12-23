/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{ACCOUNT_TURNS, CF_BLOBS, COUNTER_TURNS, RocksDbStore};
use crate::*;
use ::registry::schema::structs;
use rocksdb::{
    BlockBasedOptions, Cache, ColumnFamilyDescriptor, DBCompressionType, MergeOperands,
    OptimisticTransactionDB, Options,
};
use std::path::PathBuf;

const MIN_WRITE_BUFFER_SIZE: usize = 4 * 1024 * 1024;
const MAX_WRITE_BUFFER_SIZE: usize = 64 * 1024 * 1024;
const MIN_DB_WRITE_BUFFER_SIZE: usize = 32 * 1024 * 1024;
// inbuxa: R-F181: memtable history kept per column family (see memtable_history_size)
const MEMTABLE_HISTORY_SIZE: usize = 4 * 1024 * 1024;
const BLOOM_BITS_PER_KEY: f64 = 10.0;
const SCAN_BLOCK_SIZE: usize = 16 * 1024;
const CHURN_TARGET_FILE_SIZE: u64 = 16 * 1024 * 1024;
const CHURN_DELETION_WINDOW: usize = 4096;
const CHURN_DELETION_TRIGGER: usize = 1024;
const CHURN_DELETION_RATIO: f64 = 0.5;
const BYTES_PER_SYNC: u64 = 1024 * 1024;
const MAX_LOG_FILE_SIZE: usize = 10 * 1024 * 1024;
const KEEP_LOG_FILE_NUM: usize = 5;
// inbuxa: a counter's adds are stored one by one and summed by whoever reads
// it, conflict checks included. After this many in a row the sum is stored
// instead, or a busy account's quota counter gets slower with every message.
const MAX_SUCCESSIVE_MERGES: usize = 8;

#[derive(Clone, Copy)]
enum CfProfile {
    /// Read through `get_value` / `key_exists`, so a whole key bloom filter pays off.
    PointLookup,
    /// Read only through `iterate`, which never consults a whole key bloom filter.
    Scan,
    /// Point read and point deleted at a high rate.
    Churn,
    /// Scanned from the oldest key and point deleted once consumed, with empty values.
    Queue,
    /// Counters updated through the merge operator.
    Counter,
    /// Blob values held in RocksDB blob files.
    Blob,
}

impl RocksDbStore {
    pub async fn open(config: structs::RocksDbStore) -> Result<Store, String> {
        // Create the database directory if it doesn't exist
        let idx_path: PathBuf = PathBuf::from(config.path);
        std::fs::create_dir_all(&idx_path).map_err(|err| {
            format!(
                "Failed to create database directory {}: {:?}",
                idx_path.display(),
                err
            )
        })?;

        let cache = Cache::new_lru_cache(config.cache_size as usize);
        let write_buffer_size =
            ((config.buffer_size as usize) / 4).clamp(MIN_WRITE_BUFFER_SIZE, MAX_WRITE_BUFFER_SIZE);
        let mut cfs = Vec::new();

        // Counters
        for subspace in [SUBSPACE_COUNTER, SUBSPACE_QUOTA, SUBSPACE_IN_MEMORY_COUNTER] {
            cfs.push(ColumnFamilyDescriptor::new(
                crate::subspace_name(subspace),
                cf_options(CfProfile::Counter, &cache, write_buffer_size),
            ));
        }

        // Blobs
        let mut cf_opts = cf_options(CfProfile::Blob, &cache, write_buffer_size);
        cf_opts.set_enable_blob_files(true);
        cf_opts.set_min_blob_size(config.blob_size);
        cf_opts.set_enable_blob_gc(false);
        cf_opts.set_blob_gc_age_cutoff(1.0);
        cfs.push(ColumnFamilyDescriptor::new(CF_BLOBS, cf_opts));

        // Other cfs
        for (subspace, profile) in [
            (SUBSPACE_INDEXES, CfProfile::Scan),
            (SUBSPACE_ACL, CfProfile::Scan),
            (SUBSPACE_TASK_QUEUE, CfProfile::Churn),
            (SUBSPACE_DELETED_ITEMS, CfProfile::Churn),
            (SUBSPACE_BLOB_LINK, CfProfile::Churn),
            (SUBSPACE_IN_MEMORY_VALUE, CfProfile::Churn),
            (SUBSPACE_PROPERTY, CfProfile::PointLookup),
            (SUBSPACE_REGISTRY, CfProfile::PointLookup),
            (SUBSPACE_QUEUE_MESSAGE, CfProfile::Churn),
            (SUBSPACE_QUEUE_EVENT, CfProfile::Queue),
            (SUBSPACE_REPORT_OUT, CfProfile::Churn),
            (SUBSPACE_REPORT_IN, CfProfile::Churn),
            (SUBSPACE_LOGS, CfProfile::Scan),
            (SUBSPACE_TELEMETRY_SPAN, CfProfile::PointLookup),
            (SUBSPACE_TELEMETRY_METRIC, CfProfile::Scan),
            (SUBSPACE_SEARCH_INDEX, CfProfile::Scan),
            (SUBSPACE_SPAM_SAMPLES, CfProfile::Churn),
            (crate::SUBSPACE_INBUXA, CfProfile::PointLookup), // inbuxa: masked email
            // inbuxa: SL-16: the fork's large data, from layout version 3
            (crate::SUBSPACE_AUDIT, CfProfile::Scan),
            (crate::SUBSPACE_JOURNAL, CfProfile::Scan),
            (crate::SUBSPACE_HOLDS, CfProfile::PointLookup),
            (crate::SUBSPACE_UNDELETE, CfProfile::Churn),
            (SUBSPACE_REGISTRY_IDX, CfProfile::Scan),
            (SUBSPACE_REGISTRY_PK, CfProfile::PointLookup),
            (SUBSPACE_DIRECTORY, CfProfile::PointLookup),
        ] {
            cfs.push(ColumnFamilyDescriptor::new(
                crate::subspace_name(subspace),
                cf_options(profile, &cache, write_buffer_size),
            ));
        }

        // inbuxa: SL-20: the legacy `v` and `c` are opened only where they
        // still exist, for store layout step 2 -> 3 to drop. RocksDB won't
        // open a database without every column family it has.
        let existing = rocksdb::DB::list_cf(&Options::default(), &idx_path).unwrap_or_default();
        for subspace in [LEGACY_SUBSPACE_BITMAP_TEXT, LEGACY_SUBSPACE_BITMAP_TAG] {
            let name = crate::subspace_name(subspace);
            if existing.iter().any(|cf| cf == name) {
                cfs.push(ColumnFamilyDescriptor::new(
                    name,
                    cf_options(CfProfile::Scan, &cache, write_buffer_size),
                ));
            }
        }

        let mut db_opts = Options::default();
        db_opts.create_missing_column_families(true);
        db_opts.create_if_missing(true);
        db_opts.set_max_background_jobs(std::cmp::max(num_cpus::get() as i32, 3));
        db_opts.increase_parallelism(std::cmp::max(num_cpus::get() as i32, 3));
        db_opts
            .set_db_write_buffer_size((config.buffer_size as usize).max(MIN_DB_WRITE_BUFFER_SIZE));
        db_opts.set_bytes_per_sync(BYTES_PER_SYNC);
        db_opts.set_wal_bytes_per_sync(BYTES_PER_SYNC);
        db_opts.set_max_log_file_size(MAX_LOG_FILE_SIZE);
        db_opts.set_keep_log_file_num(KEEP_LOG_FILE_NUM);

        Ok(Store::RocksDb(Arc::new(RocksDbStore {
            db: OptimisticTransactionDB::open_cf_descriptors(&db_opts, idx_path, cfs)
                .map_err(|err| format!("Failed to open database: {:?}", err))?
                .into(),
            turns: (0..ACCOUNT_TURNS + COUNTER_TURNS)
                .map(|_| Default::default())
                .collect(),
            turn_hasher: Default::default(),
            mail_queue_floor: Default::default(),
            task_queue_floor: Default::default(),
        })))
    }

    /// inbuxa: SL-20: drops the legacy `v` and `c` column families where
    /// they exist, and returns how many it dropped.
    pub(crate) async fn drop_legacy_subspaces(&self) -> trc::Result<u64> {
        let db = self.db.clone();
        self.run_blocking(move || {
            let mut dropped = 0;
            for subspace in [LEGACY_SUBSPACE_BITMAP_TEXT, LEGACY_SUBSPACE_BITMAP_TAG] {
                let name = crate::subspace_name(subspace);
                if db.cf_handle(name).is_some() {
                    db.drop_cf(name).map_err(super::into_error)?;
                    dropped += 1;
                }
            }
            Ok(dropped)
        })
        .await
    }

    /// inbuxa: runs a read or a write on the calling thread.
    ///
    /// Each one used to go to a pool of worker threads while the caller sat
    /// blocked until it was done. That freed nothing for other work, and the
    /// two thread switches cost more than the operation, which mostly finds
    /// its data in memory. The budget lets other tasks run between the reads
    /// of a caller that makes many in a row.
    #[inline(always)]
    pub(super) async fn run<V>(&self, f: impl FnOnce() -> trc::Result<V>) -> trc::Result<V> {
        let result = f();
        tokio::task::consume_budget().await;
        result
    }

    /// inbuxa: maintenance that can take minutes, off the threads that serve
    /// connections
    pub(super) async fn run_blocking<V: Send + 'static>(
        &self,
        f: impl FnOnce() -> trc::Result<V> + Send + 'static,
    ) -> trc::Result<V> {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|err| trc::EventType::Server(trc::ServerEvent::ThreadError).reason(err))?
    }
}

pub fn numeric_value_merge(
    _key: &[u8],
    value: Option<&[u8]>,
    operands: &MergeOperands,
) -> Option<Vec<u8>> {
    let mut value = if let Some(value) = value {
        i64::from_le_bytes(value.try_into().ok()?)
    } else {
        0
    };

    for op in operands.iter() {
        value += i64::from_le_bytes(op.try_into().ok()?);
    }

    let mut bytes = Vec::with_capacity(std::mem::size_of::<i64>());
    bytes.extend_from_slice(&value.to_le_bytes());
    Some(bytes)
}

// inbuxa: R-F181: the store is an OptimisticTransactionDB, which keeps
// flushed memtables in memory so commits can check for write conflicts.
// Left at 0, OptimisticTransactionDB::Open sets the history target to -1,
// which RocksDB then sizes as max_write_buffer_number * write_buffer_size
// (4 x 32 MB = 128 MB per column family). Those flushed memtables are only
// freed once the history is over target, and a WriteBufferManager flush does
// not free them, so they are not held to db_write_buffer_size. Under steady
// load that added hundreds of MB of resident memory.
//
// The history is 4 MB, not one write buffer. The write buffer manager
// flushes many column families while their memtables are nearly empty, and
// each flushed memtable still holds a 1 MB arena block, so a 32 MB target
// kept ~32 of them per column family (~930 MB over 29 column families,
// reached slowly). 4 MB keeps several recent memtables per column family and
// caps the total near 116 MB. Our transactions last milliseconds; a commit
// that does outrun the history gets TryAgain, which `write` already retries.
fn memtable_history_size(write_buffer_size: usize) -> i64 {
    write_buffer_size.min(MEMTABLE_HISTORY_SIZE) as i64
}

fn cf_options(profile: CfProfile, cache: &Cache, write_buffer_size: usize) -> Options {
    let mut block_opts = BlockBasedOptions::default();
    block_opts.set_block_cache(cache);
    block_opts.set_cache_index_and_filter_blocks(true);
    block_opts.set_pin_l0_filter_and_index_blocks_in_cache(true);

    let mut opts = Options::default();
    opts.set_write_buffer_size(write_buffer_size);
    opts.set_max_write_buffer_number(4);
    opts.set_max_write_buffer_size_to_maintain(memtable_history_size(write_buffer_size));

    match profile {
        CfProfile::PointLookup => {
            block_opts.set_bloom_filter(BLOOM_BITS_PER_KEY, false);
            opts.set_compression_type(DBCompressionType::Lz4);
        }
        CfProfile::Scan => {
            block_opts.set_block_size(SCAN_BLOCK_SIZE);
            opts.set_compression_type(DBCompressionType::Lz4);
        }
        CfProfile::Churn => {
            block_opts.set_bloom_filter(BLOOM_BITS_PER_KEY, false);
            opts.set_compression_type(DBCompressionType::Lz4);
            opts.set_target_file_size_base(CHURN_TARGET_FILE_SIZE);
            opts.add_compact_on_deletion_collector_factory(
                CHURN_DELETION_WINDOW,
                CHURN_DELETION_TRIGGER,
                CHURN_DELETION_RATIO,
            );
        }
        CfProfile::Queue => {
            block_opts.set_block_size(SCAN_BLOCK_SIZE);
            opts.set_compression_type(DBCompressionType::None);
            opts.set_target_file_size_base(CHURN_TARGET_FILE_SIZE);
            opts.add_compact_on_deletion_collector_factory(
                CHURN_DELETION_WINDOW,
                CHURN_DELETION_TRIGGER,
                CHURN_DELETION_RATIO,
            );
        }
        CfProfile::Counter => {
            block_opts.set_bloom_filter(BLOOM_BITS_PER_KEY, false);
            opts.set_compression_type(DBCompressionType::None);
            opts.set_merge_operator_associative("merge", numeric_value_merge);
            opts.set_max_successive_merges(MAX_SUCCESSIVE_MERGES);
        }
        CfProfile::Blob => {
            block_opts.set_bloom_filter(BLOOM_BITS_PER_KEY, false);
            opts.set_compression_type(DBCompressionType::None);
        }
    }

    opts.set_block_based_table_factory(&block_opts);

    opts
}

#[cfg(test)]
mod tests {
    use super::*;

    // inbuxa: SL-20: a store from before step 2 -> 3 has `v` and `c`. It
    // still opens, the step drops them, and it opens again without them.
    #[tokio::test]
    async fn legacy_column_families_are_dropped() {
        let dir = std::env::temp_dir().join(format!("inbuxa-legacy-cf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut opts = Options::default();
            opts.create_if_missing(true);
            opts.create_missing_column_families(true);
            rocksdb::DB::open_cf(&opts, &dir, ["v", "c", "p"]).unwrap();
        }
        let config = || structs::RocksDbStore {
            path: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let has = |name: &str| {
            rocksdb::DB::list_cf(&Options::default(), &dir)
                .unwrap()
                .iter()
                .any(|cf| cf == name)
        };

        let Store::RocksDb(store) = RocksDbStore::open(config()).await.unwrap() else {
            unreachable!()
        };
        assert_eq!(store.drop_legacy_subspaces().await.unwrap(), 2);
        assert_eq!(store.drop_legacy_subspaces().await.unwrap(), 0);
        drop(store);
        assert!(!has("v") && !has("c"));
        assert!(has(crate::subspace_name(crate::SUBSPACE_AUDIT)));

        let Store::RocksDb(store) = RocksDbStore::open(config()).await.unwrap() else {
            unreachable!()
        };
        drop(store);
        assert!(!has("v") && !has("c"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // inbuxa: R-F181: every column family the store uses keeps 4 MB of
    // memtable history, not the 4 x write_buffer_size that
    // OptimisticTransactionDB would pick on its own.
    #[tokio::test]
    async fn memtable_history_is_capped_per_column_family() {
        let dir = std::env::temp_dir().join(format!("inbuxa-memtable-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = structs::RocksDbStore {
            path: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let Store::RocksDb(store) = RocksDbStore::open(config).await.unwrap() else {
            unreachable!()
        };
        drop(store);

        // RocksDB writes the options it actually applied to OPTIONS-<n>.
        let options_file = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("OPTIONS-") && !name.ends_with(".dbtmp"))
            })
            .max()
            .unwrap();
        let options = std::fs::read_to_string(options_file).unwrap();

        let mut column_families = Vec::new();
        for section in options.split("\n[").skip(1) {
            let Some(name) = section.strip_prefix("CFOptions \"") else {
                continue;
            };
            let name = name.split('"').next().unwrap().to_string();
            // The binding opens `default` with its own options. The store
            // never writes to it, so it holds no memtable history.
            if name == "default" {
                continue;
            }
            let value = |key: &str| {
                section
                    .lines()
                    .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
                    .unwrap_or_else(|| panic!("{key} missing for {name}"))
                    .parse::<i64>()
                    .unwrap()
            };
            // The default 128 MB buffer gives 32 MB write buffers; the
            // history stays at 4 MB.
            assert_eq!(
                value("max_write_buffer_size_to_maintain"),
                4 * 1024 * 1024,
                "column family {name} (write_buffer_size {})",
                value("write_buffer_size")
            );
            column_families.push(name);
        }
        assert!(column_families.len() >= 29, "{column_families:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
