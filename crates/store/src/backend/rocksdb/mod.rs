/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::sync::Arc;

use rocksdb::{BoundColumnFamily, MultiThreaded, OptimisticTransactionDB};

use crate::{
    SUBSPACE_BLOBS, SUBSPACE_INDEXES, SUBSPACE_LOGS, SUBSPACE_QUEUE_EVENT, SUBSPACE_TASK_QUEUE,
};
use scan_floor::ScanFloor;

pub mod blob;
pub mod checkpoint; // inbuxa: store-snapshot spec
pub mod main;
pub mod read;
mod scan_floor;
pub mod write;

static CF_LOGS: &str = crate::subspace_name(SUBSPACE_LOGS);
static CF_INDEXES: &str = crate::subspace_name(SUBSPACE_INDEXES);
static CF_BLOBS: &str = crate::subspace_name(SUBSPACE_BLOBS);

pub(crate) trait CfHandle {
    fn subspace_handle(&self, subspace: u8) -> Arc<BoundColumnFamily<'_>>;
}

impl CfHandle for OptimisticTransactionDB<MultiThreaded> {
    #[inline(always)]
    fn subspace_handle(&self, subspace: u8) -> Arc<BoundColumnFamily<'_>> {
        self.cf_handle(crate::subspace_name(subspace)).unwrap()
    }
}

// inbuxa: accounts share these by id, and counters by the hash of their key;
// two that meet only wait for each other
const ACCOUNT_TURNS: usize = 1024;
const COUNTER_TURNS: usize = 1024;

pub struct RocksDbStore {
    db: Arc<OptimisticTransactionDB<MultiThreaded>>,
    /// inbuxa: writers to the same account or the same shared counter take
    /// turns (see `write`)
    turns: Box<[tokio::sync::Mutex<()>]>,
    turn_hasher: ahash::RandomState,
    /// inbuxa: where the live keys of the mail and task queues start
    mail_queue_floor: ScanFloor,
    task_queue_floor: ScanFloor,
}

impl RocksDbStore {
    fn scan_floor(&self, subspace: u8) -> Option<&ScanFloor> {
        match subspace {
            SUBSPACE_QUEUE_EVENT => Some(&self.mail_queue_floor),
            SUBSPACE_TASK_QUEUE => Some(&self.task_queue_floor),
            _ => None,
        }
    }
}

#[inline(always)]
fn into_error(err: rocksdb::Error) -> trc::Error {
    trc::StoreEvent::RocksdbError.reason(err)
}
