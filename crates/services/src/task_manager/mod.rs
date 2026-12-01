/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use common::{KV_LOCK_TASK, Server};
use registry::schema::enums::TaskType;
use registry::schema::structs::Task;
use registry::types::EnumImpl;
use std::future::Future;
use std::time::Instant;
use store::ahash::AHashMap;
use store::write::Operation;
use tokio::sync::mpsc;
use trc::TaskManagerEvent;

pub mod acme;
pub mod alarm;
pub mod destroy_account;
pub mod dkim;
pub mod dns;
pub mod domain_check; // inbuxa: re-queue missing DKIM/ACME tasks
pub mod imip;
pub mod inbuxa_restore; // inbuxa: undelete
pub mod index;
pub mod lock;
pub mod maintenance;
pub mod manager;
pub mod merge_threads;
pub mod report;
pub mod restore_item;
pub mod scheduler;
pub mod spam_classifier;

const QUEUE_REFRESH_INTERVAL: u64 = 60 * 5; // 5 minutes
// inbuxa: the lock lifetime (one hour) lives in common::ipc::TaskLocks, per
// server, so a graceful stop can release the locks and the tests can shorten it
const CLAIM_RECHECK_INTERVAL: u64 = 60 * 5; // 5 minutes

pub(crate) struct TaskManagerIpc {
    txs: [mpsc::Sender<TaskJob>; TaskType::COUNT],
    locked: AHashMap<u64, Locked>,
    revision: u64,
}

#[derive(Debug)]
pub(crate) struct Locked {
    expires: Instant,
    due: u64,
    revision: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct TaskDetails {
    task: Task,
    info: TaskJob,
}

#[derive(Debug, Clone)]
pub(crate) struct TaskJob {
    id: u64,
    due: u64,
    typ: TaskType,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TaskResult {
    Success(Vec<Task>),
    Update([Operation; 2]),
    Failure {
        typ: TaskFailureType,
        message: String,
        max_attempts: Option<u64>,
    },
    Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum TaskFailureType {
    Retry(u64),
    Temporary,
    Perpetual,
    Permanent,
}

pub(crate) trait TaskInfo {
    fn name(&self) -> &'static str;
}

impl TaskInfo for Task {
    fn name(&self) -> &'static str {
        match self {
            Task::IndexDocument(_) => "IndexDocument",
            Task::UnindexDocument(_) => "UnindexDocument",
            Task::IndexTrace(_) => "IndexTrace",
            Task::CalendarAlarmEmail(_) => "CalendarAlarmEmail",
            Task::CalendarAlarmNotification(_) => "CalendarAlarmNotification",
            Task::CalendarItipMessage(_) => "CalendarItipMessage",
            Task::MergeThreads(_) => "MergeThreads",
            Task::DmarcReport(_) => "DmarcReport",
            Task::TlsReport(_) => "TlsReport",
            Task::RestoreArchivedItem(_) => "RestoreArchivedItem",
            Task::DestroyAccount(_) => "DestroyAccount",
            Task::AccountMaintenance(_) => "AccountMaintenance",
            Task::StoreMaintenance(_) => "StoreMaintenance",
            Task::SpamFilterMaintenance(_) => "SpamFilterMaintenance",
            Task::AcmeRenewal(_) => "AcmeRenewal",
            Task::DkimManagement(_) => "DkimManagement",
            Task::DnsManagement(_) => "DnsManagement",
            Task::TenantMaintenance(_) => "TenantMaintenance",
        }
    }
}

impl TaskResult {
    pub fn permanent(message: impl Into<String>) -> Self {
        TaskResult::Failure {
            typ: TaskFailureType::Permanent,
            message: message.into(),
            max_attempts: None,
        }
    }

    pub fn temporary(message: impl Into<String>) -> Self {
        TaskResult::Failure {
            typ: TaskFailureType::Temporary,
            message: message.into(),
            max_attempts: None,
        }
    }

    pub fn perpetual(message: impl Into<String>) -> Self {
        TaskResult::Failure {
            typ: TaskFailureType::Perpetual,
            message: message.into(),
            max_attempts: None,
        }
    }

    pub fn deferred(retry_at: Option<u64>, message: impl Into<String>) -> Self {
        match retry_at {
            Some(retry_at) => TaskResult::Failure {
                typ: TaskFailureType::Retry(retry_at),
                message: message.into(),
                max_attempts: None,
            },
            None => TaskResult::temporary(message),
        }
    }
}

pub(crate) fn deferred_retry_time(err: &trc::Error) -> Option<u64> {
    err.value(trc::Key::NextRetry)
        .and_then(|value| value.to_uint())
}
