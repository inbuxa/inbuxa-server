/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A task that panics is recorded as a failed attempt and backs off like
//! any other failure (#310), and an index task that panics doesn't hold
//! back the rest of its batch (#640 R-F168, R-F169).

use crate::utils::server::TestServerBuilder;
use common::Server;
use registry::schema::{
    enums::{IndexDocumentType, TaskStoreMaintenanceType},
    structs::{Task, TaskIndexDocument, TaskStatus, TaskStatusRetry, TaskStoreMaintenance},
};
use services::task_manager::index::TEST_PANIC_DOCUMENT_ID;
use std::time::{Duration, Instant};
use store::{
    ValueKey,
    write::{BatchBuilder, TaskQueueClass, ValueClass, now},
};
use utils::snowflake::SnowflakeIdGenerator;

// The store maintenance test hook's value for a task that panics
const TASK_PANIC: u64 = 3;
// The default retry strategy waits a minute, give or take half (jitter)
const MIN_BACKOFF: u64 = 25;
const PANIC_REASON: &str = "Task failed unexpectedly";

#[tokio::test(flavor = "multi_thread")]
pub async fn task_panic_tests() {
    let test = TestServerBuilder::new("task_panic_tests")
        .await
        .build()
        .await;
    let server = test.server.clone();
    println!(
        "Running task panic tests on {}...",
        std::env::var("STORE").unwrap_or_default()
    );

    // 1. A task that panics counts an attempt and waits before the next
    // one, instead of being released to run again at once (#310: an ACME
    // order looped once a second)
    let [id] = new_task_ids();
    let mut batch = BatchBuilder::new();
    batch.schedule_task_with_id(
        id,
        Task::StoreMaintenance(TaskStoreMaintenance {
            maintenance_type: TaskStoreMaintenanceType::RemoveLockDav,
            shard_index: Some(TASK_PANIC),
            status: TaskStatus::now(),
        }),
    );
    server.store().write(batch.build_all()).await.unwrap();
    let scheduled_at = now();
    server.notify_task_queue();
    let status = wait_for_retry(&server, id, Duration::from_secs(20)).await;
    assert_backed_off(&status, scheduled_at);
    // Not run again meanwhile
    server.notify_task_queue();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(retry_status(&server, id).await.unwrap().attempt_number, 1);
    remove_task(&server, id).await;

    // 2. An index batch with one task that panics: the others in the batch
    // run, and only that one is recorded as a failed attempt. Releasing the
    // whole batch counted nothing and held them all back, every lock period
    let healthy = new_task_ids::<8>();
    let [poison] = new_task_ids();
    let mut batch = BatchBuilder::new();
    for (n, id) in healthy.iter().enumerate() {
        // Files aren't search-indexed: running one only drops it
        batch.schedule_task_with_id(*id, index_task(n as u32));
    }
    batch.schedule_task_with_id(poison, index_task(TEST_PANIC_DOCUMENT_ID));
    server.store().write(batch.build_all()).await.unwrap();
    let scheduled_at = now();
    server.notify_task_queue();
    let status = wait_for_retry(&server, poison, Duration::from_secs(20)).await;
    assert_backed_off(&status, scheduled_at);
    let started = Instant::now();
    loop {
        let left = pending(&server, &healthy).await;
        if left == 0 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{left} healthy index task(s) held back by the one that panics"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    remove_task(&server, poison).await;

    if test.is_reset() {
        test.temp_dir.delete();
    }
}

fn new_task_ids<const N: usize>() -> [u64; N] {
    std::array::from_fn(|_| SnowflakeIdGenerator::global_id().unwrap())
}

fn index_task(document_id: u32) -> Task {
    Task::IndexDocument(TaskIndexDocument {
        account_id: 0u32.into(),
        document_id: document_id.into(),
        document_type: IndexDocumentType::File,
        status: TaskStatus::now(),
    })
}

fn assert_backed_off(status: &TaskStatusRetry, scheduled_at: u64) {
    assert_eq!(status.attempt_number, 1, "{status:?}");
    assert!(
        status.failure_reason.starts_with(PANIC_REASON),
        "{status:?}"
    );
    assert!(
        status.due.timestamp() as u64 >= scheduled_at + MIN_BACKOFF,
        "retries too soon: {status:?}"
    );
}

async fn get_task(server: &Server, id: u64) -> Option<Task> {
    server
        .store()
        .get_value::<Task>(ValueKey::from(ValueClass::TaskQueue(
            TaskQueueClass::Task { id },
        )))
        .await
        .unwrap()
}

async fn retry_status(server: &Server, id: u64) -> Option<TaskStatusRetry> {
    match get_task(server, id).await?.status() {
        TaskStatus::Retry(status) => Some(status.clone()),
        _ => None,
    }
}

async fn wait_for_retry(server: &Server, id: u64, within: Duration) -> TaskStatusRetry {
    let started = Instant::now();
    loop {
        if let Some(status) = retry_status(server, id).await {
            return status;
        }
        assert!(
            started.elapsed() < within,
            "task {id} not recorded as a failed attempt after {:?}: {:?}",
            started.elapsed(),
            get_task(server, id).await.map(|task| task.status().clone())
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn pending(server: &Server, ids: &[u64]) -> usize {
    let mut count = 0;
    for id in ids {
        if get_task(server, *id).await.is_some() {
            count += 1;
        }
    }
    count
}

async fn remove_task(server: &Server, id: u64) {
    let task = get_task(server, id).await.unwrap();
    let mut batch = BatchBuilder::new();
    batch
        .clear(ValueClass::TaskQueue(TaskQueueClass::Due {
            id,
            due: task.due_timestamp(),
        }))
        .clear(ValueClass::TaskQueue(TaskQueueClass::Task { id }));
    server.store().write(batch.build_all()).await.unwrap();
}
