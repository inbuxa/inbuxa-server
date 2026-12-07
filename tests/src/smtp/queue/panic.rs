/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A delivery that panics gives its slot back to the queue. Before, the
//! panic ended the delivery task before it told the queue manager, so the
//! slot stayed in use: with one slot, a single such message stopped the
//! queue.

use crate::{
    smtp::session::TestSession,
    utils::{dns::DnsCache, server::TestServerBuilder},
};
use common::{BuildServer, ipc::QueueEvent};
use mail_auth::{DnssecStatus, MX};
use registry::{
    schema::{
        enums::NetworkListenerProtocol,
        prelude::ObjectType,
        structs::{
            Expression, MtaDeliveryExpiration, MtaDeliveryExpirationTtl, MtaDeliverySchedule,
            MtaDeliveryScheduleInterval, MtaDeliveryScheduleIntervals,
            MtaDeliveryScheduleIntervalsOrDefault, MtaOutboundStrategy, MtaVirtualQueue,
        },
    },
    types::list::List,
};
use smtp::queue::manager::Queue;
use std::time::{Duration, Instant};

const PANICS: usize = 3;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn panicking_delivery_frees_its_slot() {
    let mut local = TestServerBuilder::new("smtp_panic_queue_local")
        .await
        .with_http_listener(19090)
        .await
        .disable_services()
        .build()
        .await;
    let mut remote = TestServerBuilder::new("smtp_panic_queue_remote")
        .await
        .with_http_listener(19091)
        .await
        .with_listener(NetworkListenerProtocol::Smtp, "smtp-debug", 9925, false)
        .await
        .disable_services()
        .capture_queue()
        .build()
        .await;

    // One queue with one slot: a slot that isn't given back stops it
    let local_admin = local.account("admin");
    local_admin
        .registry_create_object(MtaOutboundStrategy {
            schedule: Expression {
                else_: "'one'".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
    let queue_id = local_admin
        .registry_create_object(MtaVirtualQueue {
            name: "one".into(),
            threads_per_node: 1,
            description: None,
        })
        .await;
    local_admin
        .registry_create_object(MtaDeliverySchedule {
            name: "one".into(),
            retry: MtaDeliveryScheduleIntervalsOrDefault::Custom(MtaDeliveryScheduleIntervals {
                intervals: List::from_iter([MtaDeliveryScheduleInterval {
                    duration: 1_000u64.into(),
                }]),
            }),
            notify: MtaDeliveryScheduleIntervalsOrDefault::Custom(MtaDeliveryScheduleIntervals {
                intervals: List::from_iter([MtaDeliveryScheduleInterval {
                    duration: 86_400_000u64.into(),
                }]),
            }),
            expiry: MtaDeliveryExpiration::Ttl(MtaDeliveryExpirationTtl {
                expire: 86_400_000u64.into(),
            }),
            queue_id,
            description: None,
        })
        .await;
    local_admin.mta_allow_relaying().await;
    local_admin.mta_disable_spam_filter().await;
    local_admin.mta_allow_non_fqdn().await;
    local_admin.mta_no_auth().await;
    local_admin
        .registry_destroy_all(ObjectType::MtaInboundThrottle)
        .await;
    local_admin.reload_settings().await;
    local.reload_core();

    let remote_admin = remote.account("admin");
    remote_admin.mta_allow_relaying().await;
    remote_admin.mta_disable_spam_filter().await;
    remote_admin.mta_allow_non_fqdn().await;
    remote_admin.mta_no_auth().await;
    remote_admin
        .registry_destroy_all(ObjectType::MtaInboundThrottle)
        .await;
    remote_admin.reload_settings().await;
    remote.reload_core();
    remote.expect_reload_settings().await;

    let (inner, rxs) = local.inner_with_rxs().await;
    let server = inner.build_server();
    server.mx_add(
        "foobar.org",
        vec![MX {
            exchanges: vec!["mx.foobar.org".into()].into_boxed_slice(),
            preference: 10,
        }],
        DnssecStatus::Secure,
        Instant::now() + Duration::from_secs(100),
    );
    server.ipv4_add(
        "mx.foobar.org",
        vec!["127.0.0.1".parse().unwrap()],
        Instant::now() + Duration::from_secs(100),
    );
    let queue_tx = inner.ipc.queue_tx.clone();
    tokio::spawn(async move {
        Queue::new(inner, rxs.queue_rx.unwrap()).start().await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut session = local.new_mta_session();
    session.data.remote_ip_str = "10.0.0.1".into();
    session.eval_session_params().await;
    session.ehlo("mx.test.org").await;

    // Messages whose delivery panics go first, then one that delivers
    for _ in 0..PANICS {
        session
            .send_message(
                "john@test.org",
                &["delivery-panic@foobar.org"],
                "test:no_dkim",
                "250",
            )
            .await;
    }
    queue_tx.send(QueueEvent::Refresh).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    session
        .send_message("john@test.org", &["bill@foobar.org"], "test:no_dkim", "250")
        .await;
    queue_tx.send(QueueEvent::Refresh).await.unwrap();

    // The one that delivers leaves the queue; the panicking ones stay,
    // locked until their store lock expires
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let queued = local.read_queued_messages().await;
        let delivering = queued
            .iter()
            .filter(|message| {
                message
                    .message
                    .recipients
                    .iter()
                    .any(|rcpt| rcpt.address() == "bill@foobar.org")
            })
            .count();
        if delivering == 0 {
            assert_eq!(queued.len(), PANICS, "the panicking messages stay queued");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the queue stopped: {} message(s) still queued",
            queued.len()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
