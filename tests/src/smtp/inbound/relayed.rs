/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! inbuxa: RL-18: the bounce for mail a relay held and this server then
//! refused quotes the original message's headers, whether the refusal came
//! at RCPT TO or after the message was queued for the other recipients.

use crate::{
    smtp::session::test_server_instance,
    utils::{
        dns::DnsCache,
        server::{TestServer, TestServerBuilder},
    },
};
use mail_auth::{common::parse::TxtRecordParser, spf::Spf};
use registry::schema::structs::{DsnReportSettings, Expression, ReportSettings, SenderAuth};
use smtp::{
    core::Relayed,
    inbound::relayed::{RelayedMessage, RelayedOutcome, ingest_relayed},
};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::{Duration, Instant},
};

const MESSAGE: &str = "From: Sender <sender@remote.org>\r\n\
To: john@example.org\r\n\
Subject: Held by the relay\r\n\
Message-ID: <held-1@remote.org>\r\n\
\r\n\
Hello.\r\n";

#[tokio::test]
async fn held_bounce_quotes_headers() {
    let mut test = TestServerBuilder::new("smtp_relayed_held_bounce")
        .await
        .with_http_listener(19238)
        .await
        .disable_services()
        .capture_queue()
        .build()
        .await;
    let admin = test.account("admin");
    admin
        .registry_create_object(ReportSettings {
            outbound_report_submitter: Expression {
                else_: "'mx.example.org'".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
    admin
        .registry_create_object(DsnReportSettings {
            dkim_sign_domain: Expression {
                else_: "'example.org'".into(),
                ..Default::default()
            },
            from_address: Expression {
                else_: "'MAILER-DAEMON@example.org'".into(),
                ..Default::default()
            },
            from_name: Expression {
                else_: "'Mail Delivery Subsystem'".into(),
                ..Default::default()
            },
        })
        .await;
    let domain_id = admin.find_or_create_domain("example.org").await;
    admin.create_dkim_signatures(domain_id).await;
    admin
        .create_user_account(
            "john@example.org",
            "12345 + extra safety",
            "John Doe",
            &[],
            vec![],
        )
        .await;
    // The sender passes SPF here. A held message's DATA checks DMARC again
    // and that result replaces the relay's, so SPF is what lets the
    // bounce go out once the message got that far.
    admin
        .registry_create_object(SenderAuth {
            spf_from_verify: Expression {
                else_: "relaxed".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
    admin.mta_allow_non_fqdn().await;
    admin.reload_settings().await;
    test.reload_core();
    test.expect_reload_settings().await;
    test.server.txt_add(
        "remote.org",
        Spf::parse(b"v=spf1 ip4:192.0.2.25 -all").unwrap(),
        Instant::now() + Duration::from_secs(60),
    );

    // Refused at RCPT TO: the message itself never reached DATA
    let outcome = relay(&test, &["nobody@example.org"]).await;
    assert!(
        matches!(&outcome, RelayedOutcome::Refused { reply, .. } if reply.starts_with('5')),
        "{outcome:?}"
    );
    assert_bounce_quotes_headers(&mut test).await;

    // One recipient refused, the other's copy queued: the queue took the
    // message before the bounce was built
    let outcome = relay(&test, &["john@example.org", "nobody@example.org"]).await;
    assert!(
        matches!(&outcome, RelayedOutcome::Accepted { refused } if refused.len() == 1),
        "{outcome:?}"
    );
    assert_bounce_quotes_headers(&mut test).await;
}

async fn relay(test: &TestServer, rcpt_to: &[&str]) -> RelayedOutcome {
    ingest_relayed(
        test.server.clone(),
        Arc::new(test_server_instance()),
        RelayedMessage {
            relayed: Relayed {
                relay: "relay.example.org".into(),
                held: true,
                tls: None,
                dmarc_pass: true,
            },
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25)),
            remote_port: 40000,
            helo: "mx.remote.org".into(),
            mail_from: ("sender@remote.org".into(), vec![]),
            rcpt_to: rcpt_to
                .iter()
                .map(|rcpt| (rcpt.to_string(), vec![]))
                .collect(),
            message: MESSAGE.as_bytes().to_vec(),
        },
    )
    .await
}

async fn assert_bounce_quotes_headers(test: &mut TestServer) {
    test.expect_refresh().await;
    let queued = test.read_queued_messages().await;
    let dsn = queued
        .into_iter()
        .find(|message| {
            message
                .message
                .recipients
                .iter()
                .any(|rcpt| &*rcpt.address == "sender@remote.org")
        })
        .expect("no bounce queued for the sender");
    let bytes = test
        .server
        .blob_store()
        .get_blob(dsn.message.blob_hash.as_slice(), 0..usize::MAX)
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    for header in [
        "Subject: Held by the relay",
        "Message-ID: <held-1@remote.org>",
    ] {
        assert!(text.contains(header), "bounce lacks {header:?}:\n{text}");
    }
    test.clear_queue().await;
}
