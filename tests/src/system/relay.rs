/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! `inbuxa:Relay` (docs/spec/features/relay.md, "Registry objects"): a
//! create returns a join token once, every relay is pinned to the one link
//! CA, settings change one at a time, a private key reads back as `****`
//! and is kept when written back that way, a rejoin issues a new token,
//! nobody in a tenant reaches relays, and the audit log never holds the
//! key or a token.
//!
//! `relay_link_tests` runs a real `inbuxa-relay` (build it first with
//! `cargo build -p inbuxa-relay --features test-mx`, which sends all of its
//! outbound mail to the test's own MX; a build without the feature looks
//! that MX up in DNS, gets nowhere, and the test waits for a bounce that
//! never comes): the server joins it, sets it up, and its
//! port 25 takes mail only for this server's real recipients. Live, a
//! message is delivered before the sender hears 250, and this server's
//! refusal is the sender's reply; held while the link is off, it is
//! delivered once the link is back, exactly once. The relay's events are
//! taken and acknowledged.

use crate::utils::{
    account::Account,
    dns::DnsCache,
    server::{TestServer, TestServerBuilder},
};
use inbuxa_relay_proto::{b64, time, token::JoinToken};
use mail_auth::{common::parse::TxtRecordParser, mta_sts::TlsRpt};
use registry::{
    schema::{
        enums::DnsRecordType,
        prelude::{ObjectType, Property},
        structs::{
            Certificate, CertificateManagement, DkimManagement, DnsManagement, Domain, Expression,
            ExpressionMatch, MtaOutboundStrategy, MtaRoute, MtaRouteInbuxaRelay, MtaStageData,
            PublicText, PublicTextValue, SecretText, SecretTextValue, Tenant, TlsInternalReport,
            UserRoles,
        },
    },
    types::{datetime::UTCDateTime, map::Map},
};
use serde_json::{Value, json};
use std::str::FromStr;
use store::registry::write::{RegistryWrite, RegistryWriteResult};

const USING: &[&str] = &[
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:submission",
    "urn:inbuxa:jmap",
    "urn:inbuxa:jmap:registry",
];

const KEY_PEM: &str =
    "-----BEGIN PRIVATE KEY-----\nTUFSS0VSLXJlbGF5LXByaXZhdGUta2V5\n-----END PRIVATE KEY-----\n";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

async fn call(account: &Account, method: &str, mut arguments: Value) -> (String, Value) {
    if arguments.get("accountId").is_none() {
        arguments["accountId"] = account.id_string().into();
    }
    let response = account
        .jmap_request(USING, json!([[method, arguments, "0"]]))
        .await;
    let call = response
        .0
        .pointer("/methodResponses/0")
        .cloned()
        .unwrap_or_else(|| panic!("{method}: {}", response.0));
    (
        call[0].as_str().unwrap_or_default().to_string(),
        call[1].clone(),
    )
}

fn relay(name: &str) -> Value {
    json!({
        "name": name,
        "address": "relay1.example.net",
        "settings": {"hostname": "mx1.example.com"}
    })
}

async fn get(account: &Account, id: &str) -> Value {
    let (name, response) = call(account, "inbuxa:Relay/get", json!({"ids": [id]})).await;
    assert_eq!(name, "inbuxa:Relay/get", "{response}");
    response["list"][0].clone()
}

pub async fn test(test: &mut TestServer) {
    println!("Running inbuxa Relay tests...");
    let admin = test.account("admin@example.com");
    let now = time::now();

    // Created with a join token, shown once, for the shared link CA
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"create": {"a": relay("Edge one"), "b": relay("Edge two")}}),
    )
    .await;
    let id = response["created"]["a"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("relay created: {response}"))
        .to_string();
    let token = response["created"]["a"]["joinToken"]
        .as_str()
        .unwrap()
        .to_string();
    let first = JoinToken::decode(&token, now).expect("a join token");
    let second =
        JoinToken::decode(response["created"]["b"]["joinToken"].as_str().unwrap(), now).unwrap();
    assert_eq!(first.relay_id, id);
    assert_eq!(first.ca_spki, second.ca_spki, "one link CA for every relay");
    assert_ne!(first.secret, second.secret);
    let other = response["created"]["b"]["id"].as_str().unwrap().to_string();

    let relay_a = get(admin, &id).await;
    assert_eq!(relay_a["joinState"], "waiting", "{relay_a}");
    assert_eq!(relay_a["linkPort"], 443);
    assert_eq!(relay_a["enabled"], true);
    assert_eq!(relay_a["settings"]["heldMaxAge"], 30);
    assert_eq!(relay_a["settings"]["hostname"], "mx1.example.com");
    assert!(relay_a["settings"].get("sealingKey").is_none(), "{relay_a}");
    assert!(
        relay_a["settings"].get("recipientKey").is_none(),
        "{relay_a}"
    );
    assert_eq!(relay_a["smtpPrivateKey"], Value::Null);
    assert_eq!(relay_a["createdBy"], "admin@example.com");
    assert!(relay_a.get("joinToken").is_none(), "{relay_a}");
    let (_, response) = call(
        admin,
        "inbuxa:Relay/get",
        json!({"ids": [&id], "properties": ["joinToken"]}),
    )
    .await;
    assert_eq!(response["list"][0]["joinToken"], Value::Null, "{response}");

    // Checked when written
    let mut no_hostname = relay("x");
    no_hostname["settings"] = json!({});
    let mut unknown_setting = relay("x");
    unknown_setting["settings"]["noSuchSetting"] = 1.into();
    let mut server_set = relay("x");
    server_set["joinState"] = "joined".into();
    let mut rejoin = relay("x");
    rejoin["rejoin"] = true.into();
    let mut masked = relay("x");
    masked["smtpCertificate"] = CERT_PEM.into();
    masked["smtpPrivateKey"] = "****".into();
    let mut keys = relay("x");
    keys["settings"]["sealingKey"] = "AAAA".into();
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"create": {
            "a": no_hostname, "b": unknown_setting, "c": server_set,
            "d": rejoin, "e": masked, "f": keys
        }}),
    )
    .await;
    for (client_id, property) in [
        ("a", "settings"),
        ("b", "settings"),
        ("c", "joinState"),
        ("d", "rejoin"),
        ("e", "smtpPrivateKey"),
        ("f", "settings"),
    ] {
        assert_eq!(
            response["notCreated"][client_id]["properties"][0], property,
            "{client_id}: {response}"
        );
    }
    assert!(
        response["notCreated"]["b"]["description"]
            .as_str()
            .is_some_and(|d| d.contains("noSuchSetting")),
        "{response}"
    );

    // One setting at a time; the rest stay as they were
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {
            "settings/heldMaxAge": 10,
            "settings/maxRecipients": 20,
            "name": "Edge north",
            "smtpCertificate": CERT_PEM,
            "smtpPrivateKey": KEY_PEM
        }}}),
    )
    .await;
    assert!(response["updated"].get(&id).is_some(), "{response}");
    let relay_a = get(admin, &id).await;
    assert_eq!(relay_a["name"], "Edge north");
    assert_eq!(relay_a["settings"]["heldMaxAge"], 10);
    assert_eq!(relay_a["settings"]["maxRecipients"], 20);
    assert_eq!(relay_a["settings"]["hostname"], "mx1.example.com");
    assert_eq!(relay_a["smtpPrivateKey"], "****", "{relay_a}");
    assert_eq!(relay_a["smtpCertificate"], CERT_PEM);

    // A setting put back to its default, and the key written back masked
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"settings/heldMaxAge": null, "smtpPrivateKey": "****"}}}),
    )
    .await;
    assert!(response["updated"].get(&id).is_some(), "{response}");
    assert_eq!(get(admin, &id).await["settings"]["heldMaxAge"], 30);
    let stored = inbuxa_features::relay::get(
        test.server.store(),
        u32::try_from(types::id::Id::from_str(&id).unwrap().id()).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        stored.smtp_private_key.as_deref(),
        Some(KEY_PEM),
        "key kept"
    );

    // A change made from a stale read is refused, so a join being recorded
    // and an administrator's edit can't overwrite each other
    let (mut stored, version) =
        inbuxa_features::relay::get_versioned(test.server.store(), stored.id)
            .await
            .unwrap()
            .unwrap();
    stored.description = "changed".into();
    assert!(
        !inbuxa_features::relay::replace(test.server.store(), &stored, version ^ 1)
            .await
            .unwrap()
    );
    assert!(
        inbuxa_features::relay::replace(test.server.store(), &stored, version)
            .await
            .unwrap()
    );
    assert_eq!(get(admin, &id).await["description"], "changed");

    // Out of range, a bad setting name, and a server property: refused
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {
            &id: {"settings/heldMaxAge": 91},
            &other: {"settings/nope": 1}
        }}),
    )
    .await;
    assert_eq!(response["notUpdated"][&id]["properties"][0], "settings");
    assert_eq!(response["notUpdated"][&other]["properties"][0], "settings");
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"settings/linkAllowFrom": ["192.0.2.0/24", "relay.example"]}}}),
    )
    .await;
    assert!(
        response["notUpdated"][&id]["description"]
            .as_str()
            .is_some_and(|d| d.contains("relay.example is not an address or CIDR range")),
        "{response}"
    );
    // The next link CA is the server's to push (RL-34)
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"settings/nextLinkCaPin": "K28RckuyO0ozszKIofsQT6Ka3nR2k76IuCMLtio1hEU"}}}),
    )
    .await;
    assert_eq!(
        response["notUpdated"][&id]["properties"][0], "settings",
        "{response}"
    );
    // A relay still joining has said nothing of its CA
    assert_eq!(get(admin, &id).await["linkCa"], Value::Null);
    // No key file: the keys are stored as before RL-35
    assert_eq!(get(admin, &id).await["keysWrapped"], false);
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"linkKeyPin": "AAAA"}}}),
    )
    .await;
    assert_eq!(
        response["notUpdated"][&id]["properties"][0], "linkKeyPin",
        "{response}"
    );

    // A rejoin issues a new token for the same relay
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"rejoin": true}}}),
    )
    .await;
    let again = JoinToken::decode(
        response["updated"][&id]["joinToken"]
            .as_str()
            .unwrap_or_else(|| panic!("rejoin token: {response}")),
        now,
    )
    .unwrap();
    assert_eq!(again.relay_id, id);
    assert_eq!(again.ca_spki, first.ca_spki);
    assert_ne!(again.secret, first.secret);
    assert_eq!(get(admin, &id).await["joinState"], "waiting");
    assert_eq!(
        get(admin, &id).await["olderThanServer"],
        Value::Null,
        "no link has said"
    );

    // RL-29: a release is checked here before it goes to a relay. This
    // build has no release key, or one that didn't sign this
    let release_blob = admin
        .jmap_client()
        .await
        .upload(
            None,
            b"#!/bin/sh\necho 'inbuxa-relay 99.0.0'\n".to_vec(),
            None,
        )
        .await
        .unwrap()
        .take_blob_id();
    let signature = format!(
        "inbuxa-relay release 1\nversion 99.0.0\ntarget x86_64-linux-musl\n\
         sha256 {}\nsignature {}\n",
        "0".repeat(64),
        "A".repeat(86)
    );
    let upgrade = json!({"blobId": release_blob, "signature": signature});
    let mut created_upgraded = relay("x");
    created_upgraded["upgrade"] = upgrade.clone();
    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"create": {"u": created_upgraded}}),
    )
    .await;
    assert_eq!(
        response["notCreated"]["u"]["properties"][0], "upgrade",
        "{response}"
    );
    for (patch, says) in [
        (json!({"upgrade": "latest"}), "{blobId, signature}"),
        (
            json!({"upgrade": upgrade.clone(), "name": "Edge"}),
            "on its own",
        ),
        (
            json!({"upgrade": {"blobId": "nope", "signature": signature}}),
            "No blob",
        ),
        (
            json!({"upgrade": {"blobId": release_blob, "signature": "garbage"}}),
            "unreadable",
        ),
        (json!({"upgrade": upgrade}), "release key"),
    ] {
        let (_, response) = call(admin, "inbuxa:Relay/set", json!({"update": {&id: patch}})).await;
        let refused = &response["notUpdated"][&id];
        assert_eq!(refused["properties"][0], "upgrade", "{response}");
        assert!(
            refused["description"]
                .as_str()
                .is_some_and(|d| d.contains(says)),
            "{says}: {response}"
        );
    }

    // Nobody in a tenant reaches relays
    let tenant = admin
        .registry_create_object(Tenant {
            name: "Relay tenant".to_string(),
            ..Default::default()
        })
        .await;
    admin
        .registry_create_object(Domain {
            name: "relays.example.org".to_string(),
            is_enabled: true,
            member_tenant_id: Some(tenant),
            certificate_management: CertificateManagement::Manual,
            dns_management: DnsManagement::Manual,
            dkim_management: DkimManagement::Manual,
            ..Default::default()
        })
        .await;
    let t_admin = admin
        .create_user_account(
            "tadmin@relays.example.org",
            "tenant-admin-secret-8841",
            "Tenant admin",
            &[],
            vec![],
        )
        .await;
    admin
        .registry_update_object(
            ObjectType::Account,
            t_admin.id(),
            json!({Property::Roles: UserRoles::Admin}),
        )
        .await;
    for (method, arguments) in [
        ("inbuxa:Relay/get", json!({"ids": null})),
        (
            "inbuxa:Relay/set",
            json!({"create": {"x": relay("Tenant's own")}}),
        ),
    ] {
        let (name, response) = call(&t_admin, method, arguments).await;
        assert_eq!(name, "error", "{method} by a tenant: {response}");
    }

    server_certificate(test, &other).await;

    // Destroyed
    let (_, response) = call(admin, "inbuxa:Relay/set", json!({"destroy": [&other]})).await;
    assert_eq!(response["destroyed"][0], other.as_str(), "{response}");
    let (_, response) = call(admin, "inbuxa:Relay/get", json!({"ids": [&other]})).await;
    assert_eq!(response["notFound"][0], other.as_str(), "{response}");

    // Every change audited, with neither the key nor a token in it
    let (_, response) = call(
        admin,
        "inbuxa:AuditEvent/query",
        json!({"filter": {"targetKind": "inbuxa:Relay"}}),
    )
    .await;
    let ids = response["ids"].clone();
    assert!(
        ids.as_array().is_some_and(|ids| ids.len() >= 6),
        "creates, updates, rejoin and destroy audited: {response}"
    );
    let (_, response) = call(admin, "inbuxa:AuditEvent/get", json!({"ids": ids})).await;
    let text = response.to_string();
    assert!(!text.contains("TUFSS0VS"), "the private key was audited");
    assert!(!text.contains(&token), "a join token was audited");
    assert!(!text.contains(&again.encode()), "a join token was audited");

    call(admin, "inbuxa:Relay/set", json!({"destroy": [&id]})).await;
}

/// A server certificate with `names`, running out in `days`, stored as
/// ACME stores one: its id and its chain.
async fn server_certificate_with(test: &TestServer, names: &[&str], days: i64) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
            .unwrap();
    let now = ::time::OffsetDateTime::now_utc();
    params.not_before = now - ::time::Duration::days(1);
    params.not_after = now + ::time::Duration::days(days);
    let chain = params.self_signed(&key).unwrap().pem();
    let result = test
        .server
        .registry()
        .write(RegistryWrite::insert(
            &Certificate {
                certificate: PublicText::Text(PublicTextValue {
                    value: chain.clone(),
                }),
                private_key: SecretText::Text(SecretTextValue {
                    secret: key.serialize_pem(),
                }),
                issuer: "Test".into(),
                not_valid_after: UTCDateTime::from_timestamp(params.not_after.unix_timestamp()),
                not_valid_before: UTCDateTime::from_timestamp(params.not_before.unix_timestamp()),
                subject_alternative_names: Map::new(names.iter().map(|n| n.to_string()).collect()),
            }
            .into(),
        ))
        .await
        .unwrap();
    let RegistryWriteResult::Success(id) = result else {
        panic!("certificate stored: {result:?}");
    };
    (id.to_string(), chain)
}

/// RL-36, RL-T28: a relay set to use one of the server's certificates gets
/// a copy, and moves on to its renewal; one for another name is refused,
/// and so is pasting a certificate along with it.
async fn server_certificate(test: &TestServer, id: &str) {
    let admin = test.account("admin@example.com");
    let (wildcard, wildcard_pem) =
        server_certificate_with(test, &["*.example.com", "example.com"], 60).await;
    let (elsewhere, _) = server_certificate_with(test, &["mail.example.org"], 60).await;
    let update = async |patch: Value| {
        call(admin, "inbuxa:Relay/set", json!({"update": {id: patch}}))
            .await
            .1
    };

    let response = update(json!({"certificateId": &elsewhere})).await;
    assert_eq!(
        response["notUpdated"][id]["properties"][0], "certificateId",
        "another name's certificate: {response}"
    );
    let response = update(json!({"certificateId": &wildcard, "smtpCertificate": CERT_PEM})).await;
    assert_eq!(
        response["notUpdated"][id]["properties"][0], "certificateId",
        "pasted along with it: {response}"
    );

    let response = update(json!({"certificateId": &wildcard})).await;
    assert!(response["updated"].get(id).is_some(), "{response}");
    let relay = get(admin, id).await;
    assert_eq!(relay["certificateId"], wildcard.as_str(), "{relay}");
    assert_eq!(relay["smtpCertificate"], wildcard_pem.as_str());
    assert_eq!(relay["smtpPrivateKey"], "****");
    // Pasting one while it uses the server's is refused too
    let response = update(json!({"smtpCertificate": CERT_PEM, "smtpPrivateKey": KEY_PEM})).await;
    assert_eq!(
        response["notUpdated"][id]["properties"][0], "certificateId",
        "{response}"
    );

    // A renewal is a new certificate for the same names: the relay follows it
    let (renewal, renewal_pem) =
        server_certificate_with(test, &["example.com", "*.example.com"], 90).await;
    let response = update(json!({"settings/hostname": "mx1.example.com"})).await;
    assert!(response["updated"].get(id).is_some(), "{response}");
    let relay = get(admin, id).await;
    assert_eq!(relay["certificateId"], renewal.as_str(), "{relay}");
    assert_eq!(relay["smtpCertificate"], renewal_pem.as_str());

    // Back to ordering, or a pasted one: the copy stays until it's replaced
    let response = update(json!({"certificateId": null})).await;
    assert!(response["updated"].get(id).is_some(), "{response}");
    let relay = get(admin, id).await;
    assert_eq!(relay["certificateId"], Value::Null, "{relay}");
    assert_eq!(relay["smtpCertificate"], renewal_pem.as_str());

    admin.registry_destroy_all(ObjectType::Certificate).await;
}

#[ignore]
#[tokio::test(flavor = "multi_thread")]
pub async fn relay_tests() {
    let mut test = TestServerBuilder::new("relay_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let admin = test.create_admin_account("admin@example.com").await;
    test.insert_account(admin);
    self::test(&mut test).await;
    if test.is_reset() {
        test.temp_dir.delete();
    }
}

/// The `inbuxa-relay` binary: `INBUXA_RELAY_BIN`, or the debug build beside
/// this test binary (`<target>/debug/deps/`), so a `CARGO_TARGET_DIR` is
/// followed.
fn relay_binary() -> std::path::PathBuf {
    std::env::var_os("INBUXA_RELAY_BIN")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| Some(exe.parent()?.parent()?.join("inbuxa-relay")))
                .unwrap_or_else(|| {
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../target/debug/inbuxa-relay")
                })
        })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The relay process, stopped when the test ends.
struct RelayProcess(std::process::Child);

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Polls `check` against the relay object until it's true, or panics.
/// Waits for the link service to see the relays' DNS change (RL-25).
async fn relay_dns_recorded(test: &TestServer) {
    let data = test.server.store();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let relays = inbuxa_features::relay::all(data).await.unwrap();
        if inbuxa_features::relay::dns::dns_change(data, &relays)
            .await
            .unwrap()
            .is_none()
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the relays' DNS change wasn't seen"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// example.com's MX and SPF records, as `name TYPE value`.
async fn example_com_records(test: &TestServer) -> Vec<String> {
    let server = &test.server;
    for id in server
        .registry()
        .query::<Vec<types::id::Id>>(store::registry::RegistryQuery::new(ObjectType::Domain))
        .await
        .unwrap()
    {
        let Some(domain) = server.registry().object::<Domain>(id).await.unwrap() else {
            continue;
        };
        if domain.name != "example.com" {
            continue;
        }
        return server
            .build_dns_records(id, &domain, &[DnsRecordType::Mx, DnsRecordType::Spf])
            .await
            .unwrap()
            .into_iter()
            .map(|r| match r.record {
                dns_update::DnsRecord::MX(mx) => {
                    format!("{} MX {} {}", r.name, mx.priority, mx.exchange)
                }
                dns_update::DnsRecord::TXT(txt) => format!("{} TXT {txt}", r.name),
                other => format!("{} {other:?}", r.name),
            })
            .collect();
    }
    panic!("no example.com domain");
}

async fn wait_for(
    account: &Account,
    id: &str,
    what: &str,
    seconds: u64,
    check: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    loop {
        let relay = get(account, id).await;
        if check(&relay) {
            return relay;
        }
        if std::time::Instant::now() > deadline {
            panic!("{what}: {relay}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// The relay's replies to one SMTP transaction's recipients, after EHLO and
/// MAIL FROM. Port 25 opens a few seconds after the relay is set up.
async fn rcpt_replies(port: u16, recipients: &[&str]) -> Vec<String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let stream = loop {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(stream) => break stream,
            Err(e) if std::time::Instant::now() > deadline => panic!("port {port}: {e}"),
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
        }
    };
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    async fn reply(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            read.read_line(&mut line).await.unwrap();
            all.push_str(&line);
            if line.len() < 4 || line.as_bytes()[3] != b'-' {
                return all;
            }
        }
    }
    assert!(reply(&mut read).await.starts_with("220"));
    let mut replies = Vec::new();
    for line in [
        "EHLO client.example.org".to_string(),
        "MAIL FROM:<sender@example.org>".into(),
    ]
    .into_iter()
    .chain(recipients.iter().map(|r| format!("RCPT TO:<{r}>")))
    {
        write
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        replies.push(reply(&mut read).await);
    }
    let _ = write.write_all(b"QUIT\r\n").await;
    replies.split_off(2)
}

/// Sends one message through the relay; the reply to its final dot.
async fn send_mail(port: u16, rcpt: &str, message: &str) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    async fn reply(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            read.read_line(&mut line).await.unwrap();
            all.push_str(&line);
            if line.len() < 4 || line.as_bytes()[3] != b'-' {
                return all;
            }
        }
    }
    assert!(reply(&mut read).await.starts_with("220"));
    for line in [
        "EHLO sender.example".to_string(),
        "MAIL FROM:<someone@sender.example>".to_string(),
        format!("RCPT TO:<{rcpt}>"),
        "DATA".to_string(),
    ] {
        write
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        let answer = reply(&mut read).await;
        assert!(
            answer.starts_with('2') || answer.starts_with('3'),
            "{line}: {answer}"
        );
    }
    let body = message.replace('\n', "\r\n");
    write
        .write_all(format!("{body}\r\n.\r\n").as_bytes())
        .await
        .unwrap();
    let answer = reply(&mut read).await;
    let _ = write.write_all(b"QUIT\r\n").await;
    answer
}

/// The subjects of every message in `account`'s mailboxes.
async fn subjects(account: &Account) -> Vec<String> {
    let response = account
        .jmap_request(
            &["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            json!([
                ["Email/query", {"accountId": account.id_string()}, "q"],
                ["Email/get", {
                    "accountId": account.id_string(),
                    "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                    "properties": ["subject"]
                }, "g"]
            ]),
        )
        .await;
    response
        .0
        .pointer("/methodResponses/1/1/list")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|email| email["subject"].as_str().map(str::to_string))
        .collect()
}

/// Waits until `account` has `count` messages titled `subject`.
async fn wait_for_mail(account: &Account, subject: &str, count: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let found = subjects(account).await;
        let n = found.iter().filter(|s| *s == subject).count();
        if n == count {
            return;
        }
        assert!(
            n < count && std::time::Instant::now() < deadline,
            "{count} of {subject:?}: {found:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Sends a message from `sender` to `to` by JMAP submission.
async fn submit(sender: &Account, identity: &str, mailbox: &str, to: &[&str], subject: &str) {
    submit_with(sender, identity, mailbox, to, subject, None).await
}

/// The same, with the submission's `envelope`, if given.
async fn submit_with(
    sender: &Account,
    identity: &str,
    mailbox: &str,
    to: &[&str],
    subject: &str,
    envelope: Option<Value>,
) {
    let (_, response) = call(
        sender,
        "Email/set",
        json!({"create": {"e": {
            "mailboxIds": {mailbox: true},
            "from": [{"email": sender.name()}],
            "to": to.iter().map(|a| json!({"email": a})).collect::<Vec<_>>(),
            "subject": subject,
            "bodyValues": {"b": {"value": "Hello from the far side."}},
            "textBody": [{"partId": "b", "type": "text/plain"}]
        }}}),
    )
    .await;
    let email = response["created"]["e"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("draft: {response}"))
        .to_string();
    let mut create = json!({"emailId": email, "identityId": identity});
    if let Some(envelope) = envelope {
        create["envelope"] = envelope;
    }
    let (_, response) = call(
        sender,
        "EmailSubmission/set",
        json!({"create": {"s": create}}),
    )
    .await;
    assert!(response["created"].get("s").is_some(), "{response}");
}

/// The destination the relay sends to (`INBUXA_RELAY_TEST_MX`): takes
/// `bob`, refuses `nobody`, defers `later`. The messages it took.
async fn scripted_mx() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let taken = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let taken = taken.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut read = BufReader::new(read);
                let _ = write.write_all(b"220 remote.test ready\r\n").await;
                let mut accepted = 0;
                loop {
                    let mut line = String::new();
                    if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let upper = line.to_ascii_uppercase();
                    let answer = if upper.starts_with("EHLO") {
                        "250-remote.test\r\n250 8BITMIME\r\n"
                    } else if upper.starts_with("MAIL") {
                        accepted = 0;
                        "250 2.1.0 Ok\r\n"
                    } else if upper.starts_with("RCPT") && upper.contains("<BOB@") {
                        accepted += 1;
                        "250 2.1.5 Ok\r\n"
                    } else if upper.starts_with("RCPT") && upper.contains("<LATER@") {
                        "451 4.7.1 Try again later\r\n"
                    } else if upper.starts_with("RCPT") {
                        "550 5.1.1 No such user here\r\n"
                    } else if upper.starts_with("DATA") && accepted > 0 {
                        let _ = write.write_all(b"354 Go ahead\r\n").await;
                        let mut message = String::new();
                        loop {
                            let mut line = String::new();
                            if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if line == ".\r\n" {
                                break;
                            }
                            message.push_str(&line);
                        }
                        taken.lock().unwrap().push(message);
                        "250 2.0.0 Queued as 1\r\n"
                    } else if upper.starts_with("DATA") {
                        "554 5.5.1 No valid recipients\r\n"
                    } else if upper.starts_with("QUIT") {
                        let _ = write.write_all(b"221 Bye\r\n").await;
                        return;
                    } else {
                        "250 Ok\r\n"
                    };
                    let _ = write.write_all(answer.as_bytes()).await;
                }
            });
        }
    });
    (port, seen)
}

fn message(subject: &str, extra_headers: &str) -> String {
    format!(
        "{extra_headers}From: Someone <someone@sender.example>\nTo: jane@example.com\n\
         Subject: {subject}\nMessage-ID: <{}@sender.example>\n\nHello from outside.",
        subject.replace(' ', "-")
    )
}

pub async fn link(test: &mut TestServer) {
    println!("Running inbuxa Relay link tests...");
    let admin = test.account("admin@example.com");
    let binary = relay_binary();
    assert!(
        binary.exists(),
        "{} is missing: run cargo build -p inbuxa-relay --features test-mx, or set INBUXA_RELAY_BIN",
        binary.display()
    );
    let jane = admin
        .create_user_account(
            "jane@example.com",
            "jane-secret-4417",
            "Jane",
            &["jane.doe@example.com"],
            vec![],
        )
        .await;
    let link_port = free_port();
    let smtp_port = free_port();
    let (mx_port, mx_seen) = scripted_mx().await;

    let (_, response) = call(
        admin,
        "inbuxa:Relay/set",
        json!({"create": {"r": {
            "name": "Edge",
            "address": "127.0.0.1",
            "linkPort": link_port,
            "settings": {
                "hostname": "mx1.example.com",
                "smtpListen": [format!("127.0.0.1:{smtp_port}")],
                "domains": ["example.com"]
            }
        }}}),
    )
    .await;
    let id = response["created"]["r"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("relay created: {response}"))
        .to_string();
    let token = response["created"]["r"]["joinToken"]
        .as_str()
        .unwrap()
        .to_string();

    // The relay host: join with the token, then run
    let state = test.temp_dir.path.join("relay-state");
    let joined = std::process::Command::new(&binary)
        .args(["join", &token, "--state"])
        .arg(&state)
        .output()
        .unwrap();
    assert!(joined.status.success(), "{joined:?}");
    let _relay = RelayProcess(
        std::process::Command::new(&binary)
            .args([
                "run",
                "--link-listen",
                &format!("127.0.0.1:{link_port}"),
                "--state",
            ])
            .arg(&state)
            .env("INBUXA_RELAY_TEST_MX", mx_port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );

    // The server joins it, pins its key, and sets it up: port 25 opens
    let relay = wait_for(admin, &id, "the relay joined and took mail", 60, |relay| {
        relay["joinState"] == "joined"
            && relay["links"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|link| link["state"] == "linked" && link["relay"]["mode"] == "live")
    })
    .await;
    assert!(relay["linkKeyPin"].as_str().is_some(), "{relay}");
    let link = &relay["links"][0];
    // The administrator, jane and her alias, at least
    let recipients = link["recipients"].as_u64().unwrap_or_default();
    assert!(recipients >= 3, "{relay}");
    assert_eq!(link["lastError"], Value::Null, "{relay}");
    // Where the relay sees this node's link from, for linkAllowFrom (RL-33)
    assert_eq!(link["relay"]["linkFrom"], "127.0.0.1", "{relay}");
    // The relay is this build's: not older (RL-28)
    assert_eq!(relay["olderThanServer"], false, "{relay}");

    // Real recipients only (RL-1)
    let replies = rcpt_replies(
        smtp_port,
        &[
            "jane@example.com",
            "Jane.Doe@example.com",
            "jane+news@example.com",
            "nobody@example.com",
            "jane@elsewhere.org",
        ],
    )
    .await;
    assert!(replies[0].starts_with("250"), "{replies:?}");
    assert!(replies[1].starts_with("250"), "alias: {replies:?}");
    assert!(replies[2].starts_with("250"), "sub-address: {replies:?}");
    assert!(replies[3].starts_with("550 5.1.1"), "unknown: {replies:?}");
    assert!(
        replies[4].starts_with("550 5.7.1"),
        "not served: {replies:?}"
    );

    // Joined, it is example.com's MX set, and in its SPF with this server,
    // which still sends its own mail (RL-25)
    relay_dns_recorded(test).await;
    let records = example_com_records(test).await;
    assert!(
        records.contains(&"example.com. MX 10 mx1.example.com.".to_string()),
        "{records:?}"
    );
    assert_eq!(
        records.iter().filter(|r| r.contains(" MX ")).count(),
        1,
        "only the relay: {records:?}"
    );
    let own = &test.server.core.network.server_name;
    assert!(
        records.contains(&format!(
            "example.com. TXT v=spf1 a:mx1.example.com a:{own} -all"
        )),
        "{records:?}"
    );
    assert!(
        records.contains(&"mx1.example.com. TXT v=spf1 a -all".to_string()),
        "{records:?}"
    );
    // Its preference is the relay's, and changing it changes the records
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"mxPreference": 20}}}),
    )
    .await;
    relay_dns_recorded(test).await;
    let records = example_com_records(test).await;
    assert!(
        records.contains(&"example.com. MX 20 mx1.example.com.".to_string()),
        "{records:?}"
    );

    // Live (RL-12): delivered here before the sender hears 250
    let reply = send_mail(smtp_port, "jane@example.com", &message("Live one", "")).await;
    assert!(reply.starts_with("250"), "{reply}");
    wait_for_mail(&jane, "Live one", 1).await;

    // #366: a setting changed while the link is up applies to the next
    // relayed message, without the link reconnecting
    let max_hops = |hops: &str| MtaStageData {
        max_received_headers: Expression {
            else_: hops.into(),
            ..Default::default()
        },
        ..Default::default()
    };
    admin
        .registry_update_setting(max_hops("3"), &[Property::MaxReceivedHeaders])
        .await;
    let five_hops =
        "Received: from a.example by b.example; Thu, 29 Oct 2026 10:00:00 +0000\n".repeat(5);
    let reply = send_mail(
        smtp_port,
        "jane@example.com",
        &message("Five hops", &five_hops),
    )
    .await;
    assert!(reply.starts_with("450 4.4.6"), "#366: {reply}");
    admin
        .registry_update_setting(max_hops("50"), &[Property::MaxReceivedHeaders])
        .await;
    let reply = send_mail(
        smtp_port,
        "jane@example.com",
        &message("Five hops again", &five_hops),
    )
    .await;
    assert!(reply.starts_with("250"), "#366: {reply}");
    wait_for_mail(&jane, "Five hops again", 1).await;

    // Live: this server's refusal is the sender's reply, and the relay
    // keeps nothing
    let loop_headers =
        "Received: from a.example by b.example; Thu, 29 Oct 2026 10:00:00 +0000\n".repeat(60);
    let reply = send_mail(
        smtp_port,
        "jane@example.com",
        &message("Looped one", &loop_headers),
    )
    .await;
    assert!(reply.starts_with("450 4.4.6"), "{reply}");
    wait_for(admin, &id, "the relay kept nothing", 30, |relay| {
        relay["links"][0]["relay"]["spool"]["inbound"] == 0
    })
    .await;

    // A new account reaches the relay as a change
    admin
        .create_user_account("joe@example.com", "joe-secret-5529", "Joe", &[], vec![])
        .await;
    wait_for(
        admin,
        &id,
        "the new recipient reached the relay",
        45,
        |relay| relay["links"][0]["recipients"].as_u64() == Some(recipients + 1),
    )
    .await;
    let replies = rcpt_replies(smtp_port, &["joe@example.com"]).await;
    assert!(replies[0].starts_with("250"), "{replies:?}");

    // A setting reaches it too
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"settings/maxRecipients": 1}}}),
    )
    .await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let replies = rcpt_replies(smtp_port, &["jane@example.com", "joe@example.com"]).await;
        if replies[1].starts_with("452") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "maxRecipients reached the relay: {replies:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    // Turned off, the link ends and says why
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"enabled": false}}}),
    )
    .await;
    wait_for(admin, &id, "the link ended", 30, |relay| {
        relay["links"][0]["state"] == "down"
            && relay["links"][0]["lastError"]
                .as_str()
                .is_some_and(|e| e.contains("turned off"))
    })
    .await;

    // Held while the link is off: the relay says 250 itself, and the
    // message is delivered once the link is back, once
    let reply = send_mail(smtp_port, "jane@example.com", &message("Held one", "")).await;
    assert!(reply.starts_with("250"), "{reply}");
    let pending_events = std::fs::read_to_string(state.join("events.jsonl")).unwrap_or_default();
    assert!(
        pending_events.contains("inbound.accepted"),
        "the relay recorded the held message: {pending_events}"
    );
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"enabled": true}}}),
    )
    .await;
    wait_for_mail(&jane, "Held one", 1).await;
    wait_for(admin, &id, "the held message was taken", 30, |relay| {
        relay["links"][0]["state"] == "linked"
            && relay["links"][0]["relay"]["spool"]["inbound"] == 0
    })
    .await;
    assert_eq!(
        subjects(&jane)
            .await
            .iter()
            .filter(|s| *s == "Held one" || *s == "Live one")
            .count(),
        2
    );

    // Outbound through the relay (RL-24): handed over, sent by the relay,
    // and each recipient's reply recorded here, with one DSN (RL-T11)
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"sendThrough": true, "settings/maxRecipients": 10}}}),
    )
    .await;
    let (_, response) = call(
        &jane,
        "Identity/set",
        json!({"create": {"i": {"name": "Jane", "email": "jane@example.com"}}}),
    )
    .await;
    let identity = response["created"]["i"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{response}"))
        .to_string();
    let (_, response) = call(
        &jane,
        "Mailbox/set",
        json!({"create": {"m": {"name": "Outbound drafts"}}}),
    )
    .await;
    let drafts = response["created"]["m"]["id"].as_str().unwrap().to_string();
    // The relay has the new maxRecipients before anything is handed to it
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let replies = rcpt_replies(smtp_port, &["jane@example.com", "joe@example.com"]).await;
        if replies[1].starts_with("250") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "maxRecipients reached the relay: {replies:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    submit(
        &jane,
        &identity,
        &drafts,
        &["bob@remote.test", "nobody@remote.test"],
        "Through the relay",
    )
    .await;
    wait_for_mail(&jane, "Failed to deliver message", 1).await;
    let seen = mx_seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|m| m.contains("Subject: Through the relay")),
        "the relay sent it on: {seen:?}"
    );
    // Gone from this server's queue, and from the relay's
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, queued) = call(admin, "x:QueuedMessage/get", json!({"ids": null})).await;
        let in_queue = queued.to_string().contains("nobody@remote.test");
        let at_relay = std::fs::read_dir(state.join("spool").join("out"))
            .map(|dir| dir.count())
            .unwrap_or_default();
        if !in_queue && at_relay == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "queued here: {in_queue}, files at the relay: {at_relay}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    // A deferral stays queued here, with the remote server's reply
    submit(
        &jane,
        &identity,
        &drafts,
        &["later@remote.test"],
        "Deferred by the remote",
    )
    .await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, queued) = call(admin, "x:QueuedMessage/get", json!({"ids": null})).await;
        let text = queued.to_string();
        if text.contains("later@remote.test") && text.contains("Try again later") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the deferral is shown: {queued}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    // REQUIRETLS (RFC 8689): never sent in the clear, and this MX has no
    // STARTTLS, so it waits, saying why. The domain publishes TLS-RPT, so
    // the relay's failed session lands in this server's report (RFC 8460)
    test.server.txt_add(
        "_smtp._tls.remote.test",
        TlsRpt::parse(b"v=TLSRPTv1; rua=mailto:tls@remote.test").unwrap(),
        std::time::Instant::now() + std::time::Duration::from_secs(3600),
    );
    submit_with(
        &jane,
        &identity,
        &drafts,
        &["strict@remote.test"],
        "Strict one",
        Some(json!({
            "mailFrom": {"email": "jane@example.com", "parameters": {"REQUIRETLS": null}},
            "rcptTo": [{"email": "strict@remote.test"}]
        })),
    )
    .await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, queued) = call(admin, "x:QueuedMessage/get", json!({"ids": null})).await;
        let text = queued.to_string();
        if text.contains("strict@remote.test") && text.contains("doesn't offer STARTTLS") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "REQUIRETLS held back: {queued}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(
        !mx_seen
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("Subject: Strict one")),
        "sent in the clear"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let reports = admin.registry_get_all::<TlsInternalReport>().await;
        let text = format!("{reports:?}");
        if text.contains("remote.test") && text.contains("StartTlsNotSupported") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the relay's TLS failure is in a TLS-RPT report: {text}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    // The relay's queues, read over the link (inbuxa:RelayMessage): the
    // deferred message, with the remote server's reply and its place in
    // this server's queue, and never the message itself
    let (name, response) = call(
        admin,
        "inbuxa:RelayMessage/query",
        json!({"filter": {"relayId": &id, "direction": "outbound"}, "calculateTotal": true}),
    )
    .await;
    assert_eq!(name, "inbuxa:RelayMessage/query", "{response}");
    let ids = response["ids"].as_array().cloned().unwrap_or_default();
    assert!(ids.len() >= 2, "{response}");
    let (_, response) = call(admin, "inbuxa:RelayMessage/get", json!({"ids": ids})).await;
    assert!(!response.to_string().contains("blobId"), "{response}");
    let later = response["list"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|m| m["envelope"]["rcptTo"][0]["email"] == "later@remote.test")
        .cloned()
        .unwrap_or_else(|| panic!("the deferred message: {response}"));
    assert_eq!(later["relayId"], json!(&id), "{later}");
    assert_eq!(later["direction"], "outbound", "{later}");
    assert!(
        later["deliveryStatus"]["later@remote.test"]["smtpReply"]
            .as_str()
            .is_some_and(|r| r.contains("Try again later")),
        "{later}"
    );
    assert!(later["queueId"].is_string(), "{later}");
    assert!(
        later["state"].is_null() && later["session"].is_null(),
        "{later}"
    );
    // Cancelled: gone from the relay and from this server's queue, with no
    // DSN (the count below)
    let (_, response) = call(
        admin,
        "inbuxa:RelayMessage/set",
        json!({"destroy": [&later["id"]], "reason": "Sent by mistake"}),
    )
    .await;
    assert_eq!(response["destroyed"], json!([&later["id"]]), "{response}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, queued) = call(admin, "x:QueuedMessage/get", json!({"ids": null})).await;
        let (_, at_relay) = call(
            admin,
            "inbuxa:RelayMessage/get",
            json!({"ids": [&later["id"]]}),
        )
        .await;
        let here = queued.to_string().contains("later@remote.test");
        let there = at_relay["notFound"] != json!([&later["id"]]);
        if !here && !there {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "queued here: {here}, at the relay: {there}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    // A relay message that isn't there, and one that can't be changed
    let other = ids
        .iter()
        .filter_map(|i| i.as_str())
        .find(|i| *i != later["id"])
        .unwrap()
        .to_string();
    let (_, response) = call(
        admin,
        "inbuxa:RelayMessage/set",
        json!({"destroy": [&later["id"]], "update": {&other: {"size": 1}}}),
    )
    .await;
    assert_eq!(
        response["notDestroyed"][later["id"].as_str().unwrap()]["type"],
        "notFound",
        "{response}"
    );
    assert_eq!(
        response["notUpdated"][&other]["type"], "forbidden",
        "{response}"
    );

    // A route naming relays (RL-24): with sendThrough off, only the
    // domains routed to it go through a relay, and only the relays named.
    // One named relay that isn't there: the mail waits, saying so
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"sendThrough": false}}}),
    )
    .await;
    for (name, relay) in [("through-edge", "Edge"), ("through-nowhere", "Nowhere")] {
        admin
            .registry_create_object(MtaRoute::InbuxaRelay(MtaRouteInbuxaRelay {
                relays: Map::new(vec![relay.to_string()]),
                name: name.to_string(),
                description: None,
            }))
            .await;
    }
    admin
        .registry_update_setting(
            MtaOutboundStrategy {
                route: Expression {
                    match_: [
                        ExpressionMatch {
                            if_: "is_local_domain(rcpt_domain)".into(),
                            then: "'local'".into(),
                        },
                        ExpressionMatch {
                            if_: "rcpt_domain == 'named.test'".into(),
                            then: "'through-edge'".into(),
                        },
                        ExpressionMatch {
                            if_: "rcpt_domain == 'elsewhere.test'".into(),
                            then: "'through-nowhere'".into(),
                        },
                    ]
                    .into_iter()
                    .collect(),
                    else_: "'mx'".into(),
                },
                ..Default::default()
            },
            &[Property::Route],
        )
        .await;
    admin.reload_settings().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while test.server.inner.data.relay_senders.sending() {
        assert!(
            std::time::Instant::now() < deadline,
            "sendThrough off reached the queue"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    submit(
        &jane,
        &identity,
        &drafts,
        &["bob@named.test"],
        "Through the named relay",
    )
    .await;
    submit(
        &jane,
        &identity,
        &drafts,
        &["bob@elsewhere.test"],
        "Through no relay",
    )
    .await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, queued) = call(admin, "x:QueuedMessage/get", json!({"ids": null})).await;
        let text = queued.to_string();
        let sent = mx_seen
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("Subject: Through the named relay"));
        if sent
            && !text.contains("bob@named.test")
            && text.contains("bob@elsewhere.test")
            && text.contains("No relay named Nowhere")
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "sent through Edge: {sent}; queued: {queued}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(
        !mx_seen
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("Subject: Through no relay")),
        "sent through a relay the route doesn't name"
    );

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(
        subjects(&jane)
            .await
            .iter()
            .filter(|s| s.starts_with("Failed") || s.starts_with("Warning"))
            .count(),
        1,
        "one DSN, for the refusal"
    );

    // RL-T26: a new link CA, without a new join. Sent alone, and only
    // when it changes something.
    let replace = async |change: Value, extra: Value| {
        let mut update = json!({"replaceLinkCa": change});
        if let Value::Object(extra) = extra {
            update.as_object_mut().unwrap().extend(extra);
        }
        let (_, response) = call(admin, "inbuxa:Relay/set", json!({"update": {&id: update}})).await;
        response["updated"].get(&id).is_some()
    };
    assert!(!replace(json!("start"), json!({"description": "and this"})).await);
    assert!(!replace(json!("now"), Value::Null).await);
    assert!(
        !replace(json!("cancel"), Value::Null).await,
        "none to cancel"
    );
    let relay = get(admin, &id).await;
    assert_eq!(relay["linkCa"], "current", "{relay}");
    assert_eq!(relay["linkCaReplacing"], Value::Null, "{relay}");
    let old_pin = relay["links"][0]["relay"]["linkCaPins"][0].clone();
    assert!(old_pin.is_string(), "{relay}");
    assert!(replace(json!("start"), Value::Null).await);
    assert!(!replace(json!("start"), Value::Null).await, "one at a time");
    assert!(get(admin, &id).await["linkCaReplacing"].is_string());
    // The relay trusts both, so the server finishes it: every node takes a
    // certificate from the new CA, and the relay makes it its only one
    let relay = wait_for(admin, &id, "the relay took the new link CA", 90, |relay| {
        relay["linkCaReplacing"].is_null()
            && relay["linkCa"] == "current"
            && relay["links"].as_array().into_iter().flatten().any(|link| {
                link["state"] == "linked"
                    && link["relay"]["linkCaPins"]
                        .as_array()
                        .is_some_and(|pins| pins.len() == 1 && pins[0] != old_pin)
            })
    })
    .await;
    let new_pin = relay["links"][0]["relay"]["linkCaPins"][0].clone();
    let identity: Value =
        serde_json::from_str(&std::fs::read_to_string(state.join("identity.json")).unwrap())
            .unwrap();
    assert_eq!(identity["caPin"], new_pin, "the relay keeps the new CA");
    assert_eq!(relay["joinState"], "joined", "without a new join");

    // RL-T27: with a key file, a copy of the store holds none of the relay
    // keys in the clear...
    use inbuxa_features::relay as relays;
    let data = test.server.store().clone();
    let keys = relays::keys(&data).await.unwrap().unwrap();
    let mut clear = vec![
        keys.link_ca_key_pem
            .open()
            .unwrap()
            .lines()
            .nth(1)
            .unwrap()
            .to_string(),
        b64::encode(&keys.sealing_secret.open().unwrap()),
    ];
    for relay in relays::all(&data).await.unwrap() {
        clear.push(b64::encode(&relay.recipient_key.open().unwrap()));
    }
    let in_the_clear = async || {
        relays::stored_bytes(&data)
            .await
            .unwrap()
            .iter()
            .any(|bytes| {
                clear
                    .iter()
                    .any(|secret| bytes.windows(secret.len()).any(|w| w == secret.as_bytes()))
            })
    };
    assert!(in_the_clear().await, "in the clear without one, as before");
    let key_file = test.temp_dir.path.join("relay.key");
    std::fs::write(&key_file, b64::encode(&relays::random_key())).unwrap();
    relays::wrap::set_key_file(Some(&key_file));
    relays::changed();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while in_the_clear().await {
        assert!(
            std::time::Instant::now() < deadline,
            "the relay keys were never wrapped"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    wait_for(
        admin,
        &id,
        "the keys wrapped, and still linked",
        30,
        |relay| relay["keysWrapped"] == true && relay["links"][0]["state"] == "linked",
    )
    .await;
    // ...and a node without the file starts no relay link, and says why
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"enabled": false}}}),
    )
    .await;
    wait_for(admin, &id, "the link ended", 30, |relay| {
        relay["links"][0]["state"] == "down"
    })
    .await;
    relays::wrap::set_key_file(None);
    let reply = send_mail(smtp_port, "jane@example.com", &message("Wrapped one", "")).await;
    assert!(reply.starts_with("250"), "held: {reply}");
    call(
        admin,
        "inbuxa:Relay/set",
        json!({"update": {&id: {"enabled": true}}}),
    )
    .await;
    wait_for(admin, &id, "no link without the key file", 30, |relay| {
        relay["links"][0]["state"] == "down"
            && relay["links"][0]["lastError"]
                .as_str()
                .is_some_and(|e| e.contains("INBUXA_RELAY_KEY_FILE"))
    })
    .await;
    // With it again, the link is back, and the mail held meanwhile opens
    relays::wrap::set_key_file(Some(&key_file));
    relays::changed();
    wait_for_mail(&jane, "Wrapped one", 1).await;
    wait_for(admin, &id, "linked again", 30, |relay| {
        relay["links"][0]["state"] == "linked"
    })
    .await;

    // The relay's events were taken as this server's relay.* trace events,
    // and acknowledged, so the relay forgot them
    let events = state.join("events.jsonl");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let left = std::fs::read_to_string(&events)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        if left == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{left} relay events left unacknowledged"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    call(admin, "inbuxa:Relay/set", json!({"destroy": [&id]})).await;
}

#[ignore]
#[tokio::test(flavor = "multi_thread")]
pub async fn relay_link_tests() {
    let mut test = TestServerBuilder::new("relay_link_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let admin = test.create_admin_account("admin@example.com").await;
    test.insert_account(admin);
    self::link(&mut test).await;
    if test.is_reset() {
        test.temp_dir.delete();
    }
}
