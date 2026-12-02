/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Account lock with delegation acceptance tests, from
//! `inbuxa-drafts/specs/audit-hold-lock.md` (AL-1 to AL-12; tests 10 to 15
//! of its list). Each check names the requirement or test number.

use crate::{
    jmap::mail::submission::{
        MockMessage, assert_message_delivery, expect_nothing, spawn_mock_smtp_server,
    },
    smtp::session::TestSession,
    utils::{
        account::Account,
        dns::DnsCache,
        imap::{AssertResult, ImapConnection, Type},
        server::{TestServer, TestServerBuilder},
        smtp::SmtpConnection,
    },
};
use imap_proto::ResponseType;
use registry::{
    schema::{
        enums::{MtaProtocol, Permission},
        structs::{
            Expression, ExpressionMatch, Imap, MtaOutboundStrategy, MtaRoute, MtaRouteRelay,
            MtaStageAuth,
        },
    },
    types::list::List,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const USING: &[&str] = &[
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:submission",
    "urn:ietf:params:jmap:calendars",
    "urn:ietf:params:jmap:contacts",
    "urn:ietf:params:jmap:filenode",
    "urn:inbuxa:jmap",
];

const OWNER_SECRET: &str = "owner-secret-4471";
const DELEGATE_SECRET: &str = "delegate-secret-9902";

impl Account {
    async fn call(&self, method: &str, arguments: Value) -> (String, Value) {
        let response = self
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

    async fn lock_set(&self, arguments: Value) -> Value {
        let mut arguments = arguments;
        arguments["accountId"] = self.id_string().into();
        let (name, response) = self.call("inbuxa:AccountLock/set", arguments).await;
        assert_eq!(name, "inbuxa:AccountLock/set", "{response}");
        response
    }

    async fn session_status(&self) -> u16 {
        self.http_get_raw(&format!("{}/jmap/session", self.base_url()), None)
            .await
            .status
    }
}

fn message(from: &str, subject: &str) -> String {
    format!("From: {from}\r\nTo: owner@example.com\r\nSubject: {subject}\r\n\r\nHello.\r\n")
}

pub async fn test(test: &mut TestServer) {
    println!("Running account lock tests...");
    let admin = test.account("admin@example.com");
    let owner = admin
        .create_user_account("owner@example.com", OWNER_SECRET, "Owner", &[], vec![])
        .await;
    let delegate = admin
        .create_user_account(
            "delegate@example.com",
            DELEGATE_SECRET,
            "Delegate",
            &[],
            vec![],
        )
        .await;
    let owner_id = owner.id_string().to_string();

    // Mail leaving the server goes to the mock
    let (mut smtp_rx, _smtp_settings) = spawn_mock_smtp_server();
    test.server.ipv4_add(
        "localhost",
        vec!["127.0.0.1".parse().unwrap()],
        Instant::now() + Duration::from_secs(60),
    );

    // The owner set a vacation reply before leaving
    owner
        .jmap_client()
        .await
        .vacation_response_enable("Away", "I'm away.".into(), None::<String>)
        .await
        .unwrap();
    // Control: before the lock, the vacation reply goes out, so its absence
    // later means the lock stopped it
    let mut lmtp = SmtpConnection::connect().await;
    lmtp.ingest(
        "dave@remote.org",
        &["owner@example.com"],
        &message("dave@remote.org", "Before the lock"),
    )
    .await;
    assert_message_delivery(
        &mut smtp_rx,
        MockMessage::new("<owner@example.com>", ["<dave@remote.org>"], "@Away"),
    )
    .await;

    let right_password = owner.session_status().await;
    assert_eq!(right_password, 200, "the owner can sign in before the lock");
    let wrong = Account::new("owner@example.com", "wrong-password", &[], "", owner.id());
    let wrong_password = wrong.session_status().await;

    // AU-12: no lock without a reason
    let response = admin
        .lock_set(json!({"create": {"l": {"accountId": owner_id,
            "delegates": [{"accountId": delegate.id_string(), "access": "read"}]}}}))
        .await;
    assert_eq!(
        response["notCreated"]["l"]["type"], "invalidProperties",
        "AU-12: {response}"
    );

    // AL-12: nobody locks themselves
    let response = admin
        .lock_set(json!({"create": {"l": {"accountId": admin.id_string(), "reason": "test"}}}))
        .await;
    assert_eq!(
        response["notCreated"]["l"]["type"], "forbidden",
        "AL-12: {response}"
    );

    lock_needs_the_accounts_permissions(admin).await;

    // AL-8: send-as needs more than read
    let response = admin
        .lock_set(json!({"create": {"l": {"accountId": owner_id, "reason": "Left",
            "delegates": [{"accountId": delegate.id_string(), "access": "read", "sendAs": true}]}}}))
        .await;
    assert_eq!(
        response["notCreated"]["l"]["type"], "invalidProperties",
        "AL-8: {response}"
    );

    // Lock, with a read-only delegate (AL-1)
    let response = admin
        .lock_set(json!({"create": {"l": {"accountId": owner_id,
            "reason": "Left the company; mail to be reviewed",
            "delegates": [{"accountId": delegate.id_string(), "access": "read"}]}}}))
        .await;
    assert_eq!(
        response["created"]["l"]["id"],
        owner_id.as_str(),
        "AL-1: {response}"
    );

    // AL-2: the right password fails as a wrong one does
    let right_password = owner.session_status().await;
    assert_ne!(right_password, 200, "AL-2: a locked account signed in");
    assert_eq!(
        right_password, wrong_password,
        "AL-2: the right password is told apart from a wrong one"
    );

    // Test 11, AL-4: mail keeps arriving, and nothing is sent: no vacation
    lmtp.ingest(
        "bill@remote.org",
        &["owner@example.com"],
        &message("bill@remote.org", "Quarterly report"),
    )
    .await;
    expect_nothing(&mut smtp_rx).await;

    // AL-7: the delegate sees the account, read-only, marked as delegated
    let session = delegate.jmap_session_object().await.0;
    let entry = &session["accounts"][owner_id.as_str()];
    assert_eq!(entry["isPersonal"], false, "AL-7: {session}");
    assert_eq!(entry["isReadOnly"], true, "AL-6: {entry}");
    let delegation = &entry["accountCapabilities"]["urn:inbuxa:jmap"]["delegation"];
    assert_eq!(delegation["locked"], true, "AL-7: {entry}");
    assert_eq!(delegation["access"], "read", "AL-7");
    assert_eq!(delegation["sendAs"], false, "AL-7");

    // AL-7: the whole account, not only mail: even a kind the owner holds
    // none of (no files here) reads as empty rather than refused
    for (method, arguments) in [
        ("FileNode/query", json!({"accountId": owner_id})),
        ("Calendar/get", json!({"accountId": owner_id, "ids": null})),
        (
            "AddressBook/get",
            json!({"accountId": owner_id, "ids": null}),
        ),
    ] {
        let (name, response) = delegate.call(method, arguments).await;
        assert_eq!(
            name, method,
            "AL-7: {method} refused to the delegate: {response}"
        );
    }

    // AL-6: reading adds nothing, not even at the top of empty Files
    let (_, response) = delegate
        .call(
            "FileNode/set",
            json!({"accountId": owner_id, "create": {"f": {"name": "Notes", "parentId": null}}}),
        )
        .await;
    assert!(
        response["created"].get("f").is_none(),
        "AL-6: a read delegate added a file: {response}"
    );

    // The delegate reads the mail that arrived
    let (_, found) = delegate
        .call(
            "Email/query",
            json!({"accountId": owner_id, "filter": {"text": "Quarterly"}}),
        )
        .await;
    let email_id = found["ids"][0]
        .as_str()
        .unwrap_or_else(|| panic!("AL-4: the mail didn't arrive: {found}"))
        .to_string();

    // Test 12, AL-6: read means nothing changes, not even $seen
    let (_, response) = delegate
        .call(
            "Email/set",
            json!({"accountId": owner_id, "update": {email_id.as_str(): {"keywords/$seen": true}}}),
        )
        .await;
    assert!(
        response["notUpdated"][email_id.as_str()].is_object(),
        "test 12: a read delegate changed a keyword: {response}"
    );

    // AU-12: changing delegates needs a reason
    let response = admin
        .lock_set(json!({"update": {owner_id.as_str(): {"delegates": [
            {"accountId": delegate.id_string(), "access": "organize"}]}}}))
        .await;
    assert_eq!(
        response["notUpdated"][owner_id.as_str()]["type"],
        "invalidProperties",
        "AU-12: {response}"
    );
    let response = admin
        .lock_set(json!({"reason": "Manager files the mail",
            "update": {owner_id.as_str(): {"delegates": [
            {"accountId": delegate.id_string(), "access": "organize"}]}}}))
        .await;
    assert!(
        response["updated"].get(owner_id.as_str()).is_some(),
        "AL-5: {response}"
    );

    // AL-7: organize adds at the top of the locked account's Files, which
    // held none, and sees what it made
    let (_, response) = delegate
        .call(
            "FileNode/set",
            json!({"accountId": owner_id, "create": {"f": {"name": "Handover notes", "parentId": null}}}),
        )
        .await;
    let folder_id = response["created"]["f"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("AL-7: organize couldn't add to empty Files: {response}"))
        .to_string();
    let (_, response) = delegate
        .call(
            "FileNode/get",
            json!({"accountId": owner_id, "ids": [folder_id]}),
        )
        .await;
    assert_eq!(
        response["list"].as_array().map(Vec::len),
        Some(1),
        "AL-7: the delegate can't see the folder it made: {response}"
    );

    // Test 12, AL-6, AL-7: organize makes folders it can see, moves mail,
    // never deletes it
    let (_, mailboxes) = delegate
        .call("Mailbox/get", json!({"accountId": owner_id, "ids": null}))
        .await;
    let inbox = mailboxes["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "inbox")
        .unwrap_or_else(|| panic!("AL-7: no inbox seen: {mailboxes}"))["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, created) = delegate
        .call(
            "Mailbox/set",
            json!({"accountId": owner_id, "create": {"f": {"name": "Reviewed", "parentId": inbox}}}),
        )
        .await;
    let folder = created["created"]["f"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("AL-6: organize couldn't make a folder: {created}"))
        .to_string();
    let (_, mailboxes) = delegate
        .call(
            "Mailbox/get",
            json!({"accountId": owner_id, "ids": [folder]}),
        )
        .await;
    assert_eq!(
        mailboxes["list"].as_array().map(Vec::len),
        Some(1),
        "AL-7: the delegate can't see the folder it made: {mailboxes}"
    );
    let (_, moved) = delegate
        .call(
            "Email/set",
            json!({"accountId": owner_id, "update": {email_id.as_str(): {
                "mailboxIds": {folder.as_str(): true}}}}),
        )
        .await;
    assert!(
        moved["updated"].get(email_id.as_str()).is_some(),
        "test 12: organize couldn't move mail: {moved}"
    );
    let (_, destroyed) = delegate
        .call(
            "Email/set",
            json!({"accountId": owner_id, "destroy": [email_id]}),
        )
        .await;
    assert_eq!(
        destroyed["notDestroyed"][email_id.as_str()]["type"],
        "forbidden",
        "test 12: organize deleted mail: {destroyed}"
    );

    // AL-6: nor over IMAP, where moving mail out of the account deletes it
    // there; moving it within the account and copying it out stay allowed
    let mut imap = ImapConnection::connect(b"_x ").await;
    imap.assert_read(Type::Untagged, ResponseType::Ok).await;
    imap.authenticate("delegate@example.com", DELEGATE_SECRET)
        .await;
    imap.send("SELECT \"Shared Folders/owner@example.com/INBOX/Reviewed\"")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("UID MOVE 1:* INBOX").await;
    imap.assert_read(Type::Tagged, ResponseType::No)
        .await
        .assert_contains("NOPERM");
    let (_, kept) = delegate
        .call(
            "Email/get",
            json!({"accountId": owner_id, "ids": [email_id], "properties": ["mailboxIds"]}),
        )
        .await;
    assert_eq!(
        kept["list"][0]["mailboxIds"][folder.as_str()],
        true,
        "AL-6: an organize delegate moved mail out of the account over IMAP: {kept}"
    );
    imap.send("UID COPY 1:* INBOX").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("UID MOVE 1:* \"Shared Folders/owner@example.com/INBOX\"")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("LOGOUT").await;

    // AL-8: no sending without send-as
    let (name, _) = delegate
        .call("Identity/get", json!({"accountId": owner_id, "ids": null}))
        .await;
    assert_eq!(
        name, "error",
        "AL-8: identities of a locked account without send-as"
    );

    // Test 11, AL-4: a Sieve reject is kept instead, and nobody is answered
    admin
        .jmap_client()
        .await
        .set_default_account_id(owner_id.clone())
        .sieve_script_create(
            "rejector",
            "require \"reject\";\r\nreject \"Not here.\";\r\n",
            true,
        )
        .await
        .unwrap();
    lmtp.ingest(
        "carol@remote.org",
        &["owner@example.com"],
        &message("carol@remote.org", "Invoice 77"),
    )
    .await;
    expect_nothing(&mut smtp_rx).await;
    let (_, kept) = delegate
        .call(
            "Email/query",
            json!({"accountId": owner_id, "filter": {"text": "Invoice"}}),
        )
        .await;
    assert_eq!(
        kept["ids"].as_array().map(Vec::len),
        Some(1),
        "AL-4: the rejected message wasn't kept: {kept}"
    );

    // AL-5: a delegation ends at its `until`, not at the next daily sweep
    let soon = store::write::now() + 3;
    let response = admin
        .lock_set(json!({"reason": "Handover ends shortly",
            "update": {owner_id.as_str(): {"delegates": [
            {"accountId": delegate.id_string(), "access": "organize",
             "until": chrono::DateTime::from_timestamp(soon as i64, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)}]}}}))
        .await;
    assert!(
        response["updated"].get(owner_id.as_str()).is_some(),
        "AL-5: {response}"
    );
    let (_, before) = delegate
        .call("Mailbox/get", json!({"accountId": owner_id, "ids": null}))
        .await;
    assert!(
        before["list"].as_array().is_some_and(|l| !l.is_empty()),
        "AL-5: the delegate lost the account before its end: {before}"
    );
    tokio::time::sleep(Duration::from_secs(6)).await;
    let session = delegate.jmap_session_object().await.0;
    assert!(
        session["accounts"].get(owner_id.as_str()).is_none(),
        "AL-5: the delegation outlived its end in the session: {session}"
    );
    let (_, after) = delegate
        .call("Mailbox/get", json!({"accountId": owner_id, "ids": null}))
        .await;
    assert!(
        after["list"].as_array().is_none_or(|l| l.is_empty()),
        "AL-5: the delegate still reaches the folders after its end: {after}"
    );

    // AL-10: unlocking needs a reason, then restores everything
    let response = admin.lock_set(json!({"destroy": [owner_id]})).await;
    assert_eq!(
        response["notDestroyed"][owner_id.as_str()]["type"],
        "invalidProperties",
        "AU-12: {response}"
    );
    let response = admin
        .lock_set(json!({"reason": "Review done", "destroy": [owner_id]}))
        .await;
    assert_eq!(
        response["destroyed"][0],
        owner_id.as_str(),
        "AL-10: {response}"
    );
    assert_eq!(
        owner.session_status().await,
        200,
        "AL-10: the owner can sign in"
    );
    let session = delegate.jmap_session_object().await.0;
    assert!(
        session["accounts"].get(owner_id.as_str()).is_none(),
        "test 15: the delegate kept the account: {session}"
    );

    // AL-9, AU-12: every step is recorded, with its reason
    let (_, query) = admin
        .call(
            "inbuxa:AuditEvent/query",
            json!({"accountId": admin.id_string(), "filter": {"targetKind": "inbuxa:AccountLock"}}),
        )
        .await;
    let (_, records) = admin
        .call(
            "inbuxa:AuditEvent/get",
            json!({"accountId": admin.id_string(), "ids": query["ids"]}),
        )
        .await;
    let reasons = records["list"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["outcome"]["status"] == "success")
        .filter_map(|r| r["reason"].as_str())
        .collect::<Vec<_>>();
    for reason in [
        "Left the company; mail to be reviewed",
        "Manager files the mail",
        "Review done",
    ] {
        assert!(
            reasons.contains(&reason),
            "AU-12: {reason} missing from {reasons:?}"
        );
    }
    let (_, query) = admin
        .call(
            "inbuxa:AuditEvent/query",
            json!({"accountId": admin.id_string(),
                "filter": {"actorId": delegate.id_string(), "accountId": owner_id}}),
        )
        .await;
    assert!(
        query["ids"].as_array().is_some_and(|ids| ids.len() >= 2),
        "AL-9: the delegate's access and changes weren't recorded: {query}"
    );

    shared_mailbox(test, admin, &mut smtp_rx, &mut lmtp).await;
}

/// AL-12: a lock reaches only an account whose every permission the caller
/// holds, as changing that account does. Otherwise a role that may only lock
/// accounts could lock out an administrator and take over its mail.
async fn lock_needs_the_accounts_permissions(admin: &Account) {
    let helpdesk = admin
        .create_user_account(
            "helpdesk@example.com",
            "helpdesk-secret-5530",
            "Helpdesk",
            &[],
            vec![
                Permission::SysAccountLockGet,
                Permission::SysAccountLockCreate,
                Permission::SysAccountLockUpdate,
                Permission::SysAccountLockDestroy,
            ],
        )
        .await;
    let boss = admin
        .create_user_account("boss@example.com", "boss-secret-6124", "Boss", &[], vec![])
        .await;
    admin
        .assign_roles_to_account(boss.id(), &["user", "system"])
        .await;
    let leaver = admin
        .create_user_account(
            "leaver@example.com",
            "leaver-secret-2208",
            "Leaver",
            &[],
            vec![],
        )
        .await;
    let to_self = json!([{"accountId": helpdesk.id_string(), "access": "full", "sendAs": true}]);

    // Locking an administrator, and handing its mail to the caller, is refused
    let response = helpdesk
        .lock_set(json!({"create": {"l": {"accountId": boss.id_string(),
            "reason": "Left", "delegates": to_self}}}))
        .await;
    assert_eq!(
        response["notCreated"]["l"]["type"], "forbidden",
        "AL-12: a lock-only role locked an administrator: {response}"
    );
    assert_eq!(
        boss.session_status().await,
        200,
        "AL-12: the administrator was locked"
    );

    // So are changing and ending an administrator's lock
    let response = admin
        .lock_set(json!({"create": {"l": {"accountId": boss.id_string(), "reason": "Away"}}}))
        .await;
    assert_eq!(
        response["created"]["l"]["id"],
        boss.id_string(),
        "AL-12: {response}"
    );
    let response = helpdesk
        .lock_set(json!({"reason": "Review", "update": {boss.id_string(): {"delegates": to_self}}}))
        .await;
    assert_eq!(
        response["notUpdated"][boss.id_string()]["type"],
        "forbidden",
        "AL-12: a lock-only role took over an administrator's lock: {response}"
    );
    let response = helpdesk
        .lock_set(json!({"reason": "Back", "destroy": [boss.id_string()]}))
        .await;
    assert_eq!(
        response["notDestroyed"][boss.id_string()]["type"],
        "forbidden",
        "AL-12: a lock-only role ended an administrator's lock: {response}"
    );
    let response = admin
        .lock_set(json!({"reason": "Back", "destroy": [boss.id_string()]}))
        .await;
    assert_eq!(
        response["destroyed"][0],
        boss.id_string(),
        "AL-12: {response}"
    );

    // An account with no more than the caller's permissions is still in reach
    let response = helpdesk
        .lock_set(json!({"create": {"l": {"accountId": leaver.id_string(), "reason": "Left"}}}))
        .await;
    assert_eq!(
        response["created"]["l"]["id"],
        leaver.id_string(),
        "AL-12: {response}"
    );
    let response = helpdesk
        .lock_set(json!({"reason": "Rehired", "destroy": [leaver.id_string()]}))
        .await;
    assert_eq!(
        response["destroyed"][0],
        leaver.id_string(),
        "AL-12: {response}"
    );
}

/// MA-S (specs/multi-account.md): a shared mailbox is a lock of its own
/// kind. No reason is needed, more people fit, its Sieve replies go out,
/// only what is sent as it is recorded, and it sends only as itself.
async fn shared_mailbox(
    test: &TestServer,
    admin: &Account,
    smtp_rx: &mut tokio::sync::mpsc::Receiver<crate::jmap::mail::submission::MockMessage>,
    lmtp: &mut SmtpConnection,
) {
    println!("Running shared mailbox tests...");
    let support = admin
        .create_user_account(
            "support@example.com",
            "support-secret-3317",
            "Support",
            &[],
            vec![],
        )
        .await;
    let agent = admin
        .create_user_account(
            "agent@example.com",
            "agent-secret-5520",
            "Agent",
            &[],
            vec![],
        )
        .await;
    let support_id = support.id_string().to_string();

    // An automatic acknowledgement, set up while it could still sign in
    support
        .jmap_client()
        .await
        .vacation_response_enable("Received", "We'll get back to you.".into(), None::<String>)
        .await
        .unwrap();

    // More people than a lock may have
    let mut delegates =
        vec![json!({"accountId": agent.id_string(), "access": "organize", "sendAs": true})];
    for n in 0..11 {
        let name: &'static str = Box::leak(format!("desk{n}@example.com").into_boxed_str());
        let desk = admin
            .create_user_account(name, "desk-secret-7781", "Desk", &[], vec![])
            .await;
        delegates.push(json!({"accountId": desk.id_string(), "access": "read"}));
    }

    // No reason needed
    let response = admin
        .lock_set(
            json!({"create": {"s": {"accountId": support_id, "kind": "sharedMailbox",
            "delegates": delegates}}}),
        )
        .await;
    assert_eq!(
        response["created"]["s"]["id"],
        support_id.as_str(),
        "MA-S1: {response}"
    );
    let (_, got) = admin
        .call(
            "inbuxa:AccountLock/get",
            json!({"accountId": admin.id_string(), "ids": [support_id]}),
        )
        .await;
    assert_eq!(got["list"][0]["kind"], "sharedMailbox", "MA-S1: {got}");

    // Nobody signs in to it
    assert_ne!(
        support.session_status().await,
        200,
        "MA-S1: a shared mailbox signed in"
    );

    // It says what it is to the people in it
    let session = agent.jmap_session_object().await.0;
    let delegation = &session["accounts"][support_id.as_str()]["accountCapabilities"]["urn:inbuxa:jmap"]
        ["delegation"];
    assert_eq!(delegation["kind"], "sharedMailbox", "MA-S: {session}");
    assert_eq!(
        delegation["locked"], true,
        "MA-S: front ends that know no kind still see a lock"
    );

    // Its Sieve replies go out, where a lock's are held back
    lmtp.ingest(
        "carol@remote.org",
        &["support@example.com"],
        // Addressed to it: a vacation reply answers only mail sent to it
        "From: carol@remote.org\r\nTo: support@example.com\r\nSubject: My order\r\n\r\nHello.\r\n",
    )
    .await;
    assert_message_delivery(
        smtp_rx,
        MockMessage::new("<support@example.com>", ["<carol@remote.org>"], "@Received"),
    )
    .await;

    // The agent answers as support@: sent, and recorded as the agent
    let (_, mailboxes) = agent
        .call(
            "Mailbox/get",
            json!({"accountId": support_id, "ids": null, "properties": ["role"]}),
        )
        .await;
    let drafts = mailboxes["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "drafts")
        .unwrap_or_else(|| panic!("no Drafts: {mailboxes}"))["id"]
        .clone();
    let (_, identities) = agent
        .call(
            "Identity/get",
            json!({"accountId": support_id, "ids": null}),
        )
        .await;
    let identity = identities["list"][0]["id"].clone();
    let send = |reply_to: Option<&str>, subject: &str| {
        let mut email = json!({
            "mailboxIds": {drafts.as_str().unwrap(): true},
            "from": [{"email": "support@example.com"}],
            "to": [{"email": "carol@remote.org"}],
            "subject": subject,
            "bodyValues": {"t": {"value": "Thanks for writing."}},
            "textBody": [{"partId": "t", "type": "text/plain"}]
        });
        if let Some(reply_to) = reply_to {
            email["replyTo"] = json!([{"email": reply_to}]);
        }
        json!([
            ["Email/set", {"accountId": support_id, "create": {"m": email}}, "e"],
            ["EmailSubmission/set", {"accountId": support_id,
                "create": {"s": {"identityId": identity, "emailId": "#m"}}}, "s"]
        ])
    };
    let response = agent
        .jmap_request(USING, send(None, "Re: My order"))
        .await
        .0;
    assert!(
        response.pointer("/methodResponses/1/1/created/s").is_some(),
        "MA-S3: the answer didn't go out: {response}"
    );
    assert_message_delivery(
        smtp_rx,
        MockMessage::new(
            "<support@example.com>",
            ["<carol@remote.org>"],
            "@Re: My order",
        ),
    )
    .await;

    // MA-S3: a reply can't be steered to the agent's own address
    let response = agent
        .jmap_request(
            USING,
            send(Some("agent@example.com"), "Write to me directly"),
        )
        .await
        .0;
    assert_eq!(
        response.pointer("/methodResponses/1/1/notCreated/s/type"),
        Some(&json!("forbiddenFrom")),
        "MA-S3: {response}"
    );
    expect_nothing(smtp_rx).await;

    // MA-D0a: the send names the agent; AL-9's per-change records don't
    // apply in a shared mailbox
    let (_, query) = admin
        .call(
            "inbuxa:AuditEvent/query",
            json!({"accountId": admin.id_string(),
                "filter": {"actorId": agent.id_string(), "accountId": support_id}}),
        )
        .await;
    let (_, records) = admin
        .call(
            "inbuxa:AuditEvent/get",
            json!({"accountId": admin.id_string(), "ids": query["ids"]}),
        )
        .await;
    let kinds = records["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["target"]["kind"].as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["EmailSubmission"], "MA-D0a: {records}");

    // Over SMTP submission too: the agent signs in as itself and sends as
    // support@, a desk without sendAs can't, and the send is recorded
    let smtp_session = || {
        let mut session = test.new_mta_session();
        session.stream.tls = true;
        session
    };
    let mut session = smtp_session();
    session.eval_session_params().await;
    session.ehlo("agent.example.com").await;
    session
        .auth_plain("agent@example.com", "agent-secret-5520", "235 2.7.0")
        .await;
    session
        .send_message(
            "support@example.com",
            &["carol@remote.org"],
            "From: support@example.com\r\nTo: carol@remote.org\r\nSubject: Re: Over SMTP\r\n\r\nThanks.\r\n",
            "250",
        )
        .await;
    assert_message_delivery(
        smtp_rx,
        MockMessage::new(
            "<support@example.com>",
            ["<carol@remote.org>"],
            "@Re: Over SMTP",
        ),
    )
    .await;
    // MA-S3: and the reply still can't be steered to the agent
    session
        .send_message(
            "support@example.com",
            &["carol@remote.org"],
            "From: support@example.com\r\nReply-To: agent@example.com\r\nTo: carol@remote.org\r\nSubject: Write to me\r\n\r\nHi.\r\n",
            "550 5.7.1",
        )
        .await;
    expect_nothing(smtp_rx).await;
    let mut session = smtp_session();
    session.eval_session_params().await;
    session.ehlo("desk.example.com").await;
    session
        .auth_plain("desk0@example.com", "desk-secret-7781", "235 2.7.0")
        .await;
    session.mail_from("support@example.com", "501 5.5.4").await;
    session.mail_from("desk0@example.com", "250").await;
    let (_, query) = admin
        .call(
            "inbuxa:AuditEvent/query",
            json!({"accountId": admin.id_string(),
                "filter": {"actorId": agent.id_string(), "accountId": support_id}}),
        )
        .await;
    let (_, records) = admin
        .call(
            "inbuxa:AuditEvent/get",
            json!({"accountId": admin.id_string(), "ids": query["ids"]}),
        )
        .await;
    let mut kinds = records["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["target"]["kind"].as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>();
    kinds.sort();
    assert_eq!(
        kinds,
        ["EmailSubmission", "QueuedMessage"],
        "MA-D0a over SMTP: {records}"
    );

    // Ending it needs no reason either
    let response = admin.lock_set(json!({"destroy": [support_id]})).await;
    assert_eq!(
        response["destroyed"][0],
        support_id.as_str(),
        "MA-S: {response}"
    );
}

/// Runs these tests alone: `cargo test -p tests account_lock_tests -- --ignored`.
#[ignore]
#[tokio::test(flavor = "multi_thread")]
pub async fn account_lock_tests() {
    let mut test = TestServerBuilder::new("account_lock_tests")
        .await
        .with_default_listeners()
        .await
        .build()
        .await;
    let admin = test.create_admin_account("admin@example.com").await;
    admin
        .registry_create_object(Imap {
            allow_plain_text_auth: true,
            ..Default::default()
        })
        .await;
    admin
        .registry_create_object(MtaStageAuth {
            require: Expression {
                else_: "false".to_string(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
    admin
        .registry_create_object(MtaOutboundStrategy {
            route: Expression {
                match_: List::from_iter([
                    ExpressionMatch {
                        if_: "rcpt_domain == 'example.com'".into(),
                        then: "'local'".into(),
                    },
                    ExpressionMatch {
                        if_: "rcpt_domain == 'remote.org'".into(),
                        then: "'mock-smtp'".into(),
                    },
                ]),
                else_: "'mx'".to_string(),
            },
            ..Default::default()
        })
        .await;
    admin
        .registry_create_object(MtaRoute::Relay(MtaRouteRelay {
            address: "127.0.0.1".into(),
            port: 9999,
            allow_invalid_certs: true,
            implicit_tls: false,
            name: "mock-smtp".into(),
            protocol: MtaProtocol::Smtp,
            ..Default::default()
        }))
        .await;
    admin.reload_settings().await;
    test.insert_account(admin);
    self::test(&mut test).await;
    if test.is_reset() {
        test.temp_dir.delete();
    }
}
