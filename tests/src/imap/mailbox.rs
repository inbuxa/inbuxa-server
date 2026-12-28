/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use email::cache::MessageCacheFetch;
use imap::op::list::matches_pattern;
use imap_proto::ResponseType;
use serde_json::json;

use crate::utils::server::TestServer;

use super::{AssertResult, ImapConnection, Type};

pub async fn test(
    mut imap: &mut ImapConnection,
    mut imap_check: &mut ImapConnection,
    test: &TestServer,
) {
    println!("Running mailbox tests...");

    // Pattern matching tests
    mailbox_matches_pattern();

    // Create third connection for testing
    let mut other_conn = test.account("jdoe@example.com").imap_client().await;

    // List folders
    imap.send("LIST \"\" \"*\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders([("INBOX", [""]), ("Deleted Items", [""])], true);

    // Create folders
    imap.send("CREATE \"Tofu\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("CREATE \"Fruit\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("CREATE \"Fruit/Apple\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("CREATE \"Fruit/Apple/Green\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("CREATE \"L&APg-bende opgaver\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    // Select folder from another connection
    other_conn.send("SELECT \"Tofu\"").await;
    other_conn.assert_read(Type::Tagged, ResponseType::Ok).await;
    other_conn.send("SELECT \"L&APg-bende opgaver\"").await;
    other_conn.assert_read(Type::Tagged, ResponseType::Ok).await;

    // Make sure folders are visible
    for imap in [&mut imap, &mut imap_check] {
        imap.send("LIST \"\" \"*\"").await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_folders(
                [
                    ("INBOX", [""]),
                    ("Deleted Items", [""]),
                    ("Fruit", [""]),
                    ("Fruit/Apple", [""]),
                    ("Fruit/Apple/Green", [""]),
                    ("Tofu", [""]),
                    ("L&APg-bende opgaver", [""]),
                ],
                true,
            );
    }
    imap.send("DELETE \"L&APg-bende opgaver\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    // Special use folders that already exist should not be allowed
    imap.send("CREATE \"Second trash\" (USE (\\Trash))").await;
    imap.assert_read(Type::Tagged, ResponseType::No).await;

    // inbuxa: a name with no separator is held to the length limit (255
    // bytes by default) too, whether it is quoted or sent as a literal, on
    // CREATE and on RENAME
    imap.send(&format!("CREATE \"{}\"", "n".repeat(256))).await;
    imap.assert_read(Type::Tagged, ResponseType::No)
        .await
        .assert_contains("too long");
    imap.send(&format!("CREATE {{100000+}}\r\n{}", "n".repeat(100_000)))
        .await;
    imap.assert_read(Type::Tagged, ResponseType::No)
        .await
        .assert_contains("too long");
    imap.send(&format!("CREATE \"{}\"", "n".repeat(255))).await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send(&format!(
        "RENAME \"{}\" \"{}\"",
        "n".repeat(255),
        "m".repeat(256)
    ))
    .await;
    imap.assert_read(Type::Tagged, ResponseType::No)
        .await
        .assert_contains("too long");
    imap.send(&format!("DELETE \"{}\"", "n".repeat(255))).await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    // Every command in a pipelined batch is answered, even after a failure
    imap.send_raw(concat!(
        "_p1 STATUS \"Tofu\" (MESSAGES)\r\n",
        "_p2 STATUS \"Does Not Exist\" (MESSAGES)\r\n",
        "_x STATUS \"Fruit/Apple\" (MESSAGES)\r\n"
    ))
    .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_contains("_p1 OK")
        .assert_contains("_p2 NO [NONEXISTENT]")
        .assert_contains("* STATUS \"Fruit/Apple\"");

    // Enable IMAP4rev2
    imap.send("ENABLE IMAP4rev2").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    // A mailbox name with CR/LF never ends a LIST line early
    let injected_name = "x\r\n* 1 EXPUNGE";
    let response = test
        .account("jdoe@example.com")
        .jmap_create(
            "Mailbox",
            [json!({ "name": injected_name })],
            Vec::<(&str, &str)>::new(),
        )
        .await;
    imap.send("LIST \"\" \"*\"").await;
    let lines = imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    assert!(
        !lines.iter().any(|line| line.starts_with("* 1 EXPUNGE")),
        "A mailbox name injected an IMAP response: {lines:?}"
    );
    response.not_created(0);

    // Control characters are refused by CREATE and RENAME too
    imap.send(&format!(
        "CREATE {{{}+}}\r\n{injected_name}",
        injected_name.len()
    ))
    .await;
    imap.assert_read(Type::Tagged, ResponseType::No).await;
    imap.send(&format!(
        "RENAME \"Tofu\" {{{}+}}\r\n{injected_name}",
        injected_name.len()
    ))
    .await;
    imap.assert_read(Type::Tagged, ResponseType::No).await;

    // Create and delete using IMAP4rev2
    imap.send("CREATE \"L&APg-bende opgaver\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("SELECT \"L&APg-bende opgaver\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("UNSELECT \"L&APg-bende opgaver\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("DELETE \"L&APg-bende opgaver\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    // Create missing parent folders
    imap.send("CREATE \"/Vegetable/Broccoli\" (USE (\\Important))")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    imap.send("CREATE \" Cars/Electric /4 doors/ Red/\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    for imap in [&mut imap, &mut imap_check] {
        imap.send("LIST \"\" \"*\" RETURN (CHILDREN SPECIAL-USE)")
            .await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_folders(
                [
                    ("INBOX", ["HasNoChildren", ""]),
                    ("Deleted Items", ["HasNoChildren", "Trash"]),
                    ("Cars/Electric/4 doors/Red", ["HasNoChildren", ""]),
                    ("Cars/Electric/4 doors", ["HasChildren", ""]),
                    ("Cars/Electric", ["HasChildren", ""]),
                    ("Cars", ["HasChildren", ""]),
                    ("Fruit", ["HasChildren", ""]),
                    ("Fruit/Apple", ["HasChildren", ""]),
                    ("Fruit/Apple/Green", ["HasNoChildren", ""]),
                    ("Vegetable", ["HasChildren", ""]),
                    ("Vegetable/Broccoli", ["HasNoChildren", "\\Important"]),
                    ("Tofu", ["HasNoChildren", ""]),
                ],
                true,
            );
    }

    // Rename folders
    imap.send("RENAME \"Fruit/Apple/Green\" \"Fruit/Apple/Red\"")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("RENAME \"Cars\" \"Vehicles\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("RENAME \"Vegetable/Broccoli\" \"Veggies/Green/Broccoli\"")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("RENAME \"Tofu\" \"INBOX\"").await;
    imap.assert_read(Type::Tagged, ResponseType::No).await;
    imap.send("RENAME \"Tofu\" \"Inbox/Tofu\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("RENAME \"Deleted Items\" \"Recycle Bin\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    for imap in [&mut imap, &mut imap_check] {
        imap.send("LIST \"\" \"*\" RETURN (CHILDREN SPECIAL-USE)")
            .await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_folders(
                [
                    ("INBOX", ["HasChildren", ""]),
                    ("INBOX/Tofu", ["HasNoChildren", ""]),
                    ("Recycle Bin", ["HasNoChildren", "Trash"]),
                    ("Vehicles/Electric/4 doors/Red", ["HasNoChildren", ""]),
                    ("Vehicles/Electric/4 doors", ["HasChildren", ""]),
                    ("Vehicles/Electric", ["HasChildren", ""]),
                    ("Vehicles", ["HasChildren", ""]),
                    ("Fruit", ["HasChildren", ""]),
                    ("Fruit/Apple", ["HasChildren", ""]),
                    ("Fruit/Apple/Red", ["HasNoChildren", ""]),
                    ("Vegetable", ["HasNoChildren", ""]),
                    ("Veggies", ["HasChildren", ""]),
                    ("Veggies/Green", ["HasChildren", ""]),
                    ("Veggies/Green/Broccoli", ["HasNoChildren", ""]),
                ],
                true,
            );
    }

    // Delete folders
    imap.send("DELETE \"INBOX/Tofu\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("DELETE \"Vegetable\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("DELETE \"Vehicles\"").await;
    imap.assert_read(Type::Tagged, ResponseType::No).await;
    for imap in [&mut imap, &mut imap_check] {
        imap.send("LIST \"\" \"*\" RETURN (CHILDREN SPECIAL-USE)")
            .await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_folders(
                [
                    ("INBOX", ["HasNoChildren", ""]),
                    ("Recycle Bin", ["HasNoChildren", "Trash"]),
                    ("Vehicles/Electric/4 doors/Red", ["HasNoChildren", ""]),
                    ("Vehicles/Electric/4 doors", ["HasChildren", ""]),
                    ("Vehicles/Electric", ["HasChildren", ""]),
                    ("Vehicles", ["HasChildren", ""]),
                    ("Fruit", ["HasChildren", ""]),
                    ("Fruit/Apple", ["HasChildren", ""]),
                    ("Fruit/Apple/Red", ["HasNoChildren", ""]),
                    ("Veggies", ["HasChildren", ""]),
                    ("Veggies/Green", ["HasChildren", ""]),
                    ("Veggies/Green/Broccoli", ["HasNoChildren", ""]),
                ],
                true,
            );
    }

    // Subscribe
    imap.send("SUBSCRIBE \"INBOX\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap.send("SUBSCRIBE \"Vehicles/Electric/4 doors/Red\"")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    for imap in [&mut imap, &mut imap_check] {
        imap.send("LIST \"\" \"*\" RETURN (SUBSCRIBED SPECIAL-USE)")
            .await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_folders(
                [
                    ("INBOX", ["Subscribed", ""]),
                    ("Recycle Bin", ["", "Trash"]),
                    ("Vehicles/Electric/4 doors/Red", ["Subscribed", ""]),
                    ("Vehicles/Electric/4 doors", ["", ""]),
                    ("Vehicles/Electric", ["", ""]),
                    ("Vehicles", ["", ""]),
                    ("Fruit", ["", ""]),
                    ("Fruit/Apple", ["", ""]),
                    ("Fruit/Apple/Red", ["", ""]),
                    ("Veggies", ["", ""]),
                    ("Veggies/Green", ["", ""]),
                    ("Veggies/Green/Broccoli", ["", ""]),
                ],
                true,
            );
    }

    // Filter by subscribed including children
    imap.send("LIST (SUBSCRIBED) \"\" \"*\" RETURN (CHILDREN)")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders(
            [
                ("INBOX", ["Subscribed", "HasNoChildren"]),
                (
                    "Vehicles/Electric/4 doors/Red",
                    ["Subscribed", "HasNoChildren"],
                ),
            ],
            true,
        );

    // Recursive match including children
    imap.send("LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"*\" RETURN (CHILDREN)")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders(
            [
                ("INBOX", ["Subscribed", "HasNoChildren"]),
                (
                    "Vehicles/Electric/4 doors/Red",
                    ["Subscribed", "HasNoChildren"],
                ),
                (
                    "Vehicles/Electric/4 doors",
                    ["\"CHILDINFO\" (\"SUBSCRIBED\")", "HasChildren"],
                ),
                (
                    "Vehicles/Electric",
                    ["\"CHILDINFO\" (\"SUBSCRIBED\")", "HasChildren"],
                ),
                (
                    "Vehicles",
                    ["\"CHILDINFO\" (\"SUBSCRIBED\")", "HasChildren"],
                ),
            ],
            true,
        );

    // Imap4rev1 LSUB
    imap.send("LSUB \"\" \"*\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders(
            [("INBOX", [""]), ("Vehicles/Electric/4 doors/Red", [""])],
            true,
        );

    // Unsubscribe
    imap.send("UNSUBSCRIBE \"Vehicles/Electric/4 doors/Red\"")
        .await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;
    for imap in [&mut imap, &mut imap_check] {
        imap.send("LIST (SUBSCRIBED RECURSIVEMATCH) \"\" \"*\" RETURN (CHILDREN)")
            .await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_folders([("INBOX", ["Subscribed", "HasNoChildren"])], true);
    }

    // LIST Filters
    imap.send("LIST \"\" \"%\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders(
            [
                ("INBOX", [""]),
                ("Recycle Bin", [""]),
                ("Vehicles", [""]),
                ("Fruit", [""]),
                ("Veggies", [""]),
            ],
            true,
        );

    imap.send("LIST \"\" \"*/Red\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders(
            [
                ("Vehicles/Electric/4 doors/Red", [""]),
                ("Fruit/Apple/Red", [""]),
            ],
            true,
        );

    imap.send("LIST \"\" \"Fruit/*\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders([("Fruit/Apple/Red", [""]), ("Fruit/Apple", [""])], true);

    imap.send("LIST \"\" \"Fruit/%\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders([("Fruit/Apple", [""])], true);

    // Restore Trash folder's original name
    imap.send("RENAME \"Recycle Bin\" \"Deleted Items\"").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok).await;

    // Shared folder creation tests
    let mut imap_jane = test.account("jane.smith@example.com").imap_client().await;
    imap_jane
        .send("CREATE \"Shared Folders/support@example.com/INBOX/Test\"")
        .await;
    imap_jane.assert_read(Type::Tagged, ResponseType::Ok).await;

    imap_jane
        .send("CREATE \"Shared Folders/support@example.com/Test\"")
        .await;
    imap_jane.assert_read(Type::Tagged, ResponseType::Ok).await;

    imap_jane
        .send("CREATE \"Shared Folders/support@example.com/Test/TestSubfolder\"")
        .await;
    imap_jane.assert_read(Type::Tagged, ResponseType::Ok).await;
    imap_jane.send("LIST \"\" \"*\"").await;
    imap_jane
        .assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_folders(
            [
                ("INBOX", [""]),
                ("Deleted Items", [""]),
                ("Drafts", [""]),
                ("Junk Mail", [""]),
                ("Sent Items", [""]),
                ("Shared Folders", [""]),
                ("Shared Folders/support@example.com", [""]),
                ("Shared Folders/support@example.com/Deleted Items", [""]),
                ("Shared Folders/support@example.com/Drafts", [""]),
                ("Shared Folders/support@example.com/INBOX", [""]),
                ("Shared Folders/support@example.com/INBOX/Test", [""]),
                ("Shared Folders/support@example.com/Junk Mail", [""]),
                ("Shared Folders/support@example.com/Sent Items", [""]),
                ("Shared Folders/support@example.com/Test", [""]),
                (
                    "Shared Folders/support@example.com/Test/TestSubfolder",
                    [""],
                ),
            ],
            true,
        );
}

fn mailbox_matches_pattern() {
    let mailboxes = [
        "imaptest",
        "imaptest/test",
        "imaptest/test2",
        "imaptest/test3",
        "imaptest/test3/test4",
        "imaptest/test3/test4/test5",
        "foobar/test",
        "foobar/test/test",
        "foobar/test1/test1",
    ];

    for (pattern, expected_match) in [
        (
            "imaptest/%",
            vec!["imaptest/test", "imaptest/test2", "imaptest/test3"],
        ),
        ("imaptest/%/%", vec!["imaptest/test3/test4"]),
        (
            "imaptest/*",
            vec![
                "imaptest/test",
                "imaptest/test2",
                "imaptest/test3",
                "imaptest/test3/test4",
                "imaptest/test3/test4/test5",
            ],
        ),
        ("imaptest/*test4", vec!["imaptest/test3/test4"]),
        (
            "imaptest/*test*",
            vec![
                "imaptest/test",
                "imaptest/test2",
                "imaptest/test3",
                "imaptest/test3/test4",
                "imaptest/test3/test4/test5",
            ],
        ),
        ("imaptest/%3/%", vec!["imaptest/test3/test4"]),
        ("imaptest/%3/%4", vec!["imaptest/test3/test4"]),
        ("imaptest/%t*4", vec!["imaptest/test3/test4"]),
        ("*st/%3/%4/%5", vec!["imaptest/test3/test4/test5"]),
        (
            "*%*%*%",
            vec![
                "imaptest",
                "imaptest/test",
                "imaptest/test2",
                "imaptest/test3",
                "imaptest/test3/test4",
                "imaptest/test3/test4/test5",
                "foobar/test",
                "foobar/test/test",
                "foobar/test1/test1",
            ],
        ),
        ("foobar*test", vec!["foobar/test", "foobar/test/test"]),
    ] {
        let patterns = vec![pattern.into()];
        let mut matched_mailboxes = Vec::new();
        for mailbox in mailboxes {
            if matches_pattern(&patterns, mailbox) {
                matched_mailboxes.push(mailbox);
            }
        }
        assert_eq!(matched_mailboxes, expected_match, "for pattern {}", pattern);
    }
}

// inbuxa: SELECT and EXAMINE close the selected mailbox before they can
// fail, so after a failed one no mailbox is selected (RFC 9051 6.3.2) and a
// CLOSE meant for nothing can't expunge the old mailbox.
pub async fn test_failed_select(imap: &mut ImapConnection) {
    println!("Running failed SELECT tests...");

    imap.send_ok("CREATE Gruyere").await;
    imap.append(
        "Gruyere",
        "From: test@domain.com\nSubject: Kept\n\nTest message\n",
    )
    .await;

    // A mailbox that does not exist
    imap.send_ok("SELECT Gruyere").await;
    imap.send_ok("STORE 1 +FLAGS (\\Deleted)").await;
    imap.send("SELECT \"Gruyere Missing\"").await;
    imap.assert_read(Type::Tagged, ResponseType::No)
        .await
        .assert_contains("* OK [CLOSED]")
        .assert_response_code("NONEXISTENT");
    imap.send("CLOSE").await;
    imap.assert_read(Type::Tagged, ResponseType::Bad).await;
    imap.send("STATUS Gruyere (MESSAGES)").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_contains("MESSAGES 1");

    // QRESYNC arguments without ENABLE QRESYNC are a protocol error, BAD
    // (RFC 7162 3.2.5), and still leave no mailbox selected
    imap.send_ok("EXAMINE Gruyere").await;
    imap.send("EXAMINE Gruyere (QRESYNC (1 1))").await;
    imap.assert_read(Type::Tagged, ResponseType::Bad)
        .await
        .assert_contains("* OK [CLOSED]")
        .assert_contains("QRESYNC is not enabled.");
    imap.send("FETCH 1 (FLAGS)").await;
    imap.assert_read(Type::Tagged, ResponseType::Bad).await;
    imap.send("SELECT Gruyere (QRESYNC (1 1))").await;
    imap.assert_read(Type::Tagged, ResponseType::Bad)
        .await
        .assert_contains("QRESYNC is not enabled.");
    imap.send("FETCH 1 (FLAGS)").await;
    imap.assert_read(Type::Tagged, ResponseType::Bad).await;

    // A SELECT that works reports CLOSED once
    imap.send_ok("SELECT Gruyere").await;
    imap.send("SELECT INBOX").await;
    imap.assert_read(Type::Tagged, ResponseType::Ok)
        .await
        .assert_count("[CLOSED]", 1);
    imap.send_ok("UNSELECT").await;

    imap.send_ok("DELETE Gruyere").await;
}

// inbuxa: #541: creates and renames of one name from many sessions at the
// same moment leave exactly one mailbox with that name; every other session
// is told it already exists.
// inbuxa: a new folder that has a default folder's name leads to that default
// folder when it's opened, but it's the new one that is deleted or renamed
pub async fn test_same_name_as_default(test: &TestServer) {
    println!("Running tests for folders named as a default one...");
    let mut imap = test.account("jdoe@example.com").imap_client().await;
    imap.send_ok("CREATE \"My Sent\" (USE (\\Sent))").await;
    imap.append(
        "My Sent",
        "From: jdoe@example.com\r\nSubject: Sent earlier\r\n\r\nKeep this.\r\n",
    )
    .await;
    for command in [
        "DELETE \"Sent Items\"",
        "RENAME \"Sent Items\" \"Other Sent\"",
    ] {
        imap.send_ok("CREATE \"Sent Items\"").await;
        imap.send_ok(command).await;
        imap.send("STATUS \"My Sent\" (MESSAGES)").await;
        imap.assert_read(Type::Tagged, ResponseType::Ok)
            .await
            .assert_contains("MESSAGES 1");
    }
    imap.send_ok("DELETE \"Other Sent\"").await;
    imap.send_ok("DELETE \"My Sent\"").await;
}

pub async fn test_concurrent_create(test: &TestServer) {
    println!("Running concurrent mailbox create tests...");

    const SESSIONS: usize = 10;
    let account = test.account("jdoe@example.com");
    let account_id = account.id().document_id();
    let mut sessions = Vec::with_capacity(SESSIONS);
    for _ in 0..SESSIONS {
        sessions.push(account.imap_client().await);
    }

    // CREATE from every session at once, a few times over
    for round in 0..3 {
        let name = format!("Raclette {round}");
        for imap in &mut sessions {
            imap.send(&format!("CREATE \"{name}\"")).await;
        }
        assert_eq!(
            count_ok(&mut sessions).await,
            1,
            "concurrent CREATE \"{name}\""
        );
        assert_eq!(mailboxes_named(test, account_id, &name).await, 1);
    }

    // RENAME of a different mailbox in every session to one name
    for (num, imap) in sessions.iter_mut().enumerate() {
        imap.send_ok(&format!("CREATE \"Comte {num}\"")).await;
    }
    for (num, imap) in sessions.iter_mut().enumerate() {
        imap.send(&format!("RENAME \"Comte {num}\" Comte")).await;
    }
    assert_eq!(count_ok(&mut sessions).await, 1, "concurrent RENAME");
    assert_eq!(mailboxes_named(test, account_id, "Comte").await, 1);

    // IMAP CREATE and JMAP Mailbox/set create at once
    let mut clients = Vec::with_capacity(SESSIONS);
    for _ in 0..SESSIONS {
        clients.push(account.jmap_client().await);
    }
    for imap in &mut sessions {
        imap.send("CREATE Emmental").await;
    }
    let jmap_created = futures::future::join_all(clients.iter().map(|client| {
        client.mailbox_create("Emmental", None::<String>, jmap_client::mailbox::Role::None)
    }))
    .await
    .into_iter()
    .filter(|result| result.is_ok())
    .count();
    assert_eq!(
        count_ok(&mut sessions).await + jmap_created,
        1,
        "concurrent IMAP and JMAP create"
    );
    assert_eq!(mailboxes_named(test, account_id, "Emmental").await, 1);

    // Clean up
    let imap = &mut sessions[0];
    for name in [
        "Raclette 0",
        "Raclette 1",
        "Raclette 2",
        "Comte",
        "Emmental",
    ] {
        imap.send_ok(&format!("DELETE \"{name}\"")).await;
    }
    for num in 0..SESSIONS {
        imap.send(&format!("DELETE \"Comte {num}\"")).await;
        imap.read(Type::Tagged).await;
    }
}

// How many sessions got OK; every other one must have got ALREADYEXISTS
async fn count_ok(sessions: &mut [ImapConnection]) -> usize {
    let mut ok = 0;
    for imap in sessions {
        let lines = imap.read(Type::Tagged).await;
        let last = lines.last().unwrap();
        if last.starts_with("_x OK") {
            ok += 1;
        } else {
            assert!(
                last.starts_with("_x NO [ALREADYEXISTS]"),
                "expected OK or NO [ALREADYEXISTS]: {lines:?}"
            );
        }
    }
    ok
}

async fn mailboxes_named(test: &TestServer, account_id: u32, path: &str) -> usize {
    test.server
        .get_cached_messages(account_id)
        .await
        .unwrap()
        .mailboxes
        .items
        .iter()
        .filter(|mailbox| mailbox.path == path)
        .count()
}
