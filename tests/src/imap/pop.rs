/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::utils::{
    imap::{AssertResult, Type},
    pop3::{Pop3Connection, ResponseType},
    server::TestServer,
    smtp::SmtpConnection,
};
use imap_proto::ResponseType as ImapResponseType;
use registry::schema::{prelude::Property, structs::Imap};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

pub async fn test(test: &TestServer) {
    println!("Running POP3 tests...");

    // Send 3 test emails
    for i in 0..3 {
        let mut lmtp = SmtpConnection::connect().await;
        lmtp.ingest(
            "bill@example.com",
            &["popper@example.com"],
            &format!(
                concat!(
                    "From: bill@example.com\r\n",
                    "To: popper@example.com\r\n",
                    "Subject: TPS Report {}\r\n",
                    "X-Spam-Status: No\r\n",
                    "\r\n",
                    "I'm going to need those TPS {} reports ASAP.\r\n",
                    "..\r\n",
                    "So, if you could do that, that'd be great."
                ),
                i, i
            ),
        )
        .await;
    }

    // Connect to POP3
    let account = test.account("popper@example.com");
    let mut pop3 = Pop3Connection::connect().await;

    // Capabilities
    pop3.send("CAPA").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("SASL PLAIN")
        .assert_contains("IMPLEMENTATION");

    // Noop
    pop3.send("NOOP").await;
    pop3.assert_read(ResponseType::Ok).await;

    // Authenticate user/pass
    pop3.send("PASS secret").await;
    pop3.assert_read(ResponseType::Err).await;
    pop3.send("USER popper@example.com").await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send("PASS wrong_secret").await;
    pop3.assert_read(ResponseType::Err).await;
    pop3.send("USER popper@example.com").await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send(&format!("PASS {}", account.secret())).await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send("QUIT").await;

    // Authenticate using AUTH PLAIN
    let mut pop3 = Pop3Connection::connect().await;
    pop3.authenticate(account.name(), account.secret()).await;

    // STAT
    pop3.send("STAT").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 3 609");

    // UTF8
    pop3.send("UTF8").await;
    pop3.assert_read(ResponseType::Ok).await;

    // LIST
    pop3.send("LIST").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("+OK 3 messages")
        .assert_contains("1 203")
        .assert_contains("2 203")
        .assert_contains("3 203");
    pop3.send("LIST 2").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 2 203");

    // UIDL
    pop3.send("UIDL").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("+OK 3 messages")
        .assert_contains("1 ")
        .assert_contains("2 ")
        .assert_contains("3 ");
    pop3.send("UIDL 2").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 2 ");

    // RETR
    pop3.send("RETR 1").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("+OK 203 octets")
        .assert_contains("I'm going to need those TPS 0 reports ASAP.")
        .assert_contains("So, if you could do that, that'd be great.");
    pop3.send("RETR 3").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("+OK 203 octets")
        .assert_contains("I'm going to need those TPS 2 reports ASAP.")
        .assert_contains("So, if you could do that, that'd be great.");
    pop3.send("RETR 4").await;
    pop3.assert_read(ResponseType::Err).await;

    // TOP
    pop3.send("TOP 1 0").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("Subject: TPS Report 0")
        .assert_contains("X-Spam-Status: No")
        .assert_not_contains("I'm going to need those TPS 0 reports ASAP.");
    pop3.send("TOP 1 1").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("Subject: TPS Report 0")
        .assert_contains("I'm going to need those TPS 0 reports ASAP.")
        .assert_not_contains("So, if you could do that, that'd be great.");
    pop3.send("TOP 3 0").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("Subject: TPS Report 2")
        .assert_not_contains("I'm going to need those TPS 2 reports ASAP.");
    pop3.send("TOP 3 100").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("+OK 203 octets")
        .assert_contains("Subject: TPS Report 2")
        .assert_contains("I'm going to need those TPS 2 reports ASAP.")
        .assert_contains("So, if you could do that, that'd be great.");
    pop3.send("TOP 4 1").await;
    pop3.assert_read(ResponseType::Err).await;

    // inbuxa: message numbers start at 1, there is no message 0
    for cmd in ["LIST 0", "UIDL 0", "RETR 0", "TOP 0 0", "DELE 0"] {
        pop3.send(cmd).await;
        pop3.assert_read(ResponseType::Err).await;
    }

    // DELE + RSET + QUIT (should not delete messages)
    pop3.send("DELE 1").await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send("DELE 4").await;
    pop3.assert_read(ResponseType::Err).await;

    // inbuxa: a message marked as deleted is not listed, counted or served,
    // and the others keep their numbers
    for cmd in ["LIST 1", "UIDL 1", "RETR 1", "TOP 1 0", "DELE 1"] {
        pop3.send(cmd).await;
        pop3.assert_read(ResponseType::Err).await;
    }
    pop3.send("STAT").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 2 406");
    for cmd in ["LIST", "UIDL"] {
        pop3.send(cmd).await;
        let lines = pop3
            .assert_read(ResponseType::Multiline)
            .await
            .assert_contains("+OK 2 messages");
        let numbers = lines[1..lines.len() - 1]
            .iter()
            .map(|line| line.split_once(' ').unwrap().0)
            .collect::<Vec<_>>();
        assert_eq!(numbers, ["2", "3"], "{cmd}: {lines:?}");
    }
    pop3.send("LIST 2").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 2 203");

    pop3.send("RSET").await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send("LIST 1").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 1 203");
    pop3.send("STAT").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 3 609");
    pop3.send("QUIT").await;
    let mut pop3 = Pop3Connection::connect().await;
    pop3.authenticate(account.name(), account.secret()).await;
    pop3.send("STAT").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 3 609");

    // DELE + QUIT (should delete messages)
    pop3.send("DELE 2").await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send("QUIT").await;
    pop3.assert_read(ResponseType::Ok).await;
    let mut pop3 = Pop3Connection::connect().await;
    pop3.authenticate(account.name(), account.secret()).await;
    pop3.send("STAT").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 2 406");
    pop3.send("TOP 1 4").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("TPS Report 0");
    pop3.send("TOP 2 4").await;
    pop3.assert_read(ResponseType::Multiline)
        .await
        .assert_contains("TPS Report 2");

    // inbuxa: DELE takes a message out of the Inbox only: the first is in another
    // folder too, and the second is moved to one while the session is open
    let mut imap = account.imap_client().await;
    imap.send_ok("CREATE \"Filed\"").await;
    imap.send_ok("SELECT INBOX").await;
    imap.send_ok("COPY 1 \"Filed\"").await;
    imap.send_ok("MOVE 2 \"Filed\"").await;

    // DELE using pipelining
    pop3.send("DELE 1\r\nDELE 2").await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.assert_read(ResponseType::Ok).await;
    pop3.send("QUIT").await;
    pop3.assert_read(ResponseType::Ok).await;
    let mut pop3 = Pop3Connection::connect().await;
    pop3.authenticate(account.name(), account.secret()).await;
    pop3.send("STAT").await;
    pop3.assert_read(ResponseType::Ok)
        .await
        .assert_contains("+OK 0 0");
    pop3.send("QUIT").await;
    imap.send("STATUS \"Filed\" (MESSAGES)").await;
    imap.assert_read(Type::Tagged, ImapResponseType::Ok)
        .await
        .assert_contains("MESSAGES 2");
    imap.send_ok("DELETE \"Filed\"").await;

    // inbuxa: with plain-text sign-in turned off, a clear-text connection is
    // offered no mechanism and accepts none, bearer tokens included
    let admin = test.account("admin@example.com");
    admin
        .registry_update_setting(
            Imap {
                allow_plain_text_auth: false,
                ..Default::default()
            },
            &[Property::AllowPlainTextAuth],
        )
        .await;
    admin.reload_settings().await;

    let (rx, mut tx) = TcpStream::connect("127.0.0.1:4111")
        .await
        .unwrap()
        .into_split();
    let mut rx = BufReader::new(rx).lines();
    assert!(rx.next_line().await.unwrap().unwrap().starts_with("+OK"));
    tx.write_all(b"CAPA\r\n").await.unwrap();
    let mut capa = Vec::new();
    loop {
        let line = rx.next_line().await.unwrap().unwrap();
        if line == "." {
            break;
        }
        capa.push(line);
    }
    assert!(
        !capa.iter().any(|l| l.starts_with("SASL") || l == "USER"),
        "clear-text CAPA offered sign-in: {capa:?}"
    );
    for mechanism in ["OAUTHBEARER", "XOAUTH2", "PLAIN"] {
        tx.write_all(format!("AUTH {mechanism}\r\n").as_bytes())
            .await
            .unwrap();
        let line = rx.next_line().await.unwrap().unwrap();
        assert!(
            line.starts_with("-ERR") && line.contains("plain-text"),
            "clear-text AUTH {mechanism} was not refused: {line}"
        );
    }

    admin
        .registry_update_setting(
            Imap {
                allow_plain_text_auth: true,
                ..Default::default()
            },
            &[Property::AllowPlainTextAuth],
        )
        .await;
    admin.reload_settings().await;
}

// inbuxa: a POP3 session open when the server shuts down gets a POP3 -ERR,
// not the IMAP "* BYE". Shuts the test server's listeners down, so it runs
// last.
pub async fn test_shutdown(test: &TestServer) {
    println!("Running POP3 shutdown test...");

    let mut pop3 = Pop3Connection::connect().await;
    test.shutdown();
    pop3.assert_read(ResponseType::Err)
        .await
        .assert_contains("-ERR Server shutting down.");
}
