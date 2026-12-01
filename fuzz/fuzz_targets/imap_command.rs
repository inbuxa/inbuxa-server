/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! IMAP input as a session reads it (crates/imap/src/core/client.rs): the
//! imap-proto `Receiver`, with the request size a client has before sign-in,
//! then each command's own argument parser from crates/imap-proto/src/parser.
//! The first byte picks how the rest is split into reads, IMAP4rev1 or
//! IMAP4rev2, and UTF8=ACCEPT on or off.

#![no_main]

use imap_proto::{
    Command,
    protocol::ProtocolVersion,
    receiver::{Error, PRE_AUTH_MAX_REQUEST_SIZE, Receiver, Request},
};
use libfuzzer_sys::fuzz_target;

fn parse_arguments(request: Request<Command>, version: ProtocolVersion, is_utf8: bool) {
    match request.command {
        Command::Authenticate => drop(request.parse_authenticate()),
        Command::Login => drop(request.parse_login()),
        Command::Enable => drop(request.parse_enable()),
        Command::Select | Command::Examine => drop(request.parse_select(is_utf8)),
        Command::Create => drop(request.parse_create(is_utf8)),
        Command::Delete => drop(request.parse_delete(is_utf8)),
        Command::Rename => drop(request.parse_rename(is_utf8)),
        Command::Subscribe | Command::Unsubscribe => drop(request.parse_subscribe(is_utf8)),
        Command::List => drop(request.parse_list(is_utf8)),
        Command::Lsub => drop(request.parse_lsub(is_utf8)),
        Command::Status => drop(request.parse_status(is_utf8)),
        Command::Append => drop(request.parse_append(is_utf8)),
        Command::Search(_) => drop(request.parse_search(version)),
        Command::Fetch(_) => drop(request.parse_fetch()),
        Command::Store(_) => drop(request.parse_store()),
        Command::Copy(_) | Command::Move(_) => drop(request.parse_copy_move(is_utf8)),
        Command::Sort(_) => drop(request.parse_sort()),
        Command::Thread(_) => drop(request.parse_thread()),
        Command::SetAcl
        | Command::DeleteAcl
        | Command::GetAcl
        | Command::ListRights
        | Command::MyRights => drop(request.parse_acl(is_utf8)),
        Command::GetQuota => drop(request.parse_get_quota()),
        Command::GetQuotaRoot => drop(request.parse_get_quota_root(is_utf8)),
        Command::UidBatches => drop(request.parse_uidbatches()),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    let read_size = ((first >> 2) as usize % 61) + 1;
    let version = if first & 1 == 0 {
        ProtocolVersion::Rev1
    } else {
        ProtocolVersion::Rev2
    };
    let is_utf8 = first & 2 != 0;
    let mut receiver = Receiver::<Command>::with_max_request_size(PRE_AUTH_MAX_REQUEST_SIZE);

    for read in input.chunks(read_size) {
        let mut bytes = read.iter();
        let mut stalled = 0u32;
        loop {
            let left = bytes.len();
            match receiver.parse(&mut bytes) {
                Ok(request) => parse_arguments(request, version, is_utf8),
                Err(Error::NeedsMoreData) | Err(Error::NeedsLiteral { .. }) => break,
                // The session answers the error and drops the rest of the read
                Err(Error::Error { .. }) => break,
            }
            // The session loops until the parser asks for more data; one
            // that keeps answering without reading would spin it forever
            if bytes.len() == left {
                stalled += 1;
                assert!(stalled < 64, "parser made no progress");
            } else {
                stalled = 0;
            }
        }
    }
});
