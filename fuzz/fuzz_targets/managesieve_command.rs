/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! ManageSieve input as a session reads it (crates/managesieve/src/core):
//! the imap-proto `Receiver` with ManageSieve's command set, no bracket
//! tokens, and the pre-sign-in request size. The command table below is
//! ManageSieve's `CommandParser`; the managesieve crate itself pulls in the
//! whole server, so it is mirrored here rather than linked.

#![no_main]

use imap_proto::receiver::{
    CommandParser, Error, PRE_AUTH_MAX_REQUEST_SIZE, Receiver, State, Token,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Command {
    Authenticate,
    StartTls,
    Logout,
    Capability,
    HaveSpace,
    PutScript,
    ListScripts,
    SetActive,
    GetScript,
    DeleteScript,
    RenameScript,
    CheckScript,
    #[default]
    Noop,
    Unauthenticate,
}

impl CommandParser for Command {
    fn parse(value: &[u8], _is_uid: bool) -> Option<Self> {
        match value {
            b"AUTHENTICATE" => Some(Command::Authenticate),
            b"STARTTLS" => Some(Command::StartTls),
            b"LOGOUT" => Some(Command::Logout),
            b"CAPABILITY" => Some(Command::Capability),
            b"HAVESPACE" => Some(Command::HaveSpace),
            b"PUTSCRIPT" => Some(Command::PutScript),
            b"LISTSCRIPTS" => Some(Command::ListScripts),
            b"SETACTIVE" => Some(Command::SetActive),
            b"GETSCRIPT" => Some(Command::GetScript),
            b"DELETESCRIPT" => Some(Command::DeleteScript),
            b"RENAMESCRIPT" => Some(Command::RenameScript),
            b"CHECKSCRIPT" => Some(Command::CheckScript),
            b"NOOP" => Some(Command::Noop),
            b"UNAUTHENTICATE" => Some(Command::Unauthenticate),
            _ => None,
        }
    }

    fn tokenize_brackets(&self) -> bool {
        false
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    let read_size = (first as usize % 61) + 1;
    let mut receiver = Receiver::<Command>::with_max_request_size(PRE_AUTH_MAX_REQUEST_SIZE)
        .with_start_state(State::Command { is_uid: false });

    for read in input.chunks(read_size) {
        let mut bytes = read.iter();
        let mut stalled = 0u32;
        loop {
            let left = bytes.len();
            match receiver.parse(&mut bytes) {
                Ok(request) => {
                    for token in request.tokens {
                        let _ = token.unwrap_string();
                    }
                }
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
    let _ = Token::Argument(input.to_vec()).unwrap_string();
});
