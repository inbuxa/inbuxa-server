/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! POP3 input as a session reads it: crates/pop3's request `Parser`,
//! compiled in from its source file (the pop3 crate itself pulls in the
//! whole server). The first byte picks how the rest is split into reads.

#![no_main]

#[allow(dead_code, clippy::all)]
#[path = "../../crates/pop3/src/protocol/mod.rs"]
mod protocol;

use libfuzzer_sys::fuzz_target;
use protocol::request::{Error, Parser};

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    let read_size = (first as usize % 61) + 1;
    let mut parser = Parser::default();

    for read in input.chunks(read_size) {
        let mut bytes = read.iter();
        let mut stalled = 0u32;
        loop {
            let left = bytes.len();
            match parser.parse(&mut bytes) {
                Ok(_) | Err(Error::Parse(_)) => {}
                Err(Error::NeedsMoreData) => break,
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
