/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! SMTP input as an inbound session reads it (crates/smtp/src/inbound/session.rs):
//! commands through `RequestReceiver`, then DATA, BDAT chunks, an AUTH
//! continuation line, or a refused line skipped to its end. The first byte
//! picks how the rest is split into reads, so commands and dot-stuffing that
//! straddle reads are exercised too.

#![no_main]

use libfuzzer_sys::fuzz_target;
use smtp_proto::{
    Error, Request,
    request::receiver::{
        BdatReceiver, DataReceiver, DummyDataReceiver, DummyLineReceiver, LineReceiver,
        RequestReceiver,
    },
};

const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

enum State {
    Request(RequestReceiver),
    Data(DataReceiver),
    Bdat(BdatReceiver),
    SkipData(DummyDataReceiver),
    Sasl(LineReceiver<()>),
    SkipLine(DummyLineReceiver),
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    let read_size = (first as usize % 97) + 1;
    let mut state = State::Request(RequestReceiver::default());
    let mut message: Vec<u8> = Vec::new();
    let mut skip_rest = false;

    for read in input.chunks(read_size) {
        let mut iter = read.iter();
        let mut stalled = 0u32;
        loop {
            let left = iter.len();
            match &mut state {
                State::Request(receiver) => {
                    if std::mem::take(&mut skip_rest) {
                        let mut rest = DummyLineReceiver::default();
                        if !rest.ingest(&mut iter) {
                            state = State::SkipLine(rest);
                            continue;
                        }
                    }
                    let line_start = iter.as_slice();
                    let result = receiver.ingest(&mut iter);
                    skip_rest = matches!(
                        &result,
                        Err(err) if !matches!(
                            err,
                            Error::NeedsMoreData { .. } | Error::ResponseTooLong
                        )
                    ) && line_start[..line_start.len() - iter.as_slice().len()].last()
                        != Some(&b'\n');
                    match result {
                        Ok(Request::Data) => {
                            message.clear();
                            state = State::Data(DataReceiver::new());
                        }
                        Ok(Request::Bdat { chunk_size, is_last }) => {
                            state = if chunk_size.saturating_add(message.len()) < MAX_MESSAGE_SIZE
                            {
                                message.reserve(chunk_size.min(iter.len()));
                                State::Bdat(BdatReceiver::new(chunk_size, is_last))
                            } else {
                                message.clear();
                                State::SkipData(DummyDataReceiver::new_bdat(chunk_size))
                            };
                        }
                        Ok(Request::Auth { .. }) => {
                            state = State::Sasl(LineReceiver::new(()));
                        }
                        Ok(request) => {
                            let _ = request.name();
                            let _ = request.into_owned();
                        }
                        Err(Error::NeedsMoreData { .. }) => break,
                        Err(_) => {}
                    }
                }
                State::Data(receiver) => {
                    if receiver.ingest(&mut iter, &mut message) {
                        message.clear();
                        state = State::Request(RequestReceiver::default());
                    } else if message.len() > MAX_MESSAGE_SIZE {
                        let skip = DummyDataReceiver::new_data(receiver);
                        message.clear();
                        state = State::SkipData(skip);
                    } else {
                        break;
                    }
                }
                State::Bdat(receiver) => {
                    if receiver.ingest(&mut iter, &mut message) {
                        state = State::Request(RequestReceiver::default());
                    } else {
                        break;
                    }
                }
                State::SkipData(receiver) => {
                    if receiver.ingest(&mut iter) {
                        state = State::Request(RequestReceiver::default());
                    } else {
                        break;
                    }
                }
                State::Sasl(receiver) => {
                    if receiver.ingest(&mut iter) {
                        let _ = std::str::from_utf8(&receiver.buf);
                        state = State::Request(RequestReceiver::default());
                    } else {
                        break;
                    }
                }
                State::SkipLine(receiver) => {
                    if receiver.ingest(&mut iter) {
                        state = State::Request(RequestReceiver::default());
                    } else {
                        break;
                    }
                }
            }
            // The session loops until the parser asks for more data; one
            // that keeps answering without reading would spin it forever
            if iter.len() == left {
                stalled += 1;
                assert!(stalled < 64, "parser made no progress");
            } else {
                stalled = 0;
            }
        }
    }
});
