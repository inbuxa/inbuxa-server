/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A JMAP API request body (POST /jmap) and a JMAP-over-WebSocket message,
//! through crates/jmap-proto's parsers: every method's arguments are
//! deserialized there, before any account is looked at.

#![no_main]

use jmap_proto::request::{Request, websocket::WebSocketMessage};
use libfuzzer_sys::fuzz_target;

const MAX_CALLS: usize = 16;
const MAX_SIZE: usize = 10 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    let _ = Request::parse(data, MAX_CALLS, MAX_SIZE);
    let _ = WebSocketMessage::parse(data, MAX_CALLS, MAX_SIZE);
});
