/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! A full message parse with the vendored mail-parser, as delivery and
//! IMAP APPEND do, then the accessors that decode lazily: header values,
//! addresses, dates, text and HTML bodies (with conversion between them),
//! attachments and nested messages.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mail_parser::{MessageParser, MimeHeaders};

fn walk(message: &mail_parser::Message<'_>, depth: usize) {
    let _ = message.subject();
    let _ = message.from();
    let _ = message.to();
    let _ = message.cc();
    let _ = message.date();
    let _ = message.message_id();
    let _ = message.in_reply_to();
    let _ = message.references();
    let _ = message.received();
    for header in message.headers() {
        let _ = header.name();
        let _ = header.value();
    }
    for idx in 0..message.text_body_count().min(8) {
        let _ = message.body_text(idx);
    }
    for idx in 0..message.html_body_count().min(8) {
        let _ = message.body_html(idx);
    }
    let _ = message.body_preview(256);
    for part in message.parts.iter().take(64) {
        let _ = part.content_type();
        let _ = part.content_disposition();
        let _ = part.attachment_name();
        let _ = part.contents().len();
        let _ = part.text_contents();
    }
    if depth < 3 {
        for attachment in message.attachments().take(16) {
            if let Some(nested) = attachment.message() {
                walk(nested, depth + 1);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Some(message) = MessageParser::default().parse(data) {
        walk(&message, 0);
    }
    let _ = MessageParser::new().parse_headers(data);
});
