/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{
    Email, Recipient, SpamFilterContext, SpamFilterInput, SpamFilterOutput, SpamFilterResult,
    TextPart,
};
use common::{Server, config::mailstore::spamfilter::Location};
use mail_parser::{Header, parsers::MessageStream};
use std::{
    borrow::Cow,
    hash::{Hash, Hasher},
};

use store::ahash::{AHashMap, AHashSet};

pub mod classifier;
pub mod date;
pub mod dmarc;
pub mod domain;
pub mod ehlo;
pub mod from;
pub mod headers;
pub mod html;
pub mod init;
pub mod ip;
pub mod llm; // inbuxa: AI spam classification
pub mod messageid;
pub mod mime;
mod mime_types;
pub mod pyzor;
pub mod qr; // inbuxa: #401, links in QR codes
pub mod received;
pub mod recipient;
pub mod replyto;
pub mod rules;
pub mod score;
pub mod subject;
pub mod url;

impl SpamFilterInput<'_> {
    pub fn header_as_address(&self, header: &Header<'_>) -> Option<Cow<'_, str>> {
        self.message
            .raw_message()
            .get(header.offset_start as usize..header.offset_end as usize)
            .map(|bytes| MessageStream::new(bytes).parse_address())
            .and_then(|addr| addr.into_address())
            .and_then(|addr| addr.into_list().into_iter().next())
            .and_then(|addr| addr.address)
    }
}

// inbuxa: how many domains one check of a message looks up as local or trusted
const MAX_TRUST_LOOKUPS: usize = 50;

// inbuxa: whether domains are local or trusted: each looked up once, and no more
// than MAX_TRUST_LOOKUPS of them. A message can name tens of thousands, and its
// sender waits for the answer meanwhile.
pub(crate) struct DomainTrust<'x> {
    server: &'x Server,
    span_id: u64,
    known: AHashMap<String, bool>,
}

impl<'x> DomainTrust<'x> {
    pub fn new(server: &'x Server, span_id: u64) -> Self {
        Self {
            server,
            span_id,
            known: AHashMap::new(),
        }
    }

    /// `None` when the limit was reached before this domain was looked up.
    pub async fn is_trusted(&mut self, domain: &str) -> Option<bool> {
        if let Some(trusted) = self.known.get(domain) {
            return Some(*trusted);
        }
        if self.known.len() >= MAX_TRUST_LOOKUPS {
            return None;
        }
        let trusted = is_trusted_domain(self.server, domain, self.span_id).await;
        self.known.insert(domain.to_string(), trusted);
        Some(trusted)
    }
}

impl SpamFilterInput<'_> {
    // inbuxa: as sets, asked once for each of up to 65,535 parts
    pub fn body_parts(&self) -> AHashSet<u32> {
        self.message
            .text_body
            .iter()
            .chain(self.message.html_body.iter())
            .copied()
            .collect()
    }

    pub fn attachment_parts(&self) -> AHashSet<u32> {
        self.message.attachments.iter().copied().collect()
    }
}

impl SpamFilterOutput<'_> {
    // inbuxa: compared with every address and link of the message
    pub fn recipient_addresses(&self) -> AHashSet<&Email> {
        self.all_recipients().map(|rcpt| &rcpt.email).collect()
    }

    pub fn recipient_domains(&self) -> AHashSet<&str> {
        self.all_recipients()
            .map(|rcpt| rcpt.email.domain_part.sld_or_default())
            .collect()
    }

    pub fn all_recipients(&self) -> impl Iterator<Item = &Recipient> {
        self.recipients_to
            .iter()
            .chain(self.recipients_cc.iter())
            .chain(self.recipients_bcc.iter())
    }
}

impl SpamFilterContext<'_> {
    pub fn text_body(&self) -> Option<&str> {
        self.input
            .message
            .text_body
            .first()
            .or_else(|| self.input.message.html_body.first())
            .and_then(|idx| self.output.text_parts.get(*idx as usize))
            .and_then(|part| match part {
                TextPart::Plain { text_body, .. } => Some(*text_body),
                TextPart::Html { text_body, .. } => Some(text_body.as_str()),
                TextPart::None => None,
            })
    }
}

impl SpamFilterResult {
    pub fn add_tag(&mut self, tag: impl Into<String>) {
        self.tags.insert(tag.into());
    }

    pub fn has_tag(&self, tag: impl AsRef<str>) -> bool {
        self.tags.contains(tag.as_ref())
    }
}

#[derive(Debug)]
pub struct ElementLocation<T> {
    pub element: T,
    pub location: Location,
}

impl<T: Hash> Hash for ElementLocation<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.element.hash(state);
    }
}

impl<T: PartialEq> PartialEq for ElementLocation<T> {
    fn eq(&self, other: &Self) -> bool {
        self.element.eq(&other.element)
    }
}

impl<T: Eq> Eq for ElementLocation<T> {}

impl<T> ElementLocation<T> {
    pub fn new(element: T, location: impl Into<Location>) -> Self {
        Self {
            element,
            location: location.into(),
        }
    }
}

pub(crate) async fn is_trusted_domain(server: &Server, domain: &str, span_id: u64) -> bool {
    if let Some(store) = server.get_lookup_store("trusted-domains") {
        match store.key_exists(domain).await {
            Ok(true) => return true,
            Ok(false) => (),
            Err(err) => {
                trc::error!(err.span_id(span_id).caused_by(trc::location!()));
            }
        }
    }

    match server.domain(domain).await {
        Ok(result) => result.is_some(),
        Err(err) => {
            trc::error!(err.span_id(span_id).caused_by(trc::location!()));
            false
        }
    }
}

pub(crate) async fn is_url_redirector(server: &Server, url: &str, span_id: u64) -> bool {
    if let Some(store) = server.get_lookup_store("url-redirectors") {
        match store.key_exists(url).await {
            Ok(result) => result,
            Err(err) => {
                trc::error!(err.span_id(span_id).caused_by(trc::location!()));
                false
            }
        }
    } else {
        false
    }
}
