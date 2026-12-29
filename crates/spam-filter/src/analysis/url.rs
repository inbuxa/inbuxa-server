/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{ElementLocation, is_trusted_domain, is_url_redirector};
use crate::modules::dnsbl::check_dnsbl;
use crate::modules::expression::StringResolver;
use crate::modules::html::SRC;
use crate::{
    Hostname, SpamFilterContext, TextPart,
    modules::html::{A, HREF, HtmlToken},
};
use common::Server;
use common::config::mailstore::spamfilter::{Element, IpResolver, Location};
use common::network::public_only::has_public_host;
use common::scripts::IsMixedCharset;
use common::scripts::functions::unicode::CharUtils;
use hyper::{Uri, header::LOCATION};
use nlp::tokenizers::types::TokenType;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::{borrow::Cow, future::Future, time::Duration};

const HTTPS_SCHEME: &str = "https://";

// inbuxa: the most redirector lookups one message can cause
const MAX_REDIRECT_LOOKUPS: usize = 10;

// inbuxa: the most distinct names one message's URLs can have looked up
// for the homograph check. Each lookup is one or two DNS queries at a name
// the sender picks, and every distinct non-ASCII host used to cause one, so
// a message listing a million of them made up to two million queries.
const MAX_HOMOGRAPH_LOOKUPS: usize = 10;

// inbuxa: the most distinct link domains (by registrable domain) one
// message can have looked up as local or trusted, and as URL redirectors.
// A trust lookup is a lookup-store probe and, for a name the server hasn't
// seen, up to two registry reads; they ran one after the other for every
// distinct domain, so a message listing 100,000 link domains made that many
// reads inside the DATA reply. 50 is the default DNSBL domain limit. A
// message with more domains has the rest treated as not trusted and not
// redirectors; their DNSBL checks stay within the DNSBL limits.
const MAX_LINK_DOMAIN_LOOKUPS: usize = 50;
// inbuxa: how many different links of one message are looked at
const MAX_LINKS: usize = 10_000;

// inbuxa: how many of those trust lookups run at once
const LINK_DOMAIN_LOOKUP_CONCURRENCY: usize = 8;

// inbuxa: the ASCII names whose existence the homograph check looks up for
// one message: each only once, and no more than MAX_HOMOGRAPH_LOOKUPS
#[derive(Default)]
pub(crate) struct HomographLookups {
    names: HashSet<String>,
}

impl HomographLookups {
    // The name to look up for a non-ASCII host, if it reads as a different
    // ASCII name and the message's lookups aren't used up
    pub(crate) fn next(&mut self, fqdn: &str) -> Option<String> {
        if self.names.len() >= MAX_HOMOGRAPH_LOOKUPS {
            return None;
        }
        let cured = decancer::cure(fqdn, decancer::Options::default())
            .ok()?
            .to_string();
        (cured != fqdn && self.names.insert(cured.clone())).then_some(cured)
    }
}

// inbuxa: the distinct registrable domains of a message's links to look up,
// those of explicit links first, MAX_LINK_DOMAIN_LOOKUPS at most
fn link_domains<'x>(urls: &'x HashSet<ElementLocation<UrlParts<'static>>>) -> Vec<&'x str> {
    let mut domains = Vec::new();
    let mut seen = HashSet::new();
    for explicit in [true, false] {
        for url in urls {
            if domains.len() >= MAX_LINK_DOMAIN_LOOKUPS {
                return domains;
            }
            if url.element.is_explicit_link() == explicit
                && let Some(url_parsed) = &url.element.url_parsed
            {
                let host_sld = url_parsed.host.sld_or_default();
                if seen.insert(host_sld) {
                    domains.push(host_sld);
                }
            }
        }
    }
    domains
}

// inbuxa: the domains that are local or trusted, a few looked up at a time
async fn trusted_link_domains<'x, F, Fut>(domains: &[&'x str], is_trusted: F) -> HashSet<&'x str>
where
    F: Fn(&'x str) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut trusted = HashSet::new();
    for chunk in domains.chunks(LINK_DOMAIN_LOOKUP_CONCURRENCY) {
        let answers =
            futures::future::join_all(chunk.iter().map(|domain| is_trusted(domain))).await;
        trusted.extend(
            chunk
                .iter()
                .zip(answers)
                .filter_map(|(domain, trusted)| trusted.then_some(*domain)),
        );
    }
    trusted
}

// inbuxa: whether a link domain is a URL redirector, asked once per domain
// (upstream asked once per URL) and only for the domains link_domains picked
struct RedirectorLookups<'x> {
    answers: HashMap<&'x str, Option<bool>>,
}

impl<'x> RedirectorLookups<'x> {
    fn new(domains: &[&'x str]) -> Self {
        Self {
            answers: domains.iter().map(|domain| (*domain, None)).collect(),
        }
    }

    // The answer for a domain without asking: known already, or no for a
    // domain that isn't to be looked up. None when it should be asked.
    fn known(&self, domain: &str) -> Option<bool> {
        match self.answers.get(domain) {
            Some(answer) => *answer,
            None => Some(false),
        }
    }

    fn insert(&mut self, domain: &str, answer: bool) {
        if let Some(known) = self.answers.get_mut(domain) {
            *known = Some(answer);
        }
    }
}

pub trait SpamFilterAnalyzeUrl: Sync + Send {
    fn spam_filter_analyze_url(
        &self,
        ctx: &mut SpamFilterContext<'_>,
    ) -> impl Future<Output = ()> + Send;
}

#[derive(Clone, Debug)]
pub struct UrlParts<'x> {
    pub url: String,
    pub url_original: Cow<'x, str>,
    pub url_parsed: Option<UrlParsed>,
    pub has_scheme: bool,
}

#[derive(Clone, Debug)]
pub struct UrlParsed {
    pub parts: Uri,
    pub host: Hostname,
}

impl SpamFilterAnalyzeUrl for Server {
    async fn spam_filter_analyze_url(&self, ctx: &mut SpamFilterContext<'_>) {
        // Extract URLs
        let mut urls: HashSet<ElementLocation<UrlParts<'static>>> = HashSet::new();
        let mut inferred_urls: HashSet<ElementLocation<UrlParts<'static>>> = HashSet::new();
        for token in &ctx.output.subject_tokens {
            if let TokenType::Url(url) | TokenType::UrlNoScheme(url) = token {
                collect_url(
                    &mut urls,
                    &mut inferred_urls,
                    url.to_owned(),
                    Location::HeaderSubject,
                );
            }
        }
        let recipient_domains = ctx.output.recipient_domains();
        let body_parts = ctx.input.body_parts();
        for (part_id, part) in ctx.output.text_parts.iter().enumerate() {
            let part_id = part_id as u32;
            let is_body = body_parts.contains(&part_id);
            let text_location = if is_body {
                Location::BodyText
            } else {
                Location::Attachment
            };

            let tokens = match part {
                TextPart::Plain { tokens, .. } => tokens,
                TextPart::Html {
                    html_tokens,
                    tokens,
                    ..
                } => {
                    for token in html_tokens {
                        if let HtmlToken::StartTag { attributes, .. } = token {
                            for (attr, value) in attributes {
                                match value {
                                    Some(value) if [HREF, SRC].contains(attr) => {
                                        collect_url(
                                            &mut urls,
                                            &mut inferred_urls,
                                            UrlParts::new(value.trim().to_string()),
                                            if is_body {
                                                Location::BodyHtml
                                            } else {
                                                Location::Attachment
                                            },
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    tokens
                }
                TextPart::None => &[][..],
            };

            for token in tokens {
                match token {
                    TokenType::Url(url) | TokenType::UrlNoScheme(url) => {
                        if !ctx.input.is_train
                            && is_body
                            && !ctx.result.has_tag("RCPT_DOMAIN_IN_BODY")
                            && let Some(url_parsed) = &url.url_parsed
                        {
                            let host = url_parsed.host.sld_or_default();
                            if recipient_domains.contains(host) {
                                ctx.result.add_tag("RCPT_DOMAIN_IN_BODY");
                            }
                        }

                        collect_url(&mut urls, &mut inferred_urls, url.to_owned(), text_location);
                    }
                    _ => {}
                }
            }

            if is_body && !ctx.input.is_train {
                let is_single = match part {
                    TextPart::Plain { tokens, .. } => is_single_url(tokens),
                    TextPart::Html {
                        html_tokens,
                        tokens,
                        ..
                    } => is_single_html_url(html_tokens, tokens),
                    TextPart::None => false,
                };

                if is_single {
                    ctx.result.add_tag("URL_ONLY");
                }
            }
        }

        urls.extend(inferred_urls);

        // inbuxa: #401, the web links in QR codes in the message's images go
        // through the same checks, at location qr_code
        if self.core.spam.scan_qr_codes {
            let images = super::qr::images(ctx);
            if !images.is_empty() {
                let found = tokio::task::spawn_blocking(move || super::qr::qr_urls(&images))
                    .await
                    .unwrap_or_default();
                if !found.is_empty() {
                    ctx.result.add_tag("QR_CODE_URL");
                    for url in found {
                        urls.insert(ElementLocation::new(UrlParts::new(url), Location::QrCode));
                    }
                }
            }
        }

        if !ctx.input.is_train {
            let mut redirected_urls = HashSet::new();
            let mut trusted_domains: HashSet<String> = HashSet::new();
            let mut redirect_lookups = 0;
            let span_id = ctx.input.span_id;

            // inbuxa: no more than MAX_LINK_DOMAIN_LOOKUPS domains, each once
            let lookup_domains = link_domains(&urls);
            trusted_domains.extend(
                trusted_link_domains(&lookup_domains, |domain| {
                    is_trusted_domain(self, domain, span_id)
                })
                .await
                .into_iter()
                .map(String::from),
            );
            let mut redirectors = RedirectorLookups::new(&lookup_domains);

            for url in &urls {
                for ch in url.element.url.chars() {
                    if ch.is_zwsp() {
                        ctx.result.add_tag("ZERO_WIDTH_SPACE_URL");
                    }

                    if ch.is_obscured() {
                        ctx.result.add_tag("SUSPICIOUS_URL");
                    }
                }

                // Skip non-URLs such as 'data:' and 'mailto:'
                if !url.element.url.contains("://") {
                    continue;
                }

                // Obtain parse url
                let url_parsed = if let Some(url_parsed) = &url.element.url_parsed {
                    url_parsed
                } else {
                    // URL could not be parsed
                    ctx.result.add_tag("UNPARSABLE_URL");
                    continue;
                };
                let host_sld = url_parsed.host.sld_or_default();

                // Skip local and trusted domains
                if trusted_domains.contains(host_sld) {
                    continue;
                }

                if let Some(ip) = url_parsed.host.ip {
                    // Check IP DNSBL
                    check_dnsbl(self, ctx, &IpResolver::new(ip), Element::Ip, url.location).await;
                } else if match redirectors.known(host_sld) {
                    Some(answer) => answer,
                    None => {
                        let answer = is_url_redirector(self, host_sld, span_id).await;
                        redirectors.insert(host_sld, answer);
                        answer
                    }
                } {
                    // Check for redirectors
                    ctx.result.add_tag("REDIRECTOR_URL");

                    if !ctx.result.has_tag("URL_REDIRECTOR_NESTED") {
                        let mut redirect_count = 1;
                        let mut url_redirect = url.element.request_url();

                        while redirect_count <= 3 && redirect_lookups < MAX_REDIRECT_LOOKUPS {
                            redirect_lookups += 1;
                            match http_get_header(
                                self,
                                &https_url(&url_redirect),
                                LOCATION,
                                Duration::from_secs(5),
                            )
                            .await
                            {
                                Ok(Some(location)) => {
                                    let location = UrlParts::new(location);
                                    if let Some(location_parsed) = &location.url_parsed {
                                        if is_url_redirector(
                                            self,
                                            location_parsed.host.sld_or_default(),
                                            ctx.input.span_id,
                                        )
                                        .await
                                        {
                                            url_redirect =
                                                Cow::Owned(location.request_url().into_owned());
                                            redirect_count += 1;
                                            continue;
                                        } else {
                                            if is_trusted_domain(
                                                self,
                                                location_parsed.host.sld_or_default(),
                                                ctx.input.span_id,
                                            )
                                            .await
                                            {
                                                trusted_domains.insert(
                                                    location_parsed.host.sld_or_default().into(),
                                                );
                                            }

                                            redirected_urls.insert(ElementLocation::new(
                                                location,
                                                url.location,
                                            ));
                                        }
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    trc::error!(err.span_id(ctx.input.span_id));
                                }
                            }
                            break;
                        }

                        if redirect_count > 3 {
                            ctx.result.add_tag("URL_REDIRECTOR_NESTED");
                        }
                    }
                }
            }

            urls.extend(redirected_urls);

            let mut homograph_lookups = HomographLookups::default();

            for (el, url_parsed) in urls.iter().filter_map(|el| {
                el.element
                    .url_parsed
                    .as_ref()
                    .map(|url_parsed| (el, url_parsed))
            }) {
                let host = &url_parsed.host;
                let is_explicit_link = el.element.is_explicit_link();

                if host.ip.is_none() {
                    if !host.fqdn.is_ascii() {
                        if !ctx.result.has_tag("HOMOGRAPH_URL")
                            && let Some(cured_host) = homograph_lookups.next(&host.fqdn)
                            && matches!(self.dns_exists_ip(&cured_host).await, Ok(true))
                        {
                            ctx.result.add_tag("HOMOGRAPH_URL");
                        }

                        if host.fqdn.is_mixed_charset() {
                            ctx.result.add_tag("MIXED_CHARSET_URL");
                        }
                    }

                    // Check Domain DNSBL
                    if is_explicit_link
                        && let Some(sld) = &host.sld
                        && !trusted_domains.contains(sld.as_str())
                    {
                        check_dnsbl(
                            self,
                            ctx,
                            &StringResolver(sld),
                            Element::Domain,
                            el.location,
                        )
                        .await;
                    }
                } else {
                    // URL is an ip address
                    ctx.result.add_tag("SUSPICIOUS_URL");
                }

                // Check URL DNSBL
                if is_explicit_link {
                    check_dnsbl(self, ctx, &el.element, Element::Url, el.location).await;
                }
            }
        }

        // Update context
        ctx.output.urls = urls;
    }
}

#[allow(unreachable_code)]
#[allow(unused_variables)]
async fn http_get_header(
    server: &Server,
    url: &str,
    header: hyper::header::HeaderName,
    timeout: Duration,
) -> trc::Result<Option<String>> {
    #[cfg(feature = "test_mode")]
    {
        // Like the real client, which only speaks https
        if !url.starts_with(HTTPS_SCHEME) {
            return Err(trc::SieveEvent::RuntimeError
                .into_err()
                .details("Redirector lookups are https only"));
        }

        return if url.contains("redirect.") {
            Ok(url.split_once("/?").unwrap().1.to_string().into())
        } else {
            Ok(None)
        };
    }
    // inbuxa: host names are checked when they resolve
    if !has_public_host(url) {
        return Ok(None);
    }

    server
        .core
        .spam
        .url_client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(|err| {
            // inbuxa: the URL under Url, where a key or token in it is masked
            trc::SieveEvent::RuntimeError
                .into_err()
                .http_reason(err)
                .details("Failed to send request")
        })
        .map(|response| {
            response
                .headers()
                .get(header)
                .and_then(|h| h.to_str().ok())
                .map(|h| h.to_string())
        })
}

/// Redirectors are asked over https only, so a plain http link is looked up
/// at its https address.
fn https_url(url: &str) -> Cow<'_, str> {
    match url.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("http://") => {
            Cow::Owned([HTTPS_SCHEME, &url[7..]].concat())
        }
        _ => Cow::Borrowed(url),
    }
}

fn collect_url(
    urls: &mut HashSet<ElementLocation<UrlParts<'static>>>,
    inferred_urls: &mut HashSet<ElementLocation<UrlParts<'static>>>,
    url: UrlParts<'static>,
    location: Location,
) {
    // inbuxa: each is checked against every rule
    if urls.len() + inferred_urls.len() >= MAX_LINKS {
        return;
    }
    if url.is_explicit_link() {
        urls.insert(ElementLocation::new(url, location));
    } else {
        inferred_urls.insert(ElementLocation::new(url, location));
    }
}

fn is_single_url<T, E, U, I>(tokens: &[TokenType<T, E, U, I>]) -> bool {
    let mut url_count = 0;
    let mut word_count = 0;

    for token in tokens {
        match token {
            TokenType::Alphabetic(_)
            | TokenType::Alphanumeric(_)
            | TokenType::Integer(_)
            | TokenType::Email(_)
            | TokenType::Float(_) => {
                word_count += 1;
            }
            TokenType::Url(_) | TokenType::UrlNoScheme(_) => {
                url_count += 1;
            }
            _ => {}
        }
    }

    url_count == 1 && word_count <= 1
}

fn is_single_html_url<T, E, U, I>(
    html_tokens: &[HtmlToken],
    tokens: &[TokenType<T, E, U, I>],
) -> bool {
    let mut url_count = 0;
    let mut word_count = 0;

    for token in tokens {
        match token {
            TokenType::Alphabetic(_)
            | TokenType::Alphanumeric(_)
            | TokenType::Integer(_)
            | TokenType::Email(_)
            | TokenType::Float(_) => {
                word_count += 1;
            }
            TokenType::Url(_) | TokenType::UrlNoScheme(_) => {
                url_count += 1;
            }
            _ => {}
        }
    }

    if word_count > 1 || url_count != 1 {
        return false;
    }

    url_count = 0;

    for token in html_tokens {
        if matches!(token, HtmlToken::StartTag { name, attributes, .. } if *name == A && attributes.iter().any(|(k, _)| *k == HREF))
        {
            url_count += 1;
        }
    }

    url_count == 1
}

impl PartialEq for UrlParts<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url
    }
}

impl Eq for UrlParts<'_> {}

impl Hash for UrlParts<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.url.hash(state);
    }
}

impl<'x> UrlParts<'x> {
    pub fn new(url: impl Into<Cow<'x, str>>) -> Self {
        let url_original = url.into();
        let url = url_original.trim().to_lowercase();

        Self {
            url_parsed: Self::parse(&url),
            url,
            url_original,
            has_scheme: true,
        }
    }

    pub fn no_scheme(url: impl Into<Cow<'x, str>>) -> Self {
        let url_original = url.into();
        let host = url_original.trim().to_lowercase();
        let mut url = String::with_capacity(HTTPS_SCHEME.len() + host.len());
        url.push_str(HTTPS_SCHEME);
        url.push_str(&host);

        Self {
            url_parsed: Self::parse(&url),
            url,
            url_original,
            has_scheme: false,
        }
    }

    pub fn is_explicit_link(&self) -> bool {
        self.has_scheme
            || self.url_original.contains(['/', '?'])
            || self
                .url_parsed
                .as_ref()
                .is_some_and(|url| url.host.fqdn.starts_with("www."))
    }

    pub fn request_url(&self) -> Cow<'_, str> {
        let url = self.url_original.trim();
        if self.has_scheme {
            Cow::Borrowed(url)
        } else {
            Cow::Owned([HTTPS_SCHEME, url].concat())
        }
    }

    fn parse(url: &str) -> Option<UrlParsed> {
        url.parse::<Uri>().ok().and_then(|parts| {
            parts
                .host()
                .map(Hostname::new)
                .map(|host| UrlParsed { host, parts })
        })
    }

    pub fn to_owned(&self) -> UrlParts<'static> {
        UrlParts {
            url: self.url.clone(),
            url_original: Cow::Owned(self.url_original.clone().into_owned()),
            url_parsed: self.url_parsed.clone(),
            has_scheme: self.has_scheme,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_url_keeps_case() {
        let url = UrlParts::new(" https://Bit.ly/3AbCdEf ");
        assert_eq!(url.url, "https://bit.ly/3abcdef");
        assert_eq!(url.request_url(), "https://Bit.ly/3AbCdEf");

        let url = UrlParts::no_scheme("Bit.ly/3AbCdEf");
        assert_eq!(url.url, "https://bit.ly/3abcdef");
        assert_eq!(url.request_url(), "https://Bit.ly/3AbCdEf");
    }

    // inbuxa: a message's URLs cause at most MAX_HOMOGRAPH_LOOKUPS homograph
    // lookups, each name once, however many non-ASCII hosts they name
    #[test]
    fn homograph_lookups_are_capped() {
        let mut lookups = HomographLookups::default();
        assert_eq!(lookups.next("ехаmрle.com").as_deref(), Some("example.com"));
        assert_eq!(lookups.next("ехаmрle.com"), None);
        assert_eq!(lookups.next("example.com"), None);

        let mut lookups = HomographLookups::default();
        let names = (0..1_000)
            .filter_map(|i| lookups.next(&format!("ехаmрle{i}.com")))
            .collect::<Vec<_>>();
        assert_eq!(
            names.len(),
            MAX_HOMOGRAPH_LOOKUPS,
            "{} lookups",
            names.len()
        );
        assert_eq!(names[0], "example0.com");
    }

    fn link_set(
        urls: impl IntoIterator<Item = String>,
    ) -> HashSet<ElementLocation<UrlParts<'static>>> {
        urls.into_iter()
            .map(|url| ElementLocation::new(UrlParts::new(url), Location::BodyText))
            .collect()
    }

    // inbuxa: #640 R-F21, however many link domains a message has, at most
    // MAX_LINK_DOMAIN_LOOKUPS of them are looked up as trusted and as
    // redirectors
    #[tokio::test]
    async fn link_domain_lookups_are_capped() {
        let urls = link_set((0..20_000).map(|i| format!("http://d{}.com/{i}", i / 2)));
        let domains = link_domains(&urls);
        assert_eq!(domains.len(), MAX_LINK_DOMAIN_LOOKUPS);

        let trust_lookups = std::sync::atomic::AtomicUsize::new(0);
        trusted_link_domains(&domains, |_| {
            trust_lookups.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async { false }
        })
        .await;

        let mut redirectors = RedirectorLookups::new(&domains);
        let mut redirector_lookups = 0;
        for url in &urls {
            let host_sld = url
                .element
                .url_parsed
                .as_ref()
                .unwrap()
                .host
                .sld_or_default();
            if redirectors.known(host_sld).is_none() {
                redirector_lookups += 1;
                redirectors.insert(host_sld, false);
            }
        }

        let trust_lookups = trust_lookups.into_inner();
        println!(
            "10,000 link domains: {trust_lookups} trust and {redirector_lookups} redirector lookups"
        );
        assert_eq!(trust_lookups, MAX_LINK_DOMAIN_LOOKUPS);
        assert_eq!(redirector_lookups, MAX_LINK_DOMAIN_LOOKUPS);
    }

    // inbuxa: a message with a few links has every domain looked up, as
    // before, each once however many links name it
    #[tokio::test]
    async fn few_link_domains_are_all_looked_up() {
        let urls = link_set(
            [
                "https://shop.example.com/a",
                "https://www.example.com/b",
                "https://bit.ly/x",
                "https://bit.ly/y",
                "https://local.test/",
            ]
            .map(String::from),
        );
        let mut domains = link_domains(&urls);
        domains.sort_unstable();
        assert_eq!(domains, ["bit.ly", "example.com", "local.test"]);

        let trusted =
            trusted_link_domains(&domains, |domain| async move { domain == "local.test" }).await;
        assert_eq!(trusted, HashSet::from(["local.test"]));

        let mut redirectors = RedirectorLookups::new(&domains);
        let mut lookups = 0;
        let mut found = Vec::new();
        for url in &urls {
            let host_sld = url
                .element
                .url_parsed
                .as_ref()
                .unwrap()
                .host
                .sld_or_default();
            let is_redirector = match redirectors.known(host_sld) {
                Some(answer) => answer,
                None => {
                    lookups += 1;
                    let answer = host_sld == "bit.ly";
                    redirectors.insert(host_sld, answer);
                    answer
                }
            };
            if is_redirector {
                found.push(url.element.url.as_str());
            }
        }
        found.sort_unstable();
        assert_eq!(found, ["https://bit.ly/x", "https://bit.ly/y"]);
        assert_eq!(lookups, 3);
    }
}
