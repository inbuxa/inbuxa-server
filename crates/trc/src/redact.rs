/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Credentials kept out of every output. The collector runs each event
//! through [`redact_keys`] before any subscriber sees it, so log files,
//! standard output, journald, webhooks, trace history, OpenTelemetry,
//! alerts and live tracing all get the same masked event.

use crate::{EventType, Key, Value};

/// What a credential is replaced with.
pub const REDACTED: &str = "[redacted]";

/// Whether `haystack` contains `needle` (lower case ASCII), ignoring ASCII
/// case, without allocating.
fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// A query parameter or header whose value is a credential.
pub fn is_secret_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("code")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
        || [
            "token",
            "secret",
            "password",
            "passwd",
            "authorization",
            "key",
            "signature",
        ]
        .iter()
        .any(|secret| contains_ignore_case(name, secret))
}

/// Where the password in `scheme://user:password@host` is, if there is one.
fn url_password(head: &str) -> Option<(usize, usize)> {
    // The authority ends at the first `/`
    let authority_at = head.find("://").map_or(0, |at| at + 3);
    let authority_end = head[authority_at..]
        .find('/')
        .map_or(head.len(), |end| authority_at + end);
    let authority = &head[authority_at..authority_end];
    let at = authority.rfind('@')?;
    let colon = authority[..at].find(':')?;
    Some((authority_at + colon + 1, authority_at + at))
}

fn is_secret_pair(pair: &str) -> bool {
    matches!(pair.split_once('='), Some((name, value)) if !value.is_empty() && value != REDACTED && is_secret_name(name))
}

/// A URL without its credentials: the password in `user:password@`, and
/// the value of any query parameter that carries one (a live stream's
/// `token`, OAuth codes and tokens). None when there is nothing to mask,
/// without allocating.
pub fn redact_url(url: &str) -> Option<String> {
    let (head, query) = match url.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (url, None),
    };
    let password = url_password(head).filter(|(start, end)| &head[*start..*end] != REDACTED);
    if password.is_none() && !query.is_some_and(|query| query.split('&').any(is_secret_pair)) {
        return None;
    }

    let mut out = String::with_capacity(url.len());
    if let Some((start, end)) = password {
        out.push_str(&head[..start]);
        out.push_str(REDACTED);
        out.push_str(&head[end..]);
    } else {
        out.push_str(head);
    }
    if let Some(query) = query {
        out.push('?');
        for (i, pair) in query.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            if is_secret_pair(pair) {
                out.push_str(pair.split_once('=').map_or(pair, |(name, _)| name));
                out.push('=');
                out.push_str(REDACTED);
            } else {
                out.push_str(pair);
            }
        }
    }
    Some(out)
}

/// A `[name, value]` pair in a header list whose value is a credential,
/// not masked yet.
fn is_secret_header(value: &Value) -> bool {
    matches!(value, Value::Array(pair) if matches!(
        pair.as_slice(),
        [Value::String(name), Value::String(secret)] if secret != REDACTED && is_secret_name(name)
    ))
}

/// Masks the credentials a value can carry: a URL's, and the value of a
/// credential header in a list of `[name, value]` pairs. Only what changes
/// is rebuilt.
fn redact_value(key: Key, value: &mut Value) {
    match value {
        Value::String(url) if key == Key::Url => {
            if let Some(redacted) = redact_url(url) {
                *value = Value::String(redacted.into());
            }
        }
        Value::Array(values) => {
            for value in values.iter_mut() {
                if is_secret_header(value) {
                    if let Value::Array(pair) = value {
                        pair[1] = Value::String(REDACTED.into());
                    }
                } else {
                    redact_value(key, value);
                }
            }
        }
        Value::Event(error) => redact_keys(&mut error.0.keys),
        _ => {}
    }
}

/// Masks the credentials in an event's keys, inside nested causes too.
/// Nothing is allocated for an event with nothing to mask.
pub fn redact_keys(keys: &mut [(Key, Value)]) {
    for (key, value) in keys.iter_mut() {
        redact_value(*key, value);
    }
}

/// The line protocols whose raw input [`RawInputMask`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawProtocol {
    Smtp,
    Imap,
    Pop3,
    ManageSieve,
}

impl RawProtocol {
    fn of(event: EventType) -> Option<Self> {
        match event {
            EventType::Smtp(_) => Some(Self::Smtp),
            EventType::Imap(_) => Some(Self::Imap),
            EventType::Pop3(_) => Some(Self::Pop3),
            EventType::ManageSieve(_) => Some(Self::ManageSieve),
            _ => None,
        }
    }

    /// At the end of word `index` of a command line: what follows.
    fn decide(self, index: u8, word: &[u8]) -> Decision {
        let is = |name: &str| word.eq_ignore_ascii_case(name.as_bytes());
        match (self, index) {
            // AUTH <mechanism> [initial response]
            (Self::Smtp, 0) if is("AUTH") => Decision::MaskAfter(1, true),
            // PASS <password>, AUTH <mechanism> [initial response],
            // APOP <user> <digest>
            (Self::Pop3, 0) if is("PASS") => Decision::MaskAfter(0, false),
            (Self::Pop3, 0) if is("AUTH") => Decision::MaskAfter(1, true),
            (Self::Pop3, 0) if is("APOP") => Decision::MaskAfter(1, false),
            // <tag> LOGIN <user> <password>,
            // <tag> AUTHENTICATE <mechanism> [initial response]
            (Self::Imap, 0) => Decision::Next,
            (Self::Imap, 1) if is("LOGIN") => Decision::MaskAfter(1, false),
            (Self::Imap, 1) if is("AUTHENTICATE") => Decision::MaskAfter(2, true),
            // AUTHENTICATE "<mechanism>" [initial response]
            (Self::ManageSieve, 0) if is("AUTHENTICATE") => Decision::MaskAfter(1, true),
            _ => Decision::Plain,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// Not known yet: read the next word
    Next,
    /// Nothing to mask on this line
    Plain,
    /// Mask everything after word n; whether SASL responses follow
    MaskAfter(u8, bool),
}

const WORD_LEN: usize = 12;

#[derive(Debug, Default, Clone, Copy)]
enum Line {
    #[default]
    Start,
    /// A command line's first words: `index` is the current word
    Words {
        index: u8,
        in_word: bool,
        word: [u8; WORD_LEN],
        len: u8,
        mask_after: Option<u8>,
    },
    /// The rest of a line with nothing to mask
    Plain,
    /// Masked to the end of the line; `literal` is the `{n}` (or `{n+}`)
    /// it ends in so far, whose bytes follow the line and are masked too
    Masked { literal: Literal },
    /// A masked command's literal: the next n bytes, whatever they are
    InLiteral(u64),
}

#[derive(Debug, Default, Clone, Copy)]
enum Literal {
    #[default]
    None,
    Open(u64),
    Closed(u64),
}

/// inbuxa: keeps credentials out of a line protocol's raw input events:
/// `AUTH` (SMTP, POP3), `PASS` and `APOP` (POP3), `LOGIN` and
/// `AUTHENTICATE` (IMAP, ManageSieve) keep their command and mechanism and
/// lose the rest, literals included, and while the session waits for SASL
/// responses whole lines are masked. Masked text becomes `[redacted]`.
/// One per session: a command can arrive over several reads.
#[derive(Debug, Default)]
pub struct RawInputMask {
    line: Line,
    /// The client is sending SASL responses
    sasl: bool,
    /// The last input went by unseen (nobody listened): where it left off
    /// isn't known, so the first line is masked
    unsynced: bool,
}

/// Collects a chunk with its masked runs replaced, allocating only when
/// something is masked.
struct Masker<'x> {
    bytes: &'x [u8],
    out: Option<Vec<u8>>,
    copied: usize,
    in_run: bool,
}

impl<'x> Masker<'x> {
    fn mask(&mut self, pos: usize) {
        if !self.in_run {
            let out = self
                .out
                .get_or_insert_with(|| Vec::with_capacity(self.bytes.len()));
            out.extend_from_slice(&self.bytes[self.copied..pos]);
            out.extend_from_slice(REDACTED.as_bytes());
            self.in_run = true;
        }
    }

    fn keep(&mut self, pos: usize) {
        if self.in_run {
            self.in_run = false;
            self.copied = pos;
        }
    }

    fn finish(mut self) -> std::borrow::Cow<'x, [u8]> {
        match self.out.take() {
            None => std::borrow::Cow::Borrowed(self.bytes),
            Some(mut out) => {
                if !self.in_run {
                    out.extend_from_slice(&self.bytes[self.copied..]);
                }
                std::borrow::Cow::Owned(out)
            }
        }
    }
}

impl RawInputMask {
    /// What a raw input event shows of `bytes`, none when nobody listens
    /// for `event`. `in_sasl`: the session waits for SASL responses.
    pub fn contents(&mut self, event: EventType, bytes: &[u8], in_sasl: bool) -> Option<Value> {
        match RawProtocol::of(event) {
            Some(protocol) if crate::Collector::has_interest(event) => Some(
                Value::from_maybe_string(&self.mask(protocol, bytes, in_sasl)),
            ),
            _ => {
                self.unsynced = true;
                None
            }
        }
    }

    /// `bytes` with their credentials masked.
    pub fn mask<'x>(
        &mut self,
        protocol: RawProtocol,
        bytes: &'x [u8],
        in_sasl: bool,
    ) -> std::borrow::Cow<'x, [u8]> {
        if std::mem::take(&mut self.unsynced) {
            self.line = Line::Masked {
                literal: Literal::None,
            };
            self.sasl = in_sasl;
        } else if matches!(self.line, Line::Start) {
            self.sasl = in_sasl;
        } else {
            self.sasl |= in_sasl;
        }

        let mut masker = Masker {
            bytes,
            out: None,
            copied: 0,
            in_run: false,
        };
        for (pos, &byte) in bytes.iter().enumerate() {
            if matches!(self.line, Line::Start) && byte != b'\n' {
                self.line = if self.sasl {
                    Line::Masked {
                        literal: Literal::None,
                    }
                } else {
                    Line::Words {
                        index: 0,
                        in_word: false,
                        word: [0; WORD_LEN],
                        len: 0,
                        mask_after: None,
                    }
                };
            }
            match &mut self.line {
                Line::Start => masker.keep(pos),
                Line::Plain => {
                    masker.keep(pos);
                    if byte == b'\n' {
                        self.line = Line::Start;
                    }
                }
                Line::InLiteral(remaining) => {
                    masker.mask(pos);
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.line = Line::Masked {
                            literal: Literal::None,
                        };
                    }
                }
                Line::Masked { literal } => {
                    if matches!(byte, b'\r' | b'\n') {
                        masker.keep(pos);
                    } else {
                        masker.mask(pos);
                    }
                    *literal = match (byte, *literal) {
                        (b'{', _) => Literal::Open(0),
                        (b'0'..=b'9', Literal::Open(n)) => {
                            Literal::Open(n.saturating_mul(10).saturating_add((byte - b'0') as u64))
                        }
                        (b'+', Literal::Open(n)) => Literal::Open(n),
                        (b'}', Literal::Open(n)) => Literal::Closed(n),
                        (b'\r' | b'\n', literal) => literal,
                        _ => Literal::None,
                    };
                    if byte == b'\n' {
                        self.line = match *literal {
                            Literal::Closed(n) if n > 0 => Line::InLiteral(n),
                            _ => Line::Start,
                        };
                    }
                }
                Line::Words {
                    index,
                    in_word,
                    word,
                    len,
                    mask_after,
                } => {
                    masker.keep(pos);
                    let is_space = matches!(byte, b' ' | b'\t' | b'\r' | b'\n');
                    if !is_space {
                        if !*in_word {
                            *in_word = true;
                            *len = 0;
                        }
                        if (*len as usize) < WORD_LEN {
                            word[*len as usize] = byte;
                        }
                        *len = len.saturating_add(1);
                    } else if *in_word {
                        // A word ends
                        *in_word = false;
                        let next = if *mask_after == Some(*index) {
                            Decision::MaskAfter(*index, false)
                        } else if mask_after.is_some() {
                            Decision::Next
                        } else if (*len as usize) <= WORD_LEN {
                            protocol.decide(*index, &word[..*len as usize])
                        } else {
                            Decision::Plain
                        };
                        match next {
                            Decision::MaskAfter(after, sasl) if after == *index => {
                                self.sasl |= sasl;
                                self.line = Line::Masked {
                                    literal: Literal::None,
                                };
                            }
                            Decision::MaskAfter(after, sasl) => {
                                self.sasl |= sasl;
                                *mask_after = Some(after);
                                *index += 1;
                            }
                            Decision::Next => *index += 1,
                            Decision::Plain => self.line = Line::Plain,
                        }
                    }
                    if byte == b'\n' {
                        self.line = Line::Start;
                    }
                }
            }
        }
        masker.finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{AuthEvent, Event, EventType, HttpEvent};

    fn text(keys: &[(Key, Value)]) -> String {
        format!("{keys:?}")
    }

    fn event_with_credentials() -> Event<EventType> {
        let cause = AuthEvent::Error
            .into_err()
            .ctx(Key::Url, "https://admin:hunter2@relay.example/hook");
        Event::with_keys(
            EventType::Http(HttpEvent::RequestUrl),
            vec![
                (
                    Key::Url,
                    Value::String("/api/live/tracing?token=grant-secret&filter=imap".into()),
                ),
                (
                    Key::Details,
                    Value::Array(vec![
                        Value::Array(vec![
                            Value::String("authorization".into()),
                            Value::String("Basic dXNlcjpwYXNz".into()),
                        ]),
                        Value::Array(vec![
                            Value::String("Cookie".into()),
                            Value::String("session=cookie-secret".into()),
                        ]),
                        Value::Array(vec![
                            Value::String("host".into()),
                            Value::String("mail.example".into()),
                        ]),
                    ]),
                ),
                (Key::CausedBy, Value::Event(cause)),
                (Key::Size, Value::UInt(42)),
            ],
        )
    }

    pub(crate) fn assert_masked(keys: &[(Key, Value)]) {
        let after = text(keys);
        for secret in ["grant-secret", "dXNlcjpwYXNz", "cookie-secret", "hunter2"] {
            assert!(!after.contains(secret), "{secret} in {after}");
        }
        for kept in [
            "/api/live/tracing?token=[redacted]&filter=imap",
            "mail.example",
            "https://admin:[redacted]@relay.example/hook",
            "authorization",
            "42",
        ] {
            assert!(after.contains(kept), "{kept} not in {after}");
        }
    }

    pub(crate) fn credential_event() -> Event<EventType> {
        event_with_credentials()
    }

    #[test]
    fn events_lose_their_credentials() {
        let mut event = event_with_credentials();
        assert!(text(&event.keys).contains("grant-secret"));
        redact_keys(&mut event.keys);
        assert_masked(&event.keys);
        // Masking twice changes nothing
        let once = text(&event.keys);
        redact_keys(&mut event.keys);
        assert_eq!(once, text(&event.keys));
    }

    #[test]
    fn a_pair_on_its_own_is_not_a_header() {
        // Two folder names, not a header list: kept
        let mut keys = vec![(
            Key::Details,
            Value::Array(vec![
                Value::String("Keys".into()),
                Value::String("Inbox".into()),
            ]),
        )];
        let before = text(&keys);
        redact_keys(&mut keys);
        assert_eq!(before, text(&keys));
    }

    #[test]
    fn urls_keep_everything_but_credentials() {
        for (url, redacted) in [
            ("/jmap/session", None),
            ("/api/oauth/code?code=", None),
            ("/x?token=[redacted]", None),
            (
                "/authorize?client_id=webmail&code=abc&state=xyz",
                Some("/authorize?client_id=webmail&code=[redacted]&state=xyz"),
            ),
            (
                "/x?access_token=a&refresh_token=b&client_secret=c&password=d",
                Some(
                    "/x?access_token=[redacted]&refresh_token=[redacted]&client_secret=[redacted]&password=[redacted]",
                ),
            ),
            (
                "/x?API_KEY=a&Code=b",
                Some("/x?API_KEY=[redacted]&Code=[redacted]"),
            ),
            ("https://user@host.example/a:b@c", None),
            (
                "redis://user:pa55@cache.example:6379/0",
                Some("redis://user:[redacted]@cache.example:6379/0"),
            ),
        ] {
            assert_eq!(redact_url(url).as_deref(), redacted, "{url}");
        }
    }

    #[test]
    fn secret_names() {
        for name in [
            "Authorization",
            "proxy-authorization",
            "X-Api-Key",
            "client_secret",
            "access_token",
            "Cookie",
            "code",
            "PASSWORD",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in ["host", "content-type", "codec", "state", "filter"] {
            assert!(!is_secret_name(name), "{name}");
        }
    }

    /// Feeds a session's reads through one mask: `(bytes, in_sasl)`
    fn masked(protocol: RawProtocol, reads: &[(&str, bool)]) -> String {
        let mut mask = RawInputMask::default();
        reads
            .iter()
            .map(|(bytes, in_sasl)| {
                String::from_utf8(mask.mask(protocol, bytes.as_bytes(), *in_sasl).into_owned())
                    .unwrap()
            })
            .collect::<Vec<_>>()
            .join("|")
    }

    fn assert_raw(protocol: RawProtocol, reads: &[(&str, bool)], expected: &str, secrets: &[&str]) {
        let got = masked(protocol, reads);
        for secret in secrets {
            assert!(!got.contains(secret), "{secret} in {got:?}");
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn raw_smtp_auth_is_masked() {
        use RawProtocol::Smtp;
        // Initial response, the rest of the session as it is
        assert_raw(
            Smtp,
            &[
                ("EHLO x\r\nAUTH PLAIN AGpvaG4Ac2VjcmV0\r\n", false),
                ("MAIL FROM:<a@b>\r\n", false),
            ],
            "EHLO x\r\nAUTH PLAIN [redacted]\r\n|MAIL FROM:<a@b>\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
        // AUTH LOGIN: the 334 continuations, one read each
        assert_raw(
            Smtp,
            &[
                ("auth login\r\n", false),
                ("am9obg==\r\n", true),
                ("c2VjcmV0\r\n", true),
                ("QUIT\r\n", false),
            ],
            "auth login\r\n|[redacted]\r\n|[redacted]\r\n|QUIT\r\n",
            &["am9obg==", "c2VjcmV0"],
        );
        // Sent without waiting for the 334, in the same read
        assert_raw(
            Smtp,
            &[("AUTH LOGIN\r\nam9obg==\r\nc2VjcmV0\r\n", false)],
            "AUTH LOGIN\r\n[redacted]\r\n[redacted]\r\n",
            &["am9obg==", "c2VjcmV0"],
        );
        // A line split over reads, anywhere
        assert_raw(
            Smtp,
            &[
                ("AU", false),
                ("TH PLA", false),
                ("IN AGpvaG4A", false),
                ("c2VjcmV0\r\n", false),
                ("NOOP\r\n", false),
            ],
            "AU|TH PLA|IN [redacted]|[redacted]\r\n|NOOP\r\n",
            &["AGpvaG4A", "c2VjcmV0"],
        );
        // Nothing to mask: nothing allocated
        let mut mask = RawInputMask::default();
        assert!(matches!(
            mask.mask(Smtp, b"MAIL FROM:<auth@example.org>\r\n", false),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn raw_imap_sign_in_is_masked() {
        use RawProtocol::Imap;
        assert_raw(
            Imap,
            &[(
                "a1 LOGIN john \"s3cret pass\"\r\na2 SELECT INBOX\r\n",
                false,
            )],
            "a1 LOGIN [redacted]\r\na2 SELECT INBOX\r\n",
            &["s3cret"],
        );
        // Literals, synchronizing and not, with line breaks inside
        assert_raw(
            Imap,
            &[
                ("a1 login {4}\r\n", false),
                ("john {8}\r\n", false),
                ("se\r\ncret\r\n", false),
                ("a2 NOOP\r\n", false),
            ],
            "a1 login [redacted]\r\n|[redacted]\r\n|[redacted]\r\n|a2 NOOP\r\n",
            &["john", "se\r\ncret"],
        );
        assert_raw(
            Imap,
            &[("a1 LOGIN {4+}\r\njohn {6+}\r\nsecret\r\na2 NOOP\r\n", false)],
            "a1 LOGIN [redacted]\r\n[redacted]\r\n[redacted]\r\na2 NOOP\r\n",
            &["john", "secret"],
        );
        // AUTHENTICATE with an initial response, and with continuations
        assert_raw(
            Imap,
            &[
                ("a1 AUTHENTICATE PLAIN AGpvaG4Ac2VjcmV0\r\n", false),
                ("a2 NOOP\r\n", false),
            ],
            "a1 AUTHENTICATE PLAIN [redacted]\r\n|a2 NOOP\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
        assert_raw(
            Imap,
            &[
                ("a1 AUTHENTICATE PLAIN\r\n", false),
                ("AGpvaG4Ac2VjcmV0\r\n", true),
                ("a2 NOOP\r\n", false),
            ],
            "a1 AUTHENTICATE PLAIN\r\n|[redacted]\r\n|a2 NOOP\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
        // Other commands are left alone, literals included
        assert_raw(
            Imap,
            &[("a3 APPEND INBOX {5}\r\n", false), ("hello\r\n", false)],
            "a3 APPEND INBOX {5}\r\n|hello\r\n",
            &[],
        );
    }

    #[test]
    fn raw_pop3_sign_in_is_masked() {
        use RawProtocol::Pop3;
        assert_raw(
            Pop3,
            &[
                ("USER john\r\n", false),
                ("PASS secret words\r\n", false),
                ("STAT\r\n", false),
            ],
            "USER john\r\n|PASS [redacted]\r\n|STAT\r\n",
            &["secret"],
        );
        assert_raw(
            Pop3,
            &[("APOP john c4c9334bac560ecc979e58001b3e22fb\r\n", false)],
            "APOP john [redacted]\r\n",
            &["c4c9334bac560ecc979e58001b3e22fb"],
        );
        assert_raw(
            Pop3,
            &[
                ("AUTH PLAIN\r\n", false),
                ("AGpvaG4Ac2VjcmV0\r\n", true),
                ("LIST\r\n", false),
            ],
            "AUTH PLAIN\r\n|[redacted]\r\n|LIST\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
        assert_raw(
            Pop3,
            &[("AUTH PLAIN AGpvaG4Ac2VjcmV0\r\n", false)],
            "AUTH PLAIN [redacted]\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
    }

    #[test]
    fn raw_managesieve_sign_in_is_masked() {
        use RawProtocol::ManageSieve;
        assert_raw(
            ManageSieve,
            &[
                ("AUTHENTICATE \"PLAIN\" \"AGpvaG4Ac2VjcmV0\"\r\n", false),
                ("LISTSCRIPTS\r\n", false),
            ],
            "AUTHENTICATE \"PLAIN\" [redacted]\r\n|LISTSCRIPTS\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
        assert_raw(
            ManageSieve,
            &[
                (
                    "Authenticate \"PLAIN\" {16+}\r\nAGpvaG4Ac2VjcmV0\r\n",
                    false,
                ),
                ("CAPABILITY\r\n", false),
            ],
            "Authenticate \"PLAIN\" [redacted]\r\n[redacted]\r\n|CAPABILITY\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
        assert_raw(
            ManageSieve,
            &[
                ("AUTHENTICATE \"PLAIN\"\r\n", false),
                ("{16+}\r\nAGpvaG4Ac2VjcmV0\r\n", true),
                ("LOGOUT\r\n", false),
            ],
            "AUTHENTICATE \"PLAIN\"\r\n|[redacted]\r\n[redacted]\r\n|LOGOUT\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
    }

    // Whatever follows an AUTH command in the same read may be a SASL
    // response sent without waiting: it is masked too
    #[test]
    fn raw_input_after_auth_in_the_same_read_is_masked() {
        assert_raw(
            RawProtocol::Smtp,
            &[
                ("AUTH PLAIN AGpvaG4Ac2VjcmV0\r\nNOOP\r\n", false),
                ("NOOP\r\n", false),
            ],
            "AUTH PLAIN [redacted]\r\n[redacted]\r\n|NOOP\r\n",
            &["AGpvaG4Ac2VjcmV0"],
        );
    }

    // Raw input that went by unseen (nobody listened): the first line seen
    // after it may be the rest of a credential, so it is masked
    #[test]
    fn raw_input_after_an_unseen_read_starts_masked() {
        let mut mask = RawInputMask::default();
        mask.unsynced = true;
        assert_eq!(
            mask.mask(RawProtocol::Smtp, b"c2VjcmV0\r\nNOOP\r\n", false)
                .as_ref(),
            b"[redacted]\r\nNOOP\r\n"
        );
    }
}
