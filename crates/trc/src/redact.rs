/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Credentials kept out of every output. The collector runs each event
//! through [`redact_keys`] before any subscriber sees it, so log files,
//! standard output, journald, webhooks, trace history, OpenTelemetry,
//! alerts and live tracing all get the same masked event.

use crate::{Key, Value};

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
}
