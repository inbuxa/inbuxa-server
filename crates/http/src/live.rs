/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Live tracing and live metrics (monitoring spec MON-20 to MON-24), in the
//! shapes INBUXA Admin reads: `event: trace` frames of `x:TraceEvent`s, and
//! `event: metrics` frames of `{@type, metric, count[, sum]}` totals.

use common::telemetry::tracers::TraceEvents;
use http_body_util::{StreamBody, combinators::BoxBody};
use http_proto::HttpResponse;
use hyper::body::Frame;
use hyper::{StatusCode, body::Bytes};
use registry::{jmap::IntoValue, schema::structs::Trace};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use trc::{
    Collector, Event, EventDetails, EventType, HttpEvent, Key, MetricType, Value,
    ipc::subscriber::{Interests, SubscriberBuilder},
};
use utils::url_params::UrlParams;

/// Live streams at once per node (MON-24).
const MAX_STREAMS: usize = 8;
/// How long one stream lasts (MON-24).
const STREAM_LIFETIME: Duration = Duration::from_secs(30 * 60);
/// The idle keep-alive (observed upstream: 30 s).
const PING_INTERVAL: Duration = Duration::from_secs(30);

static STREAMS: AtomicUsize = AtomicUsize::new(0);

/// A stream slot, freed when the stream ends.
struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        STREAMS
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_STREAMS).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        STREAMS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Removes the live subscriber when the stream ends.
struct Subscription(String);

impl Drop for Subscription {
    fn drop(&mut self) {
        // inbuxa: and turns its events off again; before, every event the
        // stream asked for stayed on (built, then dropped) until the next
        // settings reload
        Collector::remove_interests(&self.0);
        Collector::remove_subscriber(std::mem::take(&mut self.0));
    }
}

/// Live telemetry is server-level: nobody inside a tenant sees it (MON-31).
pub fn assert_server_level(access_token: &common::auth::AccessToken) -> trc::Result<()> {
    if access_token.tenant_id().is_some() {
        Err(trc::SecurityEvent::Unauthorized
            .into_err()
            .details("Live telemetry is server-level"))
    } else {
        Ok(())
    }
}

fn too_many() -> trc::Error {
    trc::LimitEvent::ConcurrentRequest
        .into_err()
        .details("Too many live telemetry streams")
}

fn frame(event: &str, data: String) -> Frame<Bytes> {
    Frame::data(Bytes::from(format!("event: {event}\ndata: {data}\n\n")))
}

fn event_stream(body: BoxBody<Bytes, hyper::Error>) -> HttpResponse {
    HttpResponse::new(StatusCode::OK)
        .with_content_type("text/event-stream")
        .with_cache_control("no-store")
        .with_stream_body(body)
}

/// A `Key` from its camel-case name, or the hyphenated one upstream's docs
/// use (`remote-ip`), MON-20.
fn parse_key(name: &str) -> Option<Key> {
    Key::parse(name).or_else(|| {
        let mut camel = String::with_capacity(name.len());
        let mut upper = false;
        for c in name.chars() {
            if c == '-' || c == '_' {
                upper = true;
            } else if upper {
                camel.extend(c.to_uppercase());
                upper = false;
            } else {
                camel.push(c);
            }
        }
        Key::parse(&camel)
    })
}

fn value_text(value: &trc::Value) -> String {
    match value {
        trc::Value::String(v) => v.to_string(),
        trc::Value::UInt(v) => v.to_string(),
        trc::Value::Int(v) => v.to_string(),
        trc::Value::Ipv4(v) => v.to_string(),
        trc::Value::Ipv6(v) => v.to_string(),
        trc::Value::Bool(v) => v.to_string(),
        trc::Value::Bytes(v) => String::from_utf8_lossy(v).into_owned(),
        trc::Value::Array(values) => values.iter().map(value_text).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

/// What live tracing streams: every event but a protocol's raw input or
/// output (MON-21), and the HTTP request and response bodies, which are the
/// same thing for HTTP: every request header (`Authorization` included),
/// sign-in passwords, OAuth tokens and client secrets, and mail.
fn streams(event: EventType) -> bool {
    !event.is_raw_io()
        && !matches!(
            event,
            EventType::Http(HttpEvent::RequestBody | HttpEvent::ResponseBody)
        )
}

const REDACTED: &str = "[redacted]";

/// A query parameter or header whose value is a credential.
fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "code"
        || name == "cookie"
        || name == "set-cookie"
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
        .any(|secret| name.contains(secret))
}

/// A URL without its credentials: the password in `user:password@`, and
/// the value of any query parameter that carries one (the live streams'
/// own `token`, OAuth codes and tokens).
fn redact_url(url: &str) -> Option<String> {
    let mut out = String::with_capacity(url.len());
    let (head, query) = match url.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (url, None),
    };
    let mut changed = false;
    // `scheme://user:password@host`: the authority ends at the first `/`
    let authority_at = head.find("://").map_or(0, |at| at + 3);
    let authority_end = head[authority_at..]
        .find('/')
        .map_or(head.len(), |end| authority_at + end);
    let authority = &head[authority_at..authority_end];
    if let Some(at) = authority.rfind('@')
        && let Some(colon) = authority[..at].find(':')
    {
        out.push_str(&head[..authority_at + colon + 1]);
        out.push_str(REDACTED);
        out.push_str(&head[authority_at + at..]);
        changed = true;
    } else {
        out.push_str(head);
    }
    if let Some(query) = query {
        out.push('?');
        for (i, pair) in query.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            match pair.split_once('=') {
                Some((name, value)) if !value.is_empty() && is_secret_name(name) => {
                    out.push_str(name);
                    out.push('=');
                    out.push_str(REDACTED);
                    changed = true;
                }
                _ => out.push_str(pair),
            }
        }
    }
    changed.then_some(out)
}

/// A value without the credentials it can carry: a URL's, and a header
/// `[name, value]` pair's value when the header is one.
fn redact_value(key: Key, value: &Value) -> Value {
    match value {
        Value::String(url) if key == Key::Url => redact_url(url)
            .map(|url| Value::String(url.into()))
            .unwrap_or_else(|| value.clone()),
        Value::Array(values) => match values.as_slice() {
            [Value::String(name), Value::String(_)] if is_secret_name(name) => {
                Value::Array(vec![values[0].clone(), Value::String(REDACTED.into())])
            }
            _ => Value::Array(
                values
                    .iter()
                    .map(|value| redact_value(key, value))
                    .collect(),
            ),
        },
        Value::Event(error) => {
            let mut redacted = trc::Error::new(error.event_type());
            for (key, value) in error.keys() {
                redacted.set_ctx(*key, redact_value(*key, value));
            }
            Value::Event(redacted)
        }
        _ => value.clone(),
    }
}

/// An event as live tracing shows it, without credentials. Done before the
/// stream's filters run, so a filter can't be used to guess one either.
fn redact(event: &Event<EventDetails>) -> Event<EventDetails> {
    Event::with_keys(
        event.inner.clone(),
        event
            .keys
            .iter()
            .map(|(key, value)| (*key, redact_value(*key, value)))
            .collect(),
    )
}

/// `GET /api/live/tracing` (MON-20, MON-21).
pub fn live_tracing(query: Option<&str>) -> trc::Result<HttpResponse> {
    let slot = Slot::take().ok_or_else(too_many)?;

    // Filters: `filter` anywhere, a key name for that key only; all must hold
    let mut anywhere = None;
    let mut by_key = Vec::new();
    for (name, value) in http_proto::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        let value = value.to_lowercase();
        let name = name.as_ref();
        if name == "filter" {
            anywhere = Some(value);
        } else if name != "token"
            && let Some(key) = parse_key(name)
        {
            by_key.push((key, value));
        }
    }

    // Every event but raw I/O (MON-21)
    let mut interests = Interests::default();
    for event in EventType::variants() {
        if streams(*event) {
            interests.set(event.to_id() as usize);
        }
    }
    let id = format!("live-tracing-{}", store::rand::random::<u64>());
    let (_, mut rx) = SubscriberBuilder::new(id.clone())
        .with_interests(interests.clone())
        .with_lossy(true)
        .register();
    Collector::add_interests(id.clone(), interests);
    Collector::reload();
    let subscription = Subscription(id);

    Ok(event_stream(BoxBody::new(StreamBody::new(
        async_stream::stream! {
            let _slot = slot;
            let _subscription = subscription;
            let ends = Instant::now() + STREAM_LIFETIME;
            loop {
                let wait = PING_INTERVAL.min(ends.saturating_duration_since(Instant::now()));
                if wait.is_zero() {
                    break;
                }
                match tokio::time::timeout(wait, rx.recv()).await {
                    Ok(Some(events)) => {
                        let matching = events
                            .iter()
                            .map(|event| redact(event))
                            .filter(|event| {
                                let texts = event
                                    .keys
                                    .iter()
                                    .map(|(key, value)| (*key, value_text(value).to_lowercase()))
                                    .collect::<Vec<_>>();
                                anywhere.as_ref().is_none_or(|needle| {
                                    texts.iter().any(|(_, text)| text.contains(needle.as_str()))
                                }) && by_key.iter().all(|(key, needle)| {
                                    texts.iter().any(|(k, text)| k == key && text == needle)
                                })
                            })
                            .collect::<Vec<_>>();
                        if !matching.is_empty() {
                            let events = Trace::build_trace_events(matching.iter(), matching.len())
                                .into_iter()
                                .map(|event| event.into_value())
                                .collect::<Vec<_>>();
                            yield Ok(frame("trace", serde_json::to_string(&events).unwrap_or_default()));
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        if Instant::now() >= ends {
                            break;
                        }
                        yield Ok(frame("ping", format!("{{\"interval\": {}}}", PING_INTERVAL.as_millis())));
                    }
                }
            }
        },
    ))))
}

/// The current totals of the named metrics, all when `names` is empty, in
/// the `{@type, metric, count[, sum]}` shape (MON-22).
fn metric_frame(names: &[MetricType]) -> String {
    let wants = |metric: MetricType| names.is_empty() || names.contains(&metric);
    let mut out = Vec::new();
    for counter in Collector::collect_counters() {
        if let Some(metric) = MetricType::parse(counter.id().as_str())
            && wants(metric)
        {
            out.push(serde_json::json!({
                "@type": "Counter", "metric": metric.as_str(), "count": counter.value()
            }));
        }
    }
    for gauge in Collector::collect_gauges() {
        if wants(gauge.id()) {
            out.push(serde_json::json!({
                "@type": "Gauge", "metric": gauge.id().as_str(), "count": gauge.get()
            }));
        }
    }
    for histogram in Collector::collect_histograms() {
        if wants(histogram.id()) {
            out.push(serde_json::json!({
                "@type": "Histogram", "metric": histogram.id().as_str(),
                "count": histogram.count(), "sum": histogram.sum()
            }));
        }
    }
    serde_json::to_string(&out).unwrap_or_default()
}

/// `GET /api/live/metrics` (MON-22).
pub fn live_metrics(params: &UrlParams<'_>) -> trc::Result<HttpResponse> {
    let slot = Slot::take().ok_or_else(too_many)?;
    let names = params
        .get("metrics")
        .map(|list| {
            list.split(',')
                .filter_map(|name| MetricType::parse(name.trim()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let interval = Duration::from_secs(
        params
            .parse::<u64>("interval")
            .filter(|interval| *interval >= 1)
            .unwrap_or(30),
    );
    Ok(event_stream(BoxBody::new(StreamBody::new(
        async_stream::stream! {
            let _slot = slot;
            let ends = Instant::now() + STREAM_LIFETIME;
            while Instant::now() < ends {
                yield Ok(frame("metrics", metric_frame(&names)));
                tokio::time::sleep(interval).await;
            }
        },
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The interests are global: one test at a time looks at them
    static INTERESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // inbuxa: R-F9: a live stream that ends turns its events back off
    #[test]
    fn ending_a_stream_turns_its_events_off() {
        let _lock = INTERESTS.lock().unwrap_or_else(|err| err.into_inner());
        let event = *EventType::variants()
            .iter()
            .find(|event| !event.is_raw_io() && !event.is_span_start() && !event.is_span_end())
            .unwrap();
        assert!(!Collector::has_interest(event));
        let response = live_tracing(None).unwrap();
        assert!(Collector::has_interest(event));
        drop(response);
        assert!(!Collector::has_interest(event));
    }

    // The HTTP bodies carry every header, sign-in passwords and tokens: live
    // tracing leaves them out as it does raw I/O
    #[test]
    fn live_tracing_leaves_out_http_bodies() {
        let _lock = INTERESTS.lock().unwrap_or_else(|err| err.into_inner());
        let response = live_tracing(None).unwrap();
        for event in [HttpEvent::RequestBody, HttpEvent::ResponseBody] {
            assert!(
                !Collector::has_interest(EventType::Http(event)),
                "{event:?}"
            );
        }
        assert!(Collector::has_interest(EventType::Http(
            HttpEvent::RequestUrl
        )));
        drop(response);
    }

    fn text(event: &Event<EventDetails>) -> String {
        format!("{:?}", event.keys)
    }

    #[test]
    fn live_events_are_streamed_without_credentials() {
        let cause = trc::AuthEvent::Error
            .into_err()
            .ctx(Key::Url, "https://admin:hunter2@relay.example/hook");
        let event = Event::with_keys(
            EventDetails {
                typ: EventType::Http(HttpEvent::RequestUrl),
                timestamp: 0,
                level: trc::Level::Info,
                span: None,
            },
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
        );
        let before = text(&event);
        assert!(before.contains("grant-secret"));
        let after = text(&redact(&event));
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

    #[test]
    fn urls_keep_everything_but_credentials() {
        for (url, redacted) in [
            ("/jmap/session", None),
            ("/api/oauth/code?code=", None),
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
            ("https://user@host.example/a:b@c", None),
        ] {
            assert_eq!(redact_url(url).as_deref(), redacted, "{url}");
        }
    }
}
