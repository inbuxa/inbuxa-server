/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{HttpStore, HttpStoreConfig};
use crate::{Value, backend::http::HttpStoreFormat, write::now};
use ahash::AHashMap;
use compact_str::ToCompactString;
use rand::seq::IndexedRandom;
use std::{
    borrow::Cow,
    io::{self, BufRead, BufReader, Read},
    sync::{Arc, atomic::Ordering},
    time::Instant,
};
use utils::HttpLimitResponse;

/// inbuxa: a gzipped list may expand to at most this many times its maximum
/// download size. A list that expands further is refused, not cut short.
const GZIP_MAX_EXPANSION: usize = 16;

/// inbuxa: the longest line read from a list. A longer line is read through
/// and dropped without being held whole, so one line with no newline can't
/// take the memory a whole list may.
const MAX_LINE_SIZE: usize = 1024 * 1024;

const BROWSER_USER_AGENTS: [&str; 5] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
];

pub(crate) trait HttpStoreGet {
    fn get(&self, key: &str) -> Option<Value<'static>>;
    fn contains(&self, key: &str) -> bool;
    fn refresh(&self);
}

impl HttpStoreGet for Arc<HttpStore> {
    fn get(&self, key: &str) -> Option<Value<'static>> {
        self.refresh();
        self.entries.load().get(lookup_key(key).as_ref()).cloned()
    }

    fn contains(&self, key: &str) -> bool {
        #[cfg(feature = "test_mode")]
        {
            if self.config.url.contains("phishtank.com")
                || self.config.url.contains("openphish.com")
            {
                return (self.config.url.contains("open") && key.contains("open"))
                    || (self.config.url.contains("tank") && key.contains("tank"));
            } else if self.config.url.contains("disposable.github.io") {
                return key.ends_with("guerrillamail.com") || key.ends_with("disposable.org");
            } else if self.config.url.contains("free_email_provider_domains.txt") {
                return key.ends_with("gmail.com")
                    || key.ends_with("googlemail.com")
                    || key.ends_with("yahoomail.com")
                    || key.ends_with("outlook.com")
                    || key.ends_with("freemail.org");
            }
        }

        self.refresh();
        self.entries.load().contains_key(lookup_key(key).as_ref())
    }

    fn refresh(&self) {
        if self.expires.load(Ordering::Relaxed) <= now() {
            let in_flight = self.in_flight.swap(true, Ordering::Relaxed);
            if !in_flight {
                let this = self.clone();
                tokio::spawn(async move {
                    let expires = match this.try_refresh().await {
                        Ok(list) => {
                            this.entries.store(list.into());
                            this.config.refresh
                        }
                        Err(err) => {
                            trc::error!(err);
                            this.config.retry
                        }
                    };

                    this.expires.store(now() + expires, Ordering::Relaxed);
                    this.in_flight.store(false, Ordering::Relaxed);
                });
            }
        }
    }
}

impl HttpStore {
    async fn try_refresh(&self) -> trc::Result<AHashMap<String, Value<'static>>> {
        let time = Instant::now();
        let agent = BROWSER_USER_AGENTS.choose(&mut rand::rng()).unwrap();
        let response = self
            .client
            .get(&self.config.url)
            .timeout(self.config.timeout)
            .header(reqwest::header::USER_AGENT, *agent)
            .send()
            .await
            .map_err(|err| {
                // inbuxa: the URL under Url only, where a key in it is masked
                trc::StoreEvent::HttpStoreError
                    .into_err()
                    .reason(err.without_url())
                    .ctx(trc::Key::Url, self.config.url.to_compact_string())
                    .details("Failed to build request")
            })?;

        if !response.status().is_success() {
            trc::bail!(
                trc::StoreEvent::HttpStoreError
                    .into_err()
                    .ctx(trc::Key::Code, response.status().as_u16())
                    .ctx(trc::Key::Url, self.config.url.to_compact_string())
                    .ctx(trc::Key::Elapsed, time.elapsed())
                    .details("Failed to fetch HTTP list")
            );
        }

        let bytes = response
            .bytes_with_limit(self.config.max_size)
            .await
            .map_err(|err| {
                trc::StoreEvent::HttpStoreError
                    .into_err()
                    .reason(err.without_url())
                    .ctx(trc::Key::Url, self.config.url.to_compact_string())
                    .ctx(trc::Key::Elapsed, time.elapsed())
                    .details("Failed to fetch resource")
            })?
            .ok_or_else(|| {
                trc::StoreEvent::HttpStoreError
                    .into_err()
                    .ctx(trc::Key::Url, self.config.url.to_compact_string())
                    .ctx(trc::Key::Elapsed, time.elapsed())
                    .details("Resource is too large")
            })?;

        let entries = self.config.parse_body(&bytes).map_err(|err| {
            trc::StoreEvent::HttpStoreError
                .into_err()
                .reason(err)
                .ctx(trc::Key::Url, self.config.url.to_compact_string())
                .ctx(trc::Key::Elapsed, time.elapsed())
                .details("Failed to read line")
        })?;

        trc::event!(
            Store(trc::StoreEvent::HttpStoreFetch),
            Url = self.config.url.to_compact_string(),
            Total = entries.len(),
            Elapsed = time.elapsed(),
        );

        Ok(entries)
    }
}

impl HttpStoreConfig {
    /// inbuxa: reads a downloaded list, gunzipping it first when it is
    /// gzipped. The download is already capped at max_size; inherited code
    /// gunzipped it with no limit, so a small file could expand to gigabytes.
    fn parse_body(&self, bytes: &[u8]) -> io::Result<AHashMap<String, Value<'static>>> {
        if self.gzipped {
            let limit = self.max_size.saturating_mul(GZIP_MAX_EXPANSION) as u64;
            self.parse_entries(BufReader::new(ExpansionLimit {
                inner: flate2::read::GzDecoder::new(bytes),
                left: limit,
                limit,
            }))
        } else {
            self.parse_entries(bytes)
        }
    }

    fn parse_entries(
        &self,
        mut reader: impl BufRead,
    ) -> std::io::Result<AHashMap<String, Value<'static>>> {
        let mut entries = AHashMap::new();
        let mut buf = Vec::new();
        // inbuxa: lines are read with a length cap instead of lines(), which
        // holds a whole line however long it is
        for pos in 0usize.. {
            let Some(kept) = read_line_capped(&mut reader, &mut buf, MAX_LINE_SIZE)? else {
                break;
            };
            if !kept {
                continue;
            }
            let line_ = std::str::from_utf8(&buf).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stream did not contain valid UTF-8",
                )
            })?;

            match &self.format {
                HttpStoreFormat::List => {
                    let line = line_.trim();
                    // inbuxa: an entry longer than max_entry_size is
                    // skipped; inherited code limited only CSV entries
                    if !line.is_empty() && line.len() <= self.max_entry_size {
                        entries.insert(lookup_key(line).into_owned(), Value::Integer(1));
                    }
                }
                HttpStoreFormat::Csv {
                    index_key,
                    index_value,
                    separator,
                    skip_first,
                } if pos > 0 || !*skip_first => {
                    let mut in_quote = false;
                    let mut col_num = 0;
                    let mut last_ch = ' ';

                    let mut entry_key: String = String::new();
                    let mut entry_value: String = String::new();

                    for ch in line_.chars() {
                        match ch {
                            '"' if last_ch != '\\' => {
                                in_quote = !in_quote;
                            }
                            '\\' if last_ch != '\\' => (),
                            _ => {
                                if ch == *separator && !in_quote {
                                    if col_num == *index_key && index_value.is_none() {
                                        break;
                                    } else {
                                        col_num += 1;
                                    }
                                } else if col_num == *index_key {
                                    entry_key.push(ch);
                                    if entry_key.len() > self.max_entry_size {
                                        break;
                                    }
                                } else if index_value.is_some_and(|v| col_num == v) {
                                    entry_value.push(ch);
                                    if entry_value.len() > self.max_entry_size {
                                        break;
                                    }
                                }
                            }
                        }

                        last_ch = ch;
                    }

                    if !entry_key.is_empty() {
                        let entry_value = if !entry_value.is_empty() {
                            Value::Text(entry_value.into())
                        } else {
                            Value::Integer(1)
                        };
                        let entry_key = match lookup_key(&entry_key) {
                            Cow::Owned(key) => key,
                            Cow::Borrowed(_) => entry_key,
                        };
                        entries.insert(entry_key, entry_value);
                    }
                }
                _ => (),
            }

            if entries.len() == self.max_entries {
                break;
            }
        }

        Ok(entries)
    }
}

/// inbuxa: reading past `limit` bytes is an error, so a gzipped list that
/// expands too far is refused rather than stored cut short.
struct ExpansionLimit<R> {
    inner: R,
    left: u64,
    limit: u64,
}

impl<R: Read> Read for ExpansionLimit<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            // At the limit: the list is fine only if nothing follows.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("list is larger than {} bytes once decompressed", self.limit),
                )),
            };
        }
        let max = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buf[..max])?;
        self.left -= read as u64;
        Ok(read)
    }
}

/// inbuxa: reads the next line into `line`, without its "\n" or "\r\n".
/// Returns None at the end of the input, and Some(false) for a line longer
/// than `max` bytes, which is read through and dropped rather than kept.
fn read_line_capped(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    max: usize,
) -> io::Result<Option<bool>> {
    line.clear();
    let mut read_any = false;
    let mut too_long = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            break;
        }
        read_any = true;
        let (part, used, ended) = match available.iter().position(|&b| b == b'\n') {
            Some(newline) => (&available[..newline], newline + 1, true),
            None => (available, available.len(), false),
        };
        if !too_long {
            if line.len() + part.len() > max {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(part);
            }
        }
        reader.consume(used);
        if ended {
            break;
        }
    }
    if !read_any {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(!too_long))
}

fn lookup_key(key: &str) -> Cow<'_, str> {
    if key.bytes().any(|b| !b.is_ascii() || b.is_ascii_uppercase()) {
        Cow::Owned(key.to_lowercase())
    } else {
        Cow::Borrowed(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arc_swap::ArcSwap;
    use reqwest::Client;
    use std::{
        sync::atomic::{AtomicBool, AtomicU64},
        time::Duration,
    };

    fn test_config(format: HttpStoreFormat) -> HttpStoreConfig {
        HttpStoreConfig {
            id: "test".into(),
            url: "https://lists.example.org/feed".into(),
            retry: 0,
            refresh: 0,
            timeout: Duration::from_secs(1),
            gzipped: false,
            max_size: 1024 * 1024,
            max_entries: 100,
            max_entry_size: 512,
            format,
        }
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn http_store(format: HttpStoreFormat, feed: &str) -> Arc<HttpStore> {
        let config = test_config(format);
        let entries = config
            .parse_entries(feed.as_bytes())
            .expect("feed is readable");

        Arc::new(HttpStore {
            entries: ArcSwap::from_pointee(entries),
            expires: AtomicU64::new(u64::MAX),
            in_flight: AtomicBool::new(false),
            config,
            client: Client::new(),
        })
    }

    // inbuxa: a list URL's key stays out of the error's reason; the URL is
    // under Url, which every output masks
    #[tokio::test]
    async fn a_failed_fetch_keeps_the_url_out_of_the_reason() {
        let mut config = test_config(HttpStoreFormat::List);
        config.url = "http://127.0.0.1:1/list.txt?key=list-secret".into();
        let store = HttpStore {
            entries: ArcSwap::from_pointee(AHashMap::new()),
            expires: AtomicU64::new(0),
            in_flight: AtomicBool::new(false),
            config,
            client: Client::new(),
        };
        let err = store.try_refresh().await.unwrap_err();
        let reason = format!("{:?}", err.value(trc::Key::Reason));
        assert!(reason.contains("error sending request"), "{reason}");
        assert!(!reason.contains("list-secret"), "{reason}");
        assert!(err.value(trc::Key::Url).is_some(), "{err:?}");
    }

    #[test]
    fn list_keys_ignore_case() {
        let store = http_store(
            HttpStoreFormat::List,
            "https://phish.example.org/Account/Verify?Token=AbC123\n\
             https://PHISH.example.net/lower\n",
        );

        assert!(store.contains("https://phish.example.org/account/verify?token=abc123"));
        assert!(store.contains("https://phish.example.org/Account/Verify?Token=AbC123"));
        assert!(store.contains("https://phish.example.net/lower"));
        assert!(store.contains("HTTPS://PHISH.EXAMPLE.NET/LOWER"));
        assert!(!store.contains("https://phish.example.org/account/verify"));
    }

    #[test]
    fn csv_keys_ignore_case() {
        let store = http_store(
            HttpStoreFormat::Csv {
                index_key: 1,
                index_value: None,
                separator: ',',
                skip_first: true,
            },
            "phish_id,url,phish_detail_url\n\
             1,\"https://phish.example.org/Login.PHP?Id=Xy\",https://phishtank.example/1\n",
        );

        assert!(store.contains("https://phish.example.org/login.php?id=xy"));
        assert!(store.contains("https://phish.example.org/Login.PHP?Id=Xy"));
        assert!(!store.contains("phish_id"));
        assert!(!store.contains("url"));
    }

    #[test]
    fn csv_values_keep_case() {
        let store = http_store(
            HttpStoreFormat::Csv {
                index_key: 0,
                index_value: Some(1),
                separator: ',',
                skip_first: false,
            },
            "Example.ORG,Some Value\n",
        );

        assert_eq!(
            store.get("example.org"),
            Some(Value::Text("Some Value".into()))
        );
        assert_eq!(
            store.get("EXAMPLE.org"),
            Some(Value::Text("Some Value".into()))
        );
    }

    // inbuxa: a small gzip that expands past 16 times max_size is refused
    // as a whole, with or without newlines, rather than stored cut short.
    #[test]
    fn gzip_expanding_past_the_limit_is_refused() {
        let mut config = test_config(HttpStoreFormat::List);
        config.gzipped = true;
        config.max_size = 64 * 1024;
        let limit = config.max_size * GZIP_MAX_EXPANSION;

        for body in [
            "evil.example\n".repeat(limit / 13 + 1).into_bytes(),
            vec![b'a'; limit + 1],
        ] {
            let gzipped = gzip(&body);
            assert!(gzipped.len() < config.max_size);
            let err = config.parse_body(&gzipped).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("decompressed"), "{err}");
        }

        // Exactly at the limit is fine.
        let mut body = "ok.example\n".repeat(limit / 11).into_bytes();
        body.resize(limit, b'\n');
        let entries = config.parse_body(&gzip(&body)).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries.contains_key("ok.example"));
    }

    #[test]
    fn gzipped_list_parses() {
        let mut config = test_config(HttpStoreFormat::List);
        config.gzipped = true;
        let entries = config
            .parse_body(&gzip(b"Spam.Example\r\n\n  junk.example  \nlast.example"))
            .unwrap();
        let mut keys: Vec<_> = entries.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["junk.example", "last.example", "spam.example"]);
    }

    // inbuxa: a List line longer than max_entry_size is skipped, and one
    // longer than MAX_LINE_SIZE is read through without being kept.
    #[test]
    fn long_list_lines_are_skipped() {
        let config = test_config(HttpStoreFormat::List);
        let feed = format!(
            "{}\nshort.example\n{}\nafter.example\n{}",
            "x".repeat(config.max_entry_size + 1),
            "y".repeat(MAX_LINE_SIZE + 10),
            "z".repeat(MAX_LINE_SIZE * 3),
        );
        let entries = config.parse_body(feed.as_bytes()).unwrap();
        let mut keys: Vec<_> = entries.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["after.example", "short.example"]);

        // An entry of exactly max_entry_size is kept.
        let entry = "e".repeat(config.max_entry_size);
        let entries = config.parse_body(entry.as_bytes()).unwrap();
        assert!(entries.contains_key(&entry));
    }

    #[test]
    fn capped_lines_split_like_lines() {
        let mut reader = BufReader::with_capacity(4, &b"ab\r\n\nlonger line\ncd"[..]);
        let mut line = Vec::new();
        let mut lines = Vec::new();
        while let Some(kept) = read_line_capped(&mut reader, &mut line, 8).unwrap() {
            lines.push((kept, String::from_utf8(line.clone()).unwrap()));
        }
        assert_eq!(
            lines,
            [
                (true, "ab".to_string()),
                (true, String::new()),
                (false, String::new()),
                (true, "cd".to_string()),
            ]
        );
    }
}
