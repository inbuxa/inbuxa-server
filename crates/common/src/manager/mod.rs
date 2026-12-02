/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::USER_AGENT;
use hyper::HeaderMap;
use mail_auth::flate2;
use std::{
    io::{BufReader, Read},
    time::Duration,
};
use utils::HttpLimitResponse;

pub mod application;
pub mod backup;
pub mod blob_moves; // inbuxa: blob-store-change spec, a blob store that moved
pub mod boot;
pub mod check; // inbuxa: K-C5, --check
pub mod compliance_roles; // inbuxa: personal-data catalog, the compliance roles
pub mod console;
pub mod defaults;
pub mod defaults_lease; // inbuxa: #436, one node at a time sets up the defaults
pub mod first_party;
pub mod granted_permissions; // inbuxa: permissions added after roles were stored
pub mod listener_ports; // inbuxa: K-S1, default listener ports from the environment
pub mod restore;
pub mod singleton_lease; // inbuxa: #437, one node at a time does the singleton roles' work
pub mod spam_rules; // inbuxa: rules bundled with the server
#[cfg(target_os = "linux")]
pub mod systemd;

pub const SPAM_TRAINER_KEY: &[u8] = "INBUXA_SPAM_TRAIN_DATA.lz4".as_bytes();
pub const SPAM_CLASSIFIER_KEY: &[u8] = "INBUXA_SPAM_CLASSIFIER_MODEL.lz4".as_bytes();

/// inbuxa: why a fetch failed, without the URL: a feed's URL can carry a
/// license key, a token or a password. Callers name it under Key::Url,
/// where those are masked.
fn fetch_failed(err: reqwest::Error) -> String {
    format!("Failed to fetch: {}", err.without_url())
}

pub async fn fetch_resource(
    url: &str,
    headers: Option<HeaderMap>,
    timeout: Duration,
    max_size: usize,
) -> Result<Vec<u8>, String> {
    if let Some(path) = url.strip_prefix("file://") {
        tokio::fs::read(path)
            .await
            .map_err(|err| format!("Failed to read {path}: {err}"))
    } else {
        let response = utils::http::http_client_builder(is_localhost_url(url))
            .timeout(timeout)
            .user_agent(USER_AGENT)
            .build()
            .unwrap_or_default()
            .get(url)
            .headers(headers.unwrap_or_default())
            .send()
            .await
            .map_err(fetch_failed)?;

        if response.status().is_success() {
            response
                .bytes_with_limit(max_size)
                .await
                .map_err(fetch_failed)
                .and_then(|bytes| bytes.ok_or_else(|| "Resource too large".to_string()))
        } else {
            let code = response.status().canonical_reason().unwrap_or_default();
            let reason = response.text().await.unwrap_or_default();

            Err(format!("Failed to fetch: Code: {code}, Details: {reason}",))
        }
    }
    .and_then(|bytes| {
        if url.ends_with(".gz") || url.ends_with(".gzip") {
            BufReader::new(flate2::read::GzDecoder::new(&bytes[..]))
                .bytes()
                .collect::<Result<Vec<u8>, _>>()
                .map_err(|err| format!("Failed to decompress {url}: {err}"))
        } else {
            Ok(bytes)
        }
    })
}

pub fn is_localhost_url(url: &str) -> bool {
    url.split_once("://")
        .map(|(_, url)| url.split_once('/').map_or(url, |(host, _)| host))
        .is_some_and(|host| {
            let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
            host == "localhost" || host == "127.0.0.1" || host == "[::1]"
        })
}

#[cfg(test)]
mod tests {
    // inbuxa: a feed URL's key or password stays out of the fetch error,
    // which callers log as the cause (the URL itself goes under Url)
    #[tokio::test]
    async fn a_failed_fetch_names_no_url() {
        let err = super::fetch_resource(
            "http://feed-user:hunter2@127.0.0.1:1/asn.csv?license_key=feed-secret",
            None,
            std::time::Duration::from_secs(5),
            1024,
        )
        .await
        .unwrap_err();
        for secret in ["hunter2", "feed-secret"] {
            assert!(!err.contains(secret), "{secret} in {err}");
        }
        assert!(err.starts_with("Failed to fetch"), "{err}");
    }
}
