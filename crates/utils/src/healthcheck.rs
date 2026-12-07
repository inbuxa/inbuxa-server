/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! `inbuxa healthcheck`: the container's health check, built into the
//! server so the image needs no curl (#797). It asks the same liveness URLs
//! the image's `HEALTHCHECK` asked with curl, in the same order, with the
//! same header, and passes when one answers with a success status.

use std::time::Duration;

/// The environment variable naming the first URL to ask.
pub const URL_ENV_VAR: &str = "INBUXA_HEALTHCHECK_URL";

/// Asked when the first URL fails or isn't set: the plain-HTTP listener the
/// image's default settings open.
pub const FALLBACK_URL: &str = "http://127.0.0.1:8080/healthz/live";

/// Each request's limit; Docker gives the whole check 5 seconds.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// The URLs to ask, in order: `INBUXA_HEALTHCHECK_URL` when it is set and
/// not empty, then the fallback.
pub fn urls(configured: Option<String>) -> Vec<String> {
    let mut urls = Vec::with_capacity(2);
    if let Some(url) = configured.map(|url| url.trim().to_string())
        && !url.is_empty()
    {
        urls.push(url);
    }
    if !urls.iter().any(|url| url == FALLBACK_URL) {
        urls.push(FALLBACK_URL.to_string());
    }
    urls
}

/// Asks each URL in turn. Ok when one answers 2xx or 3xx (curl's `-f`
/// passes anything below 400 and doesn't follow redirects); otherwise every
/// URL's failure, one per line. The certificate isn't checked, as curl's
/// `-k` didn't: the URL is the server's own, usually on 127.0.0.1, where its
/// certificate can't match the name.
pub async fn check(urls: &[String], timeout: Duration) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(crate::http::shared_tls_config(true))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|err| format!("Failed to build the HTTP client: {err}"))?;

    let mut failures = Vec::with_capacity(urls.len());
    for url in urls {
        match client
            .get(url)
            .header("X-Forwarded-For", "127.0.0.1")
            .send()
            .await
        {
            Ok(response) if response.status().as_u16() < 400 => return Ok(()),
            Ok(response) => failures.push(format!("{url}: {}", response.status())),
            Err(err) => failures.push(format!("{url}: {err}")),
        }
    }
    Err(failures.join("\n"))
}

/// Runs the check for `inbuxa healthcheck` and gives the exit status: 0
/// healthy, 1 not, with the reasons on standard error.
pub async fn run() -> i32 {
    match check(&urls(std::env::var(URL_ENV_VAR).ok()), ATTEMPT_TIMEOUT).await {
        Ok(()) => 0,
        Err(reasons) => {
            eprintln!("unhealthy:\n{reasons}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn urls_put_the_configured_one_first() {
        assert_eq!(urls(None), vec![FALLBACK_URL.to_string()]);
        assert_eq!(urls(Some("  ".to_string())), vec![FALLBACK_URL.to_string()]);
        assert_eq!(
            urls(Some("https://127.0.0.1:443/healthz/live".to_string())),
            vec![
                "https://127.0.0.1:443/healthz/live".to_string(),
                FALLBACK_URL.to_string()
            ]
        );
        assert_eq!(
            urls(Some(FALLBACK_URL.to_string())),
            vec![FALLBACK_URL.to_string()]
        );
    }

    /// A one-request HTTP server answering `status`; returns its URL and the
    /// request it received.
    async fn serve_once(status: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/healthz/live", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_lowercase()
        });
        (url, task)
    }

    #[tokio::test]
    async fn passes_on_success_and_sends_the_header() {
        crate::http::init_shared_tls_configs();
        let (url, request) = serve_once("200 OK").await;
        assert_eq!(check(&[url], ATTEMPT_TIMEOUT).await, Ok(()));
        assert!(
            request
                .await
                .unwrap()
                .contains("x-forwarded-for: 127.0.0.1")
        );
    }

    #[tokio::test]
    async fn falls_back_after_a_failure() {
        crate::http::init_shared_tls_configs();
        let (down, first) = serve_once("503 Service Unavailable").await;
        let (up, second) = serve_once("200 OK").await;
        assert_eq!(check(&[down, up], ATTEMPT_TIMEOUT).await, Ok(()));
        first.await.unwrap();
        second.await.unwrap();
    }

    #[tokio::test]
    async fn fails_with_every_reason() {
        crate::http::init_shared_tls_configs();
        let (down, task) = serve_once("503 Service Unavailable").await;
        // Nothing listens on this one: bound, then dropped
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            format!("http://{}/healthz/live", listener.local_addr().unwrap())
        };
        let err = check(&[down.clone(), closed.clone()], ATTEMPT_TIMEOUT)
            .await
            .unwrap_err();
        task.await.unwrap();
        let lines: Vec<_> = err.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with(&down) && lines[0].contains("503"));
        assert!(lines[1].starts_with(&closed));
    }
}
