/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use common::config::smtp::session::MTAHook;
use utils::HttpLimitResponse;

use super::{Request, Response};

pub(super) async fn send_mta_hook_request(
    mta_hook: &MTAHook,
    request: Request,
) -> Result<Response, String> {
    let response = mta_hook
        .client
        .post(&mta_hook.url)
        .timeout(mta_hook.timeout)
        .headers(mta_hook.headers.clone())
        .body(
            serde_json::to_string(&request)
                .map_err(|err| format!("Failed to serialize Hook request: {}", err))?,
        )
        .send()
        .await
        .map_err(|err| request_failed("Hook request failed", err))?;

    if response.status().is_success() {
        serde_json::from_slice(
            response
                .bytes_with_limit(mta_hook.max_response_size)
                .await
                .map_err(|err| request_failed("Failed to parse Hook response", err))?
                .ok_or_else(|| "Hook response too large".to_string())?
                .as_ref(),
        )
        .map_err(|err| format!("Failed to parse Hook response: {}", err))
    } else {
        Err(format!(
            "Hook request failed with code {}: {}",
            response.status().as_u16(),
            response.status().canonical_reason().unwrap_or("Unknown")
        ))
    }
}

/// inbuxa: why a hook request failed, without its URL: a key or token in the
/// URL's query would otherwise reach the log. The hook is named by its id.
fn request_failed(what: &str, err: reqwest::Error) -> String {
    format!("{what}: {}", err.without_url())
}

#[cfg(test)]
mod tests {
    // inbuxa: a hook URL's key stays out of the error that is logged
    #[tokio::test]
    async fn a_failed_hook_request_names_no_url() {
        let url = "http://127.0.0.1:1/hook?api_key=hook-secret";
        let err = reqwest::Client::new().post(url).send().await.unwrap_err();
        assert!(err.to_string().contains("hook-secret"), "{err}");
        let err = super::request_failed("Hook request failed", err);
        assert!(!err.contains("hook-secret"), "{err}");
        assert!(err.starts_with("Hook request failed: "), "{err}");
    }
}
