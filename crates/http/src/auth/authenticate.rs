/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use common::auth::AccessToken;
use common::{HttpAuthCache, Server, auth::AuthRequest, network::limiter::InFlight};
use directory::Credentials;
use http_proto::{HttpRequest, HttpSessionData};
use hyper::header;
use mail_parser::decoders::base64::base64_decode;
use std::future::Future;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub trait Authenticator: Sync + Send {
    fn authenticate_headers(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<(Option<InFlight>, AccessToken)>> + Send;
}

impl Authenticator for Server {
    async fn authenticate_headers(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> trc::Result<(Option<InFlight>, AccessToken)> {
        if let Some((mechanism, token)) = req.authorization() {
            // Check if the credentials are cached
            if let Some(http_cache) = self.inner.cache.http_auth.get(token) {
                // Make sure the revision is still valid
                if http_cache.expires > Instant::now() {
                    let access_token = AccessToken::renew(
                        self.access_token(http_cache.account_id).await?,
                        http_cache.credential_id,
                        session.remote_ip,
                    )?
                    // inbuxa: AU-5
                    .with_origin_arc(http_cache.origin.clone())
                    .with_expires_at(http_cache.expires_at)
                    .with_oauth_token_id(http_cache.oauth_token_id);

                    if access_token.revision() == http_cache.revision {
                        // Enforce authenticated rate limit
                        return self
                            .is_http_authenticated_request_allowed(&access_token, session.remote_ip)
                            .await
                            .map(|in_flight| (in_flight, access_token));
                    }
                }

                // If the revision is not valid, remove the cached credentials
                self.inner.cache.http_auth.remove(token);
            }

            let credentials = if mechanism.eq_ignore_ascii_case("basic") {
                // Decode the base64 encoded credentials
                decode_plain_auth(token).ok_or_else(|| basic_decode_error(token))?
            } else if mechanism.eq_ignore_ascii_case("bearer") {
                // Enforce anonymous rate limit
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                Credentials::Bearer {
                    username: None,
                    token: token.to_string(),
                }
            } else {
                // Enforce anonymous rate limit
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                return Err(unsupported_mechanism(mechanism));
            };

            // Authenticate
            let access_token = self
                .authenticate(&AuthRequest::from_credentials(
                    credentials,
                    session.session_id,
                    session.remote_ip,
                ))
                .await?;

            // Cache credentials
            // inbuxa: a bearer token's sign-in is remembered no longer than
            // the token is valid
            let lifetime = Duration::from_secs(self.core.oauth.oauth_expiry_token);
            let lifetime = match access_token.expires_at() {
                Some(expires_at) => (UNIX_EPOCH + Duration::from_secs(expires_at))
                    .duration_since(SystemTime::now())
                    .unwrap_or_default()
                    .min(lifetime),
                None => lifetime,
            };
            // inbuxa: migrations spec, MG-10: a run token is checked on every
            // request, so it ends with its run and stays loopback-only
            let is_run_token = token.starts_with(common::migration_token::PREFIX);
            if !lifetime.is_zero() && !is_run_token {
                self.inner.cache.http_auth.insert(
                    token.into(),
                    HttpAuthCache {
                        account_id: access_token.account_id(),
                        revision: access_token.revision(),
                        credential_id: access_token.credential_id(),
                        expires: Instant::now() + lifetime,
                        origin: access_token.origin_arc(),
                        expires_at: access_token.expires_at(),
                        oauth_token_id: access_token.oauth_token_id(),
                    },
                );
            }

            // Enforce authenticated rate limit
            self.is_http_authenticated_request_allowed(&access_token, session.remote_ip)
                .await
                .map(|in_flight| (in_flight, access_token))
        } else {
            // Enforce anonymous rate limit
            self.is_http_anonymous_request_allowed(session.remote_ip)
                .await?;

            Err(trc::AuthEvent::Failed
                .into_err()
                .details("Missing Authorization header.")
                .caused_by(trc::location!()))
        }
    }
}

pub trait HttpHeaders {
    fn authorization(&self) -> Option<(&str, &str)>;
    fn authorization_basic(&self) -> Option<&str>;
}

impl HttpHeaders for HttpRequest {
    fn authorization(&self) -> Option<(&str, &str)> {
        self.headers()
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split_once(' ').map(|(l, t)| (l, t.trim())))
    }

    fn authorization_basic(&self) -> Option<&str> {
        self.authorization().and_then(|(l, t)| {
            if l.eq_ignore_ascii_case("basic") {
                Some(t)
            } else {
                None
            }
        })
    }
}

fn decode_plain_auth(token: &str) -> Option<Credentials> {
    base64_decode(token.as_bytes())
        .and_then(|token| String::from_utf8(token).ok())
        .and_then(|token| {
            token
                .split_once(':')
                .map(|(login, secret)| Credentials::Basic {
                    username: login.trim().to_lowercase(),
                    secret: secret.to_string(),
                    mfa_token: None,
                })
        })
}

/// inbuxa: a Basic credential that doesn't decode is still a credential (a
/// password sent without base64, say): the error gives its length only.
fn basic_decode_error(token: &str) -> trc::Error {
    trc::AuthEvent::Error
        .into_err()
        .details("Failed to decode Basic auth request.")
        .ctx(trc::Key::Size, token.len())
        .caused_by(trc::location!())
}

/// inbuxa: an unknown scheme's credential (`Token <key>`, `ApiKey ...`)
/// stays out of the error; the scheme's name is enough.
fn unsupported_mechanism(mechanism: &str) -> trc::Error {
    trc::AuthEvent::Error
        .into_err()
        .reason("Unsupported authentication mechanism.")
        .details(mechanism.chars().take(32).collect::<String>())
        .caused_by(trc::location!())
}

#[cfg(test)]
mod credential_error_tests {
    use super::*;

    #[test]
    fn auth_errors_carry_no_credential() {
        for err in [
            basic_decode_error("john:hunter2-not-base64"),
            unsupported_mechanism("Token"),
        ] {
            let text = format!("{:?}", err.keys());
            assert!(!text.contains("hunter2"), "{text}");
        }
        assert_eq!(
            unsupported_mechanism("Token").value_as_str(trc::Key::Details),
            Some("Token")
        );
    }
}
