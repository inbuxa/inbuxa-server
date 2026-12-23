/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::{Core, Server};
use base64::{Engine, engine::general_purpose};
use dns_update::{
    DnsRecord, DnsRecordType, TsigAlgorithm,
    providers::{ovh::OvhEndpoint, rfc2136::DnsAddress},
};
use mail_auth::hickory_resolver::{
    TokioResolver,
    proto::rr::{Name, RData, Record, RecordType},
};
use registry::schema::{
    enums,
    structs::{DnsManagement, DnsServer, Domain},
};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use trc::DnsEvent;
use types::id::Id;

/// inbuxa: whether `name` is `zone` itself or a name under it, ignoring case
/// and trailing dots. RFC 2136 updates assert this in hickory, so a name
/// outside the zone panicked the task instead of failing it (#310).
pub fn name_in_zone(name: &str, zone: &str) -> bool {
    let name = name.trim_end_matches('.').as_bytes();
    let zone = zone.trim_end_matches('.').as_bytes();
    if zone.is_empty() || name.eq_ignore_ascii_case(zone) {
        return true;
    }
    name.len() > zone.len()
        && name[name.len() - zone.len() - 1] == b'.'
        && name[name.len() - zone.len()..].eq_ignore_ascii_case(zone)
}

/// inbuxa: the name that gets the DNS-01 TXT record for `challenge_name`. A
/// CNAME on the challenge name hands validation to another name, often in a
/// zone set aside for ACME updates, so the chain is followed (eight hops at
/// most) and the record is written at its end (#310).
pub async fn follow_challenge_cname(resolver: &TokioResolver, challenge_name: &str) -> String {
    let mut current = challenge_name.trim_end_matches('.').to_ascii_lowercase();
    for _ in 0..8 {
        let Ok(query) = Name::from_ascii(format!("{current}.")) else {
            break;
        };
        let Ok(lookup) = resolver.lookup(query.clone(), RecordType::CNAME).await else {
            break;
        };
        let Some(target) = cname_target(&query, lookup.answers()) else {
            break;
        };
        current = target;
    }
    current
}

fn cname_target(query: &Name, answers: &[Record]) -> Option<String> {
    answers.iter().find_map(|record| match &record.data {
        RData::CNAME(target) if &record.name == query => Some(
            target
                .0
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase(),
        ),
        _ => None,
    })
}

fn check_zone(origin: &str, name: &str) -> Result<(), String> {
    if name_in_zone(name, origin) {
        Ok(())
    } else {
        Err(format!(
            "{} is not in the DNS zone {}",
            name.trim_end_matches('.'),
            origin.trim_end_matches('.')
        ))
    }
}

pub struct DnsUpdater {
    pub updater: dns_update::DnsUpdater,
    pub polling_interval: Duration,
    pub propagation_timeout: Duration,
    pub propagation_delay: Option<Duration>,
    pub ttl: Duration,
    core: Arc<Core>,
    /// inbuxa: the secrets handed to the provider, kept out of its errors
    secrets: Box<[String]>,
}

/// inbuxa: notes a secret handed to a DNS provider, so that the provider's
/// error text can be scrubbed of it (see [`scrub_secrets`]).
trait Kept {
    fn kept(self, secrets: &mut Vec<String>) -> Self;
}

impl Kept for std::borrow::Cow<'_, str> {
    fn kept(self, secrets: &mut Vec<String>) -> Self {
        secrets.push(self.to_string());
        self
    }
}

impl Kept for Option<std::borrow::Cow<'_, str>> {
    fn kept(self, secrets: &mut Vec<String>) -> Self {
        secrets.extend(self.as_deref().map(str::to_string));
        self
    }
}

/// inbuxa: `secret` as a URL query or form would carry it: `form` keeps
/// letters, digits and `*-._` and writes a space as `+` (what the providers'
/// form and query encoders write), otherwise a space is `%20` and `~` stays.
fn url_encoded(secret: &str, form: bool) -> String {
    let mut out = String::with_capacity(secret.len() * 3);
    for byte in secret.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => out.push(byte as char),
            b'*' if form => out.push('*'),
            b'~' if !form => out.push('~'),
            b' ' if form => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// inbuxa: a DNS provider's error text without the secrets it was given.
/// The provider library writes request URLs into its errors, query string
/// included, and some providers take their API key, token or password
/// there (ClouDNS, Namecheap, DuckDNS and others); the error is logged by
/// the DNS task and by ACME DNS-01. Each secret is replaced by
/// `[redacted]` as written, URL or form encoded, and JSON escaped.
pub(crate) fn scrub_secrets(text: &str, secrets: &[String]) -> String {
    let mut forms = Vec::with_capacity(secrets.len() * 4);
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        forms.push(secret.clone());
        forms.push(url_encoded(secret, true));
        forms.push(url_encoded(secret, false));
        if let Ok(json) = serde_json::to_string(secret) {
            forms.push(json[1..json.len() - 1].to_string());
        }
    }
    // Longest first, so a secret that holds another is replaced whole
    forms.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    forms.dedup();

    let mut text = text.to_string();
    for form in forms {
        if text.contains(&form) {
            text = text.replace(&form, trc::redact::REDACTED);
        }
    }
    text
}

/// inbuxa: a DNS provider's error without the secrets it was given, of the
/// same kind, so that whether it may pass is still told the same way.
pub(crate) fn scrub_error(err: dns_update::Error, secrets: &[String]) -> dns_update::Error {
    use dns_update::Error;
    let scrub = |text: String| scrub_secrets(&text, secrets);
    match err {
        Error::Protocol(text) => Error::Protocol(scrub(text)),
        Error::Parse(text) => Error::Parse(scrub(text)),
        Error::Client(text) => Error::Client(scrub(text)),
        Error::Response(text) => Error::Response(scrub(text)),
        Error::Api(text) => Error::Api(scrub(text)),
        Error::Serialize(text) => Error::Serialize(scrub(text)),
        Error::Unsupported(text) => Error::Unsupported(scrub(text)),
        err => err,
    }
}

#[cfg(feature = "test_mode")]
pub static DNS_RECORDS: std::sync::LazyLock<
    Arc<std::sync::Mutex<Vec<dns_update::NamedDnsRecord>>>,
> = std::sync::LazyLock::new(|| Arc::new(std::sync::Mutex::new(Vec::new())));

impl DnsUpdater {
    pub async fn build(server: DnsServer, core: Arc<Core>) -> Result<Self, String> {
        // inbuxa: a tenant's provider only reaches public addresses (F3)
        super::tenant_endpoints::check_tenant_dns_server(&server).await?;
        // inbuxa: the secrets handed to the provider are noted as they are
        // read, and kept out of every error it returns
        let mut secrets = Vec::new();
        match Self::build_provider(server, core, &mut secrets).await {
            Ok(mut updater) => {
                updater.secrets = secrets.into_boxed_slice();
                Ok(updater)
            }
            Err(err) => Err(scrub_secrets(&err, &secrets)),
        }
    }

    async fn build_provider(
        server: DnsServer,
        core: Arc<Core>,
        secrets: &mut Vec<String>,
    ) -> Result<Self, String> {
        match server {
            DnsServer::Tsig(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_rfc2136_tsig(
                    match server.protocol {
                        enums::IpProtocol::Tcp => DnsAddress::Tcp(SocketAddr::new(
                            server.host.into_inner(),
                            server.port as u16,
                        )),
                        enums::IpProtocol::Udp => DnsAddress::Udp(SocketAddr::new(
                            server.host.into_inner(),
                            server.port as u16,
                        )),
                    },
                    server.key_name,
                    general_purpose::STANDARD
                        .decode(server.key.secret().await?.kept(secrets).as_bytes())
                        .map_err(|err| format!("Failed to base64 decode TSIG key: {err}"))?,
                    match server.tsig_algorithm {
                        enums::TsigAlgorithm::HmacMd5 => TsigAlgorithm::HmacMd5,
                        enums::TsigAlgorithm::Gss => TsigAlgorithm::Gss,
                        enums::TsigAlgorithm::HmacSha1 => TsigAlgorithm::HmacSha1,
                        enums::TsigAlgorithm::HmacSha224 => TsigAlgorithm::HmacSha224,
                        enums::TsigAlgorithm::HmacSha256 => TsigAlgorithm::HmacSha256,
                        enums::TsigAlgorithm::HmacSha256128 => TsigAlgorithm::HmacSha256_128,
                        enums::TsigAlgorithm::HmacSha384 => TsigAlgorithm::HmacSha384,
                        enums::TsigAlgorithm::HmacSha384192 => TsigAlgorithm::HmacSha384_192,
                        enums::TsigAlgorithm::HmacSha512 => TsigAlgorithm::HmacSha512,
                        enums::TsigAlgorithm::HmacSha512256 => TsigAlgorithm::HmacSha512_256,
                    },
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Cloudflare(server) => {
                let updater = {
                    #[cfg(feature = "test_mode")]
                    match server.secret.secret().await.unwrap().as_ref() {
                        "test@pebble.org" => dns_update::DnsUpdater::new_pebble(
                            "http://localhost:8055",
                            server.timeout.into_inner().into(),
                        ),
                        "test@memory.org" => {
                            dns_update::DnsUpdater::new_in_memory(DNS_RECORDS.clone())
                        }
                        _ => dns_update::DnsUpdater::new_cloudflare(
                            server.secret.secret().await?.kept(secrets),
                            server.timeout.into_inner().into(),
                        )
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                    }

                    #[cfg(not(feature = "test_mode"))]
                    dns_update::DnsUpdater::new_cloudflare(
                        server.secret.secret().await?.kept(secrets),
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?
                };

                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater,
                })
            }
            DnsServer::DigitalOcean(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_digitalocean(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::DeSEC(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_desec(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Ovh(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_ovh(
                    server.application_key,
                    server.application_secret.secret().await?.kept(secrets),
                    server.consumer_key.secret().await?.kept(secrets),
                    match server.ovh_endpoint {
                        enums::OvhEndpoint::OvhEu => OvhEndpoint::OvhEu,
                        enums::OvhEndpoint::OvhCa => OvhEndpoint::OvhCa,
                        enums::OvhEndpoint::KimsufiEu => OvhEndpoint::KimsufiEu,
                        enums::OvhEndpoint::KimsufiCa => OvhEndpoint::KimsufiCa,
                        enums::OvhEndpoint::SoyoustartEu => OvhEndpoint::SoyoustartEu,
                        enums::OvhEndpoint::SoyoustartCa => OvhEndpoint::SoyoustartCa,
                    },
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Bunny(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_bunny(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Porkbun(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_porkbun(
                    server.api_key.as_str(),
                    server.secret_api_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Dnsimple(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_dnsimple(
                    server.auth_token.secret().await?.kept(secrets),
                    server.account_identifier.as_str(),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Spaceship(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_spaceship(
                    server.api_key.as_str(),
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Route53(server) => {
                let secret_access_key = server
                    .secret_access_key
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let session_token = server
                    .session_token
                    .secret()
                    .await?
                    .kept(secrets)
                    .map(|c| c.into_owned());
                let config = dns_update::providers::route53::Route53Config {
                    access_key_id: server.access_key_id,
                    secret_access_key,
                    session_token,
                    region: Some(server.region),
                    hosted_zone_id: server.hosted_zone_id,
                    private_zone_only: Some(server.private_zone_only),
                    endpoint: None,
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_route53(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::GoogleCloudDns(server) => {
                let service_account_json = server
                    .service_account_json
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let config = dns_update::providers::google_cloud_dns::GoogleCloudDnsConfig {
                    service_account_json,
                    project_id: server.project_id,
                    managed_zone: server.managed_zone,
                    private_zone: server.private_zone,
                    impersonate_service_account: server.impersonate_service_account,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_google_cloud_dns(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Alidns(server) => {
                let secret_key = server.secret_key.secret().await?.kept(secrets).into_owned();
                let security_token = server
                    .security_token
                    .secret()
                    .await?
                    .kept(secrets)
                    .map(|c| c.into_owned());
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_alidns(
                        server.access_key.as_str(),
                        secret_key.as_str(),
                        server.region.as_deref(),
                        security_token.as_deref(),
                        server.line.as_deref(),
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::ArvanCloud(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_arvancloud(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Autodns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_autodns(
                    server.username.as_str(),
                    server.password.secret().await?.kept(secrets),
                    server.context.map(|v| v as u32),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::AzureDns(server) => {
                let client_secret = server
                    .client_secret
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let config = dns_update::providers::azuredns::AzureDnsConfig {
                    tenant_id: server.tenant_id,
                    client_id: server.client_id,
                    client_secret,
                    subscription_id: server.subscription_id,
                    resource_group: server.resource_group,
                    environment: match server.environment {
                        enums::AzureEnvironment::Public => {
                            dns_update::providers::azuredns::AzureEnvironment::Public
                        }
                        enums::AzureEnvironment::China => {
                            dns_update::providers::azuredns::AzureEnvironment::China
                        }
                        enums::AzureEnvironment::UsGovernment => {
                            dns_update::providers::azuredns::AzureEnvironment::UsGovernment
                        }
                    },
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_azuredns(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::BaiduCloud(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_baiducloud(
                    server.access_key.as_str(),
                    server.secret_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::BluecatV2(server) => {
                let password = server.password.secret().await?.kept(secrets).into_owned();
                let config = dns_update::providers::bluecatv2::BluecatV2Config {
                    server_url: server.base_url,
                    username: server.username,
                    password,
                    config_name: server.config_name,
                    view_name: server.view_name,
                    skip_deploy: server.skip_deploy,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_bluecatv2(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::ClouDns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_cloudns(
                    server.auth_id.as_deref(),
                    server.sub_auth_id.as_deref(),
                    server.password.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Constellix(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_constellix(
                    server.api_key.as_str(),
                    server.secret_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Cpanel(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_cpanel(
                    server.base_url.as_str(),
                    server.username.as_str(),
                    server.token.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Ddnss(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_ddnss(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::DnsMadeEasy(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_dnsmadeeasy(
                    server.api_key.as_str(),
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Domeneshop(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_domeneshop(
                    server.auth_token.as_str(),
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Dreamhost(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_dreamhost(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::DuckDns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_duckdns(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Dynu(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_dynu(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::EasyDns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_easydns(
                    server.token.as_str(),
                    server.key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::EdgeDns(server) => {
                let client_secret = server
                    .client_secret
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let access_token = server
                    .access_token
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let config = dns_update::providers::edgedns::EdgeDnsConfig {
                    host: server.host,
                    client_token: server.client_token,
                    client_secret,
                    access_token,
                    account_switch_key: server.account_switch_key,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_edgedns(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Exoscale(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_exoscale(
                    server.api_key.as_str(),
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::FreeMyIp(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_freemyip(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::GandiV5(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_gandiv5(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Gcore(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_gcore(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Glesys(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_glesys(
                    server.api_user.as_str(),
                    server.api_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Godaddy(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_godaddy(
                    server.api_key.as_str(),
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Hetzner(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_hetzner(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::HostingDe(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_hostingde(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Hostinger(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_hostinger(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::HuaweiCloud(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_huaweicloud(
                    server.access_key.as_str(),
                    server.secret_key.secret().await?.kept(secrets),
                    server.region.as_str(),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Hurricane(server) => {
                let mut credentials = std::collections::HashMap::new();
                for cred in server.credentials.0.into_values() {
                    let secret = cred.secret.secret().await?.kept(secrets).into_owned();
                    credentials.insert(cred.zone, secret);
                }
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_hurricane(
                        credentials,
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::IbmCloud(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_ibmcloud(
                    server.username.as_str(),
                    server.api_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Infoblox(server) => {
                let password = server.password.secret().await?.kept(secrets).into_owned();
                let config = dns_update::providers::infoblox::InfobloxConfig {
                    host: server.host,
                    port: server.port,
                    username: server.username,
                    password,
                    wapi_version: server.wapi_version,
                    dns_view: server.dns_view,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_infoblox(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Infomaniak(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_infomaniak(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Inwx(server) => {
                let password = server.password.secret().await?.kept(secrets).into_owned();
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_inwx(
                        server.username,
                        password,
                        server.sandbox,
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Ionos(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_ionos(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Ipv64(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_ipv64(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Joker(server) => {
                let auth = match server.auth {
                    registry::schema::structs::JokerAuth::ApiKey(api) => {
                        let key = api.api_key.secret().await?.kept(secrets).into_owned();
                        dns_update::providers::joker::JokerAuth::api_key(key)
                    }
                    registry::schema::structs::JokerAuth::UsernamePassword(creds) => {
                        let password = creds.password.secret().await?.kept(secrets).into_owned();
                        dns_update::providers::joker::JokerAuth::username_password(
                            creds.username,
                            password,
                        )
                    }
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_joker(
                        auth,
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Lightsail(server) => {
                let secret_access_key = server
                    .secret_access_key
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let session_token = server
                    .session_token
                    .secret()
                    .await?
                    .kept(secrets)
                    .map(|c| c.into_owned());
                let config = dns_update::providers::lightsail::LightsailConfig {
                    access_key_id: server.access_key_id,
                    secret_access_key,
                    session_token,
                    region: server.region,
                    domain: server.domain,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_lightsail(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Linode(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_linode(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::LuaDns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_luadns(
                    server.username.as_str(),
                    server.auth_token.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::MythicBeasts(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_mythicbeasts(
                    server.username.as_str(),
                    server.password.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Namecheap(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_namecheap(
                    server.api_user.as_str(),
                    server.api_key.secret().await?.kept(secrets),
                    server.client_ip.as_str(),
                    server.username.as_deref(),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::NameDotCom(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_namedotcom(
                    server.username.as_str(),
                    server.auth_token.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::NameSilo(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_namesilo(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Netcup(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_netcup(
                    server.customer_number.as_str(),
                    server.api_key.as_str(),
                    server.password.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            // inbuxa: netcup's REST API, for domains on its CloudDNS. The older
            // API above still serves the domains that aren't
            DnsServer::NetcupRest(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_netcup_rest(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Netlify(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_netlify(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Nifcloud(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_nifcloud(
                    server.access_key.as_str(),
                    server.secret_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Ns1(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_ns1(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::OracleCloud(server) => {
                let private_key_pem = server
                    .private_key_pem
                    .secret()
                    .await?
                    .kept(secrets)
                    .into_owned();
                let private_key_password = server
                    .private_key_password
                    .secret()
                    .await?
                    .kept(secrets)
                    .map(|c| c.into_owned());
                let config = dns_update::providers::oraclecloud::OracleCloudConfig {
                    tenancy_ocid: server.tenancy_ocid,
                    user_ocid: server.user_ocid,
                    fingerprint: server.fingerprint,
                    private_key_pem,
                    private_key_password,
                    region: server.region,
                    compartment_ocid: server.compartment_ocid,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_oraclecloud(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Plesk(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_plesk(
                    server.base_url.as_str(),
                    server.api_key.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::PowerDns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_pdns(
                    server.api_key.secret().await?.kept(secrets),
                    server.endpoint,
                    server.server_id,
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Safedns(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_safedns(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Scaleway(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_scaleway(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::TencentCloud(server) => {
                let secret_key = server.secret_key.secret().await?.kept(secrets).into_owned();
                let session_token = server
                    .session_token
                    .secret()
                    .await?
                    .kept(secrets)
                    .map(|c| c.into_owned());
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_tencentcloud(
                        server.secret_id.as_str(),
                        secret_key.as_str(),
                        server.region.as_deref(),
                        session_token.as_deref(),
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Transip(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_transip(
                    server.username.as_str(),
                    server.private_key_pem.secret().await?.kept(secrets),
                    true,
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::UltraDns(server) => {
                let password = server.password.secret().await?.kept(secrets).into_owned();
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_ultradns(
                        server.username,
                        password,
                        server.endpoint,
                        server.timeout.into_inner().into(),
                    )
                    .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Vercel(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_vercel(
                    server.auth_token.secret().await?.kept(secrets),
                    server.team_id.as_deref(),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::Volcengine(server) => {
                let secret_key = server.secret_key.secret().await?.kept(secrets).into_owned();
                let config = dns_update::providers::volcengine::VolcengineConfig {
                    access_key: server.access_key,
                    secret_key,
                    region: server.region,
                    host: server.host,
                    scheme: server.scheme,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_volcengine(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Vultr(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_vultr(
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::WebSupport(server) => Ok(DnsUpdater {
                polling_interval: server.polling_interval.into_inner(),
                propagation_timeout: server.propagation_timeout.into_inner(),
                propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                ttl: server.ttl.into_inner(),
                core,
                secrets: Box::default(),
                updater: dns_update::DnsUpdater::new_websupport(
                    server.api_key.as_str(),
                    server.secret.secret().await?.kept(secrets),
                    server.timeout.into_inner().into(),
                )
                .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
            }),
            DnsServer::YandexCloud(server) => {
                let iam_token_b64 = server.api_key.secret().await?.kept(secrets).into_owned();
                let config = dns_update::providers::yandexcloud::YandexCloudConfig {
                    iam_token_b64,
                    folder_id: server.folder_id,
                    request_timeout: Some(server.timeout.into_inner()),
                };
                Ok(DnsUpdater {
                    polling_interval: server.polling_interval.into_inner(),
                    propagation_timeout: server.propagation_timeout.into_inner(),
                    propagation_delay: server.propagation_delay.map(|d| d.into_inner()),
                    ttl: server.ttl.into_inner(),
                    core,
                    secrets: Box::default(),
                    updater: dns_update::DnsUpdater::new_yandexcloud(config)
                        .map_err(|err| format!("Failed to build DNS updater: {}", err))?,
                })
            }
            DnsServer::Deprecated1 => Err("DNS server type no longer supported".to_string()),
        }
    }

    pub async fn set_rrset(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> Result<(), String> {
        check_zone(origin, name)?;
        self.replace_rrset(origin, name, record_type, records)
            .await
            .map_err(|err| format!("Failed to set DNS RRSet: {}", err))
    }

    /// inbuxa: `set_rrset` with the provider's error as it came, so a caller
    /// can tell a failure that may pass from one that won't.
    pub async fn replace_rrset(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> dns_update::Result<()> {
        check_zone(origin, name).map_err(dns_update::Error::Client)?;
        let record_values = records
            .iter()
            .map(|r| trc::Value::String(r.to_string().into()))
            .collect::<Vec<_>>();

        self.updater
            .set_rrset(
                name,
                record_type,
                self.ttl.as_secs() as u32,
                records,
                origin,
            )
            .await
            .map_err(|err| scrub_error(err, &self.secrets))?;

        trc::event!(
            Dns(DnsEvent::RecordCreated),
            Hostname = name.to_string(),
            Details = origin.to_string(),
            Type = record_type.as_str(),
            Value = record_values,
        );
        Ok(())
    }

    pub async fn delete_rrset(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
    ) -> Result<(), String> {
        check_zone(origin, name)?;
        if let Err(err) = self
            .updater
            .set_rrset(
                name,
                record_type,
                self.ttl.as_secs() as u32,
                Vec::new(),
                origin,
            )
            .await
            .map_err(|err| scrub_error(err, &self.secrets))
        {
            trc::event!(
                Dns(DnsEvent::RecordDeletionFailed),
                Hostname = name.to_string(),
                Details = origin.to_string(),
                Type = record_type.as_str(),
                Reason = err.to_string(),
            );
            return Err(format!("Failed to delete DNS RRSet: {}", err));
        }

        Ok(())
    }

    pub async fn add_to_rrset(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> Result<(), String> {
        check_zone(origin, name)?;
        let record_values = records
            .iter()
            .map(|r| trc::Value::String(r.to_string().into()))
            .collect::<Vec<_>>();

        if let Err(err) = self
            .updater
            .add_to_rrset(
                name,
                record_type,
                self.ttl.as_secs() as u32,
                records,
                origin,
            )
            .await
            .map_err(|err| scrub_error(err, &self.secrets))
        {
            return Err(format!("Failed to add to DNS RRSet: {}", err));
        }

        trc::event!(
            Dns(DnsEvent::RecordCreated),
            Hostname = name.to_string(),
            Details = origin.to_string(),
            Type = record_type.as_str(),
            Value = record_values,
        );
        Ok(())
    }

    pub async fn list_rrset(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
    ) -> dns_update::Result<Vec<DnsRecord>> {
        check_zone(origin, name).map_err(dns_update::Error::Client)?;
        self.updater
            .list_rrset(name, record_type, origin)
            .await
            .map_err(|err| scrub_error(err, &self.secrets))
    }

    pub async fn remove_from_rrset(
        &self,
        origin: &str,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
    ) -> Result<(), String> {
        check_zone(origin, name)?;
        let record_values = records
            .iter()
            .map(|r| trc::Value::String(r.to_string().into()))
            .collect::<Vec<_>>();

        match self
            .updater
            .remove_from_rrset(name, record_type, records, origin)
            .await
            .map_err(|err| scrub_error(err, &self.secrets))
        {
            Ok(_) => Ok(()),
            Err(err) => {
                trc::event!(
                    Dns(DnsEvent::RecordDeletionFailed),
                    Hostname = name.to_string(),
                    Reason = err.to_string(),
                    Details = origin.to_string(),
                    Type = record_type.as_str(),
                    Value = record_values,
                );
                Err(err.to_string())
            }
        }
    }

    /// inbuxa: where the DNS-01 record for `challenge_name` is written, after
    /// following any CNAME on it (#310).
    pub async fn challenge_record_name(&self, challenge_name: &str) -> String {
        #[cfg(feature = "test_mode")]
        if matches!(
            self.updater,
            dns_update::DnsUpdater::Pebble(_) | dns_update::DnsUpdater::InMemory(_)
        ) {
            return challenge_name.to_string();
        }

        follow_challenge_cname(self.core.smtp.resolvers.dns.resolver(), challenge_name).await
    }

    pub async fn wait_for_txt_propagation(&self, name: &str, origin: &str, expected: &str) -> bool {
        #[cfg(feature = "test_mode")]
        if matches!(
            self.updater,
            dns_update::DnsUpdater::Pebble(_) | dns_update::DnsUpdater::InMemory(_)
        ) {
            return true;
        }

        if let Some(initial_wait) = self.propagation_delay {
            tokio::time::sleep(initial_wait).await;
        }
        let wait_until = Instant::now() + self.propagation_timeout;
        let mut did_propagate = false;
        while Instant::now() < wait_until {
            match self.core.smtp.resolvers.dns.txt_raw_lookup(&name).await {
                Ok(result) => {
                    let result = std::str::from_utf8(&result).unwrap_or_default();
                    if result.contains(expected) {
                        did_propagate = true;
                        break;
                    } else {
                        trc::event!(
                            Dns(DnsEvent::RecordNotPropagated),
                            Hostname = name.to_string(),
                            Details = origin.to_string(),
                            Result = result.to_string(),
                            Type = DnsRecordType::TXT.as_str(),
                            Value = expected.to_string(),
                        );
                    }
                }
                Err(err) => {
                    trc::event!(
                        Dns(DnsEvent::RecordLookupFailed),
                        Hostname = name.to_string(),
                        Details = origin.to_string(),
                        Reason = err.to_string(),
                        Type = DnsRecordType::TXT.as_str(),
                        Value = expected.to_string(),
                    );
                }
            }

            tokio::time::sleep(self.polling_interval).await;
        }

        if did_propagate {
            trc::event!(
                Dns(DnsEvent::RecordPropagated),
                Hostname = name.to_string(),
                Details = origin.to_string(),
                Type = DnsRecordType::TXT.as_str(),
                Value = expected.to_string(),
            );
        } else {
            trc::event!(
                Dns(DnsEvent::RecordPropagationTimeout),
                Hostname = name.to_string(),
                Details = origin.to_string(),
                Type = DnsRecordType::TXT.as_str(),
                Value = expected.to_string(),
            );
        }
        did_propagate
    }
}

impl Server {
    pub async fn build_dns_updater_for_domain(
        &self,
        domain_id: Id,
    ) -> trc::Result<Result<DnsUpdater, String>> {
        if let Some(domain) = self.registry().object::<Domain>(domain_id).await? {
            match domain.dns_management {
                DnsManagement::Automatic(props) => {
                    self.build_dns_updater(props.dns_server_id).await
                }
                DnsManagement::Manual => Ok(Err(format!(
                    "Domain with ID {} is set to manual DNS management",
                    domain_id
                ))),
            }
        } else {
            Ok(Err(format!("Domain with ID {} not found", domain_id)))
        }
    }

    pub async fn build_dns_updater(
        &self,
        dns_server_id: Id,
    ) -> trc::Result<Result<DnsUpdater, String>> {
        if let Some(settings) = self.registry().object::<DnsServer>(dns_server_id).await? {
            Ok(DnsUpdater::build(settings, self.core.clone()).await)
        } else {
            Ok(Err(format!(
                "DNS server with ID {} not found",
                dns_server_id
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{name_in_zone, scrub_error, scrub_secrets};

    #[test]
    fn names_inside_the_zone() {
        assert!(name_in_zone("example.com", "example.com"));
        assert!(name_in_zone(
            "_acme-challenge.mail.example.com.",
            "example.com"
        ));
        assert!(name_in_zone("MAIL.Example.com", "example.COM."));
        assert!(name_in_zone("anything.test", ""));
    }

    #[test]
    fn names_outside_the_zone() {
        assert!(!name_in_zone("mail.example.net", "example.com"));
        assert!(!name_in_zone("badexample.com", "example.com"));
        assert!(!name_in_zone("example.com", "mail.example.com"));
        assert!(!name_in_zone("ex\u{e4}mple.com", "mple.com"));
    }

    // inbuxa: the provider library writes request URLs, query strings
    // included, into its errors; the secrets it was given come out of them
    // in every form they take there
    #[test]
    fn provider_errors_lose_their_secrets() {
        let secrets = ["p@ss w+rd/~1".to_string(), "dk-token".to_string()];
        for text in [
            "Failed to send request to https://api.cloudns.net/dns/records.json?auth-id=1&auth-password=p%40ss+w%2Brd%2F%7E1: error sending request",
            "Failed to send request to https://api.example/x?key=p%40ss%20w%2Brd%2F~1&token=dk-token",
            "API error: HTTP 400: {\"password\":\"p@ss w+rd/~1\"}",
            "Failed to read response from https://www.duckdns.org/update?domains=x&token=dk-token",
        ] {
            let scrubbed = scrub_secrets(text, &secrets);
            for leaked in ["p@ss", "p%40ss", "w+rd", "w%2Brd", "dk-token"] {
                assert!(!scrubbed.contains(leaked), "{leaked} in {scrubbed}");
            }
            assert!(scrubbed.contains("[redacted]"), "{scrubbed}");
        }

        // The kind and the start of the text stay, so a failure that may
        // pass is still told from one that won't
        let err = scrub_error(
            dns_update::Error::Api(
                "Failed to send request to https://api.namecheap.com/xml.response?ApiKey=dk-token"
                    .to_string(),
            ),
            &secrets,
        );
        assert!(
            matches!(&err, dns_update::Error::Api(text) if text.starts_with("Failed to send request") && !text.contains("dk-token")),
            "{err}"
        );
        assert!(matches!(
            scrub_error(dns_update::Error::Unauthorized, &secrets),
            dns_update::Error::Unauthorized
        ));

        // No secrets, nothing changes; an empty one masks nothing
        let text = "Failed to send request to https://api.example/x?a=1";
        assert_eq!(scrub_secrets(text, &[]), text);
        assert_eq!(scrub_secrets(text, &[String::new()]), text);
    }
}
