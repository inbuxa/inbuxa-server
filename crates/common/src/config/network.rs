/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::*;
use crate::{
    expr::if_block::{BootstrapExprExt, IfBlock},
    network::{
        autoconfig::pacc::{
            Authentication, Configuration, HttpServer, Info, Logo, OAuthPublic, Protocols,
            Provider, TextServer,
        },
        security::Security,
    },
};
use mail_builder::mime::make_boundary;
use registry::schema::{
    enums::{AcmeChallengeType, ClusterTaskType, ProviderInfo, ServiceProtocol},
    prelude::{ObjectType, Property},
    structs::{
        self, AcmeProvider, Asn, ClusterTaskGroup, HttpForm, MailExchanger, Rate, Service,
        SystemSettings, TaskManager,
    },
};
use registry::types::ipmask::IpAddrOrMask;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
    time::Duration,
};
use utils::map::vec_map::VecMap;

#[derive(Clone)]
pub struct Network {
    pub node_id: u64,
    pub roles: ClusterRoles,
    pub server_name: String,
    pub security: Security,
    pub http: Http,
    pub contact_form: Option<ContactForm>,
    pub asn_geo_lookup: AsnGeoLookupConfig,
    pub task_manager: TaskManager,
    pub has_acme_tls_challenge: bool,
    pub has_acme_http_challenge: bool,
    pub info: NetworkInfo,
}

#[derive(Clone)]
pub struct NetworkInfo {
    /// inbuxa: the document once per combination of legacy protocols off,
    /// indexed by `LegacyOff::index` (legacy-protocols LP-7, one switch per
    /// protocol); index 0 is the full document.
    pub pacc: Vec<Pacc>,
    pub mxs: Vec<MailExchanger>,
    pub services: VecMap<ServiceProtocol, Service>,
    /// inbuxa: #657, the public addresses mail leaves from, when they aren't
    /// the MX hosts' (a cluster's egress). `INBUXA_OUTBOUND_ADDRESSES`; the
    /// suggested SPF records name these as well as `mx`.
    pub outbound_addresses: Vec<std::net::IpAddr>,
}

#[derive(Clone)]
pub struct Pacc {
    pub prefix: String,
    pub suffix: String,
}

#[derive(Clone)]
pub struct Http {
    pub rate_authenticated: Option<Rate>,
    pub rate_anonymous: Option<Rate>,
    pub url_https: String,
    pub allowed_endpoint: IfBlock,
    pub response_headers: Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>,
    /// inbuxa: origins allowed cross-origin access (contract C-14). Empty when
    /// CORS is permissive (bootstrap, recovery, or `usePermissiveCors`).
    pub cors_origins: Vec<hyper::header::HeaderValue>,
    pub use_forwarded: bool,
    /// inbuxa: peers whose X-Forwarded-For / Forwarded headers are believed.
    /// Loopback and private networks, or `INBUXA_HTTP_TRUSTED_PROXIES`.
    pub trusted_proxies: Vec<IpAddrOrMask>,
    /// inbuxa: the one forwarding header the trusted proxies write.
    /// `INBUXA_HTTP_FORWARDED_HEADER`, X-Forwarded-For unless it says
    /// `forwarded`.
    pub forwarded_header: ForwardedHeader,
    pub redirect_root: Option<String>,
    /// inbuxa: HTTP Basic accepted on every endpoint, not only DAV (contract
    /// C-23). True in bootstrap and recovery mode, or with
    /// `INBUXA_HTTP_BASIC_AUTH=all`.
    pub basic_auth_everywhere: bool,
}

#[derive(Clone)]
pub struct ContactForm {
    pub rcpt_to: Vec<String>,
    pub max_size: usize,
    pub rate: Option<Rate>,
    pub validate_domain: bool,
    pub from_email: FieldOrDefault,
    pub from_subject: FieldOrDefault,
    pub from_name: FieldOrDefault,
    pub field_honey_pot: Option<String>,
}

#[derive(Clone)]
pub struct ClusterRoles {
    pub store_maintenance: bool,
    pub account_maintenance: bool,
    pub push_notifications: bool,
    pub search_indexing: bool,
    pub spam_training: bool,
    pub metrics_calculate: bool,
    pub metrics_push: bool,
    pub outbound_mta: bool,
    pub task_scheduler: bool,
    pub task_manager: bool,
}

#[derive(Clone, Default)]
pub enum AsnGeoLookupConfig {
    Resource {
        expires: Duration,
        timeout: Duration,
        max_size: usize,
        headers: HeaderMap,
        asn_resources: Vec<String>,
        geo_resources: Vec<String>,
    },
    Dns {
        zone_ipv4: String,
        zone_ipv6: String,
        separator: String,
        index_asn: usize,
        index_asn_name: Option<usize>,
        index_country: Option<usize>,
    },
    #[default]
    Disabled,
}

#[derive(Clone)]
pub struct FieldOrDefault {
    pub field: Option<String>,
    pub default: String,
}

impl ContactForm {
    pub async fn parse(bp: &mut Bootstrap) -> Option<Self> {
        let form = bp.setting_infallible::<HttpForm>().await;

        if !form.enable {
            return None;
        } else if form.deliver_to.is_empty() {
            bp.build_error(
                ObjectType::HttpForm.singleton(),
                "Contact form is enabled but no recipient addresses are configured",
            );
            return None;
        }

        Some(ContactForm {
            rcpt_to: form.deliver_to.into_inner(),
            max_size: form.max_size as usize,
            validate_domain: form.validate_domain,
            from_email: FieldOrDefault {
                field: form.field_email,
                default: form.default_from_address,
            },
            from_subject: FieldOrDefault {
                field: form.field_subject,
                default: form.default_subject,
            },
            from_name: FieldOrDefault {
                field: form.field_name,
                default: form.default_name,
            },
            field_honey_pot: form.field_honey_pot,
            rate: form.rate_limit,
        })
    }
}

impl Network {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let system = bp.setting_infallible::<SystemSettings>().await;
        let mut has_acme_tls_challenge = false;
        let mut has_acme_http_challenge = false;
        let mut has_acme_challenges = false;

        for provider in bp.list_infallible::<AcmeProvider>().await {
            match provider.object.challenge_type {
                AcmeChallengeType::Http01 => has_acme_http_challenge = true,
                AcmeChallengeType::TlsAlpn01 => has_acme_tls_challenge = true,
                _ => {}
            }
            has_acme_challenges = true;
        }

        if !has_acme_challenges {
            // Assume this is an initial deployment and optimistically set both to true
            // to avoid requiring a reload after ACME providers are added
            has_acme_http_challenge = true;
            has_acme_tls_challenge = true;
        }

        const SPLIT_HERE: &str = "$$__SPLIT_HERE__$$";
        let mut pacc = Configuration {
            protocols: Protocols::default(),
            authentication: Some(Authentication {
                oauth_public: Some(OAuthPublic {
                    issuer: SPLIT_HERE.to_string(),
                }),
                password: true,
            }),
            info: Info {
                provider: Provider {
                    name: types::brand!().into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        };

        let default_hostname = if !system.default_hostname.is_empty() {
            system.default_hostname.as_str()
        } else {
            bp.registry.local_hostname()
        };
        let mut http_host = default_hostname.to_string();
        for (service, details) in &system.services {
            let hostname = details.hostname.as_deref().unwrap_or(default_hostname);

            match service {
                ServiceProtocol::Jmap => {
                    if hostname != http_host {
                        http_host = hostname.to_string();
                    }
                    pacc.protocols.jmap = HttpServer {
                        url: format!("https://{hostname}/jmap/session",),
                    }
                    .into();
                }
                ServiceProtocol::Caldav => {
                    pacc.protocols.caldav = HttpServer {
                        url: format!("https://{hostname}/dav/cal/",),
                    }
                    .into();
                }
                ServiceProtocol::Carddav => {
                    pacc.protocols.carddav = HttpServer {
                        url: format!("https://{hostname}/dav/card/",),
                    }
                    .into();
                }
                ServiceProtocol::Webdav => {
                    pacc.protocols.webdav = HttpServer {
                        url: format!("https://{hostname}/dav/file/",),
                    }
                    .into();
                }
                ServiceProtocol::Imap => {
                    pacc.protocols.imap = TextServer {
                        host: hostname.to_string(),
                    }
                    .into();
                }
                ServiceProtocol::Pop3 => {
                    pacc.protocols.pop3 = TextServer {
                        host: hostname.to_string(),
                    }
                    .into();
                }
                ServiceProtocol::Smtp => {
                    pacc.protocols.smtp = TextServer {
                        host: hostname.to_string(),
                    }
                    .into();
                }
                ServiceProtocol::Managesieve => {
                    pacc.protocols.managesieve = TextServer {
                        host: hostname.to_string(),
                    }
                    .into();
                }
            }
        }

        for (tag, text) in system.provider_info {
            match tag {
                ProviderInfo::ProviderName => pacc.info.provider.name = text,
                ProviderInfo::ProviderShortName => pacc.info.provider.short_name = Some(text),
                ProviderInfo::UserDocumentation => {
                    pacc.info.help.get_or_insert_default().documentation = Some(text)
                }
                ProviderInfo::DeveloperDocumentation => {
                    pacc.info.help.get_or_insert_default().developer = Some(text)
                }
                ProviderInfo::ContactUri => {
                    pacc.info
                        .help
                        .get_or_insert_default()
                        .contact
                        .get_or_insert_default()
                        .push(text);
                }
                ProviderInfo::LogoUrl => {
                    let logo = pacc.info.provider.logo.get_or_insert_default();
                    if logo.is_empty() {
                        logo.push(Logo {
                            url: text,
                            ..Default::default()
                        });
                    } else {
                        logo[0].url = text;
                    }
                }
                ProviderInfo::LogoWidth => {
                    let logo = pacc.info.provider.logo.get_or_insert_default();
                    if logo.is_empty() {
                        logo.push(Logo {
                            width: text.parse().ok(),
                            ..Default::default()
                        });
                    } else {
                        logo[0].width = text.parse().ok();
                    }
                }
                ProviderInfo::LogoHeight => {
                    let logo = pacc.info.provider.logo.get_or_insert_default();
                    if logo.is_empty() {
                        logo.push(Logo {
                            height: text.parse().ok(),
                            ..Default::default()
                        });
                    } else {
                        logo[0].height = text.parse().ok();
                    }
                }
            }
        }

        let split = |pacc: &Configuration| {
            serde_json::to_string(pacc)
                .unwrap_or_default()
                .rsplit_once(SPLIT_HERE)
                .map(|(prefix, suffix)| Pacc {
                    prefix: prefix.to_string(),
                    suffix: suffix.to_string(),
                })
                .unwrap()
        };
        // inbuxa: legacy-protocols LP-7, one document per combination of
        // protocols off, bits as `LegacyOff::index`: IMAP, POP3, ManageSieve,
        // submission.
        let pacc = (0..16usize)
            .map(|off| {
                let mut pacc = pacc.clone();
                if off & 1 != 0 {
                    pacc.protocols.imap = None;
                }
                if off & 2 != 0 {
                    pacc.protocols.pop3 = None;
                }
                if off & 4 != 0 {
                    pacc.protocols.managesieve = None;
                }
                if off & 8 != 0 {
                    pacc.protocols.smtp = None;
                }
                split(&pacc)
            })
            .collect();
        // inbuxa: #657
        let mut outbound_addresses = Vec::new();
        let mut outbound_invalid = Vec::new();
        if let Ok(value) = types::branding::env_var("OUTBOUND_ADDRESSES") {
            for entry in value
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|entry| !entry.is_empty())
            {
                match entry.parse::<std::net::IpAddr>() {
                    Ok(ip) => outbound_addresses.push(ip),
                    Err(err) => outbound_invalid.push(format!(
                        "INBUXA_OUTBOUND_ADDRESSES: {entry}: {err}, left out."
                    )),
                }
            }
        }
        let mut network = Network {
            node_id: bp.node_id() as u64,
            server_name: default_hostname.to_string(),
            security: Security::parse(bp).await,
            contact_form: ContactForm::parse(bp).await,
            asn_geo_lookup: AsnGeoLookupConfig::parse(bp).await.unwrap_or_default(),
            roles: ClusterRoles::default(),
            http: Http::parse(bp, &http_host).await,
            task_manager: bp.setting_infallible::<TaskManager>().await,
            has_acme_tls_challenge,
            has_acme_http_challenge,
            info: NetworkInfo {
                mxs: system.mail_exchangers.into_iter().collect(),
                services: system.services,
                pacc,
                outbound_addresses,
            },
        };

        for message in outbound_invalid {
            bp.build_warning(ObjectType::SystemSettings.singleton(), message);
        }

        if let Some(role) = &bp.role {
            match &role.tasks {
                ClusterTaskGroup::EnableAll => {}
                ClusterTaskGroup::DisableAll => {
                    for network_role in network.roles.all_mut() {
                        *network_role = false;
                    }
                }
                ClusterTaskGroup::EnableSome(group) => {
                    for network_role in network.roles.all_mut() {
                        *network_role = false;
                    }
                    for task_type in group.task_types.iter() {
                        network.roles.set_role(*task_type, true);
                    }
                }
                ClusterTaskGroup::DisableSome(group) => {
                    for task_type in group.task_types.iter() {
                        network.roles.set_role(*task_type, false);
                    }
                }
            }
        }

        network
    }

    pub fn message_id(&self) -> String {
        format!("{}@{}", make_boundary("."), self.server_name)
    }
}

impl Http {
    #[cfg_attr(
        any(feature = "dev_mode", feature = "test_mode"),
        allow(unused_variables)
    )]
    pub async fn parse(bp: &mut Bootstrap, server_name: &str) -> Self {
        let http = bp.setting_infallible::<structs::Http>().await;

        // Parse HTTP headers
        let mut http_headers = http
            .response_headers
            .iter()
            .map(|(k, v)| {
                Ok((
                    hyper::header::HeaderName::from_str(k.trim()).map_err(|err| {
                        format!("Invalid header found in property \"http.headers\": {}", err)
                    })?,
                    hyper::header::HeaderValue::from_str(v.trim()).map_err(|err| {
                        format!("Invalid header found in property \"http.headers\": {}", err)
                    })?,
                ))
            })
            .collect::<Result<Vec<_>, String>>()
            .map_err(|e| {
                bp.build_error(
                    ObjectType::Http.singleton(),
                    format!("Failed to parse HTTP headers: {}", e),
                )
            })
            .unwrap_or_default();

        // Add permissive CORS headers
        #[cfg(feature = "dev_mode")]
        let use_permissive_cors = true;

        #[cfg(not(feature = "dev_mode"))]
        let use_permissive_cors = http.use_permissive_cors || bp.registry.is_recovery_mode();

        let stored_front_ends = inbuxa_features::security::front_ends::get(&bp.data_store)
            .await
            .unwrap_or_default();

        // inbuxa: otherwise only the front ends' origins get cross-origin
        // access, echoed per request (contract C-14)
        let cors_origins = if use_permissive_cors {
            Vec::new()
        } else {
            crate::manager::first_party::front_end_origins(&stored_front_ends)
                .into_iter()
                .filter_map(|origin| hyper::header::HeaderValue::from_str(&origin).ok())
                .collect()
        };

        // inbuxa: where the root sends a visitor (#823)
        let account_served = bp
            .list_infallible::<structs::Application>()
            .await
            .iter()
            .any(|app| {
                app.object.enabled
                    && app
                        .object
                        .url_prefix
                        .iter()
                        .any(|prefix| prefix.trim_matches('/') == "account")
            });
        let redirect_root = root_redirect(
            http.redirect_root.as_deref(),
            account_served,
            &crate::manager::first_party::root_redirect_candidates(&stored_front_ends),
            server_name,
        );

        // inbuxa: outside DAV, HTTP sign-in is a token unless the operator
        // says otherwise (contract C-23). The integration suites sign in with
        // passwords over JMAP and the API, so test builds accept Basic
        // everywhere.
        #[cfg(feature = "test_mode")]
        let basic_auth_everywhere = true;

        #[cfg(not(feature = "test_mode"))]
        let basic_auth_everywhere = bp.registry.is_recovery_mode()
            || bp.registry.is_bootstrap_mode()
            || match types::branding::env_var("HTTP_BASIC_AUTH") {
                Ok(value) if value.trim().eq_ignore_ascii_case("all") => true,
                Ok(value)
                    if value.trim().is_empty() || value.trim().eq_ignore_ascii_case("dav") =>
                {
                    false
                }
                Ok(value) => {
                    bp.build_warning(
                        ObjectType::Http.singleton(),
                        format!(
                            "INBUXA_HTTP_BASIC_AUTH is {value:?}; expected \"dav\" or \"all\". Basic authentication stays on DAV only."
                        ),
                    );
                    false
                }
                Err(_) => false,
            };

        // inbuxa: which peers may say who the client is. A list replaces the
        // default; an entry that isn't an address or network is left out.
        let trusted_proxies = match types::branding::env_var("HTTP_TRUSTED_PROXIES") {
            Ok(value) if !value.trim().is_empty() => value
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|entry| !entry.is_empty())
                .filter_map(|entry| match entry.parse::<IpAddrOrMask>() {
                    Ok(net) => Some(net),
                    Err(err) => {
                        bp.build_warning(
                            ObjectType::Http.singleton(),
                            format!("INBUXA_HTTP_TRUSTED_PROXIES: {err}, left out."),
                        );
                        None
                    }
                })
                .collect(),
            _ => default_trusted_proxies(),
        };

        // inbuxa: read only the header the proxy writes; it passes any other
        // through as the client sent it
        let forwarded_header = match types::branding::env_var("HTTP_FORWARDED_HEADER") {
            Ok(value) if value.trim().eq_ignore_ascii_case("forwarded") => {
                ForwardedHeader::Forwarded
            }
            Ok(value)
                if value.trim().is_empty()
                    || value.trim().eq_ignore_ascii_case("x-forwarded-for") =>
            {
                ForwardedHeader::XForwardedFor
            }
            Ok(value) => {
                bp.build_warning(
                    ObjectType::Http.singleton(),
                    format!(
                        "INBUXA_HTTP_FORWARDED_HEADER is {value:?}; expected \"x-forwarded-for\" or \"forwarded\". X-Forwarded-For is read."
                    ),
                );
                ForwardedHeader::XForwardedFor
            }
            Err(_) => ForwardedHeader::XForwardedFor,
        };

        // inbuxa: whether to read the forwarding header at all. The store's
        // setting, unless INBUXA_HTTP_USE_FORWARDED says otherwise: a
        // deployment that only ever reaches the server through its own
        // proxies (Kubernetes, behind an ingress) sets it, so the limits and
        // bans for failed sign-ins count each client, not the proxy.
        let use_forwarded = match types::branding::env_var("HTTP_USE_FORWARDED") {
            Ok(value) => match parse_env_bool(&value) {
                Some(value) => value,
                None => {
                    bp.build_warning(
                        ObjectType::Http.singleton(),
                        format!(
                            "INBUXA_HTTP_USE_FORWARDED is {value:?}; expected true or false. The setting in the store applies."
                        ),
                    );
                    http.use_x_forwarded
                }
            },
            Err(_) => http.use_x_forwarded,
        };

        if use_permissive_cors {
            http_headers.push((
                hyper::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                hyper::header::HeaderValue::from_static("*"),
            ));
            http_headers.push((
                hyper::header::ACCESS_CONTROL_ALLOW_HEADERS,
                hyper::header::HeaderValue::from_static(
                    "Authorization, Content-Type, Accept, X-Requested-With",
                ),
            ));
            http_headers.push((
                hyper::header::ACCESS_CONTROL_ALLOW_METHODS,
                hyper::header::HeaderValue::from_static(
                    "POST, GET, PATCH, PUT, DELETE, HEAD, OPTIONS",
                ),
            ));
        }

        // Add HTTP Strict Transport Security
        if http.enable_hsts {
            http_headers.push((
                hyper::header::STRICT_TRANSPORT_SECURITY,
                hyper::header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
            ));
        }

        #[cfg(any(feature = "dev_mode", feature = "test_mode"))]
        let server_name = "127.0.0.1";

        Http {
            url_https: if !bp.registry.is_recovery_mode() {
                if let Some(url) = bp.registry.public_url() {
                    url.to_string()
                } else {
                    format!("https://{server_name}")
                }
            } else {
                // inbuxa: #560: recovery and bootstrap mode's own address
                // when one is set (boot has refused one that isn't a URL);
                // without it their URLs stay relative
                crate::manager::listener_ports::recovery_mode_url(
                    types::branding::env_var("RECOVERY_MODE_URL")
                        .ok()
                        .as_deref(),
                )
                .ok()
                .flatten()
                .unwrap_or_default()
            },
            allowed_endpoint: if bp.registry.is_recovery_mode() {
                IfBlock::empty(ObjectType::Http.singleton(), Property::AllowedEndpoints)
            } else {
                bp.compile_expr(ObjectType::Http.singleton(), &http.ctx_allowed_endpoints())
            },
            rate_authenticated: if bp.registry.is_recovery_mode() {
                None
            } else {
                http.rate_limit_authenticated
            },
            rate_anonymous: if bp.registry.is_recovery_mode() {
                None
            } else {
                http.rate_limit_anonymous
            },
            response_headers: http_headers,
            cors_origins,
            use_forwarded,
            trusted_proxies,
            forwarded_header,
            redirect_root,
            basic_auth_everywhere,
        }
    }
}

/// inbuxa: where `/` sends a visitor (#823). The operator's redirect when one
/// is set; otherwise the first front end the server knows (the webmail, then
/// the console) that isn't on this server's own host, where it would lead back
/// to this same root. `/account` was upstream's default, where the web
/// interface it served itself lived; with no application on that prefix it
/// leads to a 404, so a stored one counts as unset.
fn root_redirect(
    configured: Option<&str>,
    account_served: bool,
    front_ends: &[String],
    server_name: &str,
) -> Option<String> {
    match configured.map(str::trim) {
        Some(url) if url.is_empty() => {}
        Some(url) if url.trim_end_matches('/') == "/account" && !account_served => {}
        Some(url) => return Some(url.to_string()),
        None => {}
    }
    front_ends
        .iter()
        .map(|url| url.trim())
        .find(|url| {
            url_host(url).is_some_and(|host| !host.eq_ignore_ascii_case(server_name.trim()))
        })
        .map(str::to_string)
}

/// The host of an absolute http(s) URL, without port or brackets.
fn url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split_once(']')?.0
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

/// inbuxa: the forwarding header a trusted proxy writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ForwardedHeader {
    /// `X-Forwarded-For` (nginx, Caddy, Traefik, HAProxy `option forwardfor`)
    #[default]
    XForwardedFor,
    /// RFC 7239 `Forwarded` (HAProxy `option forwarded`)
    Forwarded,
}

// inbuxa: true/1/yes/on or false/0/no/off, any case; None for anything else.
fn parse_env_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

// inbuxa: loopback and the private ranges, where a reverse proxy on the same
// host, container network or LAN connects from.
fn default_trusted_proxies() -> Vec<IpAddrOrMask> {
    let v4 = |a, b, bits: u32| IpAddrOrMask::V4 {
        addr: Ipv4Addr::new(a, b, 0, 0),
        mask: u32::MAX << (32 - bits),
    };
    let v6 = |addr: Ipv6Addr, bits: u32| IpAddrOrMask::V6 {
        addr,
        mask: u128::MAX << (128 - bits),
    };
    vec![
        v4(127, 0, 8),
        v4(10, 0, 8),
        v4(172, 16, 12),
        v4(192, 168, 16),
        v4(100, 64, 10),
        v6(Ipv6Addr::LOCALHOST, 128),
        v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    ]
}

impl AsnGeoLookupConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Option<Self> {
        match bp.setting_infallible::<Asn>().await {
            Asn::Resource(asn) => {
                // inbuxa: D8, empty lists mean the built-in ones
                let (asn_resources, geo_resources) = crate::manager::defaults::asn_geo_urls(
                    asn.asn_urls.clone().into_inner(),
                    asn.geo_urls.clone().into_inner(),
                );
                Some(AsnGeoLookupConfig::Resource {
                    expires: asn.expires.into_inner(),
                    timeout: asn.timeout.into_inner(),
                    max_size: asn.max_size as usize,
                    headers: asn
                        .http_auth
                        .build_headers(asn.http_headers, None)
                        .await
                        .map_err(|err| {
                            bp.build_error(
                                ObjectType::Asn.singleton(),
                                format!("Unable to build HTTP headers: {}", err),
                            )
                        })
                        .ok()?,
                    asn_resources,
                    geo_resources,
                })
            }
            Asn::Dns(asn) => Some(AsnGeoLookupConfig::Dns {
                zone_ipv4: asn.zone_ip_v4,
                zone_ipv6: asn.zone_ip_v6,
                separator: asn.separator,
                index_asn: asn.index_asn as usize,
                index_asn_name: asn.index_asn_name.map(|v| v as usize),
                index_country: asn.index_country.map(|v| v as usize),
            }),
            Asn::Disabled => None,
        }
    }
}

impl ClusterRoles {
    fn all_mut(&mut self) -> impl Iterator<Item = &mut bool> {
        [
            &mut self.store_maintenance,
            &mut self.account_maintenance,
            &mut self.push_notifications,
            &mut self.search_indexing,
            &mut self.spam_training,
            &mut self.outbound_mta,
            &mut self.task_manager,
            &mut self.task_scheduler,
            &mut self.metrics_calculate,
            &mut self.metrics_push,
        ]
        .into_iter()
    }

    fn set_role(&mut self, role: ClusterTaskType, enabled: bool) {
        match role {
            ClusterTaskType::StoreMaintenance => self.store_maintenance = enabled,
            ClusterTaskType::AccountMaintenance => self.account_maintenance = enabled,
            ClusterTaskType::PushNotifications => self.push_notifications = enabled,
            ClusterTaskType::SearchIndexing => self.search_indexing = enabled,
            ClusterTaskType::SpamClassifierTraining => self.spam_training = enabled,
            ClusterTaskType::MetricsCalculate => self.metrics_calculate = enabled,
            ClusterTaskType::MetricsPush => self.metrics_push = enabled,
            ClusterTaskType::OutboundMta => self.outbound_mta = enabled,
            ClusterTaskType::TaskQueueProcessing => self.task_manager = enabled,
            ClusterTaskType::TaskScheduler => self.task_scheduler = enabled,
        }
    }
}

impl Default for ClusterRoles {
    fn default() -> Self {
        ClusterRoles {
            store_maintenance: true,
            account_maintenance: true,
            push_notifications: true,
            search_indexing: true,
            spam_training: true,
            metrics_calculate: true,
            metrics_push: true,
            outbound_mta: true,
            task_manager: true,
            task_scheduler: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_env_bool, root_redirect, url_host};

    fn urls(list: &[&str]) -> Vec<String> {
        list.iter().map(|url| url.to_string()).collect()
    }

    #[test]
    fn root_redirect_prefers_the_operators() {
        let front = urls(&["https://webmail.example.org", "https://admin.example.org"]);
        assert_eq!(
            root_redirect(
                Some("https://www.example.org/impressum"),
                false,
                &front,
                "mail.example.org"
            ),
            Some("https://www.example.org/impressum".to_string())
        );
    }

    #[test]
    fn root_redirect_falls_back_to_the_webmail_then_the_console() {
        let both = urls(&["https://webmail.example.org", "https://admin.example.org"]);
        let console = urls(&["https://admin.example.org"]);
        for unset in [None, Some(""), Some("  ")] {
            assert_eq!(
                root_redirect(unset, false, &both, "mail.example.org"),
                Some("https://webmail.example.org".to_string())
            );
            assert_eq!(
                root_redirect(unset, false, &console, "mail.example.org"),
                Some("https://admin.example.org".to_string())
            );
            assert_eq!(root_redirect(unset, false, &[], "mail.example.org"), None);
        }
    }

    #[test]
    fn root_redirect_treats_the_old_account_default_as_unset() {
        let front = urls(&["https://webmail.example.org"]);
        for old in ["/account", "/account/"] {
            assert_eq!(
                root_redirect(Some(old), false, &front, "mail.example.org"),
                Some("https://webmail.example.org".to_string())
            );
            assert_eq!(
                root_redirect(Some(old), false, &[], "mail.example.org"),
                None
            );
            // An application serves /account: it stays.
            assert_eq!(
                root_redirect(Some(old), true, &front, "mail.example.org"),
                Some(old.to_string())
            );
        }
    }

    #[test]
    fn root_redirect_skips_a_front_end_on_this_host() {
        let front = urls(&[
            "https://mail.example.org/webmail",
            "https://admin.example.org",
        ]);
        assert_eq!(
            root_redirect(None, false, &front, "MAIL.example.org"),
            Some("https://admin.example.org".to_string())
        );
        assert_eq!(
            root_redirect(
                None,
                false,
                &urls(&["https://mail.example.org:8443"]),
                "mail.example.org"
            ),
            None
        );
    }

    #[test]
    fn url_hosts() {
        assert_eq!(
            url_host("https://webmail.example.org"),
            Some("webmail.example.org")
        );
        assert_eq!(
            url_host("https://webmail.example.org:8443/x?y#z"),
            Some("webmail.example.org")
        );
        assert_eq!(url_host("http://[2001:db8::1]:8080/"), Some("2001:db8::1"));
        assert_eq!(url_host("https://user@host.example"), Some("host.example"));
        assert_eq!(url_host("/account"), None);
        assert_eq!(url_host("ftp://x"), None);
        assert_eq!(url_host("https://"), None);
    }

    #[test]
    fn env_bool() {
        for yes in ["true", "TRUE", " 1 ", "yes", "On"] {
            assert_eq!(parse_env_bool(yes), Some(true), "{yes}");
        }
        for no in ["false", "0", "no", "OFF"] {
            assert_eq!(parse_env_bool(no), Some(false), "{no}");
        }
        for neither in ["", "2", "enabled", "y"] {
            assert_eq!(parse_env_bool(neither), None, "{neither:?}");
        }
    }
}
