/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use crate::config::storage::Storage;
use ahash::{AHashMap, AHashSet};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::HeaderMap;
use opentelemetry::{InstrumentationScope, KeyValue};
use opentelemetry_otlp::{
    LogExporter, MetricExporter, SpanExporter, WithExportConfig, WithHttpConfig, WithTonicConfig,
};
use opentelemetry_sdk::{Resource, metrics::Temporality};
use opentelemetry_semantic_conventions::resource::SERVICE_VERSION;
use registry::schema::{
    enums::{EventPolicy, LogFormat, LogRotateFrequency},
    prelude::ObjectType,
    structs::{self, EventTracingLevel, MetricsPrometheus, Tracer, WebHook},
};
use std::{collections::HashMap, str::FromStr, sync::Arc, time::Duration};
use store::registry::bootstrap::Bootstrap;
use trc::{EventType, Level, MetricType, TelemetryEvent, ipc::subscriber::Interests};

#[derive(Debug)]
pub struct TelemetrySubscriber {
    pub id: String,
    pub interests: Interests,
    pub typ: TelemetrySubscriberType,
    pub lossy: bool,
    /// inbuxa: a hash of the settings the running tracer is built from
    /// (everything but its events, level and lossiness, which change in
    /// place), so a reload can tell which tracers to start over.
    pub settings: u64,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum TelemetrySubscriberType {
    ConsoleTracer(ConsoleTracer),
    LogTracer(LogTracer),
    OtelTracer(OtelTracer),
    Webhook(WebhookTracer),
    #[cfg(unix)]
    JournalTracer(crate::telemetry::tracers::journald::Subscriber),
    // inbuxa: MON-10: trace history
    StoreTracer(StoreTracer),
}

/// Where trace history goes: traces to `tracing`, index tasks to `data`.
#[derive(Debug)]
pub struct StoreTracer {
    pub tracing: store::Store,
    pub data: store::Store,
}

#[derive(Debug)]
pub struct OtelTracer {
    pub span_exporter: SpanExporter,
    pub span_exporter_enable: bool,
    pub log_exporter: LogExporter,
    pub log_exporter_enable: bool,
    pub throttle: Duration,
}

pub struct OtelMetrics {
    pub resource: Resource,
    pub instrumentation: InstrumentationScope,
    pub exporter: MetricExporter,
    pub interval: Duration,
    // inbuxa: K-C10: pushed by every node, whatever its role. Each process
    // counts only its own traffic; an exporter set from the environment
    // names its pod in the resource (OTEL_RESOURCE_ATTRIBUTES), so every
    // pod pushes and the collector adds them up.
    pub every_node: bool,
}

#[derive(Debug)]
pub struct ConsoleTracer {
    pub ansi: bool,
    pub multiline: bool,
    pub buffered: bool,
}

#[derive(Debug)]
pub struct LogTracer {
    pub path: String,
    pub prefix: String,
    pub rotate: RotationStrategy,
    pub ansi: bool,
    pub multiline: bool,
    // inbuxa: #456, one JSON object per line instead of text
    pub json: bool,
}

#[derive(Debug)]
pub struct WebhookTracer {
    pub url: String,
    pub key: String,
    pub timeout: Duration,
    pub throttle: Duration,
    pub discard_after: Duration,
    pub tls_allow_invalid_certs: bool,
    pub headers: HeaderMap,
    pub client: reqwest::Client,
}

#[derive(Debug)]
pub enum RotationStrategy {
    Daily,
    Hourly,
    Minutely,
    Never,
}

#[derive(Debug)]
pub struct Telemetry {
    pub tracers: Tracers,
    pub metrics: Interests,
}

#[derive(Debug)]
pub struct Tracers {
    pub interests: Interests,
    pub levels: AHashMap<EventType, Level>,
    pub subscribers: Vec<TelemetrySubscriber>,
}

#[derive(Debug, Clone, Default)]
pub struct Metrics {
    pub prometheus: Option<PrometheusMetrics>,
    pub otel: Option<Arc<OtelMetrics>>,
    // inbuxa: where the log viewer reads, and which files there are the log
    pub log_files: Option<LogFiles>,
}

/// inbuxa: the directory the first enabled Log tracer writes to, and the
/// name its files start with
#[derive(Debug, Clone, Default)]
pub struct LogFiles {
    pub path: String,
    pub prefix: String,
}

#[derive(Debug, Clone, Default)]
pub struct PrometheusMetrics {
    pub auth: Option<String>,
}

impl Telemetry {
    pub async fn parse(bp: &mut Bootstrap, storage: &Storage) -> Self {
        let mut telemetry = Telemetry {
            tracers: Tracers::parse(bp, storage).await,
            metrics: Interests::default(),
        };

        // Parse metrics
        let metrics = bp.setting_infallible::<structs::Metrics>().await;
        apply_metrics(metrics.metrics, metrics.metrics_policy, |metric_type| {
            let event_id = metric_type.event_id();
            if event_id != usize::MAX {
                telemetry.metrics.set(event_id);
            }
        });

        telemetry
    }
}

impl Tracers {
    pub async fn parse(bp: &mut Bootstrap, storage: &Storage) -> Self {
        let mut custom_levels = AHashMap::new();
        let mut tracers: Vec<TelemetrySubscriber> = Vec::new();
        let mut global_interests = Interests::default();

        if !bp.registry.is_recovery_mode() {
            // Parse custom logging levels
            for level in bp.list_infallible::<EventTracingLevel>().await {
                custom_levels.insert(level.object.event, level.object.level.into());
            }

            // Parse tracers
            for tracer in bp.list_infallible::<Tracer>().await {
                let id = tracer.id;
                let tracer = tracer.object;
                let settings = tracer_settings(&tracer);
                let level;
                let lossy;
                let events;
                let events_policy;
                let enable;

                let typ = match tracer {
                    Tracer::Log(tracer) if tracer.enable => {
                        level = Level::from(tracer.level);
                        lossy = tracer.lossy;
                        events = tracer.events;
                        events_policy = tracer.events_policy;
                        enable = tracer.enable;

                        TelemetrySubscriberType::LogTracer(LogTracer {
                            path: tracer.path,
                            prefix: tracer.prefix,
                            rotate: match tracer.rotate {
                                LogRotateFrequency::Daily => RotationStrategy::Daily,
                                LogRotateFrequency::Hourly => RotationStrategy::Hourly,
                                LogRotateFrequency::Minutely => RotationStrategy::Minutely,
                                LogRotateFrequency::Never => RotationStrategy::Never,
                            },
                            ansi: tracer.ansi,
                            multiline: tracer.multiline,
                            json: tracer.format == LogFormat::Json,
                        })
                    }
                    Tracer::Stdout(tracer) if tracer.enable => {
                        level = Level::from(tracer.level);
                        lossy = tracer.lossy;
                        events = tracer.events;
                        events_policy = tracer.events_policy;
                        enable = tracer.enable;

                        if !tracers
                            .iter()
                            .any(|t| matches!(t.typ, TelemetrySubscriberType::ConsoleTracer(_)))
                        {
                            TelemetrySubscriberType::ConsoleTracer(ConsoleTracer {
                                ansi: tracer.ansi,
                                multiline: tracer.multiline,
                                buffered: tracer.buffered,
                            })
                        } else {
                            bp.build_error(id, "Only one console tracer is allowed");
                            continue;
                        }
                    }
                    Tracer::Journal(tracer) if tracer.enable => {
                        #[cfg(unix)]
                        {
                            level = Level::from(tracer.level);
                            lossy = tracer.lossy;
                            events = tracer.events;
                            events_policy = tracer.events_policy;
                            enable = tracer.enable;

                            if !tracers
                                .iter()
                                .any(|t| matches!(t.typ, TelemetrySubscriberType::JournalTracer(_)))
                            {
                                match crate::telemetry::tracers::journald::Subscriber::new() {
                                    Ok(subscriber) => {
                                        TelemetrySubscriberType::JournalTracer(subscriber)
                                    }
                                    Err(e) => {
                                        bp.build_error(
                                            id,
                                            format!("Failed to create journald subscriber: {e}"),
                                        );
                                        continue;
                                    }
                                }
                            } else {
                                bp.build_error(id, "Only one journal tracer is allowed");
                                continue;
                            }
                        }

                        #[cfg(not(unix))]
                        {
                            bp.build_error(id, "Journald is only available on Unix systems.");
                            continue;
                        }
                    }
                    Tracer::OtelHttp(tracer) if tracer.enable => {
                        level = Level::from(tracer.level);
                        lossy = tracer.lossy;
                        events = tracer.events;
                        events_policy = tracer.events_policy;
                        enable = tracer.enable;

                        let headers = match tracer
                            .http_auth
                            .build_headers(tracer.http_headers, None)
                            .await
                        {
                            Ok(headers) => headers
                                .into_iter()
                                .filter_map(|(k, v)| {
                                    k.and_then(|k| {
                                        Some((k.to_string(), v.to_str().ok()?.to_string()))
                                    })
                                })
                                .collect::<HashMap<String, String>>(),
                            Err(err) => {
                                bp.build_error(
                                    id,
                                    format!("Failed to build OpenTelemetry HTTP headers: {err}"),
                                );
                                continue;
                            }
                        };

                        let mut span_exporter = SpanExporter::builder()
                            .with_http()
                            .with_endpoint(tracer.endpoint.clone())
                            .with_timeout(tracer.timeout.into_inner());
                        let mut log_exporter = LogExporter::builder()
                            .with_http()
                            .with_endpoint(tracer.endpoint)
                            .with_timeout(tracer.timeout.into_inner());
                        if !headers.is_empty() {
                            span_exporter = span_exporter.with_headers(headers.clone());
                            log_exporter = log_exporter.with_headers(headers);
                        }

                        match (span_exporter.build(), log_exporter.build()) {
                            (Ok(span_exporter), Ok(log_exporter)) => {
                                TelemetrySubscriberType::OtelTracer(OtelTracer {
                                    span_exporter,
                                    log_exporter,
                                    throttle: tracer.throttle.into_inner(),
                                    span_exporter_enable: tracer.enable_span_exporter,
                                    log_exporter_enable: tracer.enable_log_exporter,
                                })
                            }
                            (Err(err), _) => {
                                bp.build_error(
                                    id,
                                    format!("Failed to build OpenTelemetry span exporter: {err}"),
                                );
                                continue;
                            }
                            (_, Err(err)) => {
                                bp.build_error(
                                    id,
                                    format!("Failed to build OpenTelemetry log exporter: {err}"),
                                );
                                continue;
                            }
                        }
                    }
                    Tracer::OtelGrpc(tracer) if tracer.enable => {
                        level = Level::from(tracer.level);
                        lossy = tracer.lossy;
                        events = tracer.events;
                        events_policy = tracer.events_policy;
                        enable = tracer.enable;

                        let mut span_exporter = SpanExporter::builder()
                            .with_tonic()
                            .with_protocol(opentelemetry_otlp::Protocol::Grpc)
                            .with_timeout(tracer.timeout.into_inner());
                        let mut log_exporter = LogExporter::builder()
                            .with_tonic()
                            .with_protocol(opentelemetry_otlp::Protocol::Grpc)
                            .with_timeout(tracer.timeout.into_inner());
                        if let Some(endpoint) = tracer.endpoint {
                            span_exporter = span_exporter.with_endpoint(endpoint.clone());
                            log_exporter = log_exporter.with_endpoint(endpoint);
                        }

                        match (span_exporter.build(), log_exporter.build()) {
                            (Ok(span_exporter), Ok(log_exporter)) => {
                                TelemetrySubscriberType::OtelTracer(OtelTracer {
                                    span_exporter,
                                    log_exporter,
                                    throttle: tracer.throttle.into_inner(),
                                    span_exporter_enable: tracer.enable_span_exporter,
                                    log_exporter_enable: tracer.enable_log_exporter,
                                })
                            }
                            (Err(err), _) => {
                                bp.build_error(
                                    id,
                                    format!("Failed to build OpenTelemetry span exporter: {err}"),
                                );
                                continue;
                            }
                            (_, Err(err)) => {
                                bp.build_error(
                                    id,
                                    format!("Failed to build OpenTelemetry log exporter: {err}"),
                                );
                                continue;
                            }
                        }
                    }
                    _ => continue,
                };

                if !enable {
                    continue;
                }

                // Create tracer
                let mut tracer = TelemetrySubscriber {
                    id: format!("t_{}", id.id()),
                    interests: Default::default(),
                    lossy,
                    typ,
                    settings,
                };

                // Parse disabled events
                let exclude_event = match &tracer.typ {
                    TelemetrySubscriberType::ConsoleTracer(_) => None,
                    TelemetrySubscriberType::LogTracer(_) => {
                        EventType::Telemetry(TelemetryEvent::LogError).into()
                    }
                    TelemetrySubscriberType::OtelTracer(_) => {
                        EventType::Telemetry(TelemetryEvent::OtelExporterError).into()
                    }
                    TelemetrySubscriberType::Webhook(_) => {
                        EventType::Telemetry(TelemetryEvent::WebhookError).into()
                    }
                    #[cfg(unix)]
                    TelemetrySubscriberType::JournalTracer(_) => {
                        EventType::Telemetry(TelemetryEvent::JournalError).into()
                    }
                    TelemetrySubscriberType::StoreTracer(_) => None,
                };

                // Parse disabled events
                let named_withheld = apply_events(events, events_policy, |event_type| {
                    if exclude_event != Some(event_type) {
                        let event_level = custom_levels
                            .get(&event_type)
                            .copied()
                            .unwrap_or(event_type.level());
                        if level.is_contained(event_level) {
                            tracer.interests.set(event_type);
                            global_interests.set(event_type);
                        }
                    }
                });
                if named_withheld {
                    bp.build_warning(id, WITHHELD_WARNING);
                }

                if !tracer.interests.is_empty() {
                    tracers.push(tracer);
                } else {
                    bp.build_warning(id, "No events enabled for tracer");
                }
            }

            // Parse webhooks
            for hook in bp.list_infallible::<WebHook>().await {
                let id = hook.id;
                let hook = hook.object;
                let settings = webhook_settings(&hook);

                if !hook.enable {
                    continue;
                }

                let headers = match hook
                    .http_auth
                    .build_headers(hook.http_headers, "application/json".into())
                    .await
                {
                    Ok(headers) => headers,
                    Err(err) => {
                        bp.build_error(id, format!("Unable to build HTTP headers: {}", err));
                        continue;
                    }
                };

                // Build tracer
                let mut tracer = TelemetrySubscriber {
                    id: format!("w_{}", id.id()),
                    interests: Default::default(),
                    lossy: hook.lossy,
                    settings,
                    typ: TelemetrySubscriberType::Webhook(WebhookTracer {
                        url: hook.url,
                        timeout: hook.timeout.into_inner(),
                        tls_allow_invalid_certs: hook.allow_invalid_certs,
                        client: utils::http::http_client_builder(hook.allow_invalid_certs)
                            .build()
                            .unwrap_or_default(),
                        headers,
                        key: hook
                            .signature_key
                            .secret()
                            .await
                            .map_err(|err| {
                                bp.build_error(
                                    id,
                                    format!("Unable to retrieve signature key: {}", err),
                                );
                            })
                            .unwrap_or_default()
                            .unwrap_or_default()
                            .into_owned(),
                        throttle: hook.throttle.into_inner(),
                        discard_after: hook.discard_after.into_inner(),
                    }),
                };

                // Parse webhook events
                // inbuxa: personal-data catalog, finding 1: an include list is
                // sent as named; otherwise a webhook honors its level as a
                // tracer does, and never sends a protocol's raw input or
                // output (whole messages)
                let level = Level::from(hook.level);
                let named = (hook.events_policy == EventPolicy::Include)
                    .then(|| hook.events.iter().copied().collect::<AHashSet<_>>())
                    .unwrap_or_default();
                let named_withheld = apply_events(hook.events, hook.events_policy, |event_type| {
                    if webhook_wants(event_type, level, &custom_levels, &named) {
                        tracer.interests.set(event_type);
                        global_interests.set(event_type);
                    }
                });
                if named_withheld {
                    bp.build_warning(id, WITHHELD_WARNING);
                }

                if !tracer.interests.is_empty() {
                    tracers.push(tracer);
                } else {
                    bp.build_error(id, "No events enabled for webhook");
                }
            }

            // inbuxa: the container image sets INBUXA_LOG_STDOUT=info, so the
            // log also goes to standard output, where `docker logs` and
            // `kubectl logs` read it: a new store's only tracer is the log
            // file. A console tracer in the settings takes its place, and
            // off (anything but a level) turns it off.
            if let Some(level) = stdout_level_from_env()
                && !tracers
                    .iter()
                    .any(|t| matches!(t.typ, TelemetrySubscriberType::ConsoleTracer(_)))
            {
                let mut interests = Interests::default();
                for event_type in EventType::variants() {
                    let event_level = custom_levels
                        .get(event_type)
                        .copied()
                        .unwrap_or(event_type.level());
                    if level.is_contained(event_level) && !event_type.is_withheld() {
                        interests.set(event_type.to_id() as usize);
                        global_interests.set(event_type.to_id() as usize);
                    }
                }
                tracers.push(TelemetrySubscriber {
                    id: "stdout".to_string(),
                    interests,
                    typ: TelemetrySubscriberType::ConsoleTracer(ConsoleTracer {
                        ansi: false,
                        multiline: false,
                        buffered: true,
                    }),
                    lossy: false,
                    settings: 0,
                });
            }

            // inbuxa: MON-10 to MON-12: trace history, when a tracing store is set:
            // info and above, the span edges and MAIL FROM, never raw I/O
            if !storage.tracing.is_none() {
                let mut interests = Interests::default();
                for event_type in EventType::variants() {
                    let event_level = custom_levels
                        .get(event_type)
                        .copied()
                        .unwrap_or(event_type.level());
                    if !event_type.is_raw_io()
                        && !event_type.is_withheld()
                        && (Level::Info.is_contained(event_level)
                            || event_type.is_span_start()
                            || event_type.is_span_end()
                            || event_type.as_str().starts_with("smtp.mail-from")
                            // inbuxa-admin #228: debug, so it reaches no info log
                            || *event_type == EventType::Queue(trc::QueueEvent::MessageSubject))
                    {
                        interests.set(event_type.to_id() as usize);
                        global_interests.set(event_type.to_id() as usize);
                    }
                }
                tracers.push(TelemetrySubscriber {
                    id: "trace-history".to_string(),
                    interests,
                    typ: TelemetrySubscriberType::StoreTracer(StoreTracer {
                        tracing: storage.tracing.clone(),
                        data: storage.data.clone(),
                    }),
                    lossy: true,
                    // Stores take a restart
                    settings: 0,
                });
            }

            #[cfg(feature = "dev_mode")]
            if let Ok(level) = std::env::var("LOG") {
                let level = Level::from_str(&level).expect("Invalid LOG level");
                for event_type in EventType::variants() {
                    let event_level = custom_levels
                        .get(event_type)
                        .copied()
                        .unwrap_or(event_type.level());
                    if level.is_contained(event_level) {
                        global_interests.set(event_type.to_id() as usize);
                    }
                }

                tracers.push(TelemetrySubscriber {
                    id: "default".to_string(),
                    interests: global_interests.clone(),
                    typ: TelemetrySubscriberType::ConsoleTracer(ConsoleTracer {
                        ansi: true,
                        multiline: false,
                        buffered: true,
                    }),
                    lossy: false,
                    settings: 0,
                });
            }
        } else {
            // Add default tracer if none were found
            let level = types::branding::env_var("RECOVERY_MODE_LOG_LEVEL")
                .ok()
                .and_then(|level| Level::from_str(&level).ok())
                .unwrap_or(Level::Info);
            for event_type in EventType::variants() {
                let event_level = custom_levels
                    .get(event_type)
                    .copied()
                    .unwrap_or(event_type.level());
                if level.is_contained(event_level) {
                    global_interests.set(event_type.to_id() as usize);
                }
            }

            tracers.push(TelemetrySubscriber {
                id: "recover-log".to_string(),
                interests: global_interests.clone(),
                typ: TelemetrySubscriberType::ConsoleTracer(ConsoleTracer {
                    ansi: true,
                    multiline: false,
                    buffered: true,
                }),
                lossy: false,
                settings: 0,
            });
        }

        Tracers {
            subscribers: tracers,
            interests: global_interests,
            levels: custom_levels,
        }
    }
}

impl Metrics {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let metrics = bp.setting_infallible::<structs::Metrics>().await;
        let resource = Resource::builder()
            .with_service_name("inbuxa")
            .with_attribute(KeyValue::new(SERVICE_VERSION, types::brand_version!()))
            .build();
        let instrumentation = InstrumentationScope::builder("inbuxa")
            .with_version(types::brand_version!())
            .build();

        // inbuxa: K-C10: scraping and OTLP set by the deployment (Kubernetes),
        // over what the store says. A pod reads the scrape password from a
        // mounted file, and the OTLP exporter from the standard OTEL_ variables.
        let env_prometheus = prometheus_from_env(bp);
        let env_otel = if matches!(metrics.open_telemetry, structs::MetricsOtel::Disabled) {
            otel_from_env(bp, &resource, &instrumentation)
        } else {
            None
        };

        Metrics {
            prometheus: match metrics.prometheus {
                _ if env_prometheus.is_some() => env_prometheus,
                MetricsPrometheus::Enabled(prom) => {
                    let secret = prom
                        .auth_secret
                        .secret()
                        .await
                        .map_err(|err| {
                            bp.build_error(
                                ObjectType::Metrics.singleton(),
                                format!("Unable to retrieve Prometheus auth secret: {err}"),
                            );
                        })
                        .unwrap_or_default();
                    Some(PrometheusMetrics {
                        auth: prom.auth_username.and_then(|user| {
                            secret.map(|secret| STANDARD.encode(format!("{user}:{secret}")))
                        }),
                    })
                }
                MetricsPrometheus::Disabled => None,
            },
            otel: match metrics.open_telemetry {
                structs::MetricsOtel::Http(otel) => {
                    let headers = match otel.http_auth.build_headers(otel.http_headers, None).await
                    {
                        Ok(headers) => headers
                            .into_iter()
                            .filter_map(|(k, v)| {
                                k.and_then(|k| Some((k.to_string(), v.to_str().ok()?.to_string())))
                            })
                            .collect::<HashMap<String, String>>(),
                        Err(err) => {
                            bp.build_error(
                                ObjectType::Metrics.singleton(),
                                format!("Failed to build OpenTelemetry HTTP headers: {err}"),
                            );
                            Default::default()
                        }
                    };

                    let mut exporter = MetricExporter::builder()
                        .with_temporality(Temporality::Delta)
                        .with_http()
                        .with_endpoint(otel.endpoint)
                        .with_timeout(otel.timeout.into_inner());
                    if !headers.is_empty() {
                        exporter = exporter.with_headers(headers);
                    }

                    match exporter.build() {
                        Ok(exporter) => Some(Arc::new(OtelMetrics {
                            exporter,
                            interval: otel.interval.into_inner(),
                            resource,
                            instrumentation,
                            every_node: false,
                        })),
                        Err(err) => {
                            bp.build_error(
                                ObjectType::Metrics.singleton(),
                                format!("Failed to build OpenTelemetry metrics exporter: {err}"),
                            );
                            None
                        }
                    }
                }
                structs::MetricsOtel::Grpc(otel) => {
                    let mut exporter = MetricExporter::builder()
                        .with_temporality(Temporality::Delta)
                        .with_tonic()
                        .with_protocol(opentelemetry_otlp::Protocol::Grpc)
                        .with_timeout(otel.timeout.into_inner());
                    if let Some(endpoint) = otel.endpoint {
                        exporter = exporter.with_endpoint(endpoint);
                    }

                    match exporter.build() {
                        Ok(exporter) => Some(Arc::new(OtelMetrics {
                            exporter,
                            interval: otel.interval.into_inner(),
                            resource,
                            instrumentation,
                            every_node: false,
                        })),
                        Err(err) => {
                            bp.build_error(
                                ObjectType::Metrics.singleton(),
                                format!("Failed to build OpenTelemetry metrics exporter: {err}"),
                            );
                            None
                        }
                    }
                }
                structs::MetricsOtel::Disabled => env_otel,
            },
            log_files: bp
                .list_infallible::<Tracer>()
                .await
                .into_iter()
                .find_map(|tracer| {
                    if let Tracer::Log(log_tracer) = tracer.object
                        && log_tracer.enable
                    {
                        Some(LogFiles {
                            path: log_tracer.path,
                            prefix: log_tracer.prefix,
                        })
                    } else {
                        None
                    }
                }),
        }
    }
}

// inbuxa: what a tracer is built from, less what changes in place
macro_rules! in_place_reset {
    ($tracer:expr) => {{
        $tracer.enable = true;
        $tracer.level = Default::default();
        $tracer.lossy = false;
        $tracer.events = Default::default();
        $tracer.events_policy = Default::default();
    }};
}

fn settings_hash(settings: &impl std::fmt::Debug) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    format!("{settings:?}").hash(&mut hasher);
    hasher.finish()
}

fn tracer_settings(tracer: &Tracer) -> u64 {
    let mut tracer = tracer.clone();
    match &mut tracer {
        Tracer::Log(tracer) => in_place_reset!(tracer),
        Tracer::Stdout(tracer) => in_place_reset!(tracer),
        Tracer::Journal(tracer) => in_place_reset!(tracer),
        Tracer::OtelHttp(tracer) => in_place_reset!(tracer),
        Tracer::OtelGrpc(tracer) => in_place_reset!(tracer),
    }
    settings_hash(&tracer)
}

/// inbuxa: whether a webhook at `level` receives this event type. Its own
/// error event never, or a failing webhook would report itself to itself.
/// An event `named` in an include list always: naming it is the choice.
/// Otherwise (the exclude policy, the default) only events at or above its
/// level, as for a tracer, and never a protocol's raw input or output, which
/// carries whole messages and credentials.
fn webhook_wants(
    event_type: EventType,
    level: Level,
    custom_levels: &AHashMap<EventType, Level>,
    named: &AHashSet<EventType>,
) -> bool {
    if event_type == EventType::Telemetry(TelemetryEvent::WebhookError) || event_type.is_withheld()
    {
        return false;
    }
    if named.contains(&event_type) {
        return true;
    }
    let event_level = custom_levels
        .get(&event_type)
        .copied()
        .unwrap_or(event_type.level());
    level.is_contained(event_level) && !event_type.is_raw_io()
}

fn webhook_settings(hook: &WebHook) -> u64 {
    let mut hook = hook.clone();
    in_place_reset!(hook);
    settings_hash(&hook)
}

/// inbuxa: INBUXA_LOG_STDOUT, the level the container image logs to
/// standard output at; none when it's unset, off, disable or not a level
fn stdout_level_from_env() -> Option<Level> {
    types::branding::env_var("LOG_STDOUT")
        .ok()
        .as_deref()
        .and_then(parse_stdout_level)
}

fn parse_stdout_level(value: &str) -> Option<Level> {
    match Level::from_str(value.trim()) {
        Ok(Level::Disable) | Err(_) => None,
        Ok(level) => Some(level),
    }
}

/// inbuxa: never with an event no output may receive (the HTTP bodies,
/// `EventType::is_withheld`), not even one an include list names; returns
/// whether it named one, for a warning.
#[must_use]
fn apply_events(
    event_types: impl IntoIterator<Item = EventType>,
    policy: EventPolicy,
    mut apply_fn: impl FnMut(EventType),
) -> bool {
    let mut exclude_events = AHashSet::new();
    let mut named_withheld = false;

    for event_type in event_types {
        if policy == EventPolicy::Include {
            if event_type.is_withheld() {
                named_withheld = true;
            } else {
                apply_fn(event_type);
            }
        } else {
            exclude_events.insert(event_type);
        }
    }

    if policy != EventPolicy::Include {
        for event_type in EventType::variants() {
            if !exclude_events.contains(event_type) && !event_type.is_withheld() {
                apply_fn(*event_type);
            }
        }
    }

    named_withheld
}

/// inbuxa: the warning for settings that name an event no output receives
const WITHHELD_WARNING: &str = "http.request-body and http.response-body are never sent to any \
     output: they carry passwords and tokens";

fn apply_metrics(
    event_types: impl IntoIterator<Item = MetricType>,
    policy: EventPolicy,
    mut apply_fn: impl FnMut(MetricType),
) {
    let mut exclude_events = AHashSet::new();

    for event_type in event_types {
        if policy == EventPolicy::Include {
            apply_fn(event_type);
        } else {
            exclude_events.insert(event_type);
        }
    }

    if policy != EventPolicy::Include {
        for event_type in MetricType::variants() {
            if !exclude_events.contains(event_type) {
                apply_fn(*event_type);
            }
        }
    }
}

/// Prometheus scraping from INBUXA_METRICS_PROMETHEUS_USERNAME and
/// INBUXA_METRICS_PROMETHEUS_SECRET_FILE. Both or neither: the endpoint is
/// never opened without a password this way.
fn prometheus_from_env(bp: &mut Bootstrap) -> Option<PrometheusMetrics> {
    let username = types::branding::env_var("METRICS_PROMETHEUS_USERNAME").ok();
    let secret_file = types::branding::env_var("METRICS_PROMETHEUS_SECRET_FILE").ok();
    let (username, secret_file) = match (username, secret_file) {
        (None, None) => return None,
        (Some(username), Some(secret_file)) if !username.is_empty() && !secret_file.is_empty() => {
            (username, secret_file)
        }
        _ => {
            bp.build_error(
                ObjectType::Metrics.singleton(),
                "Set both INBUXA_METRICS_PROMETHEUS_USERNAME and \
                 INBUXA_METRICS_PROMETHEUS_SECRET_FILE, or neither. The setting in the store \
                 applies.",
            );
            return None;
        }
    };
    match std::fs::read_to_string(&secret_file) {
        Ok(secret) if !secret.trim_end_matches(['\r', '\n']).is_empty() => {
            let secret = secret.trim_end_matches(['\r', '\n']);
            Some(PrometheusMetrics {
                auth: Some(STANDARD.encode(format!("{username}:{secret}"))),
            })
        }
        Ok(_) => {
            bp.build_error(
                ObjectType::Metrics.singleton(),
                format!("{secret_file} (INBUXA_METRICS_PROMETHEUS_SECRET_FILE) is empty"),
            );
            None
        }
        Err(err) => {
            bp.build_error(
                ObjectType::Metrics.singleton(),
                format!(
                    "Unable to read {secret_file} (INBUXA_METRICS_PROMETHEUS_SECRET_FILE): {err}"
                ),
            );
            None
        }
    }
}

/// OTLP metrics from the standard variables, when the store has none set:
/// OTEL_EXPORTER_OTLP_METRICS_ENDPOINT or OTEL_EXPORTER_OTLP_ENDPOINT turns
/// it on; the exporter reads those, the _HEADERS and _TIMEOUT variables
/// itself. OTEL_EXPORTER_OTLP_(METRICS_)PROTOCOL picks grpc or http/protobuf
/// (the default), and OTEL_METRIC_EXPORT_INTERVAL the interval in
/// milliseconds (60000). OTEL_RESOURCE_ATTRIBUTES is added to the resource.
/// Headers that carry a token can come from a file instead of the
/// environment: INBUXA_OTLP_HEADERS_FILE, key=value pairs separated by
/// commas or lines.
fn otel_from_env(
    bp: &mut Bootstrap,
    resource: &Resource,
    instrumentation: &InstrumentationScope,
) -> Option<Arc<OtelMetrics>> {
    let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    var("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT").or_else(|| var("OTEL_EXPORTER_OTLP_ENDPOINT"))?;
    let protocol = var("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL")
        .or_else(|| var("OTEL_EXPORTER_OTLP_PROTOCOL"))
        .unwrap_or_else(|| "http/protobuf".to_string());
    let interval = match var("OTEL_METRIC_EXPORT_INTERVAL").map(|value| value.parse::<u64>()) {
        None => Duration::from_secs(60),
        Some(Ok(millis)) if millis >= 1000 => Duration::from_millis(millis),
        Some(_) => {
            bp.build_warning(
                ObjectType::Metrics.singleton(),
                "OTEL_METRIC_EXPORT_INTERVAL is not a number of milliseconds of at least 1000; \
                 exporting every 60 seconds.",
            );
            Duration::from_secs(60)
        }
    };
    let headers = match types::branding::env_var("OTLP_HEADERS_FILE") {
        Ok(path) if !path.is_empty() => match otlp_headers_file(&path) {
            Ok(headers) => headers,
            Err(err) => {
                bp.build_error(
                    ObjectType::Metrics.singleton(),
                    format!("{path} (INBUXA_OTLP_HEADERS_FILE): {err}. No OTLP metrics."),
                );
                return None;
            }
        },
        _ => HeaderMap::new(),
    };
    let exporter = match protocol.as_str() {
        "grpc" => {
            let builder = MetricExporter::builder()
                .with_temporality(Temporality::Delta)
                .with_tonic();
            if headers.is_empty() {
                builder.build()
            } else {
                builder
                    .with_metadata(
                        opentelemetry_otlp::tonic_types::metadata::MetadataMap::from_headers(
                            headers,
                        ),
                    )
                    .build()
            }
        }
        "http/protobuf" => {
            let builder = MetricExporter::builder()
                .with_temporality(Temporality::Delta)
                .with_http();
            if headers.is_empty() {
                builder.build()
            } else {
                builder
                    .with_headers(
                        headers
                            .iter()
                            .filter_map(|(k, v)| {
                                Some((k.to_string(), v.to_str().ok()?.to_string()))
                            })
                            .collect(),
                    )
                    .build()
            }
        }
        _ => {
            bp.build_error(
                ObjectType::Metrics.singleton(),
                format!(
                    "OTEL_EXPORTER_OTLP_PROTOCOL is {protocol:?}; expected grpc or http/protobuf. \
                     No OTLP metrics."
                ),
            );
            return None;
        }
    };
    match exporter {
        Ok(exporter) => Some(Arc::new(OtelMetrics {
            exporter,
            interval,
            resource: resource.clone(),
            instrumentation: instrumentation.clone(),
            every_node: true,
        })),
        Err(err) => {
            bp.build_error(
                ObjectType::Metrics.singleton(),
                format!(
                    "Failed to build the OpenTelemetry metrics exporter from OTEL_ variables: {err}"
                ),
            );
            None
        }
    }
}

fn otlp_headers_file(path: &str) -> Result<HeaderMap, String> {
    let contents = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
    parse_otlp_headers(&contents)
}

fn parse_otlp_headers(contents: &str) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    // inbuxa: errors say which entry, never its text: it holds the
    // exporter's token or key
    for (number, pair) in contents
        .split([',', '\n'])
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .enumerate()
    {
        let number = number + 1;
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("header {number} is not key=value"))?;
        let name =
            hyper::header::HeaderName::from_bytes(name.trim().to_ascii_lowercase().as_bytes())
                .map_err(|_| format!("header {number} does not start with a header name"))?;
        let value = hyper::header::HeaderValue::from_str(value.trim())
            .map_err(|_| format!("the value for {name} is not a header value"))?;
        headers.append(name, value);
    }
    Ok(headers)
}

impl std::fmt::Debug for OtelMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtelMetrics")
            .field("interval", &self.interval)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trc::{AuthEvent, SmtpEvent};

    fn wants(event: EventType, level: Level, named: &[EventType]) -> bool {
        webhook_wants(
            event,
            level,
            &AHashMap::new(),
            &named.iter().copied().collect(),
        )
    }

    #[test]
    fn a_webhook_honors_its_level() {
        let success = EventType::Auth(AuthEvent::Success);
        assert!(wants(success, Level::Info, &[]));
        assert!(!wants(success, Level::Error, &[]), "info is below error");
    }

    #[test]
    fn raw_io_goes_out_only_when_named() {
        let raw = EventType::Smtp(SmtpEvent::RawInput);
        assert!(raw.is_raw_io());
        // Not with the exclude policy, even at trace
        assert!(!wants(raw, Level::Info, &[]));
        assert!(!wants(raw, Level::Trace, &[]));
        // Named in an include list, whatever the level
        assert!(wants(raw, Level::Info, &[raw]));
    }

    // inbuxa: the HTTP bodies carry passwords and tokens: no tracer or webhook gets
    // them, named in an include list or at trace level
    #[test]
    fn http_bodies_reach_no_output() {
        let bodies = [
            EventType::Http(trc::HttpEvent::RequestBody),
            EventType::Http(trc::HttpEvent::ResponseBody),
        ];
        for body in bodies {
            assert!(!wants(body, Level::Trace, &[]), "{body:?}");
            assert!(!wants(body, Level::Trace, &bodies), "{body:?}");
            let custom = [(body, Level::Error)]
                .into_iter()
                .collect::<AHashMap<_, _>>();
            assert!(!webhook_wants(
                body,
                Level::Trace,
                &custom,
                &AHashSet::new()
            ));
        }

        // A tracer's events, as either policy builds them
        let url = EventType::Http(trc::HttpEvent::RequestUrl);
        let mut named = Vec::new();
        assert!(apply_events(
            [bodies[0], bodies[1], url],
            EventPolicy::Include,
            |event| named.push(event)
        ));
        assert_eq!(named, [url]);
        let mut all = Vec::new();
        assert!(!apply_events([], EventPolicy::Exclude, |event| all.push(event)));
        assert!(all.contains(&url));
        assert!(
            !all.iter().any(|event| bodies.contains(event)),
            "at any level"
        );
    }

    #[test]
    fn a_named_event_is_sent_whatever_its_level() {
        let start = EventType::Smtp(SmtpEvent::ConnectionStart);
        assert!(!Level::Info.is_contained(start.level()), "below info");
        assert!(!wants(start, Level::Info, &[]));
        assert!(wants(start, Level::Info, &[start]));
    }

    #[test]
    fn a_custom_level_counts() {
        let start = EventType::Smtp(SmtpEvent::ConnectionStart);
        let custom = [(start, Level::Info)]
            .into_iter()
            .collect::<AHashMap<_, _>>();
        assert!(webhook_wants(start, Level::Info, &custom, &AHashSet::new()));
        // Raw I/O raised to info still needs naming
        let raw = EventType::Smtp(SmtpEvent::RawInput);
        let custom = [(raw, Level::Info)].into_iter().collect::<AHashMap<_, _>>();
        assert!(!webhook_wants(raw, Level::Info, &custom, &AHashSet::new()));
    }

    #[test]
    fn a_webhook_never_hears_its_own_errors() {
        let own = EventType::Telemetry(TelemetryEvent::WebhookError);
        assert!(!wants(own, Level::Trace, &[own]));
    }
}

#[cfg(test)]
mod inbuxa_env_tests {
    use super::{Level, parse_otlp_headers, parse_stdout_level};

    #[test]
    fn stdout_level_from_the_image_setting() {
        assert_eq!(parse_stdout_level("info"), Some(Level::Info));
        assert_eq!(parse_stdout_level(" Warn "), Some(Level::Warn));
        assert_eq!(parse_stdout_level("debug"), Some(Level::Debug));
        for off in ["off", "disable", "", "no"] {
            assert_eq!(parse_stdout_level(off), None, "{off:?}");
        }
    }

    #[test]
    fn otlp_headers_file_pairs() {
        let headers =
            parse_otlp_headers("Authorization=Bearer abc==\nx-scope = team-a,\n").unwrap();
        assert_eq!(headers.get("authorization").unwrap(), "Bearer abc==");
        assert_eq!(headers.get("x-scope").unwrap(), "team-a");
        assert_eq!(headers.len(), 2);
        assert!(parse_otlp_headers("").unwrap().is_empty());
        assert!(parse_otlp_headers("no-equals").is_err());
        assert!(parse_otlp_headers("bad name=1").is_err());
        // The text of a broken entry is never echoed: it holds the token
        for broken in [
            "Authorization: Bearer otlp-secret",
            "Authorization Bearer otlp-secret=x",
            "x-api-key=ok,otlp-secret",
        ] {
            let err = parse_otlp_headers(broken).unwrap_err();
            assert!(!err.contains("otlp-secret"), "{err}");
        }
    }
}
