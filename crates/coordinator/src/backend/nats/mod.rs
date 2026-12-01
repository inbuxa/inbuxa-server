/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::Coordinator;
use async_nats::Client;
use registry::schema::structs::NatsCoordinator;
use store::registry::startup::StartupFailure;
use tokio::sync::watch;
use trc::ClusterEvent;

pub mod pubsub;

#[derive(Debug)]
pub struct NatsPubSub {
    client: Client,
    reporter: Arc<Reporter>,
}

impl NatsPubSub {
    pub async fn open(config: NatsCoordinator) -> Result<Coordinator, String> {
        if config.addresses.is_empty() {
            return Err("No Nats addresses specified".to_string());
        }

        let mut opts = async_nats::ConnectOptions::new()
            .max_reconnects(config.max_reconnects.map(|v| v as usize))
            .connection_timeout(config.timeout_connection.into_inner())
            .request_timeout(config.timeout_request.into_inner().into())
            .ping_interval(config.ping_interval.into_inner())
            .client_capacity(config.capacity_client as usize)
            .subscription_capacity(config.capacity_subscription as usize)
            .read_buffer_capacity(config.capacity_read_buffer as u16)
            .require_tls(config.use_tls);

        if config.no_echo {
            opts = opts.no_echo();
        }

        if let (Some(user), Some(pass)) = (
            config.auth_username,
            config.auth_secret.secret().await?.map(|v| v.into_owned()),
        ) {
            opts = opts.user_and_password(user.to_string(), pass.to_string());
        } else if let Some(credentials) = config.credentials.secret().await?.map(|v| v.into_owned())
        {
            opts = opts.token(credentials);
        }

        // inbuxa: connect in the background and keep trying, so a node that
        // starts while NATS is down still joins the cluster once NATS is
        // back, instead of running without a coordinator until restarted;
        // and report the connection going and coming back
        let reporter = Arc::new(Reporter::new());
        opts = opts.retry_on_initial_connect().event_callback({
            let reporter = reporter.clone();
            move |event| {
                let reporter = reporter.clone();
                async move { reporter.report(event) }
            }
        });
        let connection_timeout = config.timeout_connection.into_inner();

        async_nats::connect_with_options(config.addresses.into_inner(), opts)
            .await
            .map(|client| {
                reporter.watch_first_connection(client.clone(), connection_timeout);
                Coordinator::Nats(Arc::new(NatsPubSub { client, reporter }))
            })
            .map_err(|err| format!("Failed to connect to Nats: {}", err))
    }

    /// inbuxa: K-C5: connects once, with no retrying in the background as
    /// `open` does, and says why it couldn't. For `--check`.
    pub async fn probe(config: NatsCoordinator) -> Result<String, (StartupFailure, String)> {
        if config.addresses.is_empty() {
            return Err((StartupFailure::Config, "no NATS addresses are set".into()));
        }
        let addresses = config.addresses.into_inner();
        let named = addresses
            .iter()
            .map(|a| shown_address(a))
            .collect::<Vec<_>>()
            .join(", ");
        let timeout = config.timeout_connection.into_inner();
        let mut opts = async_nats::ConnectOptions::new()
            .connection_timeout(timeout)
            .max_reconnects(Some(1))
            .require_tls(config.use_tls);
        let secret = |r: Result<_, String>| r.map_err(|err| (StartupFailure::Config, err));
        if let (Some(user), Some(pass)) = (
            config.auth_username,
            secret(config.auth_secret.secret().await)?.map(|v| v.into_owned()),
        ) {
            opts = opts.user_and_password(user.to_string(), pass.to_string());
        } else if let Some(token) =
            secret(config.credentials.secret().await)?.map(|v| v.into_owned())
        {
            opts = opts.token(token);
        }

        let connect = async {
            let client = async_nats::connect_with_options(addresses, opts)
                .await
                .map_err(|err| {
                    use async_nats::ConnectErrorKind as K;
                    let kind = match err.kind() {
                        K::ServerParse => StartupFailure::Config,
                        K::Dns | K::Io | K::TimedOut | K::MaxReconnects => {
                            StartupFailure::Unreachable
                        }
                        K::Authentication | K::AuthorizationViolation => {
                            StartupFailure::Credentials
                        }
                        K::Tls => StartupFailure::Tls,
                    };
                    (kind, format!("{named}: {err}"))
                })?;
            client
                .flush()
                .await
                .map_err(|err| (StartupFailure::Unreachable, format!("{named}: {err}")))?;
            let server = client.server_info();
            let _ = client.drain().await;
            Ok(format!("NATS {} at {named}", server.version))
        };
        tokio::time::timeout(timeout * 2 + Duration::from_secs(5), connect)
            .await
            .unwrap_or_else(|_| {
                Err((
                    StartupFailure::Unreachable,
                    format!("{named}: no answer in {}s", (timeout * 2).as_secs() + 5),
                ))
            })
    }

    /// inbuxa: counts the client's reconnections. Core NATS delivers at
    /// most once, so whatever the cluster published while this node was
    /// away is gone; a watcher drops what those events would have changed.
    pub fn reconnects(&self) -> watch::Receiver<u64> {
        self.reporter.reconnects.subscribe()
    }

    /// inbuxa: whether the client is connected to a NATS server right now.
    pub fn is_connected(&self) -> bool {
        matches!(
            self.client.connection_state(),
            async_nats::connection::State::Connected
        )
    }
}

/// inbuxa: a server address as `--check` prints it: the password in
/// `user:password@` is masked, and so is a token given as `token@`.
fn shown_address(address: &str) -> String {
    if let Some(masked) = trc::redact::redact_url(address) {
        return masked;
    }
    let start = address.find("://").map_or(0, |at| at + 3);
    let end = address[start..]
        .find('/')
        .map_or(address.len(), |end| start + end);
    match address[start..end].rfind('@') {
        Some(at) if &address[start..start + at] != trc::redact::REDACTED => format!(
            "{}{}{}",
            &address[..start],
            trc::redact::REDACTED,
            &address[start + at..]
        ),
        _ => address.to_string(),
    }
}

/// inbuxa: reports the client's connection events as the server's own.
#[derive(Debug)]
struct Reporter {
    connected_once: AtomicBool,
    // A failed attempt raises an error each time the client retries, every
    // few seconds while NATS is down: report the first after each change
    error_reported: AtomicBool,
    /// How many times the connection came back after being lost.
    reconnects: watch::Sender<u64>,
}

impl Reporter {
    fn new() -> Self {
        Self {
            connected_once: AtomicBool::new(false),
            error_reported: AtomicBool::new(false),
            reconnects: watch::Sender::new(0),
        }
    }

    fn report(&self, event: async_nats::Event) {
        match event {
            async_nats::Event::Connected => {
                let reconnected = self.connected_once.swap(true, Ordering::Relaxed);
                self.error_reported.store(false, Ordering::Relaxed);
                if reconnected {
                    self.reconnects.send_modify(|count| *count += 1);
                    trc::event!(
                        Cluster(ClusterEvent::CoordinatorConnected),
                        Type = "nats",
                        Details = "Reconnected",
                    );
                } else {
                    trc::event!(Cluster(ClusterEvent::CoordinatorConnected), Type = "nats");
                }
            }
            async_nats::Event::Disconnected => {
                self.error_reported.store(false, Ordering::Relaxed);
                trc::event!(
                    Cluster(ClusterEvent::CoordinatorDisconnected),
                    Type = "nats",
                    Details = "Connection lost; reconnecting in the background",
                );
            }
            async_nats::Event::Closed => {
                trc::event!(
                    Cluster(ClusterEvent::CoordinatorDisconnected),
                    Type = "nats",
                    Details = "Connection closed; no further attempts will be made",
                );
            }
            async_nats::Event::ClientError(async_nats::ClientError::MaxReconnects) => {
                trc::event!(
                    Cluster(ClusterEvent::CoordinatorDisconnected),
                    Type = "nats",
                    Details = "Gave up reconnecting (maxReconnects reached)",
                );
            }
            async_nats::Event::ClientError(err) => {
                if !self.error_reported.swap(true, Ordering::Relaxed) {
                    trc::event!(
                        Cluster(ClusterEvent::CoordinatorError),
                        Type = "nats",
                        Details = "Connection attempt failed; retrying",
                        Reason = err.to_string(),
                    );
                }
            }
            event => {
                trc::event!(
                    Cluster(ClusterEvent::CoordinatorError),
                    Type = "nats",
                    Details = event.to_string(),
                );
            }
        }
    }

    /// The first connection is made in the background, so say so when it
    /// hasn't been made within the connection timeout. The client keeps
    /// trying, and reports the connection when it comes.
    fn watch_first_connection(self: &Arc<Self>, client: Client, timeout: Duration) {
        let reporter = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            if !reporter.connected_once.load(Ordering::Relaxed)
                && !matches!(
                    client.connection_state(),
                    async_nats::connection::State::Connected
                )
            {
                trc::event!(
                    Cluster(ClusterEvent::CoordinatorDisconnected),
                    Type = "nats",
                    Details = "Not connected at startup; retrying in the background",
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_connection_that_comes_back_counts() {
        let reporter = Reporter::new();
        let watcher = reporter.reconnects.subscribe();
        reporter.report(async_nats::Event::Connected);
        assert_eq!(
            *watcher.borrow(),
            0,
            "the first connection is not a reconnect"
        );
        reporter.report(async_nats::Event::Disconnected);
        reporter.report(async_nats::Event::Connected);
        assert_eq!(*watcher.borrow(), 1);
        reporter.report(async_nats::Event::Connected);
        assert_eq!(*watcher.borrow(), 2);
    }

    // inbuxa: `--check` prints the addresses it tried; credentials in them
    // are masked
    #[test]
    fn addresses_are_shown_without_credentials() {
        for (address, shown) in [
            (
                "nats://app:nats-secret@nats.example:4222",
                "nats://app:[redacted]@nats.example:4222",
            ),
            (
                "tls://nats-token@nats.example:4222",
                "tls://[redacted]@nats.example:4222",
            ),
            ("nats.example:4222", "nats.example:4222"),
            ("nats://nats.example:4222", "nats://nats.example:4222"),
        ] {
            assert_eq!(shown_address(address), shown);
        }
    }
}
