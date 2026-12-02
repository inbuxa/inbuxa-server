/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use std::{
    sync::{Arc, LazyLock, atomic::Ordering},
    thread::{Builder, JoinHandle, park},
    time::SystemTime,
};

use ahash::AHashMap;
use atomics::bitset::AtomicBitset;
use ipc::{
    USIZE_BITS,
    channel::{CHANNEL_FLAGS, CHANNEL_UPDATE_MARKER, Receiver},
    subscriber::{Interests, Subscriber},
};
use parking_lot::Mutex;

use crate::*;

pub(crate) type GlobalInterests = AtomicBitset<{ TOTAL_EVENT_COUNT.div_ceil(USIZE_BITS) }>;

pub(crate) static TRACE_INTERESTS: GlobalInterests = GlobalInterests::new();
/// inbuxa: where the global interests come from: the telemetry settings,
/// and subscribers added while running (a live tracing stream), by id. The
/// global set is always their union, so a stream that ends turns its events
/// back off, and a settings reload leaves a running stream's events on.
pub(crate) static INTEREST_SOURCES: Mutex<InterestSources> = Mutex::new((None, Vec::new()));
pub(crate) type InterestSources = (Option<Interests>, Vec<(String, Interests)>);
pub(crate) type CollectorThread = JoinHandle<()>;
pub(crate) static ACTIVE_SUBSCRIBERS: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub(crate) static COLLECTOR_UPDATES: Mutex<Vec<Update>> = Mutex::new(Vec::new());

pub(crate) static EVENT_TYPES: &[EventType] = EventType::variants();

#[allow(clippy::enum_variant_names)]
pub(crate) enum Update {
    RegisterReceiver {
        receiver: Receiver,
    },
    RegisterSubscriber {
        subscriber: Subscriber,
    },
    UnregisterSubscriber {
        id: String,
    },
    UpdateSubscriber {
        id: String,
        interests: Interests,
        lossy: bool,
    },
    UpdateLevels {
        levels: AHashMap<EventType, Level>,
    },
    Shutdown,
}

pub struct Collector {
    receivers: Vec<Receiver>,
    subscribers: Vec<Subscriber>,
    levels: [Level; TOTAL_EVENT_COUNT],
    active_spans: AHashMap<u64, Arc<Event<EventDetails>>>,
}

const HTTP_CONN_START: usize = EventType::Http(HttpEvent::ConnectionStart).to_id() as usize;
const HTTP_CONN_END: usize = EventType::Http(HttpEvent::ConnectionEnd).to_id() as usize;
const IMAP_CONN_START: usize = EventType::Imap(ImapEvent::ConnectionStart).to_id() as usize;
const IMAP_CONN_END: usize = EventType::Imap(ImapEvent::ConnectionEnd).to_id() as usize;
const POP3_CONN_START: usize = EventType::Pop3(Pop3Event::ConnectionStart).to_id() as usize;
const POP3_CONN_END: usize = EventType::Pop3(Pop3Event::ConnectionEnd).to_id() as usize;
const SMTP_CONN_START: usize = EventType::Smtp(SmtpEvent::ConnectionStart).to_id() as usize;
const SMTP_CONN_END: usize = EventType::Smtp(SmtpEvent::ConnectionEnd).to_id() as usize;
const MANAGE_SIEVE_CONN_START: usize =
    EventType::ManageSieve(ManageSieveEvent::ConnectionStart).to_id() as usize;
const MANAGE_SIEVE_CONN_END: usize =
    EventType::ManageSieve(ManageSieveEvent::ConnectionEnd).to_id() as usize;
const EV_ATTEMPT_START: usize = EventType::Delivery(DeliveryEvent::AttemptStart).to_id() as usize;
const EV_ATTEMPT_END: usize = EventType::Delivery(DeliveryEvent::AttemptEnd).to_id() as usize;

const STALE_SPAN_CHECK_WATERMARK: usize = 8000;
const SPAN_MAX_HOLD: u64 = 60 * 60 * 24; // 1 day

pub(crate) static COLLECTOR_THREAD: LazyLock<Arc<CollectorThread>> = LazyLock::new(|| {
    Arc::new(
        Builder::new()
            .name("inbuxa-collector".to_string())
            .spawn(move || {
                Collector::default().collect();
            })
            .expect("Failed to start event collector"),
    )
});

impl Collector {
    fn collect(&mut self) {
        let mut do_continue = true;

        // Update
        self.update();

        while do_continue {
            match CHANNEL_FLAGS.swap(0, Ordering::Relaxed) {
                0 => {
                    park();
                }
                CHANNEL_UPDATE_MARKER..=u64::MAX => {
                    do_continue = self.update();
                }
                _ => {}
            }

            // Collect all events
            let mut closed_rxs = Vec::new();
            for (rx_idx, rx) in self.receivers.iter_mut().enumerate() {
                let timestamp = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());

                loop {
                    match rx.try_recv() {
                        Ok(Some(mut event)) => {
                            // inbuxa: an event no output may receive is
                            // dropped here even if something sent it without
                            // asking (it is never turned on), and every
                            // other one loses its credentials before any
                            // subscriber, span or output sees it
                            if event.inner.is_withheld() {
                                continue;
                            }
                            crate::redact::redact_keys(&mut event.keys);

                            // Build event
                            let event_id = event.inner.to_id() as usize;
                            let mut event = Event {
                                inner: EventDetails {
                                    level: self.levels[event_id],
                                    typ: event.inner,
                                    timestamp,
                                    span: None,
                                },
                                keys: event.keys,
                            };

                            // Track spans
                            let event = match event_id {
                                HTTP_CONN_START
                                | IMAP_CONN_START
                                | POP3_CONN_START
                                | SMTP_CONN_START
                                | MANAGE_SIEVE_CONN_START
                                | EV_ATTEMPT_START => {
                                    let event = Arc::new(event);
                                    self.active_spans.insert(
                                        event.span_id().unwrap_or_else(|| {
                                            panic!("Missing span ID: {event:?}")
                                        }),
                                        event.clone(),
                                    );

                                    if self.active_spans.len() > STALE_SPAN_CHECK_WATERMARK {
                                        self.active_spans.retain(|_, span| {
                                            timestamp.saturating_sub(span.inner.timestamp)
                                                < SPAN_MAX_HOLD
                                        });
                                    }
                                    event
                                }

                                HTTP_CONN_END
                                | IMAP_CONN_END
                                | POP3_CONN_END
                                | SMTP_CONN_END
                                | MANAGE_SIEVE_CONN_END
                                | EV_ATTEMPT_END => {
                                    if let Some(span) = self
                                        .active_spans
                                        .remove(&event.span_id().expect("Missing span ID"))
                                    {
                                        event.inner.span = Some(span.clone());
                                    } else {
                                        #[cfg(any(feature = "dev_mode", feature = "test_mode"))]
                                        {
                                            if event.span_id().unwrap() != 0 {
                                                eprintln!("Unregistered span ID: {event:?}");
                                            }
                                        }
                                    }
                                    Arc::new(event)
                                }
                                _ => {
                                    if let Some(span_id) = event.span_id() {
                                        if let Some(span) = self.active_spans.get(&span_id) {
                                            event.inner.span = Some(span.clone());
                                        } else {
                                            #[cfg(any(
                                                feature = "dev_mode",
                                                feature = "test_mode"
                                            ))]
                                            {
                                                if span_id != 0 {
                                                    eprintln!("Unregistered span ID: {event:?}");
                                                }
                                            }
                                        }
                                    }

                                    Arc::new(event)
                                }
                            };

                            // Send to subscribers
                            for subscriber in self.subscribers.iter_mut() {
                                subscriber.push_event(event_id, event.clone());
                            }
                        }
                        Ok(None) => {
                            break;
                        }
                        Err(_) => {
                            closed_rxs.push(rx_idx); // Channel is closed, remove.
                            break;
                        }
                    }
                }
            }

            if do_continue {
                // Remove closed receivers (should be rare in Tokio)
                if !closed_rxs.is_empty() {
                    let mut receivers = Vec::with_capacity(self.receivers.len() - closed_rxs.len());
                    for (rx_idx, rx) in self.receivers.drain(..).enumerate() {
                        if !closed_rxs.contains(&rx_idx) {
                            receivers.push(rx);
                        }
                    }
                    self.receivers = receivers;
                }

                // Send batched events
                if !self.subscribers.is_empty() {
                    self.subscribers
                        .retain_mut(|subscriber| subscriber.send_batch().is_ok());
                }
            }
        }

        // Send remaining events
        for mut subscriber in self.subscribers.drain(..) {
            let _ = subscriber.send_batch();
        }
    }

    fn update(&mut self) -> bool {
        for update in COLLECTOR_UPDATES.lock().drain(..) {
            match update {
                Update::RegisterReceiver { receiver } => {
                    self.receivers.push(receiver);
                }
                Update::RegisterSubscriber { mut subscriber } => {
                    // inbuxa: a subscriber registered under the id of a
                    // running one replaces it (a tracer whose settings
                    // changed). Every event collected so far went to the old
                    // one, every later event goes to the new one: the old
                    // one's batch is sent first (anything its full channel
                    // can't take moves over, rather than being dropped), and
                    // dropping it closes its channel, so its task writes
                    // what is queued and ends.
                    if let Some(old) = self.subscribers.iter_mut().find(|s| s.id == subscriber.id) {
                        let _ = old.send_batch();
                        if !old.batch.is_empty() {
                            let mut batch = std::mem::take(&mut old.batch);
                            batch.append(&mut subscriber.batch);
                            subscriber.batch = batch;
                        }
                        *old = subscriber;
                    } else {
                        ACTIVE_SUBSCRIBERS.lock().push(subscriber.id.clone());
                        self.subscribers.push(subscriber);
                    }
                }
                Update::UnregisterSubscriber { id } => {
                    ACTIVE_SUBSCRIBERS.lock().retain(|s| s != &id);
                    self.subscribers.retain(|s| s.id != id);
                }
                Update::UpdateSubscriber {
                    id,
                    interests,
                    lossy,
                } => {
                    for subscriber in self.subscribers.iter_mut() {
                        if subscriber.id == id {
                            subscriber.interests = interests;
                            subscriber.lossy = lossy;
                            break;
                        }
                    }
                }
                Update::UpdateLevels { levels } => {
                    for event in EVENT_TYPES.iter() {
                        let event_id = event.to_id() as usize;
                        if let Some(level) = levels.get(event) {
                            self.levels[event_id] = *level;
                        } else {
                            self.levels[event_id] = event.level();
                        }
                    }
                }
                Update::Shutdown => return false,
            }
        }

        true
    }

    pub fn set_interests(mut interests: Interests) {
        if !interests.is_empty() {
            for event_type in EVENT_TYPES.iter() {
                if event_type.is_span_start() || event_type.is_span_end() {
                    interests.set(*event_type);
                }
            }
        }

        let mut sources = INTEREST_SOURCES.lock();
        sources.0 = Some(interests);
        Self::apply_interests(&sources);
    }

    /// Turns on the events a subscriber added while running needs, until
    /// `remove_interests` with the same id.
    pub fn add_interests(id: String, interests: Interests) {
        let mut sources = INTEREST_SOURCES.lock();
        sources.1.retain(|(source, _)| *source != id);
        sources.1.push((id, interests));
        Self::apply_interests(&sources);
    }

    pub fn remove_interests(id: &str) {
        let mut sources = INTEREST_SOURCES.lock();
        sources.1.retain(|(source, _)| source != id);
        Self::apply_interests(&sources);
    }

    fn apply_interests(sources: &InterestSources) {
        let mut interests = sources.0.clone().unwrap_or_default();
        for (_, extra) in &sources.1 {
            interests.union(extra);
        }
        // inbuxa: whoever asks, an event no output may receive stays off
        for event_type in EVENT_TYPES.iter().filter(|event| event.is_withheld()) {
            interests.clear(*event_type);
        }
        TRACE_INTERESTS.update(interests);
    }

    #[inline(always)]
    pub fn has_interest(event: impl Into<usize>) -> bool {
        TRACE_INTERESTS.get(event)
    }

    pub fn get_subscribers() -> Vec<String> {
        ACTIVE_SUBSCRIBERS.lock().clone()
    }

    pub fn update_custom_levels(levels: AHashMap<EventType, Level>) {
        COLLECTOR_UPDATES
            .lock()
            .push(Update::UpdateLevels { levels });
    }

    pub fn update_subscriber(id: String, interests: Interests, lossy: bool) {
        COLLECTOR_UPDATES.lock().push(Update::UpdateSubscriber {
            id,
            interests,
            lossy,
        });
    }

    pub fn remove_subscriber(id: String) {
        COLLECTOR_UPDATES
            .lock()
            .push(Update::UnregisterSubscriber { id });
    }

    pub fn shutdown() {
        COLLECTOR_UPDATES.lock().push(Update::Shutdown);
        Collector::reload();
    }

    pub fn is_enabled() -> bool {
        !TRACE_INTERESTS.is_empty()
    }

    pub fn reload() {
        CHANNEL_FLAGS.fetch_or(CHANNEL_UPDATE_MARKER, Ordering::Relaxed);
        COLLECTOR_THREAD.thread().unpark();
    }
}

impl Default for Collector {
    fn default() -> Self {
        let mut c = Collector {
            subscribers: Vec::new(),
            levels: [Level::Disable; TOTAL_EVENT_COUNT],
            active_spans: AHashMap::new(),
            receivers: Vec::new(),
        };

        for event in EVENT_TYPES.iter() {
            let event_id = event.to_id() as usize;
            c.levels[event_id] = event.level();
        }

        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // inbuxa: the global interests are shared: one test at a time changes them
    static INTERESTS: Mutex<()> = Mutex::new(());

    // inbuxa: R-F9: the global interests are the settings' plus each live
    // subscriber's, whichever changes
    #[test]
    fn interests_are_settings_plus_live_subscribers() {
        let _lock = INTERESTS.lock();
        let mut plain = EVENT_TYPES
            .iter()
            .filter(|event| !event.is_span_start() && !event.is_span_end());
        let (configured, live) = (*plain.next().unwrap(), *plain.next().unwrap());
        let set = |event: EventType| {
            let mut interests = Interests::default();
            interests.set(event);
            interests
        };

        Collector::add_interests("live".into(), set(live));
        Collector::set_interests(set(configured));
        assert!(Collector::has_interest(configured) && Collector::has_interest(live));

        // A settings reload keeps the live subscriber's events
        Collector::set_interests(Interests::default());
        assert!(!Collector::has_interest(configured) && Collector::has_interest(live));

        // and ending it turns them off
        Collector::remove_interests("live");
        assert!(!Collector::has_interest(live) && !Collector::is_enabled());
    }

    fn all_events() -> Interests {
        let mut interests = Interests::default();
        for event in EVENT_TYPES {
            interests.set(*event);
        }
        interests
    }

    // inbuxa: the HTTP bodies carry every header, sign-in passwords and tokens: no
    // setting and no subscriber turns them on, so they aren't even built
    #[test]
    fn http_bodies_are_never_turned_on() {
        let _lock = INTERESTS.lock();
        let bodies = [
            EventType::Http(HttpEvent::RequestBody),
            EventType::Http(HttpEvent::ResponseBody),
        ];
        assert!(bodies.iter().all(|event| event.is_withheld()));

        // Every event in the settings, at any level (turned off again
        // however the test ends)
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                Collector::remove_interests("names-the-bodies");
                Collector::set_interests(Interests::default());
            }
        }
        let _reset = Reset;
        Collector::set_interests(all_events());
        // and a subscriber added while running that names them
        let mut named = Interests::default();
        for event in bodies {
            named.set(event);
        }
        Collector::add_interests("names-the-bodies".into(), named);
        for event in bodies {
            assert!(!Collector::has_interest(event), "{event:?}");
        }
        assert!(Collector::has_interest(EventType::Http(
            HttpEvent::RequestUrl
        )));
    }

    fn receive(
        rx: &mut tokio::sync::mpsc::Receiver<super::super::subscriber::EventBatch>,
    ) -> Vec<Arc<Event<EventDetails>>> {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut events = Vec::new();
        while std::time::Instant::now() < until {
            match rx.try_recv() {
                Ok(batch) => events.extend(batch),
                Err(_) if !events.is_empty() => break,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        events
    }

    // inbuxa: every subscriber (log, stdout, journald, webhook, trace history,
    // OpenTelemetry, alerts, live tracing) gets events from here: they
    // arrive without credentials, and a body event sent anyway never does
    #[test]
    fn subscribers_get_events_without_credentials() {
        use super::super::subscriber::SubscriberBuilder;

        let event = crate::redact::tests::credential_event();
        let typ = event.inner;
        let (_, mut rx) = SubscriberBuilder::new("redaction-test".into())
            .with_interests(all_events())
            .with_lossy(false)
            .register();
        std::thread::spawn(move || {
            Event::with_keys(
                EventType::Http(HttpEvent::RequestBody),
                vec![(Key::Contents, Value::String("password=hunter2".into()))],
            )
            .send();
            event.send();
        })
        .join()
        .unwrap();

        let events = receive(&mut rx);
        Collector::remove_subscriber("redaction-test".into());
        Collector::reload();
        assert!(
            events.iter().all(|event| !event.inner.typ.is_withheld()),
            "{events:?}"
        );
        let event = events
            .iter()
            .find(|event| event.inner.typ == typ)
            .expect("the event arrives");
        crate::redact::tests::assert_masked(&event.keys);
    }
}
