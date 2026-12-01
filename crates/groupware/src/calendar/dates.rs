/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Modified by Coffey Labs in 2026 for INBUXA.
 */

use super::{
    ArchivedCalendarEventData, ArchivedTimezone, CalendarEventData, Timezone,
    alarm::{CalendarAlarm, ExpandAlarm},
};
use crate::calendar::{ComponentTimeRange, alarm::CalendarAlarmType};
use calcard::{
    common::timezone::Tz,
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarFrequency, ICalendarRecurrenceRule,
        ICalendarValue,
        dates::{CalendarError, CalendarErrorType, TimeOrDelta},
    },
};
use compact_str::ToCompactString;
use indexmap::IndexMap;
use store::{
    ahash::{AHashMap, RandomState},
    write::{key::KeySerializer, now},
};

const MAX_TIME_SPAN: i64 = u32::MAX as i64;

// inbuxa: the object to log with a rule expansion error. Not when the work
// budget ran out: anyone who can get an object stored (a sharee, or a sender
// whose invitation is processed) can cause that on purpose, and every time it
// would copy up to the whole object into the log
fn expansion_error_details(ical: &ICalendar, errors: &[CalendarError]) -> Option<String> {
    if errors
        .iter()
        .any(|err| err.error == CalendarErrorType::ExpansionBudgetExhausted)
    {
        None
    } else {
        Some(ical.to_string())
    }
}

// calcard builds every candidate of one period (days x BYHOUR x BYMINUTE x
// BYSECOND) before the expansion limit applies, so a rule is refused when that
// set is larger than this.
pub const MAX_RRULE_PERIOD_CANDIDATES: u64 = 50_000;

pub fn rrule_period_candidates(rule: &ICalendarRecurrenceRule) -> u64 {
    fn distinct(values: &[u8]) -> u64 {
        let mask = values
            .iter()
            .filter(|v| **v < 128)
            .fold(0u128, |mask, v| mask | (1 << *v));
        (mask.count_ones() as u64).max(1)
    }

    let days = match rule.freq {
        ICalendarFrequency::Yearly => 366,
        ICalendarFrequency::Monthly => 31,
        ICalendarFrequency::Weekly => 7,
        _ => 1,
    };
    let seconds = distinct(&rule.bysecond);
    let minutes = distinct(&rule.byminute);
    let times = match rule.freq {
        ICalendarFrequency::Secondly => 1,
        ICalendarFrequency::Minutely => seconds,
        ICalendarFrequency::Hourly => minutes * seconds,
        _ => distinct(&rule.byhour) * minutes * seconds,
    };
    days * times
}

fn is_oversized_rrule(value: &ICalendarValue) -> bool {
    matches!(value, ICalendarValue::RecurrenceRule(rule)
        if rrule_period_candidates(rule) > MAX_RRULE_PERIOD_CANDIDATES)
}

pub fn has_oversized_rrule(ical: &ICalendar) -> bool {
    ical.components
        .iter()
        .flat_map(|comp| comp.entries.iter())
        .flat_map(|entry| entry.values.iter())
        .any(is_oversized_rrule)
}

impl CalendarEventData {
    pub fn new(
        ical: ICalendar,
        default_tz: Tz,
        max_expansions: usize,
        next_email_alarm: &mut Option<CalendarAlarm>,
    ) -> Self {
        let mut ranges = TimeRanges::default();
        let now = now() as i64;

        let expanded = if has_oversized_rrule(&ical) {
            // Index only the base instances of a rule that is too large to expand
            let mut bounded = ical.clone();
            for comp in &mut bounded.components {
                comp.entries
                    .retain(|entry| !entry.values.iter().any(is_oversized_rrule));
            }
            bounded.expand_dates(default_tz, max_expansions)
        } else {
            ical.expand_dates(default_tz, max_expansions)
        };
        let mut groups: IndexMap<(u16, u16, u16, i32), Vec<i64>, RandomState> =
            IndexMap::with_capacity_and_hasher(16, RandomState::default());
        let mut alarms = AHashMap::with_capacity(16);

        for event in expanded.events {
            let start_naive = event.start.naive_local();
            let start_tz = event.start.timezone().as_id();
            let start_timestamp_utc = event.start.timestamp();
            let start_timestamp_naive = start_naive.and_utc().timestamp();
            let (end_timestamp_utc, end_timestamp_naive, end_tz) = match event.end {
                TimeOrDelta::Time(time) => {
                    let end_naive = time.naive_local();
                    let end_timestamp_utc = time.timestamp();
                    let end_timestamp_naive = end_naive.and_utc().timestamp();
                    (
                        end_timestamp_utc,
                        end_timestamp_naive,
                        time.timezone().as_id(),
                    )
                }
                TimeOrDelta::Delta(delta) => {
                    let delta = delta.num_seconds();
                    (
                        start_timestamp_utc + delta,
                        start_timestamp_naive + delta,
                        start_tz,
                    )
                }
            };

            // Expand alarms
            let mut min = std::cmp::min(start_timestamp_utc, end_timestamp_utc);
            let mut max = std::cmp::max(start_timestamp_utc, end_timestamp_utc);
            for alarm in alarms.entry(event.comp_id).or_insert_with(|| {
                ical.component_by_id(event.comp_id)
                    .map_or(&[][..], |c| c.component_ids.as_slice())
                    .iter()
                    .filter_map(|alarm_id| {
                        ical.component_by_id(*alarm_id).and_then(|alarm| {
                            if alarm.component_type == ICalendarComponentType::VAlarm {
                                alarm.expand_alarm(*alarm_id as u16, event.comp_id as u16)
                            } else {
                                None
                            }
                        })
                    })
                    .collect::<Vec<_>>()
            }) {
                if let Some(alarm_time) =
                    alarm
                        .delta
                        .to_timestamp(start_timestamp_utc, end_timestamp_utc, default_tz)
                {
                    if alarm_time < min {
                        min = alarm_time;
                    }
                    if alarm_time > max {
                        max = alarm_time;
                    }
                    if alarm_time > now
                        && next_email_alarm
                            .as_ref()
                            .is_none_or(|next| alarm_time < next.alarm_time)
                    {
                        *next_email_alarm = Some(CalendarAlarm {
                            alarm_id: alarm.id,
                            event_id: alarm.parent_id,
                            alarm_time,
                            typ: if alarm.is_email_alert {
                                CalendarAlarmType::Email {
                                    event_start: start_timestamp_naive,
                                    event_end: end_timestamp_naive,
                                    event_start_tz: start_tz,
                                    event_end_tz: end_tz,
                                }
                            } else {
                                CalendarAlarmType::Display {
                                    recurrence_id: if ical.components[alarm.parent_id as usize]
                                        .is_recurrent_or_override()
                                    {
                                        start_timestamp_naive.into()
                                    } else {
                                        None
                                    },
                                }
                            },
                        });
                    }
                }
            }

            ranges.update_base_offset(start_timestamp_naive, end_timestamp_naive);
            ranges.update_utc_min_max(min, max);
            groups
                .entry((
                    start_tz,
                    end_tz,
                    event.comp_id as u16,
                    (end_timestamp_naive - start_timestamp_naive)
                        .clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                ))
                .or_default()
                .push(start_timestamp_naive);
        }

        // inbuxa: a stored base_offset of 0 means "no time range"
        // (event_range), so a base of exactly 0 (an event starting
        // 1970-01-01T00:00 local) is stored as -1. Instances are offsets from
        // it, so they read back the same.
        let base_offset = match ranges.base_offset {
            Some(0) => -1,
            Some(base_offset) => base_offset,
            None => 0,
        };
        let min_time_utc = ranges.min_time_utc.unwrap_or_default();
        let max_time_utc = ranges.max_time_utc.unwrap_or_default();

        let mut events = Vec::with_capacity(groups.len());
        for ((start_tz, end_tz, id, duration), mut instances) in groups {
            instances.sort_unstable();
            instances.truncate(
                instances.partition_point(|instance| {
                    instance.saturating_sub(base_offset) <= MAX_TIME_SPAN
                }),
            );

            let instances = match instances.len() {
                0 => continue,
                1 => KeySerializer::new(std::mem::size_of::<u32>())
                    .write_leb128((instances[0] - base_offset) as u32)
                    .finalize(),
                len => {
                    // Bitpack instances
                    let mut instance_offsets = Vec::with_capacity(len);
                    for instance in instances {
                        debug_assert!(instance >= base_offset);
                        instance_offsets.push((instance - base_offset) as u32);
                    }

                    KeySerializer::new(instance_offsets.len() * std::mem::size_of::<u32>())
                        .bitpack_sorted(&instance_offsets)
                        .finalize()
                }
            };

            events.push(ComponentTimeRange {
                id,
                start_tz,
                end_tz,
                duration,
                instances: instances.into_boxed_slice(),
            });
        }

        if !expanded.errors.is_empty() {
            let details = expansion_error_details(&ical, &expanded.errors);
            trc::event!(
                Calendar(trc::CalendarEvent::RuleExpansionError),
                Reason = expanded
                    .errors
                    .into_iter()
                    .map(|e| e.error.to_compact_string())
                    .collect::<Vec<_>>(),
                Details = details,
                Limit = max_expansions,
            );
        }

        CalendarEventData {
            event: ical,
            time_ranges: events.into_boxed_slice(),
            alarms: alarms
                .into_values()
                .flatten()
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            base_offset,
            base_time_utc: (min_time_utc - base_offset).clamp(0, MAX_TIME_SPAN) as u32,
            duration: (max_time_utc - min_time_utc).clamp(0, MAX_TIME_SPAN) as u32,
        }
    }

    pub fn event_range(&self) -> Option<(i64, u32)> {
        if self.base_offset != 0 {
            Some((self.base_offset + self.base_time_utc as i64, self.duration))
        } else {
            None
        }
    }
}

// inbuxa: None until the first event, not 0: 0 is 1970-01-01T00:00, a
// time an event can have (holiday calendars often start there), and a later
// event replaced it, leaving earlier instances below the base
#[derive(Default, Debug)]
struct TimeRanges {
    max_time_utc: Option<i64>,
    min_time_utc: Option<i64>,
    base_offset: Option<i64>,
}

impl TimeRanges {
    pub fn update_base_offset(&mut self, t1: i64, t2: i64) {
        let offset = std::cmp::min(t1, t2);
        self.base_offset = Some(self.base_offset.map_or(offset, |base| base.min(offset)));
    }

    pub fn update_utc_min_max(&mut self, min: i64, max: i64) {
        self.min_time_utc = Some(self.min_time_utc.map_or(min, |m| m.min(min)));
        self.max_time_utc = Some(self.max_time_utc.map_or(max, |m| m.max(max)));
        self.base_offset = Some(self.base_offset.map_or(min, |base| base.min(min)));
    }
}

impl ArchivedCalendarEventData {
    pub fn event_range(&self) -> Option<(i64, u32)> {
        if self.base_offset != 0 {
            Some((
                self.base_offset.to_native() + self.base_time_utc.to_native() as i64,
                self.duration.to_native(),
            ))
        } else {
            None
        }
    }

    pub fn event_range_start(&self) -> i64 {
        self.base_offset.to_native() + self.base_time_utc.to_native() as i64
    }

    pub fn event_range_end(&self) -> i64 {
        self.base_offset.to_native()
            + self.base_time_utc.to_native() as i64
            + self.duration.to_native() as i64
    }
}

impl CalendarEventData {
    pub fn event_range_start(&self) -> i64 {
        self.base_offset + self.base_time_utc as i64
    }

    pub fn event_range_end(&self) -> i64 {
        self.base_offset + self.base_time_utc as i64 + self.duration as i64
    }
}

impl Timezone {
    pub fn tz(&self) -> Option<Tz> {
        match self {
            Timezone::IANA(iana) => Tz::from_id(*iana),
            Timezone::Custom(icalendar) => icalendar
                .timezones()
                .filter_map(|t| t.timezone().map(|x| x.1))
                .next(),
            Timezone::Default => None,
        }
    }
}

impl ArchivedTimezone {
    pub fn tz(&self) -> Option<Tz> {
        match self {
            ArchivedTimezone::IANA(iana) => Tz::from_id(iana.to_native()),
            ArchivedTimezone::Custom(icalendar) => icalendar
                .timezones()
                .filter_map(|t| t.timezone().map(|x| x.1))
                .next(),
            ArchivedTimezone::Default => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use calcard::{
        common::timezone::Tz,
        icalendar::{ICalendar, dates::CalendarErrorType},
    };

    // The shared expansion budget is carried by vendor/calcard, so this stops
    // building if Cargo.lock moves calcard past the vendored copy
    #[test]
    fn rule_expansion_shares_one_budget() {
        let mut ical = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n".to_string();
        for _ in 0..40 {
            ical.push_str(
                "BEGIN:VEVENT\r\nUID:budget\r\nDTSTART:20000101T000000Z\r\n\
                 RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=31\r\nEND:VEVENT\r\n",
            );
        }
        ical.push_str("END:VCALENDAR\r\n");

        let parsed = ICalendar::parse(&ical).unwrap();
        let expanded = parsed.expand_dates(Tz::UTC, 3000);
        assert!(expanded.events.is_empty());
        assert!(
            expanded
                .errors
                .iter()
                .any(|err| err.error == CalendarErrorType::ExpansionBudgetExhausted)
        );

        // Anyone who can get an object stored can use up the budget, so its
        // log entry leaves the object out
        assert_eq!(
            super::expansion_error_details(&parsed, &expanded.errors),
            None
        );
    }

    #[test]
    fn other_expansion_errors_keep_the_object() {
        let ical = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\n\
                    RRULE:FREQ=DAILY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let parsed = ICalendar::parse(ical).unwrap();
        let expanded = parsed.expand_dates(Tz::UTC, 3000);
        assert!(!expanded.errors.is_empty());
        assert!(
            super::expansion_error_details(&parsed, &expanded.errors)
                .is_some_and(|details| details.contains("UID:x"))
        );
    }
}
