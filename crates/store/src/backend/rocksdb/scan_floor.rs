/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! inbuxa: remembers where the live keys of a queue start.
//!
//! The mail queue and the task queue are scanned from their oldest key each
//! time something is added, and their keys are deleted once handled. RocksDB
//! keeps a marker for every deleted key until a compaction drops it, and a
//! scan steps over each of them, so a busy queue spent more time on what was
//! already gone than on what was left.
//!
//! A `ScanFloor` keeps a range `[base, floor)` known to hold no live key. A
//! scan that starts inside the range starts at `floor` instead. The range
//! only grows when a scan has seen that nothing is there, and it shrinks
//! before a write that puts a key inside it is committed, so a scan returns
//! exactly the keys it would have returned from its own start.

use parking_lot::Mutex;

#[derive(Default)]
pub(super) struct ScanFloor {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    base: Vec<u8>,
    floor: Vec<u8>,
    /// The keys added by each write that may not be visible yet
    writes: Vec<(u64, Vec<Vec<u8>>)>,
    next_write: u64,
    /// The scan that may raise the floor. One at a time.
    scan: Option<Scan>,
}

struct Scan {
    begin: Vec<u8>,
    /// The lowest key from `begin` on that was written since the scan
    /// started, or wasn't visible when it did
    missed: Option<Vec<u8>>,
}

impl Scan {
    fn missed(&mut self, keys: &[Vec<u8>]) {
        for key in keys {
            if *key >= self.begin && self.missed.as_ref().is_none_or(|missed| key < missed) {
                self.missed = Some(key.clone());
            }
        }
    }
}

/// Held while a write that adds keys commits.
pub(super) struct WriteGuard<'x> {
    owner: &'x ScanFloor,
    id: u64,
}

/// Held by a scan. Dropped without `finish`, the floor stays where it was.
pub(super) struct ScanGuard<'x> {
    owner: &'x ScanFloor,
    begin: Vec<u8>,
    raises: bool,
}

impl ScanFloor {
    /// Call before committing a write that adds `keys`, and keep the guard
    /// until the commit has returned. It takes all of them: a task is written
    /// with a row outside the scanned range, which says nothing about where
    /// its other row lies.
    pub fn write(&self, keys: Vec<Vec<u8>>) -> WriteGuard<'_> {
        let mut state = self.state.lock();
        for key in &keys {
            if *key >= state.base && *key < state.floor {
                state.floor.clone_from(key);
            }
        }
        if let Some(scan) = &mut state.scan {
            scan.missed(&keys);
        }
        let id = state.next_write;
        state.next_write += 1;
        state.writes.push((id, keys));
        WriteGuard { owner: self, id }
    }

    /// Call before opening the iterator of a scan from `begin`. Returns the
    /// key to start from.
    pub fn scan(&self, begin: &[u8]) -> (Vec<u8>, ScanGuard<'_>) {
        let mut state = self.state.lock();
        let is_empty = state.base == state.floor;
        let start = if begin >= state.base.as_slice() && begin < state.floor.as_slice() {
            state.floor.clone()
        } else {
            begin.to_vec()
        };
        // A scan from inside the range could only record a shorter one
        let raises = state.scan.is_none() && (is_empty || begin <= state.base.as_slice());
        if raises {
            let mut scan = Scan {
                begin: begin.to_vec(),
                missed: None,
            };
            for (_, keys) in &state.writes {
                scan.missed(keys);
            }
            state.scan = Some(scan);
        }
        (
            start,
            ScanGuard {
                owner: self,
                begin: begin.to_vec(),
                raises,
            },
        )
    }
}

impl ScanGuard<'_> {
    /// `first_live` is the first key the iterator found, or the end of the
    /// scanned range if it found none.
    pub fn finish(mut self, first_live: &[u8]) {
        if !self.raises {
            return;
        }
        self.raises = false;
        let mut state = self.owner.state.lock();
        let missed = state.scan.take().and_then(|scan| scan.missed);
        let floor = match missed.as_deref() {
            Some(missed) if missed < first_live => missed,
            _ => first_live,
        };
        if floor > self.begin.as_slice() {
            state.floor = floor.to_vec();
        } else {
            state.floor.clone_from(&self.begin);
        }
        state.base = std::mem::take(&mut self.begin);
    }
}

impl Drop for ScanGuard<'_> {
    fn drop(&mut self) {
        if self.raises {
            self.owner.state.lock().scan = None;
        }
    }
}

impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock();
        if let Some(pos) = state.writes.iter().position(|(id, _)| *id == self.id) {
            state.writes.swap_remove(pos);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ScanFloor;
    use std::{
        collections::BTreeSet,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    };

    fn start(floor: &ScanFloor, begin: &[u8]) -> Vec<u8> {
        floor.scan(begin).0
    }

    #[test]
    fn scans_skip_what_is_gone() {
        let floor = ScanFloor::default();
        assert_eq!(start(&floor, b"a"), b"a");
        floor.scan(b"a").1.finish(b"m");
        assert_eq!(start(&floor, b"a"), b"m");
        assert_eq!(start(&floor, b"c"), b"m");
        // Outside the range nothing is known
        assert_eq!(start(&floor, b"A"), b"A");
        assert_eq!(start(&floor, b"x"), b"x");
        // A failed scan leaves the floor alone, and the next one can raise it
        drop(floor.scan(b"a"));
        assert_eq!(start(&floor, b"a"), b"m");
        floor.scan(b"a").1.finish(b"p");
        assert_eq!(start(&floor, b"a"), b"p");
    }

    #[test]
    fn a_write_below_the_floor_lowers_it() {
        let floor = ScanFloor::default();
        floor.scan(b"a").1.finish(b"m");
        let write = floor.write(vec![b"f".to_vec()]);
        assert_eq!(start(&floor, b"a"), b"f");
        drop(write);
        assert_eq!(start(&floor, b"a"), b"f");
        // Before the range and after the floor it changes nothing
        drop(floor.write(vec![b"A".to_vec()]));
        drop(floor.write(vec![b"z".to_vec()]));
        assert_eq!(start(&floor, b"a"), b"f");
    }

    #[test]
    fn a_scan_does_not_hide_writes_it_could_not_see() {
        // Not visible yet when the scan started
        let floor = ScanFloor::default();
        let write = floor.write(vec![b"c".to_vec()]);
        let (_, scan) = floor.scan(b"a");
        scan.finish(b"m");
        drop(write);
        assert_eq!(start(&floor, b"a"), b"c");

        // Started and committed while the scan ran
        let floor = ScanFloor::default();
        let (_, scan) = floor.scan(b"a");
        drop(floor.write(vec![b"d".to_vec()]));
        scan.finish(b"m");
        assert_eq!(start(&floor, b"a"), b"d");

        // Only one scan at a time may raise the floor
        let floor = ScanFloor::default();
        let (_, first) = floor.scan(b"a");
        let (_, second) = floor.scan(b"a");
        drop(floor.write(vec![b"e".to_vec()]));
        second.finish(b"m");
        assert_eq!(start(&floor, b"a"), b"a");
        first.finish(b"m");
        assert_eq!(start(&floor, b"a"), b"e");
    }

    // A task is stored as a row before the scanned range and one inside it
    #[test]
    fn every_key_of_a_write_counts() {
        let task = || vec![b"0".to_vec(), b"f".to_vec()];
        let floor = ScanFloor::default();
        floor.scan(b"a").1.finish(b"m");
        drop(floor.write(task()));
        assert_eq!(start(&floor, b"a"), b"f");

        let floor = ScanFloor::default();
        let (_, scan) = floor.scan(b"a");
        drop(floor.write(task()));
        scan.finish(b"m");
        assert_eq!(start(&floor, b"a"), b"f");

        let floor = ScanFloor::default();
        let write = floor.write(task());
        let (_, scan) = floor.scan(b"a");
        scan.finish(b"m");
        drop(write);
        assert_eq!(start(&floor, b"a"), b"f");
    }

    // Writers add keys, often below the floor, and take their own away again,
    // while scans run. No scan may start after a key that was there from
    // before it began until after it ended.
    #[test]
    fn concurrent_scans_miss_nothing() {
        let floor = ScanFloor::default();
        let live = Mutex::new(BTreeSet::<Vec<u8>>::new());
        let stop = AtomicBool::new(false);
        let scans = AtomicU64::new(0);
        let raised = AtomicU64::new(0);

        std::thread::scope(|s| {
            for thread in 0..4u64 {
                let (floor, live, stop) = (&floor, &live, &stop);
                s.spawn(move || {
                    let mut seed = thread + 1;
                    while !stop.load(Ordering::Relaxed) {
                        seed = seed
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(thread * 2 + 1);
                        let mut key = ((seed >> 40) as u16).to_be_bytes().to_vec();
                        key.push(thread as u8);
                        let guard = floor.write(vec![key.clone()]);
                        std::thread::yield_now();
                        live.lock().unwrap().insert(key.clone());
                        drop(guard);
                        std::thread::yield_now();
                        live.lock().unwrap().remove(&key);
                    }
                });
            }
            for _ in 0..2 {
                s.spawn(|| {
                    for _ in 0..20_000 {
                        let before = live.lock().unwrap().clone();
                        let (from, guard) = floor.scan(&[0]);
                        // The iterator sees the keys of one moment
                        let seen = live.lock().unwrap().clone();
                        for key in before.intersection(&seen) {
                            assert!(*key >= from, "{key:?} is below {from:?}");
                        }
                        let first = seen.range(from.clone()..).next().cloned();
                        std::thread::yield_now();
                        guard.finish(first.as_deref().unwrap_or(&[255, 255, 255]));
                        raised.fetch_add((from.len() > 1) as u64, Ordering::Relaxed);
                        scans.fetch_add(1, Ordering::Relaxed);
                    }
                    stop.store(true, Ordering::Relaxed);
                });
            }
        });
        assert_eq!(scans.load(Ordering::Relaxed), 40_000);
        // The floor was in use, or this test shows nothing
        assert!(raised.load(Ordering::Relaxed) > 1_000);
    }
}
