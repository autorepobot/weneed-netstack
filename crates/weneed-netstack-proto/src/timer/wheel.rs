// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wheel level exponents are statically bounded by LEVELS=7 and SLOTS=64.
#![allow(
    clippy::cast_possible_truncation,
    reason = "Wheel levels (7) and slots (64) are statically bounded by compile-time assertions."
)]
use rustc_hash::FxHashMap;
use crate::budget::reclaim_sparse_map;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::atomic::{AtomicU64, Ordering};

const LEVELS: usize = 7;
const SLOTS: u64 = 64;
const SLOT_BITS: u32 = SLOTS.ilog2();
const MASK: u64 = SLOTS - 1;
const RETAINED_TIMER_LOCATIONS: usize = 128;
const HORIZON: u64 = SLOTS.pow(LEVELS as u32) - 1;
const _: () = assert!(SLOTS.is_power_of_two());
const _: () = assert!(LEVELS <= u8::MAX as usize + 1);
const _: () = assert!(SLOTS <= u8::MAX as u64 + 1);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TimerId(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerWheelError {
    BeyondHorizon,
    IdExhausted,
}

impl Display for TimerWheelError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeyondHorizon => formatter.write_str("timer deadline exceeds wheel horizon"),
            Self::IdExhausted => formatter.write_str("timer identifier space exhausted"),
        }
    }
}

impl Error for TimerWheelError {}

#[derive(Debug)]
struct TimerEntry<T> {
    deadline: u64,
    value: T,
}

#[derive(Debug)]
struct TimerSlot<T> {
    entries: FxHashMap<TimerId, TimerEntry<T>>,
    earliest: u64,
    earliest_count: usize,
}

impl<T> Default for TimerSlot<T> {
    fn default() -> Self {
        Self { entries: FxHashMap::default(), earliest: 0, earliest_count: 0 }
    }
}

impl<T> TimerSlot<T> {
    fn next_deadline(&self) -> Option<u64> {
        (self.earliest_count != 0).then_some(self.earliest)
    }

    fn insert(&mut self, id: TimerId, entry: TimerEntry<T>) {
        if self.earliest_count == 0 || entry.deadline < self.earliest {
            self.earliest = entry.deadline;
            self.earliest_count = 1;
        } else if entry.deadline == self.earliest {
            self.earliest_count += 1;
        }
        self.entries.insert(id, entry);
    }

    fn remove(&mut self, id: TimerId) -> Option<TimerEntry<T>> {
        let entry = self.entries.remove(&id)?;
        if entry.deadline == self.earliest {
            self.earliest_count -= 1;
            if self.earliest_count == 0 && !self.entries.is_empty() {
                for remaining in self.entries.values() {
                    if self.earliest_count == 0 || remaining.deadline < self.earliest {
                        self.earliest = remaining.deadline;
                        self.earliest_count = 1;
                    } else if remaining.deadline == self.earliest {
                        self.earliest_count += 1;
                    }
                }
            }
        }
        Some(entry)
    }
}

#[derive(Clone, Copy, Debug)]
struct Location {
    level: u8,
    slot: u8,
}

#[derive(Debug)]
pub struct HierarchicalTimerWheel<T> {
    levels: [Vec<TimerSlot<T>>; LEVELS],
    locations: FxHashMap<TimerId, Location>,
    occupied: [u64; LEVELS],
    now: u64,
    next_id: u64,
    // Scheduled deadlines are positive. Zero requests a fresh lookup.
    cached_deadline: AtomicU64,
}

impl<T> Default for HierarchicalTimerWheel<T> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<T> HierarchicalTimerWheel<T> {
    #[must_use]
    pub fn new(now: u64) -> Self {
        Self {
            levels: [const { Vec::new() }; LEVELS],
            locations: FxHashMap::default(),
            occupied: [0; LEVELS],
            now,
            next_id: 1,
            cached_deadline: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub const fn now(&self) -> u64 {
        self.now
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.locations.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locations.is_empty()
    }

    /// # Errors
    /// Returns `BeyondHorizon` or `IdExhausted` when the timer cannot be represented.
    pub fn schedule_after(&mut self, delay: u64, value: T) -> Result<TimerId, TimerWheelError> {
        let deadline = self.now.checked_add(delay.max(1)).ok_or(TimerWheelError::BeyondHorizon)?;
        self.schedule_at(deadline, value)
    }

    /// # Errors
    /// Returns `BeyondHorizon` or `IdExhausted` when the deadline cannot be scheduled.
    pub fn schedule_at(&mut self, deadline: u64, value: T) -> Result<TimerId, TimerWheelError> {
        let next_tick = self.now.checked_add(1).ok_or(TimerWheelError::BeyondHorizon)?;
        let deadline = deadline.max(next_tick);
        if deadline.saturating_sub(self.now) > HORIZON {
            return Err(TimerWheelError::BeyondHorizon);
        }
        let id = TimerId(self.next_id);
        self.next_id = self.next_id.checked_add(1).ok_or(TimerWheelError::IdExhausted)?;
        self.insert_entry(id, TimerEntry { deadline, value });
        Ok(id)
    }

    // Shard timers are wakeups. If the caller advanced its input clock before
    // polling earlier timers, revisit the real deadline at the last representable tick.
    pub(crate) fn schedule_wakeup_at(&mut self, deadline: u64, value: T) -> Result<TimerId, TimerWheelError> {
        self.schedule_at(deadline.min(self.now.saturating_add(HORIZON)), value)
    }

    pub fn cancel(&mut self, id: TimerId) -> Option<T> {
        let location = self.locations.remove(&id)?;
        let level = usize::from(location.level);
        let slot_index = usize::from(location.slot);
        let slot = self.levels.get_mut(level)?.get_mut(slot_index)?;
        let entry = slot.remove(id)?;
        if slot.entries.is_empty() {
            self.occupied[level] &= !(1_u64 << slot_index);
        }
        reclaim_sparse_map(&mut slot.entries, RETAINED_TIMER_LOCATIONS);
        *self.cached_deadline.get_mut() = 0;
        reclaim_sparse_map(&mut self.locations, RETAINED_TIMER_LOCATIONS);
        Some(entry.value)
    }

    pub(crate) fn reclaim_empty_slot_storage(&mut self) {
        // Share spare capacity across the wheel. A single long-lived timer can
        // otherwise keep a cancelled burst's entire bucket until its deadline.
        let mut remaining = RETAINED_TIMER_LOCATIONS;
        for slot in self.levels.iter_mut().flatten() {
            let live_allowance = slot.entries.len().saturating_mul(4);
            let spare = slot.entries.capacity().saturating_sub(live_allowance);
            if let Some(left) = remaining.checked_sub(spare) {
                remaining = left;
            } else if slot.entries.is_empty() {
                slot.entries = FxHashMap::default();
            } else {
                slot.entries.shrink_to_fit();
            }
        }
    }

    /// Advances to the target by visiting occupied deadlines and returns all expired timers.
    pub fn advance_to(&mut self, target: u64) -> Vec<(TimerId, T)> {
        let mut expired = Vec::new();
        self.advance_to_into(target, &mut expired);
        expired
    }

    /// Advances the same clock and appends expired timers to the supplied buffer.
    pub(crate) fn advance_to_into(&mut self, target: u64, expired: &mut Vec<(TimerId, T)>) {
        if target <= self.now {
            return;
        }
        if self.is_empty() {
            self.now = target;
            return;
        }
        while self.now < target {
            let Some(next) = self.next_deadline() else { break };
            if next > target { break; }
            self.now = next;
            *self.cached_deadline.get_mut() = 0;
            for level in (1..LEVELS).rev() {
                let factor = SLOTS.pow(level as u32);
                let slot = ((self.now / factor) & MASK) as usize;
                self.drain_slot(level, slot, expired);
            }
            self.drain_slot(0, (self.now & MASK) as usize, expired);
        }
        if self.now != target {
            self.now = target;
        }
        reclaim_sparse_map(&mut self.locations, RETAINED_TIMER_LOCATIONS);
    }

    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        let cached = self.cached_deadline.load(Ordering::Relaxed);
        if cached != 0 { return Some(cached); }
        let mut earliest = None;
        for (level, occupied) in self.occupied.into_iter().enumerate() {
            if occupied == 0 { continue; }
            let factor = SLOTS.pow(level as u32);
            let current_slot = (self.now / factor) & MASK;
            let candidates = occupied.rotate_right(current_slot as u32);
            // The current slot can also hold deadlines in the next revolution.
            let current = if candidates & 1 != 0 {
                self.slot_deadline(level, current_slot as usize)
            } else { None };
            let offset = u64::from((candidates & !1).trailing_zeros());
            let next = if offset < SLOTS {
                let slot = ((current_slot + offset) & MASK) as usize;
                self.slot_deadline(level, slot)
            } else { None };
            earliest = [earliest, current, next].into_iter().flatten().min();
        }
        if let Some(deadline) = earliest {
            self.cached_deadline.store(deadline, Ordering::Relaxed);
        }
        earliest
    }

    fn slot_deadline(&self, level: usize, slot: usize) -> Option<u64> {
        self.levels[level][slot].next_deadline()
    }

    fn drain_slot(&mut self, level: usize, slot: usize, expired: &mut Vec<(TimerId, T)>) {
        let Some(bucket) = self.levels.get_mut(level).and_then(|slots| slots.get_mut(slot)) else {
            return;
        };
        if bucket.next_deadline().is_none_or(|deadline| deadline > self.now) { return; }
        let entries = std::mem::take(&mut bucket.entries);
        bucket.earliest_count = 0;
        self.occupied[level] &= !(1_u64 << slot);
        for (id, entry) in entries {
            self.locations.remove(&id);
            if entry.deadline <= self.now {
                expired.push((id, entry.value));
            } else {
                self.insert_entry(id, entry);
            }
        }
    }

    fn insert_entry(&mut self, id: TimerId, entry: TimerEntry<T>) {
        *self.cached_deadline.get_mut() = 0;
        let delta = entry.deadline.saturating_sub(self.now).max(1);
        let level = if delta < SLOTS { 0 } else { ((delta.ilog2() / SLOT_BITS) as usize).min(LEVELS - 1) };
        let factor = SLOTS.pow(level as u32);
        let slot = ((entry.deadline / factor) & MASK) as usize;
        let slots = &mut self.levels[level];
        if slots.is_empty() {
            slots.resize_with(SLOTS as usize, TimerSlot::default);
        }
        let bucket = &mut slots[slot];
        if bucket.entries.is_empty() { self.occupied[level] |= 1_u64 << slot; }
        bucket.insert(id, entry);
        self.locations.insert(id, Location { level: level as u8, slot: slot as u8 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_jump_to_the_last_tick_drains_work_and_rejects_unrepresentable_delays() {
        let mut wheel = HierarchicalTimerWheel::new(u64::MAX - 3);
        let earlier = wheel.schedule_after(1, "earlier").unwrap();
        let last = wheel.schedule_at(u64::MAX, "last").unwrap();
        assert_eq!(wheel.schedule_after(4, "overflow"), Err(TimerWheelError::BeyondHorizon));
        assert_eq!(wheel.advance_to(u64::MAX), vec![(earlier, "earlier"), (last, "last")]);
        assert_eq!(wheel.schedule_after(1, "no next tick"), Err(TimerWheelError::BeyondHorizon));
        assert_eq!(wheel.next_deadline(), None);
        assert!(wheel.is_empty());
    }

    #[test]
    fn cancelling_busy_slots_releases_their_peak_allocations() {
        let mut wheel = HierarchicalTimerWheel::new(0);
        let mut ids = Vec::new();
        for deadline in [2, 31, 64, 4096] {
            ids.extend((0..1024).map(|_| wheel.schedule_at(deadline, ()).unwrap()));
        }
        for id in ids { assert_eq!(wheel.cancel(id), Some(())); }
        assert!(wheel.is_empty());
        assert_eq!(wheel.next_deadline(), None);
        assert!(wheel.levels.iter().flatten().all(|slot| slot.entries.capacity() <= 2 * RETAINED_TIMER_LOCATIONS));
        let next = wheel.schedule_at(2, ()).unwrap();
        assert_eq!(wheel.advance_to(2), [(next, ())]);
    }

    #[test]
    fn only_a_level_with_a_timer_allocates_slots() {
        let mut wheel = HierarchicalTimerWheel::new(0);
        assert!(wheel.levels.iter().all(Vec::is_empty));
        assert_eq!(wheel.next_deadline(), None);

        let id = wheel.schedule_after(10, 42).expect("short timer");
        assert_eq!(wheel.levels[0].len(), SLOTS as usize);
        assert!(wheel.levels[1..].iter().all(Vec::is_empty));
        assert_eq!(wheel.next_deadline(), Some(10));
        assert_eq!(wheel.advance_to(10), [(id, 42)]);
        assert!(wheel.levels[1..].iter().all(Vec::is_empty));
    }

    #[test]
    fn deadline_lookup_follows_insert_cancel_and_clock_changes() {
        let mut wheel = HierarchicalTimerWheel::new(2);
        let later = wheel.schedule_at(66, 1).expect("later timer");
        assert_eq!(wheel.next_deadline(), Some(66));
        assert_eq!(wheel.next_deadline(), Some(66));

        let earlier = wheel.schedule_at(11, 2).expect("earlier timer");
        assert_eq!(wheel.next_deadline(), Some(11));
        assert_eq!(wheel.cancel(earlier), Some(2));
        assert_eq!(wheel.next_deadline(), Some(66));

        assert_eq!(wheel.advance_to(8), []);
        assert_eq!(wheel.cached_deadline.load(Ordering::Relaxed), 66);
        assert_eq!(wheel.next_deadline(), Some(66));
        assert_eq!(wheel.advance_to(5), []);
        assert_eq!(wheel.now(), 8);
        assert_eq!(wheel.cached_deadline.load(Ordering::Relaxed), 66);
        assert_eq!(wheel.next_deadline(), Some(66));
        assert_eq!(wheel.advance_to(66), [(later, 1)]);
        assert_eq!(wheel.next_deadline(), None);
    }

    #[test]
    fn compact_locations_cover_every_level_and_the_last_slot() {
        let mut wheel = HierarchicalTimerWheel::new(0);
        for level in 0..LEVELS {
            let deadline = (SLOTS - 1) * SLOTS.pow(level as u32);
            let id = wheel.schedule_at(deadline, level).expect("representable timer");
            let location = wheel.locations.get(&id).expect("stored location");
            assert_eq!(usize::from(location.level), level);
            assert_eq!(u64::from(location.slot), SLOTS - 1);
            assert_eq!(wheel.cancel(id), Some(level));
        }
        assert!(wheel.is_empty());
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    #[test]
    fn a_live_timer_does_not_pin_a_drained_burst() {
        for cancel in [true, false] {
            let mut wheel = HierarchicalTimerWheel::new(0);
            let keep = wheel.schedule_at(250, 7).unwrap();
            let deadline = if cancel { 250 } else { 16 };
            let burst: Vec<_> = (0..4096).map(|_| wheel.schedule_at(deadline, 8).unwrap()).collect();
            if cancel {
                for id in burst { assert_eq!(wheel.cancel(id), Some(8)); }
            } else { assert_eq!(wheel.advance_to(16).len(), burst.len()); }
            assert_eq!(wheel.len(), 1);
            assert_eq!(wheel.next_deadline(), Some(250));
            let slot = &wheel.levels[1][3];
            let capacities = (slot.entries.capacity(), wheel.locations.capacity());
            assert!(capacities.0 <= 256 && capacities.1 <= 256, "retained {capacities:?}, cancel={cancel}");
            assert_eq!(wheel.advance_to(250), vec![(keep, 7)]);
        }
    }
}

#[cfg(test)]
impl<T> HierarchicalTimerWheel<T> {
    pub(crate) fn cancelled_slot_storage(&self) -> (usize, usize) {
        self.levels.iter().flatten().filter(|slot| slot.entries.is_empty() && slot.entries.capacity() != 0)
            .fold((0, 0), |(buckets, capacity), slot| (buckets + 1, capacity + slot.entries.capacity()))
    }
}

#[cfg(test)]
mod sparse_live_slot_tests {
    use super::*;

    #[test]
    fn idle_reclaim_compacts_partially_occupied_long_lived_buckets() {
        let mut wheel = HierarchicalTimerWheel::default();
        let mut survivors = Vec::new();
        for batch in 1_u16..=24 {
            let deadline = (u64::from(batch) + 16) << 18;
            let keep = wheel.schedule_at(deadline, batch).unwrap();
            survivors.push((deadline, keep, batch));
            let burst: Vec<_> = (0..140).map(|_| wheel.schedule_at(deadline, 0).unwrap()).collect();
            for id in burst { assert_eq!(wheel.cancel(id), Some(0)); }
        }
        let before = wheel.slot_storage_capacity();
        wheel.reclaim_empty_slot_storage();
        let after = wheel.slot_storage_capacity();
        wheel.reclaim_empty_slot_storage();
        assert_eq!(wheel.slot_storage_capacity(), after);
        assert_eq!(wheel.len(), survivors.len());
        for (deadline, keep, batch) in survivors {
            assert_eq!(wheel.next_deadline(), Some(deadline));
            assert_eq!(wheel.advance_to(deadline), [(keep, batch)]);
        }
        eprintln!("live_timer_slots live=24 burst=140 before={before} after={after}");
        assert!(before > 24 * 128);
        assert!(after <= RETAINED_TIMER_LOCATIONS + 4 * 24);
    }

    #[test]
    fn idle_reclaim_reuses_a_dense_live_bucket() {
        let mut wheel = HierarchicalTimerWheel::default();
        for id in 0..140 { wheel.schedule_at(900, id).unwrap(); }
        let before = wheel.slot_storage_capacity();
        wheel.reclaim_empty_slot_storage();
        assert_eq!(wheel.slot_storage_capacity(), before);
        assert_eq!(wheel.advance_to(900).len(), 140);
    }
}

#[cfg(test)]
impl<T> HierarchicalTimerWheel<T> {
    pub(crate) fn slot_storage_capacity(&self) -> usize {
        self.levels.iter().flatten().map(|slot| slot.entries.capacity()).sum()
    }
}
