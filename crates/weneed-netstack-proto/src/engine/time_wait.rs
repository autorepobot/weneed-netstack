// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use rustc_hash::FxHashMap;
use crate::budget::reclaim_sparse_map;
use crate::fingerprint::IpHeaderProfile;
use crate::tcp::{FlowTuple, SeqNum};
use crate::tcp::types::Ipv4FlowTuple;
use crate::timer::TimerId;

const RETAINED_TIME_WAIT_ENTRIES: usize = 128;

#[derive(Clone, Copy, Debug)]
pub struct TimeWaitRecord {
    pub next_sequence: SeqNum,
    pub next_acknowledgment: SeqNum,
    pub expires_at_ms: u64,
    pub inserted_at_ms: u64,
}

#[derive(Debug)]
pub struct TimeWaitTable {
    ipv4: FxHashMap<Ipv4FlowTuple, TimeWaitEntry>,
    other: FxHashMap<FlowTuple, TimeWaitEntry>,
    by_insertion: InsertionOrder,
    next_order: u64,
    capacity: usize,
    next_expiration: Option<u64>,
    has_out_of_order_expiry: bool,
    last_inserted_expiry: u64,
}

#[derive(Debug, Default)]
struct InsertionOrder {
    ipv4: BTreeMap<u64, Ipv4FlowTuple>,
    other: BTreeMap<u64, FlowTuple>,
}

impl InsertionOrder {
    fn insert(&mut self, order: u64, flow: FlowTuple) {
        if let Some(ipv4) = Ipv4FlowTuple::from_tuple(flow) {
            self.ipv4.insert(order, ipv4);
        } else {
            self.other.insert(order, flow);
        }
    }

    fn remove(&mut self, order: u64, flow: FlowTuple) {
        if Ipv4FlowTuple::from_tuple(flow).is_some() { self.ipv4.remove(&order); }
        else { self.other.remove(&order); }
    }

    fn first(&self) -> Option<FlowTuple> {
        let first_is_ipv4 = self.other.first_key_value().is_none_or(|(first_other, _)| {
            self.ipv4.first_key_value().is_some_and(|(first_ipv4, _)| first_ipv4 < first_other)
        });
        if first_is_ipv4 {
            self.ipv4.first_key_value().map(|(_, flow)| flow.into_tuple())
        } else {
            self.other.first_key_value().map(|(_, flow)| *flow)
        }
    }

    fn pop_first(&mut self) -> Option<FlowTuple> {
        let first_is_ipv4 = self.other.first_key_value().is_none_or(|(first_other, _)| {
            self.ipv4.first_key_value().is_some_and(|(first_ipv4, _)| first_ipv4 < first_other)
        });
        if first_is_ipv4 {
            self.ipv4.pop_first().map(|(_, flow)| flow.into_tuple())
        } else {
            self.other.pop_first().map(|(_, flow)| flow)
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize { self.ipv4.len() + self.other.len() }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TimeWaitReply {
    pub profile: IpHeaderProfile,
    pub timestamp: Option<u32>,
}

#[derive(Debug)]
struct TimeWaitEntry {
    record: TimeWaitRecord,
    reply: Option<TimeWaitReply>,
    timer: Option<NonZeroU64>,
    order: u64,
    route_guard: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

impl TimeWaitTable {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            ipv4: FxHashMap::default(), other: FxHashMap::default(),
            by_insertion: InsertionOrder::default(),
            next_order: 0, capacity: capacity.max(1),
            next_expiration: None, has_out_of_order_expiry: false, last_inserted_expiry: 0,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize { self.ipv4.len() + self.other.len() }
    #[must_use]
    pub fn is_empty(&self) -> bool { self.ipv4.is_empty() && self.other.is_empty() }
    #[must_use]
    pub const fn next_expiration(&self) -> Option<u64> { self.next_expiration }

    fn get_entry(&self, flow: &FlowTuple) -> Option<&TimeWaitEntry> {
        if let Some(ipv4) = Ipv4FlowTuple::from_tuple(*flow) {
            if self.ipv4.is_empty() { None } else { self.ipv4.get(&ipv4) }
        } else if self.other.is_empty() {
            None
        } else {
            self.other.get(flow)
        }
    }

    fn get_entry_mut(&mut self, flow: &FlowTuple) -> Option<&mut TimeWaitEntry> {
        if let Some(ipv4) = Ipv4FlowTuple::from_tuple(*flow) {
            if self.ipv4.is_empty() { None } else { self.ipv4.get_mut(&ipv4) }
        } else if self.other.is_empty() {
            None
        } else {
            self.other.get_mut(flow)
        }
    }

    fn remove_entry(&mut self, flow: &FlowTuple) -> Option<TimeWaitEntry> {
        if let Some(ipv4) = Ipv4FlowTuple::from_tuple(*flow) {
            if self.ipv4.is_empty() { None } else { self.ipv4.remove(&ipv4) }
        } else if self.other.is_empty() {
            None
        } else {
            self.other.remove(flow)
        }
    }

    pub fn insert(&mut self, flow: FlowTuple, record: TimeWaitRecord) {
        let _ = self.insert_with_timer(flow, record, None, None);
    }

    /// Returns the timer displaced by replacement or by eviction.
    pub(super) fn insert_with_timer(&mut self, flow: FlowTuple, record: TimeWaitRecord,
        reply: Option<TimeWaitReply>, timer: Option<TimerId>,
    ) -> Option<TimerId> {
        if let Some(entry) = self.get_entry_mut(&flow) {
            let old_expiry = entry.record.expires_at_ms;
            entry.record = record;
            entry.reply = reply;
            let timer = timer.and_then(|id| NonZeroU64::new(id.0));
            let previous = std::mem::replace(&mut entry.timer, timer).map(|id| TimerId(id.get()));
            if record.expires_at_ms != old_expiry {
                self.has_out_of_order_expiry = true;
                if self.next_expiration.is_none_or(|next| record.expires_at_ms < next) {
                    self.next_expiration = Some(record.expires_at_ms);
                } else if self.next_expiration == Some(old_expiry) {
                    self.recompute_next_expiration();
                }
            }
            return previous;
        }
        let mut evicted_expiry = None;
        let evicted_timer = if self.len() >= self.capacity {
            self.by_insertion.pop_first().and_then(|oldest| {
                let entry = self.remove_entry(&oldest)?;
                // At capacity a change of address family can drain one index
                // entirely through evictions, without a removal or timer sweep.
                if Ipv4FlowTuple::from_tuple(oldest).is_some() != Ipv4FlowTuple::from_tuple(flow).is_some() {
                    self.reclaim_sparse_entries();
                }
                Some(entry)
            }).and_then(|entry| {
                evicted_expiry = Some(entry.record.expires_at_ms);
                entry.timer
            }).map(|id| TimerId(id.get()))
        } else { None };
        if self.next_order == u64::MAX {
            self.rebase_insertion_order();
        }
        let order = self.next_order;
        self.next_order += 1;
        self.by_insertion.insert(order, flow);
        let timer = timer.and_then(|id| NonZeroU64::new(id.0));
        if !self.is_empty() && record.expires_at_ms < self.last_inserted_expiry {
            self.has_out_of_order_expiry = true;
        }
        self.last_inserted_expiry = record.expires_at_ms;
        let entry = TimeWaitEntry { record, reply, timer, order, route_guard: None };
        if let Some(ipv4) = Ipv4FlowTuple::from_tuple(flow) {
            self.ipv4.insert(ipv4, entry);
        } else {
            self.other.insert(flow, entry);
        }
        if evicted_expiry.is_some_and(|old| self.next_expiration == Some(old)) {
            self.recompute_next_expiration();
        } else {
            self.next_expiration = Some(self.next_expiration.map_or(record.expires_at_ms, |next| next.min(record.expires_at_ms)));
        }
        evicted_timer
    }

    #[must_use]
    pub fn get(&self, flow: &FlowTuple) -> Option<TimeWaitRecord> {
        self.get_entry(flow).map(|entry| entry.record)
    }

    pub(super) fn get_with_reply(&self, flow: &FlowTuple) -> Option<(TimeWaitRecord, Option<TimeWaitReply>)> {
        self.get_entry(flow).map(|entry| (entry.record, entry.reply))
    }

    pub(super) fn hold_route(&mut self, tuple: &FlowTuple, guard: std::sync::Arc<dyn std::any::Any + Send + Sync>) {
        if let Some(entry) = self.get_entry_mut(tuple) { entry.route_guard = Some(guard); }
    }

    pub(super) fn has_route(&self, tuple: &FlowTuple) -> bool {
        self.get_entry(tuple).is_some_and(|entry| entry.route_guard.is_some())
    }

    pub fn remove(&mut self, flow: &FlowTuple) -> Option<TimeWaitRecord> {
        self.remove_with_timer(flow).map(|(record, _)| record)
    }

    pub(super) fn remove_with_timer(&mut self, flow: &FlowTuple) -> Option<(TimeWaitRecord, Option<TimerId>)> {
        let entry = self.remove_entry(flow)?;
        self.by_insertion.remove(entry.order, *flow);
        self.reclaim_sparse_entries();
        if self.next_expiration == Some(entry.record.expires_at_ms) || self.is_empty() {
            self.recompute_next_expiration();
        }
        Some((entry.record, entry.timer.map(|id| TimerId(id.get()))))
    }

    pub(super) fn expire_up_to(&mut self, now_ms: u64) {
        if self.next_expiration.is_none_or(|next| now_ms < next) { return; }
        if !self.has_out_of_order_expiry {
            while let Some(oldest) = self.by_insertion.first() {
                let Some(entry) = self.get_entry(&oldest) else {
                    let _ = self.by_insertion.pop_first();
                    continue;
                };
                if entry.record.expires_at_ms > now_ms {
                    self.next_expiration = Some(entry.record.expires_at_ms);
                    self.reclaim_sparse_entries();
                    return;
                }
                let _ = self.by_insertion.pop_first();
                let _ = self.remove_entry(&oldest);
            }
            self.next_expiration = None;
            self.reclaim_sparse_entries();
            return;
        }
        let mut next_expiration = None;
        self.ipv4.retain(|flow, entry| {
            if entry.record.expires_at_ms <= now_ms {
                self.by_insertion.remove(entry.order, flow.into_tuple());
                false
            } else {
                next_expiration = Some(next_expiration.map_or(entry.record.expires_at_ms, |min: u64| min.min(entry.record.expires_at_ms)));
                true
            }
        });
        self.other.retain(|flow, entry| {
            if entry.record.expires_at_ms <= now_ms {
                self.by_insertion.remove(entry.order, *flow);
                false
            } else {
                next_expiration = Some(next_expiration.map_or(entry.record.expires_at_ms, |min: u64| min.min(entry.record.expires_at_ms)));
                true
            }
        });
        self.next_expiration = next_expiration;
        self.check_monotonic_after_sweep();
        self.reclaim_sparse_entries();
    }

    fn check_monotonic_after_sweep(&mut self) {
        if self.is_empty() {
            self.has_out_of_order_expiry = false;
            self.last_inserted_expiry = 0;
            return;
        }
        let mut v4 = self.by_insertion.ipv4.iter().peekable();
        let mut other = self.by_insertion.other.iter().peekable();
        let mut prev = 0_u64;
        let mut has_prev = false;
        loop {
            let expiry = match (v4.peek(), other.peek()) {
                (Some(&(o4, f4)), Some(&(oo, _))) if o4 < oo => {
                    let _ = v4.next();
                    self.ipv4.get(f4).map(|entry| entry.record.expires_at_ms)
                }
                (Some(&(_, f4)), None) => {
                    let _ = v4.next();
                    self.ipv4.get(f4).map(|entry| entry.record.expires_at_ms)
                }
                (_, Some(&(_, fo))) => {
                    let _ = other.next();
                    self.other.get(fo).map(|entry| entry.record.expires_at_ms)
                }
                (None, None) => break,
            };
            if let Some(expiry) = expiry {
                if has_prev && expiry < prev {
                    return;
                }
                prev = expiry;
                has_prev = true;
            }
        }
        self.has_out_of_order_expiry = false;
        self.last_inserted_expiry = prev;
    }

    // Keep ordinary integer order valid across both address-family indexes.
    #[cold]
    fn rebase_insertion_order(&mut self) {
        let mut previous = std::mem::take(&mut self.by_insertion);
        self.next_order = 0;
        while let Some(flow) = previous.pop_first() {
            let order = self.next_order;
            if let Some(entry) = self.get_entry_mut(&flow) {
                entry.order = order;
                self.by_insertion.insert(order, flow);
                self.next_order += 1;
            }
        }
    }

    fn recompute_next_expiration(&mut self) {
        if self.is_empty() {
            self.next_expiration = None;
            self.has_out_of_order_expiry = false;
            return;
        }
        if !self.has_out_of_order_expiry
            && let Some(oldest) = self.by_insertion.first()
            && let Some(entry) = self.get_entry(&oldest)
        {
            self.next_expiration = Some(entry.record.expires_at_ms);
            return;
        }
        self.next_expiration = self.ipv4.values().chain(self.other.values())
            .map(|entry| entry.record.expires_at_ms).min();
    }

    fn reclaim_sparse_entries(&mut self) {
        if self.is_empty() {
            self.has_out_of_order_expiry = false;
            self.last_inserted_expiry = 0;
        }
        reclaim_sparse_map(&mut self.ipv4, RETAINED_TIME_WAIT_ENTRIES);
        reclaim_sparse_map(&mut self.other, RETAINED_TIME_WAIT_ENTRIES);
    }
}

const _: () = assert!(std::mem::size_of::<TimeWaitRecord>() <= 64);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::IpEndpoint;
    use crate::wire::ip::IpAddress;

    #[test]
    fn replacing_an_entry_preserves_order_and_returns_its_old_timer() {
        let mut table = TimeWaitTable::new(2);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = |port| FlowTuple::new(IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port), remote);
        let record = |expires_at_ms| TimeWaitRecord {
            next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2), expires_at_ms, inserted_at_ms: 0,
        };
        assert!(table.insert_with_timer(flow(1_000), record(20), None, Some(TimerId(10))).is_none());
        assert!(table.insert_with_timer(flow(1_001), record(30), None, Some(TimerId(20))).is_none());
        assert_eq!(table.insert_with_timer(flow(1_000), record(40), None, Some(TimerId(30))), Some(TimerId(10)));

        assert_eq!(table.insert_with_timer(flow(1_002), record(50), None, Some(TimerId(40))), Some(TimerId(30)));
        assert!(table.get(&flow(1_000)).is_none(), "replacement must not become the newest entry");
        assert!(table.get(&flow(1_001)).is_some());
    }

    #[test]
    fn eviction_uses_the_same_insertion_order_for_ipv4_and_ipv6() {
        let ipv4 = |port| FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port),
            IpEndpoint::new(IpAddress::V4([198, 51, 100, 2]), 443),
        );
        let ipv6 = |port| FlowTuple::new(
            IpEndpoint::new(IpAddress::V6([1; 16]), port),
            IpEndpoint::new(IpAddress::V6([2; 16]), 443),
        );
        let record = TimeWaitRecord {
            next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2), expires_at_ms: 100, inserted_at_ms: 0,
        };
        let mut table = TimeWaitTable::new(2);
        table.insert(ipv6(1_000), record);
        table.insert(ipv4(1_000), record);
        table.insert(ipv6(1_001), record);
        assert!(table.get(&ipv6(1_000)).is_none());
        assert!(table.get(&ipv4(1_000)).is_some());
        table.insert(ipv4(1_001), record);
        assert!(table.get(&ipv4(1_000)).is_none());
        assert!(table.get(&ipv6(1_001)).is_some());
        assert!(table.get(&ipv4(1_001)).is_some());
    }
    #[test]
    fn expiring_flows_releases_the_insertion_index() {
        let mut table = TimeWaitTable::new(2);
        table.ipv4.reserve(1024);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        for port in 1_000..1_128 {
            let flow = FlowTuple::new(IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port), remote);
            table.insert(flow, TimeWaitRecord {
                next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2),
                expires_at_ms: 1, inserted_at_ms: 0,
            });
            assert!(table.remove(&flow).is_some());
        }
        assert_eq!(table.len(), 0);
        assert_eq!(table.by_insertion.len(), 0);
        assert!(table.ipv4.capacity() <= 2 * RETAINED_TIME_WAIT_ENTRIES);
    }

    #[test]
    fn expire_up_to_handles_monotonic_and_out_of_order_refreshes() {
        let mut table = TimeWaitTable::new(4);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = |port| FlowTuple::new(IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port), remote);
        let record = |expires_at_ms| TimeWaitRecord {
            next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2), expires_at_ms, inserted_at_ms: 0,
        };
        table.insert(flow(1_000), record(100));
        table.insert(flow(1_001), record(200));
        table.insert(flow(1_002), record(300));
        assert_eq!(table.next_expiration(), Some(100));
        // Refresh oldest entry beyond newer entries (forces out-of-order sweep path).
        table.insert(flow(1_000), record(400));
        assert_eq!(table.next_expiration(), Some(200));
        table.expire_up_to(199);
        assert_eq!(table.len(), 3);
        table.expire_up_to(200);
        assert_eq!(table.len(), 2);
        assert!(table.get(&flow(1_001)).is_none());
        assert_eq!(table.next_expiration(), Some(300));
        table.expire_up_to(350);
        assert_eq!(table.len(), 1);
        assert!(table.get(&flow(1_000)).is_some());
        assert_eq!(table.next_expiration(), Some(400));
        table.expire_up_to(400);
        assert!(table.is_empty());
        assert_eq!(table.next_expiration(), None);
    }

    #[test]
    fn out_of_order_flag_recovers_while_table_remains_nonempty() {
        let mut table = TimeWaitTable::new(8);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = |port| FlowTuple::new(IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port), remote);
        let record = |expires_at_ms| TimeWaitRecord {
            next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2), expires_at_ms, inserted_at_ms: 0,
        };
        table.insert(flow(1_000), record(100));
        table.insert(flow(1_001), record(200));
        table.insert(flow(1_002), record(300));
        table.insert(flow(1_003), record(400));
        // Refresh oldest entry so its expiry lands between 200 and 300.
        table.insert(flow(1_000), record(250));
        assert!(table.has_out_of_order_expiry);
        // Sweeping at 200 expires flow(1_001); remaining [250, 300, 400] is already monotonic!
        table.expire_up_to(200);
        assert_eq!(table.len(), 3);
        assert!(!table.has_out_of_order_expiry, "monotonic remainder should restore O(1) sweep");
        assert_eq!(table.last_inserted_expiry, 400);
        assert_eq!(table.next_expiration(), Some(250));

        // Now create an inversion that survives a partial sweep (1_000 refreshed past 300).
        table.insert(flow(1_000), record(350));
        assert!(table.has_out_of_order_expiry);
        table.expire_up_to(300); // removes 1_002; remaining [1_000->350, 1_003->400] is monotonic again.
        assert_eq!(table.len(), 2);
        assert!(!table.has_out_of_order_expiry);
        assert_eq!(table.next_expiration(), Some(350));
    }

    #[test]
    fn live_time_wait_records_release_sparse_family_indexes() {
        let record = |expiry| TimeWaitRecord {
            next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2), expires_at_ms: expiry, inserted_at_ms: 0,
        };
        let flow = |port, v6| {
            let (a, b) = if v6 { (IpAddress::V6([1;16]), IpAddress::V6([2;16])) }
                else { (IpAddress::V4([192,0,2,1]), IpAddress::V4([192,0,2,2])) };
            FlowTuple::new(IpEndpoint::new(a,port), IpEndpoint::new(b,443))
        };
        for (explicit_remove, out_of_order) in [(false,false), (false,true), (true,false)] {
            let mut table = TimeWaitTable::new(5000);
            if out_of_order { table.insert(flow(6000,true), record(100)); }
            for port in 1..=4096 { table.insert(flow(port,port % 2 == 0), record(10)); }
            if !out_of_order { table.insert(flow(6000,true), record(100)); }
            if explicit_remove {
                for port in 1..=4096 { assert!(table.remove(&flow(port,port % 2 == 0)).is_some()); }
            } else { table.expire_up_to(10); }
            assert_eq!(table.len(), 1);
            assert_eq!(table.next_expiration(), Some(100));
            assert_eq!(table.get(&flow(6000,true)).unwrap().next_sequence, SeqNum(1));
            let retained = (table.ipv4.capacity(), table.other.capacity());
            assert!(retained.0 <= 256 && retained.1 <= 256, "retained {retained:?}, remove={explicit_remove}, reorder={out_of_order}");
            table.expire_up_to(100);
            assert!(table.is_empty());
        }
    }
}

#[cfg(test)]
mod wrapped_order {
    use super::*;
    use crate::tcp::IpEndpoint;
    use crate::wire::IpAddress;
    fn flow(n: u8) -> FlowTuple {
        let ip = if n.is_multiple_of(2) { IpAddress::V4([192, 0, 2, 1]) } else { IpAddress::V6([1; 16]) };
        FlowTuple::new(IpEndpoint::new(ip, 1000 + u16::from(n)), IpEndpoint::new(ip, 443))
    }
    fn record(n: u8) -> TimeWaitRecord {
        TimeWaitRecord { next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2),
            inserted_at_ms: 0, expires_at_ms: 10 + u64::from(n) }
    }
    fn seeded() -> TimeWaitTable {
        let mut table = TimeWaitTable::new(3);
        table.next_order = u64::MAX - 1;
        for i in 0..3 { table.insert(flow(i), record(i)); }
        table
    }
    #[test]
    fn rollover_preserves_eviction_order_between_families() {
        let mut table = seeded();
        table.insert(flow(3), record(3));
        assert!(table.get(&flow(0)).is_none());
        assert!((1..4).all(|i| table.get(&flow(i)).is_some()));
    }
    #[test]
    fn rollover_preserves_monotonic_expiry_fast_path() {
        let mut table = seeded();
        table.expire_up_to(10);
        assert!(table.get(&flow(0)).is_none());
        assert_eq!(table.next_expiration(), Some(11));
    }
}

#[cfg(test)]
mod family_turnover {
    use super::*;
    use crate::tcp::IpEndpoint;
    use crate::wire::IpAddress;

    #[test]
    fn eviction_reclaims_the_departing_address_family_before_its_timers_run() {
        let mut table = TimeWaitTable::new(2048);
        let record = TimeWaitRecord { next_sequence: SeqNum(7), next_acknowledgment: SeqNum(3),
            inserted_at_ms: 0, expires_at_ms: 120_000 };
        for address in [IpAddress::V4([192, 0, 2, 1]), IpAddress::V6([1; 16]), IpAddress::V4([192, 0, 2, 1])] {
            for port in 1..=2048 {
                let tuple = FlowTuple::new(IpEndpoint::new(address, port), IpEndpoint::new(address, 443));
                table.insert(tuple, record);
            }
            assert_eq!(table.len(), 2048);
            assert_eq!(table.next_expiration(), Some(120_000));
            let unused = if matches!(address, IpAddress::V4(_)) { table.other.capacity() } else { table.ipv4.capacity() };
            assert!(unused <= RETAINED_TIME_WAIT_ENTRIES * 2, "unused family kept {unused} slots");
        }
    }
}
