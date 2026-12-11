// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, hash_map::Entry};
use std::num::NonZeroUsize;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::{Mutex, PoisonError};
use rustc_hash::FxHashMap;
use crate::budget::{MemoryGovernor, NetstackBudgetConfig, reclaim_sparse_map};
use crate::budget::governor::FragmentCharge;
use super::ip::{IpAddress, IpHeader, IpPacket, ipv6_fragmentable_header};

const RETAINED_FRAGMENT_ENTRIES: usize = 128;
const IPV6_REASSEMBLY_LIMIT_MS: u64 = 60_000;

// RFC 8200 section 4.5 requires the first IPv6 fragment to contain the entire
// header chain. In particular, TCP options may not spill into a later fragment.
// Unknown upper protocols are left to the transport dispatcher, as elsewhere.
fn ipv6_first_fragment_has_headers(packet: &IpPacket<'_>) -> bool {
    let Some((protocol, offset)) = ipv6_fragmentable_header(packet.header.protocol, packet.payload) else {
        return false;
    };
    let Some(upper) = packet.payload.get(offset..) else { return false; };
    match protocol {
        6 => {
            let Some(fixed) = upper.first_chunk::<20>() else { return false; };
            let header_len = usize::from(fixed[12] >> 4) * 4;
            (20..=upper.len()).contains(&header_len)
        }
        // The first fragment is non-final and eight-byte aligned. Consequently
        // even the short ICMPv6 control headers require an eight-byte span here.
        17 | 58 => upper.len() >= 8,
        _ => true,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FragmentReassemblyConfig {
    /// IPv6 reassembly ends within 60 seconds of the first arrival (RFC 8200 §4.5).
    pub timeout_ms: u64,
    /// Per-reassembler cap, subject to the shared stack budget when used by a shard.
    pub max_entries: usize,
    /// Per-reassembler byte cap, subject to the shared stack budget when used by a shard.
    pub max_total_bytes: usize,
    pub max_datagram_bytes: usize,
}

impl Default for FragmentReassemblyConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 15_000,
            max_entries: 1_024,
            max_total_bytes: 8 * 1024 * 1024,
            max_datagram_bytes: 65_535,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FragmentStats {
    pub completed: u64,
    pub timeouts: u64,
    pub overlap_dropped: u64,
    pub malformed_dropped: u64,
    pub capacity_dropped: u64,
}

type FragmentKey = (IpAddress, IpAddress, u8, u32);

// Addresses and ID already live in the table key. Only retain the header
// fields that can differ across fragments.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FirstFragmentFields {
    protocol: u8,
    hop_limit: u8,
    traffic_class: u8,
    dont_fragment: bool,
    flow_label: u32,
}

impl FirstFragmentFields {
    fn from_header(header: IpHeader) -> Self {
        Self { protocol: header.protocol, hop_limit: header.hop_limit, traffic_class: header.traffic_class,
            dont_fragment: header.dont_fragment, flow_label: header.flow_label }
    }

    pub(crate) fn restore(self, header: IpHeader) -> IpHeader {
        IpHeader { protocol: self.protocol, hop_limit: self.hop_limit, traffic_class: self.traffic_class,
            dont_fragment: self.dont_fragment, flow_label: self.flow_label, ..header }
    }
}

#[derive(Debug)]
struct FragmentEntry {
    shared_charge: Option<FragmentCharge>,
    chunks: FragmentChunks,
    bytes: usize,
    ecn_seen: u8,
    // Retain terminal semantics even if a separate empty terminal arrives later.
    nonempty_terminal: bool,
    // Reassembled payload cap from the offset-zero header (initially the family maximum).
    max_datagram: u16,
    total_len: Option<NonZeroUsize>,
    deadline_ms: u64,
    // The value is observable only after a fragment covering offset zero was accepted.
    first: FirstFragmentFields,
}

impl FragmentEntry {
    fn is_duplicate(&self, packet: &IpPacket<'_>, end: usize) -> bool {
        // Matching bytes are a duplicate only when the end marker agrees.
        // A distinct empty terminal does not change an existing chunk's flag.
        let stored_terminal = self.total_len.is_some_and(|total| total.get() == end)
            && (packet.payload.is_empty() || self.nonempty_terminal);
        self.chunks.contains_exact(packet.fragment_offset, packet.payload)
            && packet.more_fragments != stored_terminal
    }

    fn rejects_bounds(&self, end: usize, terminal_length: Option<NonZeroUsize>, max_datagram: u16) -> bool {
        let effective_max = usize::from(self.max_datagram.min(max_datagram));
        let furthest = self.chunks.furthest_end();
        end > effective_max
            || furthest > effective_max
            || self.total_len.is_some_and(|total| total.get() > effective_max)
            || terminal_length.is_some_and(|total| {
                self.total_len.is_some_and(|previous| previous != total) || total.get() < furthest
            })
    }
}

#[derive(Debug)]
enum FragmentChunks {
    One(usize, Vec<u8>),
    Indexed {
        chunks: BTreeMap<usize, Vec<u8>>,
        earliest_start: u16,
        furthest_end: u16,
    },
}

impl FragmentChunks {
    fn furthest_end(&self) -> usize {
        match self {
            Self::One(start, stored) => start.saturating_add(stored.len()),
            // fragment_bounds limits every accepted wire extent to u16::MAX.
            Self::Indexed { furthest_end, .. } => usize::from(*furthest_end),
        }
    }

    fn join_with(&self, packet: &IpPacket<'_>, total: usize) -> Option<Vec<u8>> {
        match self {
            Self::One(start, stored) => join_two_fragments(*start, stored, packet, total),
            Self::Indexed { chunks, .. } => join_indexed_fragments(chunks, packet, total),
        }
    }

    fn overlaps(&self, start: usize, end: usize) -> bool {
        match self {
            Self::One(known_start, stored) if start == end => {
                let known_end = known_start.saturating_add(stored.len());
                *known_start == start || (*known_start < start && start < known_end)
            }
            Self::One(known_start, stored) => {
                let known_end = known_start.saturating_add(stored.len());
                if stored.is_empty() {
                    start < *known_start && *known_start < end
                } else {
                    *known_start < end && known_end > start
                }
            }
            Self::Indexed { chunks, earliest_start, furthest_end } => {
                // A saturated end may be smaller than the actual end, so keep checking the tree.
                (start == end || ((*furthest_end == u16::MAX || start < usize::from(*furthest_end))
                    && end > usize::from(*earliest_start)))
                    && ranges_overlap(chunks, start, end)
            }
        }
    }

    fn contains_exact(&self, start: usize, payload: &[u8]) -> bool {
        match self {
            Self::One(known_start, stored) => *known_start == start && stored == payload,
            Self::Indexed { chunks, .. } => chunks.get(&start).is_some_and(|stored| stored == payload),
        }
    }

    fn insert(&mut self, start: usize, end: usize, bytes: Vec<u8>) {
        debug_assert_eq!(start.saturating_add(bytes.len()), end);
        match self {
            Self::Indexed { chunks, earliest_start, furthest_end } => {
                chunks.insert(start, bytes);
                *earliest_start = (*earliest_start).min(u16::try_from(start).unwrap_or(u16::MAX));
                *furthest_end = (*furthest_end).max(u16::try_from(end).unwrap_or(u16::MAX));
            }
            Self::One(known_start, stored) if *known_start != start => {
                let earliest_start = u16::try_from((*known_start).min(start)).unwrap_or(u16::MAX);
                let furthest_end = u16::try_from(known_start.saturating_add(stored.len()).max(end)).unwrap_or(u16::MAX);
                let mut chunks = BTreeMap::new();
                chunks.insert(*known_start, std::mem::take(stored));
                chunks.insert(start, bytes);
                *self = Self::Indexed { chunks, earliest_start, furthest_end };
            }
            Self::One(..) => *self = Self::One(start, bytes),
        }
    }

    fn covers_datagram(&self, total: usize) -> bool {
        let Self::Indexed { chunks, .. } = self else { return false };
        let mut next = 0;
        for (start, bytes) in chunks {
            if *start != next { return false; }
            next = start.saturating_add(bytes.len());
        }
        next == total
    }
}

#[derive(Debug)]
pub(crate) enum FragmentIngest {
    Dropped,
    Buffered,
    Reassembled { payload: Vec<u8>, first: FirstFragmentFields },
}

#[derive(Debug)]
struct SharedFragmentBudget {
    governor: MemoryGovernor,
    bytes: usize,
    entries: usize,
}

#[derive(Debug, Default)]
#[repr(transparent)]
struct FragmentEntries(FxHashMap<FragmentKey, FragmentEntry>);

impl std::ops::Deref for FragmentEntries {
    type Target = FxHashMap<FragmentKey, FragmentEntry>;
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl std::ops::DerefMut for FragmentEntries {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}

impl Drop for FragmentEntries {
    fn drop(&mut self) {
        // A refund may unwind. Finish every entry before releasing the first callback's unwind.
        // This owner also covers direct shard/shared-table drops, in addition to explicit clear.
        let mut first_unwind = None;
        for entry in std::mem::take(&mut self.0).into_values() {
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(entry)))
                && first_unwind.is_none()
            {
                first_unwind = Some(payload);
            }
        }
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

#[derive(Debug)]
pub struct FragmentReassembler {
    config: FragmentReassemblyConfig,
    shared_budget: Option<SharedFragmentBudget>,
    entries: FragmentEntries,
    total_bytes: usize,
    next_expiration: Option<u64>,
    stats: FragmentStats,
}

impl FragmentReassembler {
    #[must_use]
    pub fn new(config: FragmentReassemblyConfig) -> Self {
        Self {
            config,
            shared_budget: None,
            entries: FragmentEntries::default(),
            total_bytes: 0,
            next_expiration: None,
            stats: FragmentStats::default(),
        }
    }

    pub(crate) fn with_governor(mut config: FragmentReassemblyConfig, budget: &NetstackBudgetConfig, governor: &MemoryGovernor) -> Self {
        config.max_entries = config.max_entries.min(budget.max_ip_frag_entries);
        config.max_total_bytes = config.max_total_bytes.min(budget.max_ip_frag_bytes_global);
        let mut reassembler = Self::new(config);
        reassembler.shared_budget = Some(SharedFragmentBudget {
            governor: governor.clone(), bytes: budget.max_ip_frag_bytes_global, entries: budget.max_ip_frag_entries,
        });
        reassembler
    }

    #[must_use]
    pub const fn stats(&self) -> FragmentStats {
        self.stats
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    pub(crate) const fn next_expiration(&self) -> Option<u64> { self.next_expiration }

    pub fn expire(&mut self, now_ms: u64) {
        // Refunds can invoke executor callbacks. Commit the table and byte-count
        // changes before a callback can unwind, as in the shared bucket path.
        let mut refunds = Vec::new();
        self.expire_with(now_ms, |charge| refunds.push(charge));
        drop(refunds);
    }

    fn expire_with(&mut self, now_ms: u64, mut release: impl FnMut(FragmentCharge)) {
        if self.next_expiration.is_none_or(|deadline| now_ms < deadline) { return; }
        let mut released = 0_usize;
        let mut expired = 0_u64;
        let mut next = None;
        self.entries.retain(|_, entry| {
            if now_ms < entry.deadline_ms {
                next = [next, Some(entry.deadline_ms)].into_iter().flatten().min();
                return true;
            }
            released = released.saturating_add(entry.bytes);
            expired = expired.saturating_add(1);
            if let Some(charge) = entry.shared_charge.take() { release(charge); }
            false
        });
        self.next_expiration = next;
        self.total_bytes = self.total_bytes.saturating_sub(released);
        self.stats.timeouts = self.stats.timeouts.saturating_add(expired);
        reclaim_sparse_map(&mut self.entries, RETAINED_FRAGMENT_ENTRIES);
    }


    fn fragment_bounds(&self, packet: &IpPacket<'_>) -> Option<(usize, Option<NonZeroUsize>, usize, u16)> {
        if !packet.is_fragment() || !packet.fragment_offset.is_multiple_of(8) { return None; }
        if packet.fragment_offset == 0 && matches!(packet.header.source, IpAddress::V6(_))
            && !ipv6_first_fragment_has_headers(packet) { return None; }
        // Only the offset-zero fragment supplies the unfragmentable header overhead
        // of the reassembled datagram (RFC 791 §3.2, RFC 8200 §4.5).
        let wire_max = if packet.fragment_offset == 0 {
            packet.reassembled_payload_limit()
        } else {
            match packet.header.source {
                IpAddress::V4(_) => 65_515,
                IpAddress::V6(_) => 65_535,
            }
        };
        let max_datagram = self.config.max_datagram_bytes.min(wire_max);
        let end = packet.fragment_offset.checked_add(packet.payload.len()).filter(|end| *end <= max_datagram)?;
        if packet.more_fragments && (packet.payload.is_empty() || !packet.payload.len().is_multiple_of(8)) { return None; }
        let additional = packet.payload.len();
        // A final fragment admitted here has a nonzero offset.
        let terminal_length = if packet.more_fragments { None } else { NonZeroUsize::new(end) };
        Some((end, terminal_length, additional, u16::try_from(max_datagram).unwrap_or(u16::MAX)))
    }

    /// Insert one already-parsed fragment. The caller must only pass packets
    /// for which `IpPacket::is_fragment()` is true.
    pub fn ingest(&mut self, packet: &IpPacket<'_>, now_ms: u64) -> Option<Option<Vec<u8>>> {
        self.expire(now_ms);
        match self.ingest_after_expiration(packet, now_ms) {
            FragmentIngest::Dropped => None,
            FragmentIngest::Buffered => Some(None),
            FragmentIngest::Reassembled { payload, .. } => Some(Some(payload)),
        }
    }

    pub(crate) fn ingest_after_expiration(&mut self, packet: &IpPacket<'_>, now_ms: u64) -> FragmentIngest {
        self.ingest_with_refund(packet, now_ms, &mut None)
    }

    fn ingest_with_refund(&mut self, packet: &IpPacket<'_>, now_ms: u64, refund: &mut Option<FragmentCharge>) -> FragmentIngest {
        let Some((end, terminal_length, additional, max_datagram)) = self.fragment_bounds(packet) else {
            self.stats.malformed_dropped = self.stats.malformed_dropped.saturating_add(1);
            return FragmentIngest::Dropped;
        };
        let key = packet.fragment_key();
        let ecn_bit = 1 << (packet.header.traffic_class & 0b11);
        let bytes_available = self.config.max_total_bytes.saturating_sub(self.total_bytes);
        let at_capacity = self.entries.len() >= self.config.max_entries;
        let mut occupied = match self.entries.entry(key) {
            Entry::Occupied(entry) => entry,
            Entry::Vacant(_) if at_capacity || additional > bytes_available => {
                self.stats.capacity_dropped = self.stats.capacity_dropped.saturating_add(1);
                return FragmentIngest::Dropped;
            }
            Entry::Vacant(entry) => {
                let shared_charge = if let Some(budget) = &self.shared_budget {
                    let Some(charge) = budget.governor.charge_fragment(additional, budget.bytes, budget.entries) else {
                        self.stats.capacity_dropped = self.stats.capacity_dropped.saturating_add(1);
                        return FragmentIngest::Dropped;
                    };
                    Some(charge)
                } else { None };
                let timeout = match packet.header.source {
                    IpAddress::V4(_) => self.config.timeout_ms,
                    IpAddress::V6(_) => self.config.timeout_ms.min(IPV6_REASSEMBLY_LIMIT_MS),
                };
                let deadline = now_ms.saturating_add(timeout);
                // A valid first fragment is incomplete regardless of its arrival order.
                entry.insert(FragmentEntry {
                    shared_charge,
                    chunks: FragmentChunks::One(packet.fragment_offset, packet.payload.to_vec()),
                    bytes: additional,
                    ecn_seen: ecn_bit,
                    nonempty_terminal: terminal_length.is_some() && additional != 0,
                    max_datagram,
                    total_len: terminal_length,
                    deadline_ms: deadline,
                    first: FirstFragmentFields::from_header(packet.header),
                });
                self.next_expiration = Some(self.next_expiration.map_or(deadline, |old| old.min(deadline)));
                self.total_bytes = self.total_bytes.saturating_add(additional);
                return FragmentIngest::Buffered;
            }
        };
        let entry = occupied.get_mut();
        if entry.is_duplicate(packet, end) {
            entry.ecn_seen |= ecn_bit;
            return FragmentIngest::Buffered;
        }
        if entry.rejects_bounds(end, terminal_length, max_datagram) {
            let mut removed = occupied.remove();
            *refund = removed.shared_charge.take();
            self.note_entry_removed(removed.bytes);
            self.stats.malformed_dropped = self.stats.malformed_dropped.saturating_add(1);
            return FragmentIngest::Dropped;
        }
        if entry.total_len.is_some_and(|total| end > total.get())
            || entry.chunks.overlaps(packet.fragment_offset, end)
        {
            let mut removed = occupied.remove();
            *refund = removed.shared_charge.take();
            self.note_entry_removed(removed.bytes);
            self.stats.overlap_dropped = self.stats.overlap_dropped.saturating_add(1);
            return FragmentIngest::Dropped;
        }
        if additional > bytes_available || entry.shared_charge.as_mut().zip(self.shared_budget.as_ref())
            .is_some_and(|(charge, budget)| !charge.grow(additional, budget.bytes)) {
            self.stats.capacity_dropped = self.stats.capacity_dropped.saturating_add(1);
            return FragmentIngest::Dropped;
        }
        entry.ecn_seen |= ecn_bit;
        if packet.fragment_offset == 0 {
            entry.first = FirstFragmentFields::from_header(packet.header);
            entry.max_datagram = entry.max_datagram.min(max_datagram);
        }
        let bytes = entry.bytes.saturating_add(additional);
        let total_len = terminal_length.or(entry.total_len);
        if total_len.is_some_and(|total| total.get() == bytes)
            && let Some(output) = entry.chunks.join_with(packet, bytes)
        {
            let mut removed = occupied.remove();
            *refund = removed.shared_charge.take();
            self.note_entry_removed(removed.bytes);
            return self.finish_datagram(removed.first, removed.ecn_seen, output);
        }
        entry.chunks.insert(packet.fragment_offset, end, packet.payload.to_vec());
        entry.bytes = bytes;
        if matches!(packet.header.source, IpAddress::V4(_)) {
            entry.deadline_ms = now_ms.saturating_add(self.config.timeout_ms);
        }
        entry.total_len = total_len;
        entry.nonempty_terminal |= terminal_length.is_some() && additional != 0;
        let complete = entry.total_len.is_some_and(|total| entry.bytes == total.get() && entry.chunks.covers_datagram(total.get()));
        self.next_expiration = [self.next_expiration, Some(entry.deadline_ms)]
            .into_iter().flatten().min();
        self.total_bytes = self.total_bytes.saturating_add(additional);
        if !complete { return FragmentIngest::Buffered; }
        let mut entry = occupied.remove();
        *refund = entry.shared_charge.take();
        self.finalize_indexed_entry(entry)
    }

    fn finalize_indexed_entry(&mut self, entry: FragmentEntry) -> FragmentIngest {
        self.note_entry_removed(entry.bytes);
        let total = entry.total_len.map_or(0, NonZeroUsize::get);
        let FragmentChunks::Indexed { chunks, .. } = entry.chunks else {
            return FragmentIngest::Dropped;
        };
        let mut output = Vec::with_capacity(total);
        for (_, bytes) in chunks {
            output.extend_from_slice(&bytes);
        }
        if output.len() != total {
            self.stats.malformed_dropped = self.stats.malformed_dropped.saturating_add(1);
            return FragmentIngest::Dropped;
        }
        self.finish_datagram(entry.first, entry.ecn_seen, output)
    }

    fn finish_datagram(&mut self, mut first: FirstFragmentFields, ecn_seen: u8, payload: Vec<u8>) -> FragmentIngest {
        // RFC 3168 §5.3 / RFC 9601 §5: retain CE, then ECT(1), then ECT(0).
        // Not-ECT cannot be combined with a congestion-capable fragment.
        if !ecn_seen.is_power_of_two() {
            let ecn = if ecn_seen & 0b0001 != 0 {
                self.stats.malformed_dropped = self.stats.malformed_dropped.saturating_add(1);
                return FragmentIngest::Dropped;
            } else if ecn_seen & 0b1000 != 0 {
                0b11
            } else {
                0b01
            };
            first.traffic_class = (first.traffic_class & !0b11) | ecn;
        }
        self.stats.completed = self.stats.completed.saturating_add(1);
        FragmentIngest::Reassembled { payload, first }
    }

    fn note_entry_removed(&mut self, bytes: usize) {
        if self.entries.is_empty() { self.next_expiration = None; }
        self.total_bytes = self.total_bytes.saturating_sub(bytes);
        reclaim_sparse_map(&mut self.entries, RETAINED_FRAGMENT_ENTRIES);
    }

}

/// Reassembly state for a fixed hash bucket on a logical interface with multiple device queues.
/// Budget releases can invoke application wakers and must run outside the bucket lock.
#[doc(hidden)]
pub struct SharedFragmentReassembler {
    state: Mutex<(FragmentReassembler, u64)>,
}

impl SharedFragmentReassembler {
    #[must_use]
    pub fn new(config: FragmentReassemblyConfig, budget: &NetstackBudgetConfig, governor: &MemoryGovernor) -> Self {
        Self { state: Mutex::new((FragmentReassembler::with_governor(config, budget, governor), 0)) }
    }

    #[must_use]
    pub fn next_expiration(&self) -> Option<u64> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0.next_expiration()
    }

    #[must_use]
    pub fn expire(&self, now_ms: u64) -> Option<u64> {
        let mut refunds = Vec::new();
        let next = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let (table, clock) = &mut *state;
            *clock = (*clock).max(now_ms);
            table.expire_with(*clock, |charge| refunds.push(charge));
            table.next_expiration()
        };
        drop(refunds);
        next
    }

    /// Retires this logical interface bucket after its last physical queue has stopped.
    pub fn clear(&self) {
        let entries = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0.next_expiration = None;
            state.0.total_bytes = 0;
            std::mem::take(&mut state.0.entries)
        };
        drop(entries);
    }

    pub(crate) fn ingest(&self, packet: &IpPacket<'_>, now_ms: u64) -> (FragmentIngest, bool, Option<u64>) {
        loop {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let (table, clock) = &mut *state;
            *clock = (*clock).max(now_ms);
            if table.next_expiration().is_some_and(|deadline| deadline <= *clock) {
                drop(state);
                let _ = self.expire(now_ms);
                continue;
            }
            let before = table.stats().capacity_dropped;
            let mut refund = None;
            let outcome = table.ingest_with_refund(packet, *clock, &mut refund);
            let capacity_drop = table.stats().capacity_dropped != before;
            let next = table.next_expiration();
            drop(state);
            drop(refund);
            return (outcome, capacity_drop, next);
        }
    }
}

fn join_two_fragments(start: usize, stored: &[u8], packet: &IpPacket<'_>, total: usize) -> Option<Vec<u8>> {
    let (first, second) = if start == 0 && stored.len() == packet.fragment_offset {
        (stored, packet.payload)
    } else if packet.fragment_offset == 0 && packet.payload.len() == start {
        (packet.payload, stored)
    } else {
        return None;
    };
    let mut output = Vec::with_capacity(total);
    output.extend_from_slice(first);
    output.extend_from_slice(second);
    Some(output)
}

fn join_indexed_fragments(chunks: &BTreeMap<usize, Vec<u8>>, packet: &IpPacket<'_>, total: usize) -> Option<Vec<u8>> {
    let offset = packet.fragment_offset;
    let before = chunks.range(..offset).map(|(&start, data)| (start, data.as_slice()));
    // The new fragment takes the place of any stored empty fragment at this offset.
    let after = chunks.range((Excluded(offset), Unbounded)).map(|(&start, data)| (start, data.as_slice()));
    let ordered = before.chain(std::iter::once((offset, packet.payload))).chain(after);
    let mut next = 0;
    for (start, data) in ordered.clone() {
        if start != next { return None; }
        next = start.saturating_add(data.len());
    }
    if next != total { return None; }
    let mut output = Vec::with_capacity(total);
    for (_, data) in ordered { output.extend_from_slice(data); }
    Some(output)
}

fn ranges_overlap(chunks: &BTreeMap<usize, Vec<u8>>, start: usize, end: usize) -> bool {
    if start == end {
        if chunks.contains_key(&start) {
            return true;
        }
        return chunks.range(..start).next_back()
            .is_some_and(|(previous_start, previous)| previous_start.saturating_add(previous.len()) > start);
    }
    if let Some((previous_start, previous)) = chunks.range(..=start).next_back()
        && previous_start.saturating_add(previous.len()) > start {
            return true;
        }
    chunks.range(start..end).any(|(other_start, bytes)| {
        let other_end = other_start.saturating_add(bytes.len());
        start < other_end
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ip::write_ipv4_fragment;

    #[test]
    fn shared_fragment_refunds_wake_after_releasing_the_bucket_lock() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        use std::task::{Context, Wake, Waker};
        struct Probe { bucket: Arc<SharedFragmentReassembler>, unlocked: AtomicBool }
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                self.unlocked.store(self.bucket.state.try_lock().is_ok(), Ordering::Relaxed);
            }
        }
        for path in 0..3 {
            let budget = MemoryGovernor::new(16);
            let bucket = Arc::new(SharedFragmentReassembler::new(FragmentReassemblyConfig {
                timeout_ms: 10, ..FragmentReassemblyConfig::default()
            }, &NetstackBudgetConfig::mobile(), &budget));
            let head = write_ipv4_fragment([192,0,2,1], [192,0,2,2], 10, 17, 0, true, &[1; 8]).unwrap();
            let tail = write_ipv4_fragment([192,0,2,1], [192,0,2,2], 10, 17, 8, false, &[2; 8]).unwrap();
            assert!(matches!(bucket.ingest(&parse(&head), 0).0, FragmentIngest::Buffered));
            let probe = Arc::new(Probe { bucket: Arc::clone(&bucket), unlocked: AtomicBool::new(false) });
            let waker = Waker::from(Arc::clone(&probe));
            assert!(budget.poll_release_wait_for(budget.new_waiter_id(), 16, &mut Context::from_waker(&waker)).is_pending());
            match path {
                0 => assert!(matches!(bucket.ingest(&parse(&tail), 1).0, FragmentIngest::Reassembled { .. })),
                1 => assert_eq!(bucket.expire(10), None),
                _ => bucket.clear(),
            }
            assert!(probe.unlocked.load(Ordering::Relaxed));
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn an_empty_terminal_fragment_keeps_the_positive_total_length() {
        let source = [192, 0, 2, 1];
        let destination = [198, 51, 100, 2];
        let payload = [0x5a; 8];
        let first = write_ipv4_fragment(source, destination, 14, 17, 0, true, &payload).expect("first fragment");
        let last = write_ipv4_fragment(source, destination, 14, 17, 8, false, &[]).expect("terminal fragment");
        let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert_eq!(reassembler.ingest(&IpPacket::parse(&first).expect("first packet"), 0), Some(None));
        assert_eq!(reassembler.ingest(&IpPacket::parse(&last).expect("last packet"), 1), Some(Some(payload.to_vec())));
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn congestion_mark_on_a_duplicate_tail_survives_first_fragment_arriving_last() {
        let head = write_ipv4_fragment([1; 4], [2; 4], 42, 17, 0, true, b"ordinary").unwrap();
        let tail = write_ipv4_fragment([1; 4], [2; 4], 42, 17, 8, false, b"datagram").unwrap();
        let mut first = parse(&head);
        first.header.traffic_class = 0xba;
        let mut last = parse(&tail);
        last.header.traffic_class = 0x02;
        let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert!(matches!(reassembler.ingest_after_expiration(&last, 0), FragmentIngest::Buffered));
        last.header.traffic_class = 0x03;
        assert!(matches!(reassembler.ingest_after_expiration(&last, 1), FragmentIngest::Buffered));
        assert_eq!(reassembler.buffered_bytes(), 8);
        let FragmentIngest::Reassembled { first, payload } = reassembler.ingest_after_expiration(&first, 2) else {
            panic!("expected complete datagram");
        };
        assert_eq!(first.traffic_class, 0xbb);
        assert_eq!(payload, b"ordinarydatagram");
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn saturated_fragment_bounds_still_detect_large_offset_overlap() {
        let offset = usize::from(u16::MAX) + 1;
        let mut chunks = FragmentChunks::One(offset + 16, vec![0; 8]);
        chunks.insert(offset, offset + 8, vec![1; 8]);
        assert!(chunks.overlaps(offset + 18, offset + 22));
        assert!(!chunks.overlaps(0, 8));
        assert!(!chunks.overlaps(offset + 24, offset + 32));
    }

    #[test]
    fn indexed_fragment_bounds_track_inserts_and_check_empty_duplicate_keys() {
        let mut chunks = FragmentChunks::One(16, vec![1; 8]);
        chunks.insert(8, 16, vec![2; 8]);
        assert!(!chunks.overlaps(24, 32));
        assert!(!chunks.overlaps(0, 8));
        assert!(chunks.overlaps(4, 12));

        chunks.insert(24, 32, vec![3; 8]);
        assert!(chunks.overlaps(24, 32));
        assert!(!chunks.overlaps(32, 40));

        chunks.insert(32, 32, Vec::new());
        assert!(chunks.overlaps(32, 32));
        assert!(!chunks.overlaps(32, 40));
    }

    fn parse(frame: &[u8]) -> IpPacket<'_> {
        IpPacket::parse(frame).expect("valid test fragment")
    }

    #[test]
    fn duplicates_at_the_local_limit_require_no_new_credit() {
        let frame = write_ipv4_fragment([1; 4], [2; 4], 19, 17, 0, true, b"abcdefgh").unwrap();
        let config = FragmentReassemblyConfig { max_total_bytes: 8, ..FragmentReassemblyConfig::default() };
        let mut receiver = FragmentReassembler::new(config);
        assert_eq!(receiver.ingest(&parse(&frame), 0), Some(None));
        assert_eq!(receiver.ingest(&parse(&frame), 1), Some(None));
        assert_eq!(receiver.stats().capacity_dropped, 0);
        assert_eq!(receiver.buffered_bytes(), 8);
    }

    #[test]
    fn ipv6_deadline_respects_the_sixty_second_limit_in_a_mixed_family_queue() {
        let v4 = write_ipv4_fragment([1; 4], [2; 4], 1, 17, 0, true, b"ipv4data").unwrap();
        let v6 = crate::wire::ip::write_ipv6_fragment([1; 16], [2; 16], 1, 17, 8, false, b"ipv6tail").unwrap();
        let governor = MemoryGovernor::new(1_024);
        for (timeout, ipv6_lifetime) in [(125, 125), (60_000, 60_000), (90_000, 60_000)] {
            let config = FragmentReassemblyConfig { timeout_ms: timeout, ..Default::default() };
            let mut receiver = FragmentReassembler::with_governor(config, &NetstackBudgetConfig::mobile(), &governor);
            assert_eq!(receiver.ingest(&parse(&v4), 100), Some(None));
            assert_eq!(receiver.ingest(&parse(&v6), 110), Some(None));
            let v4_end = 100 + timeout;
            let v6_end = 110 + ipv6_lifetime;
            let first = v4_end.min(v6_end);
            let second = v4_end.max(v6_end);
            assert_eq!(receiver.next_expiration(), Some(first));
            receiver.expire(first - 1);
            assert_eq!(receiver.buffered_bytes(), 16);
            receiver.expire(first);
            assert_eq!(receiver.buffered_bytes(), 8);
            assert_eq!(governor.used(), 8);
            assert_eq!(receiver.next_expiration(), Some(second));
            receiver.expire(second);
            assert_eq!(receiver.stats().timeouts, 2);
            assert_eq!(receiver.next_expiration(), None);
            assert_eq!(governor.used(), 0);
        }
    }

    #[test]
    fn a_fragment_deadline_clamped_to_the_last_tick_still_expires() {
        let frame = write_ipv4_fragment([1; 4], [2; 4], 19, 17, 0, true, b"abcdefgh").unwrap();
        let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert_eq!(receiver.ingest(&parse(&frame), u64::MAX - 1), Some(None));
        assert_eq!(receiver.next_expiration(), Some(u64::MAX));
        receiver.expire(u64::MAX);
        assert_eq!(receiver.buffered_bytes(), 0);
        assert_eq!(receiver.stats().timeouts, 1);
    }

    #[test]
    fn full_governor_allows_duplicates_and_retries_the_final_fragment() {
        let governor = MemoryGovernor::new(16);
        let budget = NetstackBudgetConfig {
            max_ip_frag_bytes_global: 16, max_ip_frag_entries: 1, ..NetstackBudgetConfig::mobile()
        };
        let mut receiver = FragmentReassembler::with_governor(FragmentReassemblyConfig::default(), &budget, &governor);
        let first = write_ipv4_fragment([1; 4], [2; 4], 19, 17, 0, true, b"abcdefgh").unwrap();
        let last = write_ipv4_fragment([1; 4], [2; 4], 19, 17, 8, false, b"ijklmnop").unwrap();
        let other_work = governor.try_charge(8).unwrap();
        assert_eq!(receiver.ingest(&parse(&first), 0), Some(None));
        assert_eq!(receiver.ingest(&parse(&first), 1), Some(None));
        assert_eq!(receiver.stats().capacity_dropped, 0);
        assert_eq!(receiver.ingest(&parse(&last), 2), None);
        assert_eq!(receiver.stats().capacity_dropped, 1);
        assert_eq!(governor.used(), 16);
        drop(other_work);
        assert_eq!(receiver.ingest(&parse(&last), 3), Some(Some(b"abcdefghijklmnop".to_vec())));
        assert_eq!(governor.used(), 0);
        assert_eq!(receiver.ingest(&parse(&first), 4), Some(None));
        drop(receiver);
        assert_eq!(governor.used(), 0);
    }

    fn assert_reclaimed(receiver: &FragmentReassembler) {
        assert!(receiver.entries.is_empty());
        assert!(receiver.entries.capacity() <= 2 * RETAINED_FRAGMENT_ENTRIES);
    }

    #[test]
    fn empty_fragment_index_releases_excess_capacity() {
        let source = [192, 0, 2, 1];
        let destination = [198, 51, 100, 2];
        let payload = [0x5a_u8; 8];
        let first = write_ipv4_fragment(source, destination, 7, 17, 0, true, &payload)
            .expect("first fragment");
        let last = write_ipv4_fragment(source, destination, 7, 17, 8, false, &payload)
            .expect("last fragment");

        let mut expired = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert_eq!(expired.ingest(&parse(&first), 0), Some(None));
        expired.entries.reserve(1_024);
        expired.expire(20_000);
        assert_reclaimed(&expired);

        let mut completed = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert_eq!(completed.ingest(&parse(&first), 0), Some(None));
        completed.entries.reserve(1_024);
        let output = completed.ingest(&parse(&last), 0).expect("admit last").expect("complete datagram");
        assert_eq!(output, [payload, payload].concat());
        assert_reclaimed(&completed);
    }

    #[test]
    fn indexed_reassembly_inserts_the_last_arrival_between_buffered_fragments() {
        let source = [192, 0, 2, 1];
        let destination = [198, 51, 100, 2];
        let part = |offset, more, byte| {
            write_ipv4_fragment(source, destination, 9, 17, offset, more, &[byte; 8]).expect("fragment")
        };
        let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert_eq!(receiver.ingest(&parse(&part(16, false, 3)), 1), Some(None));
        assert_eq!(receiver.ingest(&parse(&part(0, true, 1)), 2), Some(None));
        assert_eq!(receiver.buffered_bytes(), 16);
        let completed = receiver.ingest(&parse(&part(8, true, 2)), 3).expect("admit").expect("reassemble");
        assert_eq!(completed, [[1; 8], [2; 8], [3; 8]].concat());
        assert_eq!(receiver.buffered_bytes(), 0);
        assert_eq!(receiver.stats().completed, 1);
    }

    #[test]
    fn live_fragments_release_a_drained_burst_index() {
        let source = [192, 0, 2, 1];
        let destination = [198, 51, 100, 2];
        let part = |id, last| write_ipv4_fragment(source, destination, id, 17, if last { 8 } else { 0 },
            !last, if last { b"complete" } else { b"ordinary" }).unwrap();
        for expire in [true, false] {
            let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig::default());
            for id in 1..1024 { assert_eq!(receiver.ingest(&parse(&part(id,false)), 0), Some(None)); }
            assert_eq!(receiver.ingest(&parse(&part(1024,false)), 1), Some(None));
            if expire {
                receiver.expire(15_000);
            } else {
                for id in 1..1024 {
                    assert_eq!(receiver.ingest(&parse(&part(id,true)), 2), Some(Some(b"ordinarycomplete".to_vec())));
                }
            }
            assert_eq!(receiver.buffered_bytes(), 8);
            assert_eq!(receiver.entries.len(), 1);
            let retained = receiver.entries.capacity();
            assert!(retained <= 256, "retained {retained}, expire={expire}");
            let now = if expire { 15_000 } else { 3 };
            assert_eq!(receiver.ingest(&parse(&part(1024,true)), now), Some(Some(b"ordinarycomplete".to_vec())));
            assert_eq!(receiver.buffered_bytes(), 0);
        }
    }

    fn build_ipv4_frag_with_ihl(
        id: u16,
        ihl: usize,
        offset: usize,
        more: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = u16::try_from(ihl + payload.len()).unwrap();
        let mut frame = vec![0_u8; ihl + payload.len()];
        frame[0] = 0x40 | u8::try_from(ihl / 4).unwrap();
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        frame[4..6].copy_from_slice(&id.to_be_bytes());
        let flags_off = (if more { 0x2000_u16 } else { 0 }) | u16::try_from(offset / 8).unwrap();
        frame[6..8].copy_from_slice(&flags_off.to_be_bytes());
        frame[8] = 64;
        frame[9] = 17;
        frame[12..16].copy_from_slice(&[192, 0, 2, 1]);
        frame[16..20].copy_from_slice(&[192, 0, 2, 2]);
        let sum = crate::wire::checksum::checksum_bytes(&frame[..ihl]);
        frame[10..12].copy_from_slice(&sum.to_be_bytes());
        frame[ihl..].copy_from_slice(payload);
        frame
    }

    fn build_ipv6_frag_with_pre_ext(
        id: u32,
        pre_ext_len: usize,
        next_header: u8,
        offset: usize,
        more: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = u16::try_from(pre_ext_len + 8 + payload.len()).unwrap();
        let mut frame = vec![0_u8; 40 + pre_ext_len + 8 + payload.len()];
        frame[0] = 0x60;
        frame[4..6].copy_from_slice(&payload_len.to_be_bytes());
        frame[6] = if pre_ext_len == 0 { 44 } else { 0 };
        frame[7] = 64;
        frame[8..12].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        frame[23] = 1;
        frame[24..28].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        frame[39] = 2;
        if pre_ext_len != 0 {
            frame[40] = 44;
            frame[41] = u8::try_from((pre_ext_len / 8) - 1).unwrap();
        }
        let frag = 40 + pre_ext_len;
        frame[frag] = next_header;
        let off_flags = u16::try_from(offset).unwrap() | u16::from(more);
        frame[frag + 2..frag + 4].copy_from_slice(&off_flags.to_be_bytes());
        frame[frag + 4..frag + 8].copy_from_slice(&id.to_be_bytes());
        frame[frag + 8..].copy_from_slice(payload);
        frame
    }

    #[test]
    fn ipv4_header_options_and_tail_padding_produce_distinct_reassembly_limits() {
        let mut v4_padded = build_ipv4_frag_with_ihl(1, 20, 0, true, b"metadata");
        v4_padded.extend_from_slice(&[0_u8; 4]);
        let v4_opts = build_ipv4_frag_with_ihl(1, 24, 0, true, b"metadata");
        let v4_max_opts = build_ipv4_frag_with_ihl(1, 60, 0, true, b"metadata");
        assert_eq!(v4_padded.len(), v4_opts.len());
        assert_eq!(parse(&v4_padded).reassembled_payload_limit(), 65_515);
        assert_eq!(parse(&v4_opts).reassembled_payload_limit(), 65_511);
        assert_eq!(parse(&v4_max_opts).reassembled_payload_limit(), 65_475);

        let mut v6_padded = build_ipv6_frag_with_pre_ext(1, 0, 17, 0, true, b"metadata");
        v6_padded.extend_from_slice(&[0_u8; 8]);
        let v6_ext8 = build_ipv6_frag_with_pre_ext(1, 8, 17, 0, true, b"metadata");
        let v6_ext16 = build_ipv6_frag_with_pre_ext(1, 16, 17, 0, true, b"metadata");
        let mut post_dest = vec![17_u8, 0, 1, 4, 0, 0, 0, 0];
        post_dest.extend_from_slice(b"metadata");
        let v6_pre_and_post = build_ipv6_frag_with_pre_ext(1, 8, 60, 0, true, &post_dest);
        assert_eq!(v6_padded.len(), v6_ext8.len());
        assert_eq!(parse(&v6_padded).reassembled_payload_limit(), 65_535);
        assert_eq!(parse(&v6_ext8).reassembled_payload_limit(), 65_527);
        assert_eq!(parse(&v6_ext16).reassembled_payload_limit(), 65_519);
        assert_eq!(parse(&v6_pre_and_post).reassembled_payload_limit(), 65_527);
    }

    #[test]
    fn ipv4_first_fragment_options_tighten_limit_regardless_of_arrival_order() {
        let first = build_ipv4_frag_with_ihl(11, 24, 0, true, &vec![0x11; 65_504]);
        let exact_tail = build_ipv4_frag_with_ihl(11, 20, 65_504, false, &[0x22; 7]);
        let over_tail = build_ipv4_frag_with_ihl(11, 20, 65_504, false, &[0x33; 8]);

        for reverse in [false, true] {
            let governor = MemoryGovernor::new(128 * 1024);
            let mut receiver = FragmentReassembler::with_governor(
                FragmentReassemblyConfig::default(),
                &NetstackBudgetConfig::desktop_server(),
                &governor,
            );
            let (ok_first, ok_second) = if reverse { (&exact_tail, &first) } else { (&first, &exact_tail) };
            assert_eq!(receiver.ingest(&parse(ok_first), 0), Some(None));
            let done = receiver.ingest(&parse(ok_second), 1).unwrap().unwrap();
            assert_eq!(done.len(), 65_511);
            assert_eq!(receiver.buffered_bytes(), 0);
            assert_eq!(governor.used(), 0);

            let (bad_first, bad_second) = if reverse { (&over_tail, &first) } else { (&first, &over_tail) };
            assert_eq!(receiver.ingest(&parse(bad_first), 2), Some(None));
            assert_eq!(receiver.ingest(&parse(bad_second), 3), None);
            assert_eq!(receiver.stats().malformed_dropped, 1);
            assert_eq!(receiver.buffered_bytes(), 0);
            assert_eq!(governor.used(), 0);
        }

        // Three-fragment middle arrival: oversized non-final tail buffered before offset zero.
        let governor = MemoryGovernor::new(128 * 1024);
        let mut receiver = FragmentReassembler::with_governor(
            FragmentReassemblyConfig::default(),
            &NetstackBudgetConfig::desktop_server(),
            &governor,
        );
        let high_nonfinal = build_ipv4_frag_with_ihl(12, 20, 65_504, true, &[0x44; 8]);
        let short_first = build_ipv4_frag_with_ihl(12, 24, 0, true, &[0x55; 8]);
        assert_eq!(receiver.ingest(&parse(&high_nonfinal), 0), Some(None));
        assert_eq!(receiver.ingest(&parse(&short_first), 1), None);
        assert_eq!(receiver.stats().malformed_dropped, 1);
        assert_eq!(receiver.buffered_bytes(), 0);
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn ipv6_pre_fragment_extensions_tighten_limit_regardless_of_arrival_order() {
        let first = build_ipv6_frag_with_pre_ext(21, 8, 17, 0, true, &vec![0xaa; 65_512]);
        let exact_tail = build_ipv6_frag_with_pre_ext(21, 0, 17, 65_512, false, &[0xbb; 15]);
        let over_tail = build_ipv6_frag_with_pre_ext(21, 0, 17, 65_512, false, &[0xcc; 16]);

        for reverse in [false, true] {
            let governor = MemoryGovernor::new(128 * 1024);
            let mut receiver = FragmentReassembler::with_governor(
                FragmentReassemblyConfig::default(),
                &NetstackBudgetConfig::desktop_server(),
                &governor,
            );
            let (ok_first, ok_second) = if reverse { (&exact_tail, &first) } else { (&first, &exact_tail) };
            assert_eq!(receiver.ingest(&parse(ok_first), 0), Some(None));
            let done = receiver.ingest(&parse(ok_second), 1).unwrap().unwrap();
            assert_eq!(done.len(), 65_527);
            assert_eq!(receiver.buffered_bytes(), 0);
            assert_eq!(governor.used(), 0);

            let (bad_first, bad_second) = if reverse { (&over_tail, &first) } else { (&first, &over_tail) };
            assert_eq!(receiver.ingest(&parse(bad_first), 2), Some(None));
            assert_eq!(receiver.ingest(&parse(bad_second), 3), None);
            assert_eq!(receiver.stats().malformed_dropped, 1);
            assert_eq!(receiver.buffered_bytes(), 0);
            assert_eq!(governor.used(), 0);
        }
    }

    #[test]
    fn non_first_fragment_header_overhead_does_not_shrink_offset_zero_limit() {
        let v4_first = build_ipv4_frag_with_ihl(31, 20, 0, true, &vec![0x10; 65_504]);
        let v4_tail_with_opts = build_ipv4_frag_with_ihl(31, 24, 65_504, false, &[0x20; 11]);
        for reverse in [false, true] {
            let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig::default());
            let (first_pkt, second_pkt) = if reverse { (&v4_tail_with_opts, &v4_first) } else { (&v4_first, &v4_tail_with_opts) };
            assert_eq!(receiver.ingest(&parse(first_pkt), 0), Some(None));
            assert_eq!(receiver.ingest(&parse(second_pkt), 1).unwrap().unwrap().len(), 65_515);
        }

        let v6_first = build_ipv6_frag_with_pre_ext(32, 0, 17, 0, true, &vec![0x30; 65_520]);
        let v6_tail_with_ext = build_ipv6_frag_with_pre_ext(32, 8, 17, 65_520, false, &[0x40; 15]);
        for reverse in [false, true] {
            let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig::default());
            let (first_pkt, second_pkt) = if reverse { (&v6_tail_with_ext, &v6_first) } else { (&v6_first, &v6_tail_with_ext) };
            assert_eq!(receiver.ingest(&parse(first_pkt), 0), Some(None));
            assert_eq!(receiver.ingest(&parse(second_pkt), 1).unwrap().unwrap().len(), 65_535);
        }
    }
}
