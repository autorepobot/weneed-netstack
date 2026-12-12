// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::collections::hash_map::Values;
use std::iter::Chain;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use bytes::{Bytes, BytesMut};
use rustc_hash::{FxHashMap, FxHashSet};
use super::time_wait::{TimeWaitRecord, TimeWaitReply, TimeWaitTable};
use crate::budget::{MemoryCharge, MemoryGovernor, MemoryLease, MemoryPressure, NetstackBudgetConfig, reclaim_sparse_map};
use crate::fingerprint::{IpIdMode, IpTransmitProfile, StackOptions, TcpFingerprintProfile};
use crate::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpEvent, TcpFlow, TcpFlowError, TcpState, TcpTransmit};
use crate::tcp::flow::{FlowInit, PassiveListener, ReceivePayloadSource, ShardTimer, SharedTcpFlowProfile};
use crate::tcp::types::Ipv4FlowTuple;
use crate::timer::{HierarchicalTimerWheel, TimerId};
use crate::wire::checksum::{checksum_bytes, checksum_with_pseudo_header, pseudo_header_checksum, transport_checksum};
use crate::wire::{can_retain_packet_payload, compact_bytes, slice_packet_payload, with_retainable_frame};
use crate::wire::fragment::{FragmentIngest, FragmentReassembler, FragmentReassemblyConfig, SharedFragmentReassembler};
use crate::wire::ip::{IpAddress, IpHeader, IpPacket, IpVersion, ipv6_fragmentable_header, ipv6_upper_header, read_array, read_u16, read_u32};
use crate::wire::transport::{FragmentedUdpParams, IcmpMessage, STANDARD_SLAB_BYTES, TcpFlags, TcpSegment, TcpWrite, UdpDatagram, icmp_send_packet_len, udp_fragment_count, write_fragmented_udp_ip_packets, icmp_send_extra_bytes, write_icmp_with_hop_options, write_ip_tcp_packet_into_slab_with_reserve,
    write_ip_tcp_packet_with_base, join_ip_tcp_packet, write_ip_tcp_prefix_into_slab, write_ip_tcp_prefix_with_base, write_udp_ip_packet_with_checksum_base};

const RETAINED_WINDOW_WAITERS: usize = 128;
const RETAINED_TIMER_EVENTS: usize = 128;
const RETAINED_OUTBOUND_PACKETS: usize = 128;
const RETAINED_SHARD_EVENTS: usize = 128;
const RETAINED_DEFERRED_ACKS: usize = 128;
const MIN_DEFERRED_TCP_PAYLOAD: usize = 512;
const MAX_BLOCKED_TCP_PACKETS: usize = 512;
const RETAINED_TCP_FLOW_SLOTS: usize = 64;
const RETAINED_TCP_LISTENERS: usize = 64;
const RETAINED_MOBILE_INLINE_FLOW_SLOTS: usize = 16;
const PARKED_RESERVATION_SCAN_INTERVAL_MS: u64 = 1_000;
const MAX_RETIRED_GENERATIONS: usize = 1_024;

// Reuse a 4096-ID block only after its last allocation has aged by one datagram
// lifetime. This bounds state without keeping an entry per peer or packet.
const IPV4_ID_LIFETIME: Duration = Duration::from_secs(120);
struct Ipv4IdStripe {
    next: u16,
    last_use: [Option<Instant>; 16],
}

impl Ipv4IdStripe {
    const fn new() -> Self { Self { next: 0, last_use: [None; 16] } }

    fn take(&mut self, now: Instant) -> Option<u16> {
        let id = self.next;
        let last = &mut self.last_use[usize::from(id >> 12)];
        if id.is_multiple_of(4096)
            && last.is_some_and(|at| now.saturating_duration_since(at) < IPV4_ID_LIFETIME)
        {
            return None;
        }
        *last = Some(now);
        self.next = id.wrapping_add(1);
        Some(id)
    }
}


#[derive(Default)]
struct RetiredGenerations {
    entries: FxHashMap<FlowTuple, u64>,
    order: VecDeque<(FlowTuple, u64)>,
}

impl RetiredGenerations {
    fn insert(&mut self, tuple: FlowTuple, generation: u64) {
        self.entries.insert(tuple, generation);
        self.order.push_back((tuple, generation));
        while self.entries.len() > MAX_RETIRED_GENERATIONS {
            let Some((oldest_tuple, oldest_generation)) = self.order.pop_front() else { break };
            if self.entries.get(&oldest_tuple).copied() == Some(oldest_generation) {
                self.entries.remove(&oldest_tuple);
            }
        }
        if self.order.len() > MAX_RETIRED_GENERATIONS.saturating_mul(2) {
            self.order.retain(|(tuple, generation)| self.entries.get(tuple).copied() == Some(*generation));
        }
    }

    fn get(&self, tuple: &FlowTuple) -> Option<u64> {
        self.entries.get(tuple).copied()
    }

    fn contains_key(&self, tuple: &FlowTuple) -> bool {
        self.entries.contains_key(tuple)
    }

    fn remove(&mut self, tuple: &FlowTuple) -> Option<u64> {
        let removed = self.entries.remove(tuple);
        if self.entries.is_empty() {
            self.order.clear();
        }
        removed
    }

    fn shrink_excess(&mut self) {
        let target = self.entries.len().max(RETAINED_TCP_FLOW_SLOTS);
        if self.entries.is_empty() {
            self.order.clear();
        } else if self.order.len() > target.saturating_mul(2) {
            // A sparse retirement FIFO can contain entries for already-released handles.
            self.order.retain(|(tuple, generation)| self.entries.get(tuple) == Some(generation));
        }
        let retained_order = self.order.len().max(RETAINED_TCP_FLOW_SLOTS);
        if self.order.capacity() > retained_order.saturating_mul(2) {
            self.order.shrink_to(retained_order);
        }
        reclaim_sparse_map(&mut self.entries, RETAINED_TCP_FLOW_SLOTS);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CongestionAlgorithm { Cubic, Bbr, LocalNoControl }

#[derive(Clone, Debug)]
pub struct ShardConfig {
    pub budget: NetstackBudgetConfig, pub default_profile: TcpFingerprintProfile,
    pub verify_checksums: bool, pub local_no_control: bool, pub algorithm: CongestionAlgorithm, pub time_wait_ms: u64,
    pub fragment: FragmentReassemblyConfig,
    /// Maximum buffered datagrams per UDP/ICMP channel in the async adapter.
    pub max_queued_datagrams: usize,
    /// Fragment outbound IPv4 and IPv6 UDP datagrams that exceed the device MTU.
    /// All IPv4 UDP packets eligible for fragmentation, including DF-clear packets
    /// sent with local fragmentation disabled, share process-local ID counters. If a stripe would recycle a block within 120s
    /// of its last use, emission is refused and counted as a resource drop.
    /// The reuse check reads a process-monotonic clock, independent of shard time.
    pub fragment_oversized_udp: bool,
}
impl Default for ShardConfig {
    fn default() -> Self {
        let budget = NetstackBudgetConfig::desktop_server();
        Self { budget, default_profile: TcpFingerprintProfile::default(), verify_checksums: true,
            local_no_control: false, algorithm: CongestionAlgorithm::Cubic, time_wait_ms: 60_000,
            fragment: FragmentReassemblyConfig { max_entries: budget.max_ip_frag_entries,
                max_total_bytes: budget.max_ip_frag_bytes_global, ..FragmentReassemblyConfig::default() },
            max_queued_datagrams: 1_024,
            fragment_oversized_udp: false }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowEvent {
    pub flow: FlowTuple,
    pub generation: u64,
}
impl PartialEq<FlowTuple> for FlowEvent {
    fn eq(&self, other: &FlowTuple) -> bool { self.flow == *other }
}

/// Handshakes cancelled by one listener removal and their first outbound packet IDs.
#[doc(hidden)]
#[derive(Default)]
pub struct CancelledHandshakes(FxHashMap<FlowTuple, u64>);

impl CancelledHandshakes {
    #[must_use] pub fn is_empty(&self) -> bool { self.0.is_empty() }

    /// Preserve other incarnations' output, including a final ACK ahead of a new handshake.
    #[must_use]
    pub fn retain_packet(&self, raw: &[u8], sequence: u64) -> bool {
        let Some((tuple, flags)) = tcp_packet_flow_and_flags(raw) else { return true };
        flags.contains(TcpFlags::RST) || self.0.get(&tuple)
            .is_none_or(|first| sequence.wrapping_sub(*first) >= (1_u64 << 63))
    }
}

#[derive(Clone, Debug)]
pub enum ShardEvent {
    Connected(FlowEvent), ReadReady(FlowEvent), WriteReady(FlowEvent), PeerClosed(FlowEvent),
    Closed(FlowEvent), Reset(FlowEvent), FlowError(FlowEvent, TcpFlowError),
    Udp { flow: FlowTuple, payload: Bytes },
    Icmp { source: IpEndpoint, destination: IpEndpoint, message_type: u8, code: u8, rest_of_header: [u8; 4], ttl: u8, body: Bytes },
}

/// The outbound enqueue IDs generated during a connection, excluding its admission boundary.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct ResetOutput { start: u64, end: u64 }

impl ResetOutput {
    fn contains(self, sequence: u64) -> bool {
        let distance = sequence.wrapping_sub(self.start);
        distance != 0 && distance <= self.end.wrapping_sub(self.start)
    }

    #[must_use]
    pub fn retain_packet(self, raw: &[u8], sequence: u64, flow: &FlowTuple) -> bool {
        !self.contains(sequence) || retain_tcp_packet(raw, flow, true)
    }
}

// Keep a reset and its exact enqueue range in the existing event slot on 32-bit targets
// with natural alignment (no #[repr(packed)]).
#[derive(Clone, Copy)]
struct QueuedReset {
    local_address: IpAddress,
    remote_address: IpAddress,
    local_port: [u8; 2],
    remote_port: [u8; 2],
    generation: [u8; 8],
    output_start: [u8; 8],
    output_end: [u8; 8],
}

impl QueuedReset {
    fn id(self) -> FlowEvent {
        let flow = FlowTuple::new(
            IpEndpoint::new(self.local_address, u16::from_ne_bytes(self.local_port)),
            IpEndpoint::new(self.remote_address, u16::from_ne_bytes(self.remote_port)),
        );
        FlowEvent { flow, generation: u64::from_ne_bytes(self.generation) }
    }

    fn output(self) -> ResetOutput {
        ResetOutput {
            start: u64::from_ne_bytes(self.output_start),
            end: u64::from_ne_bytes(self.output_end),
        }
    }
}

enum QueuedEvent { Event(ShardEvent), Reset(QueuedReset) }

const _: () = assert!(std::mem::size_of::<QueuedEvent>() == std::mem::size_of::<ShardEvent>());

impl QueuedEvent {
    fn reset(id: FlowEvent, output: ResetOutput) -> Self {
        Self::Reset(QueuedReset {
            local_address: id.flow.local.address,
            remote_address: id.flow.remote.address,
            local_port: id.flow.local.port.to_ne_bytes(),
            remote_port: id.flow.remote.port.to_ne_bytes(),
            generation: id.generation.to_ne_bytes(),
            output_start: output.start.to_ne_bytes(),
            output_end: output.end.to_ne_bytes(),
        })
    }

    fn into_parts(self) -> (ShardEvent, Option<ResetOutput>) {
        match self {
            Self::Event(event) => (event, None),
            Self::Reset(reset) => (ShardEvent::Reset(reset.id()), Some(reset.output())),
        }
    }

    fn matches(&self, predicate: impl FnOnce(&ShardEvent) -> bool) -> bool {
        match self {
            Self::Event(event) => predicate(event),
            Self::Reset(reset) => predicate(&ShardEvent::Reset(reset.id())),
        }
    }

    fn closes_previous(&self, tuple: FlowTuple, current: u64) -> bool {
        self.matches(|event| matches!(event, ShardEvent::Closed(id) | ShardEvent::Reset(id)
            if id.flow == tuple && id.generation != current))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShardMetricsSnapshot {
    pub packets_rx: u64, pub packets_tx: u64, pub bytes_rx: u64, pub bytes_tx: u64,
    pub malformed_dropped: u64, pub resource_dropped: u64, pub connections_rejected: u64,
    pub pmtu_updates: u64, pub active_flows: usize, pub half_open_flows: usize,
    pub time_wait_flows: usize, pub memory_used: usize, pub memory_peak: usize,
}

#[derive(Debug, Default)]
pub struct ShardMetrics {
    // Only callers requesting a retained observer need cross-thread flow gauges.
    live: OnceLock<LiveShardGauges>,
    packets_rx: AtomicU64, packets_tx: AtomicU64, bytes_rx: AtomicU64, bytes_tx: AtomicU64,
    malformed_dropped: AtomicU64, resource_dropped: AtomicU64, connections_rejected: AtomicU64, pmtu_updates: AtomicU64,
}
#[derive(Debug)]
struct LiveShardGauges {
    active: AtomicUsize,
    half_open: AtomicUsize,
    time_wait: AtomicUsize,
    governor: MemoryGovernor,
}

impl ShardMetrics {
    fn note_admission_failure(&self, error: &TcpFlowError) {
        if *error == TcpFlowError::Budget {
            self.connections_rejected.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Samples cumulative counters and live gauges. Values can change between fields.
    /// Flow counts cover this shard; memory covers its governor, including any sharing shards.
    #[must_use]
    pub fn snapshot(&self) -> ShardMetricsSnapshot {
        let mut snapshot = self.counter_snapshot();
        if let Some(live) = self.live.get() {
            snapshot.active_flows = live.active.load(Ordering::Acquire);
            snapshot.half_open_flows = live.half_open.load(Ordering::Acquire);
            snapshot.time_wait_flows = live.time_wait.load(Ordering::Acquire);
            (snapshot.memory_used, snapshot.memory_peak) = live.governor.pool_usage();
        }
        snapshot
    }

    fn counter_snapshot(&self) -> ShardMetricsSnapshot {
        ShardMetricsSnapshot {
            packets_rx: self.packets_rx.load(Ordering::Acquire), packets_tx: self.packets_tx.load(Ordering::Acquire),
            bytes_rx: self.bytes_rx.load(Ordering::Acquire), bytes_tx: self.bytes_tx.load(Ordering::Acquire),
            malformed_dropped: self.malformed_dropped.load(Ordering::Acquire),
            resource_dropped: self.resource_dropped.load(Ordering::Acquire),
            connections_rejected: self.connections_rejected.load(Ordering::Acquire),
            pmtu_updates: self.pmtu_updates.load(Ordering::Acquire), ..ShardMetricsSnapshot::default()
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum TimerEvent { Flow(FlowTuple) }

#[derive(Clone, Copy)]
enum FlowRetirement {
    Keep,
    TimeWait { next_sequence: SeqNum, next_acknowledgment: SeqNum },
    Closed,
}

struct FlowChanges {
    generation: u64, output_start: u64,
    profile: Option<IpTransmitProfile>,
    retirement: FlowRetirement,
}

#[derive(Clone, Copy, Debug)]
pub struct StagedRead {
    pub bytes: usize,
    pub drained: bool,
    pub window_update_pending: bool,
}

/// Publishes deferred timer and lifecycle changes when the adapter releases this guard.
#[doc(hidden)]
#[must_use = "retain the completion until after releasing the application read-queue lock"]
pub struct StagedReadCompletion<'a> {
    shard: &'a mut NetstackShard,
    tuple: FlowTuple,
    now_ms: u64,
    changed: bool,
}

impl Drop for StagedReadCompletion<'_> {
    fn drop(&mut self) {
        if self.changed { self.shard.finish_staged_read(self.tuple, self.now_ms); }
    }
}

enum DeferredPacket {
    Datagram { packet: Bytes, sequence: u64, memory: MemoryLease },
    Encoded { packet: Bytes, sequence: u64 },
    Tcp { prefix: Bytes, payload: Bytes, sequence: u64 },
}

struct DeferredAck {
    profile: IpTransmitProfile,
    sequence: SeqNum,
    acknowledgment: SeqNum,
    window: u16,
    options: StackOptions,
}

const INLINE_FLOW_LIMIT: usize = 64;

enum FlowTable {
    Inline(FxHashMap<FlowTuple, TcpFlow>),
    Boxed(BoxedFlowTable),
}

#[derive(Default)]
struct BoxedFlowTable {
    ipv4: FxHashMap<Ipv4FlowTuple, Box<TcpFlow>>,
    other: FxHashMap<FlowTuple, Box<TcpFlow>>,
}

impl BoxedFlowTable {
    fn len(&self) -> usize { self.ipv4.len() + self.other.len() }
    fn capacity(&self) -> usize { self.ipv4.capacity() + self.other.capacity() }

    fn get(&self, tuple: &FlowTuple) -> Option<&TcpFlow> {
        match Ipv4FlowTuple::from_tuple(*tuple) {
            Some(key) => self.ipv4.get(&key),
            None => self.other.get(tuple),
        }.map(Box::as_ref)
    }

    fn get_mut(&mut self, tuple: &FlowTuple) -> Option<&mut TcpFlow> {
        match Ipv4FlowTuple::from_tuple(*tuple) {
            Some(key) => self.ipv4.get_mut(&key),
            None => self.other.get_mut(tuple),
        }.map(Box::as_mut)
    }

    fn insert(&mut self, tuple: FlowTuple, flow: TcpFlow) -> Option<TcpFlow> {
        let stored = Box::new(flow);
        match Ipv4FlowTuple::from_tuple(tuple) {
            Some(key) => self.ipv4.insert(key, stored),
            None => self.other.insert(tuple, stored),
        }.map(|old| *old)
    }

    fn remove(&mut self, tuple: &FlowTuple) -> Option<TcpFlow> {
        match Ipv4FlowTuple::from_tuple(*tuple) {
            Some(key) => self.ipv4.remove(&key),
            None => self.other.remove(tuple),
        }.map(|flow| *flow)
    }

    fn shrink_to(&mut self, capacity: usize) {
        let spare = capacity.saturating_sub(self.len());
        let ipv4_spare = match (self.ipv4.is_empty(), self.other.is_empty()) {
            (false, false) => spare / 2,
            (true, false) => 0,
            (true, true) if self.ipv4.capacity() < self.other.capacity() => 0,
            (_, true) => spare,
        };
        self.ipv4.shrink_to(self.ipv4.len() + ipv4_spare);
        self.other.shrink_to(self.other.len() + spare - ipv4_spare);
    }
}

impl Default for FlowTable {
    fn default() -> Self { Self::Inline(FxHashMap::default()) }
}

enum FlowValues<'a> {
    Inline(Values<'a, FlowTuple, TcpFlow>),
    Boxed(Chain<Values<'a, Ipv4FlowTuple, Box<TcpFlow>>, Values<'a, FlowTuple, Box<TcpFlow>>>),
}

impl<'a> Iterator for FlowValues<'a> {
    type Item = &'a TcpFlow;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Inline(iter) => iter.next(),
            Self::Boxed(iter) => iter.next().map(Box::as_ref),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Inline(iter) => iter.size_hint(), Self::Boxed(iter) => iter.size_hint() }
    }
}

impl FlowTable {
    fn compact_unowned_tcp_payload(&self, prefix: &[u8], payload: &mut Bytes) {
        if payload.is_empty() { return; }
        if parse_oversized_tcp_parts(prefix, payload).is_some_and(|(tuple, sequence)|
            self.get(&tuple).is_some_and(|flow| flow.holds_payload_slice(sequence, payload)))
        { return; }
        *payload = compact_bytes(std::mem::take(payload));
    }

    fn len(&self) -> usize {
        match self { Self::Inline(map) => map.len(), Self::Boxed(map) => map.len() }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn capacity(&self) -> usize {
        match self { Self::Inline(map) => map.capacity(), Self::Boxed(map) => map.capacity() }
    }

    fn contains_key(&self, tuple: &FlowTuple) -> bool {
        match self { Self::Inline(map) => map.contains_key(tuple), Self::Boxed(map) => map.get(tuple).is_some() }
    }

    #[cfg(test)]
    fn reserve(&mut self, additional: usize) {
        match self { Self::Inline(map) => map.reserve(additional), Self::Boxed(map) => map.ipv4.reserve(additional) }
    }

    fn get(&self, tuple: &FlowTuple) -> Option<&TcpFlow> {
        match self {
            Self::Inline(map) => map.get(tuple),
            Self::Boxed(map) => map.get(tuple),
        }
    }

    fn get_mut(&mut self, tuple: &FlowTuple) -> Option<&mut TcpFlow> {
        match self {
            Self::Inline(map) => map.get_mut(tuple),
            Self::Boxed(map) => map.get_mut(tuple),
        }
    }

    fn insert(&mut self, tuple: FlowTuple, flow: TcpFlow) -> Option<TcpFlow> {
        debug_assert_eq!(tuple, flow.tuple());
        match self {
            Self::Inline(map) if map.len() < INLINE_FLOW_LIMIT => map.insert(tuple, flow),
            Self::Inline(map) => {
                let inline = std::mem::take(map);
                let mut boxed = BoxedFlowTable::default();
                let ipv4 = inline.keys().filter(|key| Ipv4FlowTuple::from_tuple(**key).is_some()).count()
                    + usize::from(Ipv4FlowTuple::from_tuple(tuple).is_some());
                boxed.ipv4.reserve(ipv4);
                boxed.other.reserve(inline.len() + 1 - ipv4);
                for (tuple, flow) in inline { boxed.insert(tuple, flow); }
                let replaced = boxed.insert(tuple, flow);
                *self = Self::Boxed(boxed);
                replaced
            }
            Self::Boxed(map) => map.insert(tuple, flow),
        }
    }

    fn remove(&mut self, tuple: &FlowTuple) -> Option<TcpFlow> {
        match self {
            Self::Inline(map) => map.remove(tuple),
            Self::Boxed(map) => map.remove(tuple),
        }
    }

    fn values(&self) -> FlowValues<'_> {
        match self {
            Self::Inline(map) => FlowValues::Inline(map.values()),
            Self::Boxed(map) => FlowValues::Boxed(map.ipv4.values().chain(map.other.values())),
        }
    }

    fn for_each_mut(&mut self, mut visit: impl FnMut(&mut TcpFlow)) {
        match self {
            Self::Inline(map) => map.values_mut().for_each(visit),
            Self::Boxed(map) => {
                map.ipv4.values_mut().map(Box::as_mut).for_each(&mut visit);
                map.other.values_mut().map(Box::as_mut).for_each(visit);
            }
        }
    }

    fn shrink_to(&mut self, capacity: usize) {
        match self { Self::Inline(map) => map.shrink_to(capacity), Self::Boxed(map) => map.shrink_to(capacity), }
    }
}

#[derive(Default)]
struct FlowTupleSet {
    ipv4: FxHashSet<Ipv4FlowTuple>,
    other: FxHashSet<FlowTuple>,
}

impl FlowTupleSet {
    fn len(&self) -> usize { self.ipv4.len() + self.other.len() }
    fn is_empty(&self) -> bool { self.ipv4.is_empty() && self.other.is_empty() }

    fn insert(&mut self, tuple: FlowTuple) {
        if let Some(key) = Ipv4FlowTuple::from_tuple(tuple) {
            self.ipv4.insert(key);
        } else {
            self.other.insert(tuple);
        }
    }

    fn remove(&mut self, tuple: &FlowTuple) {
        if let Some(key) = Ipv4FlowTuple::from_tuple(*tuple) {
            self.ipv4.remove(&key);
        } else {
            self.other.remove(tuple);
        }
    }

    fn iter(&self) -> impl Iterator<Item = FlowTuple> + '_ {
        self.ipv4.iter().copied().map(Ipv4FlowTuple::into_tuple).chain(self.other.iter().copied())
    }

    fn shrink_excess(&mut self, retained: usize) {
        let target = self.len().max(retained);
        let (ipv4_capacity, other_capacity) = (self.ipv4.capacity(), self.other.capacity());
        if ipv4_capacity + other_capacity <= target.saturating_mul(2) { return; }

        let spare = target - self.len();
        let ipv4_spare = if ipv4_capacity >= other_capacity { spare } else { 0 };
        self.ipv4.shrink_to(self.ipv4.len() + ipv4_spare);
        self.other.shrink_to(self.other.len() + spare - ipv4_spare);
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Shard state holds orthogonal runtime mode, batching, reset, and edge-notification flags."
)]
pub struct NetstackShard {
    config: ShardConfig, governor: MemoryGovernor, flows: FlowTable,
    mobile: bool,
    split_tcp_output: bool,
    tcp_link_mtu: Option<u16>,
    listeners: FxHashMap<IpEndpoint, Arc<PassiveListener>>,
    wildcard_listeners: FxHashMap<(IpVersion, u16), Arc<PassiveListener>>,
    transparent_v4_listener: Option<Arc<PassiveListener>>,
    transparent_v6_listener: Option<Arc<PassiveListener>>,
    transparent_listener: Option<Arc<PassiveListener>>,
    passive_flows: FlowTupleSet,
    default_tcp_profile: Option<Arc<SharedTcpFlowProfile>>,
    recent_tcp_profile: Option<Arc<SharedTcpFlowProfile>>,
    retired_generations: RetiredGenerations,
    time_wait: TimeWaitTable,
    // After LAST-ACK the peer can be in TIME-WAIT even though our own TCB is gone.
    send_floors: TimeWaitTable,
    fragments: FragmentReassembler,
    inbound_event_memory: MemoryLease, timers: HierarchicalTimerWheel<TimerEvent>, expired_timers: Vec<(TimerId, TimerEvent)>,
    reset_pending: bool,
    receiving_batch: bool,
    batch_timer_updates: Vec<FlowTuple>,
    receive_window_waiters: FlowTupleSet,
    read_ready_on_edge: bool,
    window_waiter_scratch: Vec<FlowTuple>,
    outbound: VecDeque<(Bytes, u64)>, events: VecDeque<QueuedEvent>, metrics: Arc<ShardMetrics>,
    device_blocked_since_ms: Option<u64>,
    deferred_acks: FxHashMap<FlowTuple, DeferredAck>,
    deferred_packets: VecDeque<DeferredPacket>,
    transmit_scratch: Vec<TcpTransmit>, event_scratch: Vec<TcpEvent>, tx_slab: BytesMut,
    parked_reservation_scan_at_ms: u64,
    ipv6_udp_checksum: Option<([u8; 16], [u8; 16], u32)>,
    ipv4_udp_checksum: Option<([u8; 4], [u8; 4], u32)>,
    isn_random: RandomState, ip_id_random: RandomState, isn_clock_ms: u64, next_ip_id: u16, next_flow_generation: u64,
    fragment_scratch: Vec<Bytes>,
}

impl Drop for NetstackShard {
    fn drop(&mut self) {
        if let Some(live) = self.metrics.live.get() {
            live.active.store(0, Ordering::Release);
            live.half_open.store(0, Ordering::Release);
            live.time_wait.store(0, Ordering::Release);
        }
    }
}

impl ShardConfig {
    #[must_use]
    pub const fn congestion_algorithm(&self) -> CongestionAlgorithm {
        if self.local_no_control { CongestionAlgorithm::LocalNoControl } else { self.algorithm }
    }
}

impl NetstackShard {
    pub const MIN_TCP_LINK_MTU: u16 = 40 + 20 + 40 + 1;

    #[must_use]
    pub fn new(config: ShardConfig) -> Self {
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        Self::with_governor(config, governor)
    }

    #[must_use]
    pub fn with_governor(config: ShardConfig, governor: MemoryGovernor) -> Self {
        let inbound_event_memory = governor.empty_lease();
        let mobile = config.budget.max_total_memory_bytes <= NetstackBudgetConfig::mobile().max_total_memory_bytes;
        Self {
            time_wait: TimeWaitTable::new(config.budget.max_time_wait_flows),
            send_floors: TimeWaitTable::new(config.budget.max_time_wait_flows),
            fragments: FragmentReassembler::with_governor(config.fragment, &config.budget, &governor), timers: HierarchicalTimerWheel::new(0), expired_timers: Vec::new(),
            reset_pending: false, receiving_batch: false, batch_timer_updates: Vec::new(),
            flows: FlowTable::default(), mobile, split_tcp_output: false, tcp_link_mtu: None,
            listeners: FxHashMap::default(), wildcard_listeners: FxHashMap::default(),
            transparent_v4_listener: None, transparent_v6_listener: None, transparent_listener: None,
            passive_flows: FlowTupleSet::default(),
            default_tcp_profile: None, recent_tcp_profile: None, retired_generations: RetiredGenerations::default(),
            receive_window_waiters: FlowTupleSet::default(), window_waiter_scratch: Vec::new(),
            read_ready_on_edge: false,
            outbound: VecDeque::new(), events: VecDeque::new(), metrics: Arc::new(ShardMetrics::default()),
            device_blocked_since_ms: None, deferred_acks: FxHashMap::default(),
            deferred_packets: VecDeque::new(),
            transmit_scratch: Vec::new(), event_scratch: Vec::new(), tx_slab: BytesMut::new(),
            parked_reservation_scan_at_ms: 0,
            ipv6_udp_checksum: None,
            ipv4_udp_checksum: None,
            isn_random: RandomState::new(), ip_id_random: RandomState::new(), isn_clock_ms: 0,
            next_ip_id: 1, next_flow_generation: 1,
            fragment_scratch: Vec::new(), config, governor, inbound_event_memory,
        }
    }

    #[must_use] pub fn governor(&self) -> &MemoryGovernor { &self.governor }

    #[must_use]
    #[inline]
    pub const fn fragments_oversized_udp(&self) -> bool { self.config.fragment_oversized_udp }

    /// Reports read readiness when a newly installed flow's receive queue becomes nonempty.
    #[must_use]
    pub fn use_read_ready_edges(mut self) -> Self {
        self.read_ready_on_edge = true;
        self
    }
    #[must_use]
    pub fn has_memory_blocked_windows(&self) -> bool { !self.receive_window_waiters.is_empty() }

    pub fn reopen_memory_blocked_windows(&mut self, now_ms: u64) {
        if self.receive_window_waiters.is_empty()
            && self.window_waiter_scratch.capacity() <= 2 * RETAINED_WINDOW_WAITERS
        {
            return;
        }
        let mut waiting = std::mem::take(&mut self.window_waiter_scratch);
        waiting.extend(self.receive_window_waiters.iter());
        for &tuple in &waiting {
            if let Some(flow) = self.flows.get_mut(&tuple) {
                flow.capture_transmits(&mut self.transmit_scratch, None, |flow| flow.reopen_memory_blocked_window(now_ms));
                let changes = Self::collect_flow_changes(
                    flow, tuple, &mut self.timers, &mut self.receive_window_waiters,
                    &self.transmit_scratch, &mut self.event_scratch, None,
                );
                self.publish_flow_changes(tuple, &changes, now_ms);
            }
        }
        waiting.clear();
        self.window_waiter_scratch = waiting;
        self.reclaim_window_waiter_scratch();
    }

    fn reclaim_window_waiter_scratch(&mut self) {
        let target = self.receive_window_waiters.len().max(RETAINED_WINDOW_WAITERS);
        if self.window_waiter_scratch.capacity() > target.saturating_mul(2) {
            self.window_waiter_scratch.shrink_to(target);
        }
    }

    /// Device rejected the first unaccepted packet with a size error. Update a
    /// live TCP flow only for outstanding data. A UDP/ICMP datagram has no TCB.
    #[doc(hidden)]
    pub fn on_device_packet_too_big(&mut self, frame: &[u8], reported_mtu: Option<u16>, now_ms: u64) {
        let usable = reported_mtu.filter(|mtu| *mtu >= Self::MIN_TCP_LINK_MTU && usize::from(*mtu) < frame.len());
        // Give the rejected flow its immediate retry before applying the limit to every flow.
        self.retry_oversized_tcp_frame(frame, usable, now_ms);
        if let Some(mtu) = reported_mtu { self.set_tcp_link_mtu(mtu); }
    }

    /// Scatter-gather variant of `on_device_packet_too_big` avoiding a temporary join
    /// when a split `(head, payload)` TCP frame is rejected for exceeding link MTU.
    #[doc(hidden)]
    pub fn on_device_packet_parts_too_big(&mut self, head: &[u8], payload: &[u8], reported_mtu: Option<u16>, now_ms: u64) {
        if payload.is_empty() {
            self.on_device_packet_too_big(head, reported_mtu, now_ms);
            return;
        }
        let frame_len = head.len().saturating_add(payload.len());
        let usable = reported_mtu.filter(|mtu| *mtu >= Self::MIN_TCP_LINK_MTU && usize::from(*mtu) < frame_len);
        // Give the rejected flow its immediate retry before applying the limit to every flow.
        if let Some((tuple, sequence)) = parse_oversized_tcp_parts(head, payload) {
            self.retry_oversized_tcp_tuple(tuple, sequence, frame_len, usable, now_ms);
        }
        if let Some(mtu) = reported_mtu { self.set_tcp_link_mtu(mtu); }
    }

    fn retry_oversized_tcp_frame(&mut self, frame: &[u8], usable: Option<u16>, now_ms: u64) {
        let Some(ip) = IpPacket::parse(frame) else { return };
        if ip.header.protocol != 6 || ip.is_fragment() { return; }
        let Some(tcp) = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false) else { return };
        if tcp.payload.is_empty() { return; }
        let tuple = FlowTuple::new(IpEndpoint::new(ip.header.source, tcp.source_port),
            IpEndpoint::new(ip.header.destination, tcp.destination_port));
        self.retry_oversized_tcp_tuple(tuple, SeqNum(tcp.sequence), frame.len(), usable, now_ms);
    }

    fn retry_oversized_tcp_tuple(&mut self, tuple: FlowTuple, sequence: SeqNum, frame_len: usize, usable: Option<u16>, now_ms: u64) {
        let new_output_limit = self.new_tcp_output_limit();
        let Some(flow) = self.flows.get_mut(&tuple) else { return };
        // A device without a current MTU can still report EMSGSIZE. Use the
        // next smaller probe size, and retry only on an actual reduction.
        let next = usable.or_else(|| [9000, 1500, 1400, 1280, 1006, 576, 296, Self::MIN_TCP_LINK_MTU]
            .into_iter().find(|mtu| usize::from(*mtu) < frame_len));
        if let Some(mtu) = next {
            flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow|
                flow.reduce_device_mtu(usize::from(mtu), sequence, now_ms));
            self.after_flow(tuple, now_ms);
        }
    }

    /// Sets the initial limit for new flows and clamps live flows on a link-MTU decrease.
    pub fn set_tcp_link_mtu(&mut self, mtu: u16) -> bool {
        if mtu < Self::MIN_TCP_LINK_MTU { return false; }
        if self.tcp_link_mtu.replace(mtu).is_none_or(|previous| mtu < previous) {
            self.flows.for_each_mut(|flow| flow.clamp_link_mtu(mtu));
        }
        true
    }

    /// Retains a cross-thread observer. After the shard drops, flow gauges are zero;
    /// the governor continues to report any outstanding reservations and its historical peak.
    #[must_use]
    pub fn metrics(&self) -> Arc<ShardMetrics> {
        self.metrics.live.get_or_init(|| LiveShardGauges {
            active: self.flows.len().into(),
            half_open: self.passive_flows.len().into(),
            time_wait: self.time_wait.len().into(),
            governor: self.governor.clone(),
        });
        Arc::clone(&self.metrics)
    }
    #[must_use] pub fn active_flow_count(&self) -> usize { self.flows.len() }
    #[must_use] pub fn flow_states(&self) -> Vec<(FlowTuple, TcpState)> { self.flows.values().map(|flow| (flow.tuple(), flow.state())).collect() }
    #[must_use] pub fn flow_diagnostics(&self) -> Vec<String> { self.flows.values().map(TcpFlow::diagnostic).collect() }
    #[must_use] pub fn time_wait_count(&self) -> usize { self.time_wait.len() }
    #[must_use] pub fn flow_state(&self, flow: &FlowTuple) -> Option<TcpState> { self.flows.get(flow).map(TcpFlow::state) }
    #[must_use] pub fn flow_generation(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).map(TcpFlow::generation) }
    #[must_use] pub fn effective_mss(&self, flow: &FlowTuple) -> Option<usize> { self.flows.get(flow).map(TcpFlow::effective_mss) }
    /// Provides a write-size hint for regular TCP data without selective acknowledgments.
    #[must_use]
    pub fn send_segment_size_hint(&self, flow: &FlowTuple) -> Option<u16> {
        self.flows.get(flow).and_then(|flow| u16::try_from(flow.regular_data_payload_limit()).ok())
    }
    #[must_use] pub fn flow_sequence_numbers(&self, flow: &FlowTuple) -> Option<(SeqNum, SeqNum)> {
        self.flows.get(flow).map(|inner| (inner.next_sequence(), inner.next_acknowledgment()))
    }
    #[must_use] pub fn peer_window(&self, flow: &FlowTuple) -> Option<usize> { self.flows.get(flow).map(TcpFlow::peer_window) }
    #[must_use] pub fn flow_srtt_ms(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).and_then(TcpFlow::srtt_ms) }
    #[must_use] pub fn flow_delivered_bytes(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).map(TcpFlow::delivered_bytes) }
    #[must_use] pub fn flow_delivery_rate_bytes_per_second(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).and_then(TcpFlow::delivery_rate_bytes_per_second) }
    #[must_use] pub fn flow_rto_deadline(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).and_then(TcpFlow::rto_deadline) }
    #[must_use] pub fn flow_earliest_unacked_sequence(&self, flow: &FlowTuple) -> Option<SeqNum> { self.flows.get(flow).and_then(TcpFlow::earliest_unacked_sequence) }
    #[must_use] pub fn flow_congestion_window(&self, flow: &FlowTuple) -> Option<usize> { self.flows.get(flow).map(TcpFlow::congestion_window) }
    #[must_use] pub fn flow_reorder_window(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).map(TcpFlow::reorder_window) }
    #[must_use] pub fn flow_receive_capacity(&self, flow: &FlowTuple) -> Option<usize> { self.flows.get(flow).map(TcpFlow::receive_capacity) }
    #[must_use] pub fn flow_readable_bytes(&self, flow: &FlowTuple) -> Option<usize> { self.flows.get(flow).map(TcpFlow::readable_bytes) }
    #[must_use] pub fn flow_window_update_pending(&self, flow: &FlowTuple) -> Option<bool> { self.flows.get(flow).map(TcpFlow::window_update_pending) }
    #[must_use] pub fn flow_is_recovering(&self, flow: &FlowTuple) -> Option<bool> { self.flows.get(flow).map(TcpFlow::is_recovering) }
    #[must_use] pub fn flow_next_deadline(&self, flow: &FlowTuple) -> Option<u64> { self.flows.get(flow).and_then(TcpFlow::next_deadline) }

    #[must_use]
    pub fn metrics_snapshot(&self) -> ShardMetricsSnapshot {
        let mut snapshot = self.metrics.counter_snapshot();
        snapshot.active_flows = self.flows.len(); snapshot.half_open_flows = self.passive_flows.len();
        snapshot.time_wait_flows = self.time_wait.len();
        (snapshot.memory_used, snapshot.memory_peak) = self.governor.pool_usage();
        snapshot
    }

    pub fn listen(&mut self, endpoint: IpEndpoint, profile: TcpFingerprintProfile) -> bool {
        self.listen_with_owner(endpoint, profile, None)
    }

    /// Associates the adapter's accept queue with handshakes admitted by this registration.
    #[doc(hidden)]
    pub fn listen_with_owner(&mut self, endpoint: IpEndpoint, profile: TcpFingerprintProfile,
        owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) -> bool {
        let listener = Arc::new(PassiveListener { profile: self.share_tcp_profile(profile), owner });
        if endpoint.address.is_unspecified() {
            if endpoint.port == 0 {
                let slot = match endpoint.address {
                    IpAddress::V4(_) => &mut self.transparent_v4_listener,
                    IpAddress::V6(_) => &mut self.transparent_v6_listener,
                };
                if slot.is_some() { return false; }
                *slot = Some(listener);
                return true;
            }
            let key = (endpoint.address.version(), endpoint.port);
            if self.wildcard_listeners.contains_key(&key) { return false; }
            return self.wildcard_listeners.insert(key, listener).is_none();
        }
        if endpoint.port == 0 || self.listeners.contains_key(&endpoint) { return false; }
        self.listeners.insert(endpoint, listener).is_none()
    }

    /// Registers a dual-stack transparent catch-all TCP listener for TUN proxy interception.
    pub fn listen_transparent(&mut self, profile: TcpFingerprintProfile) -> bool {
        self.listen_transparent_with_owner(profile, None)
    }

    #[doc(hidden)]
    pub fn listen_transparent_with_owner(&mut self, profile: TcpFingerprintProfile,
        owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) -> bool {
        if self.transparent_listener.is_some() { return false; }
        self.transparent_listener = Some(Arc::new(PassiveListener { profile: self.share_tcp_profile(profile), owner }));
        true
    }

    /// Takes the accept-queue owner selected by the SYN for this incarnation.
    #[doc(hidden)]
    pub fn take_passive_listener_owner(&mut self, tuple: &FlowTuple, generation: u64)
        -> Option<Arc<dyn std::any::Any + Send + Sync>>
    {
        let flow = self.flows.get_mut(tuple)?;
        if flow.generation() != generation || flow.state().is_half_open() { return None; }
        flow.passive_listener.take()?.owner.clone()
    }

    fn share_tcp_profile(&mut self, profile: TcpFingerprintProfile) -> Arc<SharedTcpFlowProfile> {
        let create = || Arc::new(SharedTcpFlowProfile::new(profile, &self.config.budget));
        if self.config.default_profile == profile {
            return Arc::clone(self.default_tcp_profile.get_or_insert_with(create));
        }
        if let Some(recent) = &self.recent_tcp_profile && recent.fingerprint == profile {
            return Arc::clone(recent);
        }
        let shared = create();
        self.recent_tcp_profile = Some(Arc::clone(&shared));
        shared
    }

    fn lookup_listener(&self, local: IpEndpoint) -> Option<&Arc<PassiveListener>> {
        if let Some(profile) = self.listeners.get(&local) {
            return Some(profile);
        }
        if !self.wildcard_listeners.is_empty()
            && let Some(profile) = self.wildcard_listeners.get(&(local.address.version(), local.port))
        {
            return Some(profile);
        }
        let family = match local.address {
            IpAddress::V4(_) => self.transparent_v4_listener.as_ref(),
            IpAddress::V6(_) => self.transparent_v6_listener.as_ref(),
        };
        family.or(self.transparent_listener.as_ref())
    }

    pub fn unlisten(&mut self, endpoint: IpEndpoint) -> bool {
        self.unlisten_for_adapter(Some(endpoint)).is_some()
    }

    pub fn unlisten_transparent(&mut self) -> bool {
        self.unlisten_for_adapter(None).is_some()
    }

    /// Identifies cancelled output still held by an adapter after a short device write.
    /// A missing endpoint selects the dual-stack transparent listener.
    #[doc(hidden)]
    pub fn unlisten_for_adapter(&mut self, endpoint: Option<IpEndpoint>) -> Option<CancelledHandshakes> {
        let listener = match endpoint {
            None => self.transparent_listener.take(),
            Some(endpoint) if !endpoint.address.is_unspecified() => self.listeners.remove(&endpoint),
            Some(endpoint) if endpoint.port != 0 =>
                self.wildcard_listeners.remove(&(endpoint.address.version(), endpoint.port)),
            Some(endpoint) => match endpoint.address {
                IpAddress::V4(_) => self.transparent_v4_listener.take(),
                IpAddress::V6(_) => self.transparent_v6_listener.take(),
            },
        }?;
        reclaim_sparse_map(&mut self.listeners, RETAINED_TCP_LISTENERS);
        reclaim_sparse_map(&mut self.wildcard_listeners, RETAINED_TCP_LISTENERS);
        Some(self.cancel_listener_handshakes(&listener))
    }

    fn cancel_listener_handshakes(&mut self, listener: &Arc<PassiveListener>) -> CancelledHandshakes {
        let cancelled = CancelledHandshakes(self.passive_flows.iter().filter_map(|tuple| {
            let flow = self.flows.get(&tuple)?;
            Arc::ptr_eq(flow.passive_listener.as_ref()?, listener).then_some((tuple, flow.output_start.wrapping_add(1)))
        }).collect());
        if !cancelled.is_empty() {
            self.retain_queued_tcp(|packet, sequence| cancelled.retain_packet(packet, sequence));
            for tuple in cancelled.0.keys() { self.remove_released_flow(tuple); }
        }
        cancelled
    }

    /// # Errors
    /// Returns `InvalidState` for unusable addresses or a duplicate flow, or `Budget` when capacity is exhausted.
    pub fn connect(&mut self, local: IpEndpoint, remote: IpEndpoint, profile: TcpFingerprintProfile, now_ms: u64) -> Result<FlowTuple, TcpFlowError> {
        self.connect_inner(FlowTuple::new(local, remote), profile, None, now_ms)
    }

    /// # Errors
    /// Returns `InvalidState` for unusable addresses, a duplicate flow, or a stale initial sequence;
    /// returns `Budget` when admission fails.
    pub fn connect_with_isn(&mut self, local: IpEndpoint, remote: IpEndpoint, profile: TcpFingerprintProfile,
        initial_sequence: SeqNum, now_ms: u64,
    ) -> Result<FlowTuple, TcpFlowError> {
        self.connect_inner(FlowTuple::new(local, remote), profile, Some(initial_sequence), now_ms)
    }

    fn connect_inner(&mut self, tuple: FlowTuple, profile: TcpFingerprintProfile,
        requested_sequence: Option<SeqNum>, now_ms: u64,
    ) -> Result<FlowTuple, TcpFlowError> {
        if !tuple.has_usable_tcp_addresses() { return Err(TcpFlowError::InvalidState); }
        let initial_sequence = requested_sequence.unwrap_or_else(|| self.fresh_iss(tuple, now_ms));
        if self.flows.contains_key(&tuple) || (requested_sequence.is_some() && self.previous_send_floor(&tuple, now_ms)
            .is_some_and(|floor| floor.distance_to(initial_sequence).is_none_or(|delta| delta == 0)))
        { return Err(TcpFlowError::InvalidState); }
        if self.flows.len() >= self.config.budget.max_tcp_flows || self.governor.pressure() == MemoryPressure::Full {
            self.metrics.connections_rejected.fetch_add(1, Ordering::AcqRel); return Err(TcpFlowError::Budget);
        }
        let profile = self.share_tcp_profile(profile);
        let init = FlowInit {
            tuple,
            initial_sequence,
            budget: self.config.budget,
            governor: &self.governor,
            algorithm: self.config.congestion_algorithm(),
            link_mtu: self.tcp_link_mtu,
            now_ms,
        };
        let flow = TcpFlow::new_active_with_transmit_buffer(&init, || profile, Some(&mut self.transmit_scratch))
            .inspect_err(|error| self.metrics.note_admission_failure(error))?;
        self.replace_time_wait(tuple);
        self.install_flow(tuple, flow, now_ms);
        Ok(tuple)
    }

    /// # Errors
    /// Returns `Closed`, `InvalidState`, `WouldBlock`, or `Budget` when data cannot be queued.
    pub fn send(&mut self, tuple: &FlowTuple, data: Bytes, now_ms: u64) -> Result<(), TcpFlowError> {
        self.send_or_return(tuple, data, now_ms).map_err(|(error, _)| error)
    }

    /// # Errors
    /// Returns the original bytes along with the error when data cannot be queued.
    pub fn send_or_return(&mut self, tuple: &FlowTuple, data: Bytes, now_ms: u64) -> Result<(), (TcpFlowError, Bytes)> {
        self.send_with_budget(tuple, data, now_ms, false, None).map(|_| ())
    }

    /// Queues a prefix if the shared memory budget cannot fit the entire write.
    ///
    /// # Errors
    /// Returns the original bytes if no bytes can be queued or if the write exceeds the per-flow space.
    pub fn send_up_to_budget(&mut self, tuple: &FlowTuple, data: Bytes, now_ms: u64)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        self.send_with_budget(tuple, data, now_ms, true, None)
    }

    #[doc(hidden)]
    pub fn send_precharged(&mut self, tuple: &FlowTuple, data: Bytes, charge: &mut MemoryLease, now_ms: u64)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        self.send_with_budget(tuple, data, now_ms, true, Some(charge))
    }

    #[doc(hidden)]
    pub fn send_precharged_charge(&mut self, tuple: &FlowTuple, data: Bytes, charge: &mut MemoryCharge, now_ms: u64)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        let new_output_limit = self.new_tcp_output_limit();
        let Some(flow) = self.flows.get_mut(tuple) else { return Err((TcpFlowError::Closed, data)); };
        let queued = flow.queue_send_precharged_charge(data, charge, true)?;
        flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.pump(now_ms));
        let changes = Self::collect_flow_changes(
            flow, *tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(*tuple, &changes, now_ms);
        Ok(queued)
    }

    fn send_with_budget(&mut self, tuple: &FlowTuple, data: Bytes, now_ms: u64, allow_partial: bool,
        precharged: Option<&mut MemoryLease>,
    ) -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        let new_output_limit = self.new_tcp_output_limit();
        let Some(flow) = self.flows.get_mut(tuple) else { return Err((TcpFlowError::Closed, data)); };
        let queued = if let Some(charge) = precharged {
            flow.queue_send_precharged(data, charge, allow_partial)?
        } else {
            flow.queue_send_with_budget(data, allow_partial)?
        };
        flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.pump(now_ms));
        let changes = Self::collect_flow_changes(
            flow, *tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(*tuple, &changes, now_ms);
        Ok(queued)
    }

    pub fn read(&mut self, tuple: &FlowTuple, max_bytes: usize, now_ms: u64) -> Option<Bytes> {
        let new_output_limit = self.new_tcp_output_limit();
        let flow = self.flows.get_mut(tuple)?;
        let result = flow.read(max_bytes);
        if result.is_some() {
            flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.on_unbatched_app_read(now_ms));
        }
        self.after_flow(*tuple, now_ms);
        result
    }

    pub fn read_buffered(&mut self, tuple: &FlowTuple, max_bytes: usize, now_ms: u64) -> Option<Bytes> {
        let result = self.flows.get_mut(tuple)?.read(max_bytes);
        self.after_flow(*tuple, now_ms);
        result
    }

    pub fn drain_readable_into(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>, now_ms: u64) -> usize {
        let Some(flow) = self.flows.get_mut(tuple) else { return 0 };
        let drained = flow.drain_readable_into(max_bytes, output);
        let changes = Self::collect_flow_changes(
            flow, *tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(*tuple, &changes, now_ms);
        drained
    }

    /// Drains payload while keeping its memory charged to the destination lease.
    ///
    /// # Errors
    /// Returns `Budget` if the destination lease cannot accept the existing reservation.
    pub fn drain_readable_into_with_lease(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, now_ms: u64,
    ) -> Result<usize, TcpFlowError> {
        let Some(flow) = self.flows.get_mut(tuple) else { return Ok(0) };
        let drained = flow.drain_readable_into_with_lease(max_bytes, output, lease)?;
        self.after_flow(*tuple, now_ms);
        Ok(drained)
    }

    /// Moves bytes into a dedicated application queue and keeps them in the receive window accounting.
    ///
    /// # Errors
    /// Returns `Budget` if the queue lease cannot accept the existing reservation.
    pub fn stage_readable_into_with_lease(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, now_ms: u64,
    ) -> Result<usize, TcpFlowError> {
        let args = StageReadArgs { tuple, max_bytes, checked_out: 0, now_ms, report_at_limit: false };
        self.stage_readable::<false, false>(args, output, lease)
            .map(|stage| stage.map_or(0, |stage| stage.bytes))
    }

    /// Stages a read and returns the drain and receive-window status of the connection.
    /// A zero-byte limit retrieves status without moving bytes or updating the window.
    /// Set `report_at_limit` when filling the request also fills the application queue.
    ///
    /// # Errors
    /// Returns `Budget` if the queue lease cannot accept the existing reservation.
    pub fn stage_readable_with_status(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, now_ms: u64, report_at_limit: bool,
    ) -> Result<StagedRead, TcpFlowError> {
        let args = StageReadArgs { tuple, max_bytes, checked_out: 0, now_ms, report_at_limit };
        self.stage_readable::<true, false>(args, output, lease)
            .map(|stage| stage.unwrap_or(StagedRead { bytes: 0, drained: true, window_update_pending: false }))
    }

    /// Returns `None` when the flow is missing or has no readable bytes.
    ///
    /// # Errors
    /// Returns `Budget` if the queue lease cannot accept the existing reservation.
    pub fn stage_readable_if_nonempty(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, now_ms: u64, report_at_limit: bool,
    ) -> Result<Option<StagedRead>, TcpFlowError> {
        let args = StageReadArgs { tuple, max_bytes, checked_out: 0, now_ms, report_at_limit };
        self.stage_readable::<true, true>(args, output, lease)
    }

    /// Stages bytes for an adapter whose reader may temporarily own part of the queue.
    #[doc(hidden)]
    #[allow(
        clippy::too_many_arguments,
        reason = "Cross-crate adapter bridge keeps its explicit signature stable for weneed-netstack-tokio."
    )]
    pub fn stage_readable_for_adapter(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, checked_out: usize, now_ms: u64, report_at_limit: bool, nonempty_only: bool,
    ) -> Result<Option<StagedRead>, TcpFlowError> {
        let (stage, finish) = self.prepare_readable_for_adapter(tuple, max_bytes, output, lease, checked_out, now_ms, report_at_limit, nonempty_only)?;
        drop(finish);
        Ok(stage)
    }

    /// Transfers data under an adapter queue lock. Drop the returned completion after
    /// unlocking: retiring a drained flow can refund credit and wake an application task.
    #[doc(hidden)]
    #[allow(
        clippy::too_many_arguments,
        reason = "The split-phase adapter uses the same read limits, queue, lease and time as its synchronous counterpart."
    )]
    pub fn prepare_readable_for_adapter(&mut self, tuple: &FlowTuple, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, checked_out: usize, now_ms: u64, report_at_limit: bool, nonempty_only: bool,
    ) -> Result<(Option<StagedRead>, StagedReadCompletion<'_>), TcpFlowError> {
        let args = StageReadArgs { tuple, max_bytes, checked_out, now_ms, report_at_limit };
        let (mut stage, changed) = if nonempty_only {
            self.transfer_staged_read::<true, true>(&args, output, lease)?
        } else {
            self.transfer_staged_read::<true, false>(&args, output, lease)?
        };
        if !nonempty_only && stage.is_none() {
            stage = Some(StagedRead { bytes: 0, drained: true, window_update_pending: false });
        }
        Ok((stage, StagedReadCompletion { shard: self, tuple: *tuple, now_ms, changed }))
    }

    #[inline]
    fn stage_readable<const REPORT_WINDOW: bool, const NONEMPTY_ONLY: bool>(
        &mut self, args: StageReadArgs<'_>, output: &mut VecDeque<Bytes>, lease: &mut MemoryLease,
    ) -> Result<Option<StagedRead>, TcpFlowError> {
        let (stage, changed) = self.transfer_staged_read::<REPORT_WINDOW, NONEMPTY_ONLY>(&args, output, lease)?;
        if changed { self.finish_staged_read(*args.tuple, args.now_ms); }
        Ok(stage)
    }

    #[inline]
    fn transfer_staged_read<const REPORT_WINDOW: bool, const NONEMPTY_ONLY: bool>(
        &mut self, args: &StageReadArgs<'_>, output: &mut VecDeque<Bytes>, lease: &mut MemoryLease,
    ) -> Result<(Option<StagedRead>, bool), TcpFlowError> {
        let StageReadArgs { tuple, max_bytes, checked_out, report_at_limit, .. } = *args;
        let Some(flow) = self.flows.get_mut(tuple) else { return Ok((None, false)); };
        if NONEMPTY_ONLY && flow.readable_bytes() == 0 { return Ok((None, false)); }
        if REPORT_WINDOW && max_bytes == 0 {
            return Ok((Some(StagedRead {
                bytes: 0,
                drained: flow.readable_bytes() == 0,
                window_update_pending: flow.window_update_pending(),
            }), false));
        }
        let (bytes, timer_changed) = flow.stage_readable_into_with_lease(max_bytes, output, lease, checked_out)?;
        let drained = flow.readable_bytes() == 0;
        let ready_to_retire = drained && matches!(flow.state(), TcpState::TimeWait | TcpState::Closed);
        let window_update_pending = REPORT_WINDOW && (drained || report_at_limit)
            && !ready_to_retire && flow.window_update_pending();
        Ok((Some(StagedRead { bytes, drained, window_update_pending }), timer_changed || ready_to_retire))
    }

    fn finish_staged_read(&mut self, tuple: FlowTuple, now_ms: u64) {
        let Some(flow) = self.flows.get_mut(&tuple) else { return };
        let changes = Self::collect_flow_changes(
            flow, tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(tuple, &changes, now_ms);
    }

    pub fn consume_staged(&mut self, tuple: &FlowTuple, retained: usize, now_ms: u64) {
        let new_output_limit = self.new_tcp_output_limit();
        let Some(flow) = self.flows.get_mut(tuple) else { return };
        flow.update_staged_receive(retained);
        flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.on_app_read(now_ms));
        let changes = Self::collect_flow_changes(
            flow, *tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(*tuple, &changes, now_ms);
    }

    /// Discards unread data when the application has relinquished the stream.
    pub fn discard_readable(&mut self, tuple: &FlowTuple, now_ms: u64) {
        let new_output_limit = self.new_tcp_output_limit();
        let Some(flow) = self.flows.get_mut(tuple) else { return };
        if !flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.discard_readable(now_ms)) { return; }
        let changes = Self::collect_flow_changes(
            flow, *tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(*tuple, &changes, now_ms);
    }

    pub fn consume(&mut self, tuple: &FlowTuple, now_ms: u64) {
        let new_output_limit = self.new_tcp_output_limit();
        if let Some(flow) = self.flows.get_mut(tuple) {
            flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.on_app_read(now_ms));
        }
        self.after_flow(*tuple, now_ms);
    }

    /// Maximum IP and UDP/ICMP headers, plus the retained output queue entry.
    #[doc(hidden)]
    pub const DATAGRAM_SEND_OVERHEAD: usize = 48 + std::mem::size_of::<DeferredPacket>();

    /// Computes required `MemoryGovernor` bytes to enqueue a UDP datagram (including fragments).
    #[doc(hidden)]
    #[must_use]
    pub fn udp_send_charge_bytes(source: IpAddress, payload_len: usize, mtu: Option<u16>, fragment_oversized: bool) -> Option<usize> {
        let fragments = udp_fragment_count(source, payload_len, mtu, fragment_oversized)?;
        Self::udp_charge_for_fragments(source, payload_len, fragments)
    }

    fn udp_charge_for_fragments(source: IpAddress, payload_len: usize, fragments: usize) -> Option<usize> {
        if fragments == 1 {
            return payload_len.checked_add(Self::DATAGRAM_SEND_OVERHEAD);
        }
        let ip_overhead = match source { IpAddress::V4(_) => 20, IpAddress::V6(_) => 48 };
        let per_fragment = ip_overhead + std::mem::size_of::<DeferredPacket>();
        payload_len.checked_add(8)?.checked_add(fragments.checked_mul(per_fragment)?)
    }

    fn reserve_datagram_output(&self, payload: usize) -> Option<MemoryCharge> {
        let result = self.governor.try_charge(payload.saturating_add(Self::DATAGRAM_SEND_OVERHEAD));
        if result.is_err() { self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed); }
        result.ok()
    }

    /// Queues a UDP packet, returning false for invalid input or insufficient output credit.
    pub fn send_udp(&mut self, flow: FlowTuple, payload: &[u8]) -> bool {
        let Some(required) = Self::udp_send_charge_bytes(
            flow.local.address, payload.len(), self.tcp_link_mtu, self.config.fragment_oversized_udp,
        ) else {
            return false;
        };
        let Ok(charge) = self.governor.try_charge(required) else {
            self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        self.send_udp_precharged_with_mtu(flow, payload, self.tcp_link_mtu, charge)
    }

    /// Moves a caller's existing reservation into the output queue on success.
    #[doc(hidden)]
    pub fn send_udp_precharged(&mut self, flow: FlowTuple, payload: &[u8], charge: MemoryCharge) -> bool {
        self.send_udp_precharged_with_mtu(flow, payload, self.tcp_link_mtu, charge)
    }

    /// Moves a caller's existing reservation into the output queue, honoring `mtu` for optional fragmentation.
    #[doc(hidden)]
    #[inline]
    pub fn send_udp_precharged_with_mtu(&mut self, flow: FlowTuple, payload: &[u8], mtu: Option<u16>, charge: MemoryCharge) -> bool {
        if !valid_datagram_addresses(flow.local.address, flow.remote.address) { return false; }
        let mtu = mtu.or(self.tcp_link_mtu);
        if !self.config.fragment_oversized_udp {
            if udp_fragment_count(flow.local.address, payload.len(), mtu, false).is_none() { return false; }
            let Some(memory) = self.accept_datagram_charge(payload.len(), charge) else {
                return false;
            };
            return self.encode_and_emit_udp_single(flow, payload, memory);
        }
        self.send_udp_precharged_fragmentable(flow, payload, mtu, charge)
    }

    #[cold]
    #[inline(never)]
    fn send_udp_precharged_fragmentable(&mut self, flow: FlowTuple, payload: &[u8], mtu: Option<u16>, charge: MemoryCharge) -> bool {
        let Some(fragments) = udp_fragment_count(flow.local.address, payload.len(), mtu, true) else { return false; };
        let Some(required) = Self::udp_charge_for_fragments(flow.local.address, payload.len(), fragments) else { return false; };
        let Some(memory) = self.accept_datagram_charge_exact(required, charge) else {
            return false;
        };
        if fragments <= 1 {
            self.encode_and_emit_udp_single(flow, payload, memory)
        } else {
            self.encode_and_emit_udp_fragmented(flow, payload, mtu, memory)
        }
    }

    /// Sends a batch of UDP datagrams backed by one shared precharged `MemoryCharge`.
    #[doc(hidden)]
    pub fn send_udp_batch_precharged(&mut self, packets: &[(FlowTuple, Bytes)], mtu: Option<u16>, mut charge: MemoryCharge) -> usize {
        let mut sent = 0_usize;
        let mtu = mtu.or(self.tcp_link_mtu);
        if !self.config.fragment_oversized_udp {
            for (flow, payload) in packets {
                if !valid_datagram_addresses(flow.local.address, flow.remote.address)
                    || udp_fragment_count(flow.local.address, payload.len(), mtu, false).is_none() {
                    continue;
                }
                let required = payload.len().saturating_add(Self::DATAGRAM_SEND_OVERHEAD);
                let mut memory = self.governor.empty_lease();
                if !charge.transfer_partial(&mut memory, required) {
                    self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if self.encode_and_emit_udp_single(*flow, payload, memory) {
                    sent += 1;
                }
            }
            return sent;
        }
        for (flow, payload) in packets {
            if !valid_datagram_addresses(flow.local.address, flow.remote.address) {
                continue;
            }
            let Some(fragments) = udp_fragment_count(
                flow.local.address, payload.len(), mtu, true,
            ) else {
                continue;
            };
            let Some(required) = Self::udp_charge_for_fragments(flow.local.address, payload.len(), fragments) else {
                continue;
            };
            let mut memory = self.governor.empty_lease();
            if !charge.transfer_partial(&mut memory, required) {
                self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let ok = if fragments <= 1 {
                self.encode_and_emit_udp_single(*flow, payload, memory)
            } else {
                self.encode_and_emit_udp_fragmented(*flow, payload, mtu, memory)
            };
            if ok {
                sent += 1;
            }
        }
        sent
    }

    #[inline]
    fn encode_and_emit_udp_single(&mut self, flow: FlowTuple, payload: &[u8], memory: MemoryLease) -> bool {
        let profile = self.config.default_profile;
        let mut header = self.datagram_header(flow, &profile, 17);
        if !header.dont_fragment && matches!(header.source, IpAddress::V4(_)) {
            // A router can fragment this packet even when it fits the local link.
            let Some(id) = Self::fragment_id(header.source, header.destination, 17) else {
                self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            header.identification = id;
        }
        let checksum_base = self.udp_checksum_base(header.source, header.destination);
        // A driver may retain a single frame past idle reclamation, independently of
        // every other packet and of the shard. Give that frame an exact allocation.
        let Some(packet) = write_udp_ip_packet_with_checksum_base(
            &header, flow.local.port, flow.remote.port, payload, checksum_base,
        ) else {
            return false;
        };
        self.emit_datagram_packet(packet, memory)
    }

    #[cold]
    #[inline(never)]
    fn encode_and_emit_udp_fragmented(&mut self, flow: FlowTuple, payload: &[u8], mtu: Option<u16>, mut memory: MemoryLease) -> bool {
        let Some(mtu) = mtu.map(usize::from) else { return false; };
        let profile = self.config.default_profile;
        let mut header = self.datagram_header(flow, &profile, 17);
        let checksum_base = self.udp_checksum_base(header.source, header.destination);
        // Receiver reassembly is keyed by IP addresses, not ports or worker queue.
        let Some(frag_id) = Self::fragment_id(header.source, header.destination, 17) else {
            self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        header.dont_fragment = false;
        header.identification = frag_id;
        let mut encoded = std::mem::take(&mut self.fragment_scratch);
        encoded.clear();
        let params = FragmentedUdpParams {
            header: &header,
            source_port: flow.local.port,
            destination_port: flow.remote.port,
            mtu,
            ipv6_frag_id: frag_id,
            checksum_base,
        };
        let ok = write_fragmented_udp_ip_packets(&params, payload, &mut encoded).is_some();
        if !ok || encoded.is_empty() {
            encoded.clear();
            self.fragment_scratch = encoded;
            return false;
        }
        for packet in encoded.drain(..) {
            let frag_lease = memory.detach(packet.len() + std::mem::size_of::<DeferredPacket>());
            let _ = self.emit_datagram_packet(packet, frag_lease);
        }
        if encoded.capacity() > 64 {
            encoded.shrink_to(16);
        }
        self.fragment_scratch = encoded;
        true
    }

    fn udp_checksum_base(&mut self, source: IpAddress, destination: IpAddress) -> Option<u32> {
        if let (IpAddress::V4(source_bytes), IpAddress::V4(destination_bytes)) = (source, destination) {
            if let Some((cached_source, cached_destination, base)) = &self.ipv4_udp_checksum
                && *cached_source == source_bytes && *cached_destination == destination_bytes
            {
                return Some(*base);
            }
            let base = pseudo_header_checksum(source, destination, 17, 0);
            self.ipv4_udp_checksum = Some((source_bytes, destination_bytes, base));
            return Some(base);
        }
        let (IpAddress::V6(source_bytes), IpAddress::V6(destination_bytes)) = (source, destination) else { return None };
        if let Some((cached_source, cached_destination, base)) = &self.ipv6_udp_checksum
            && *cached_source == source_bytes && *cached_destination == destination_bytes
        {
            return Some(*base);
        }
        let base = pseudo_header_checksum(source, destination, 17, 0);
        self.ipv6_udp_checksum = Some((source_bytes, destination_bytes, base));
        Some(base)
    }

    /// Queues an ICMP packet, returning false for invalid input or insufficient output credit.
    pub fn send_icmp(&mut self, source: IpAddress, destination: IpAddress, message_type: u8, code: u8,
        rest_of_header: [u8; 4], body: &[u8],
    ) -> bool {
        let Some(additional) = icmp_send_extra_bytes(source, message_type, rest_of_header, body.len()) else { return false };
        let Some(charge) = self.reserve_datagram_output(body.len().saturating_add(additional)) else { return false };
        self.send_icmp_precharged(source, destination, message_type, code, rest_of_header, body, charge)
    }

    /// Moves a caller's existing reservation into the output queue on success.
    #[doc(hidden)]
    #[allow(
        clippy::too_many_arguments,
        reason = "Cross-crate adapter bridge mirrors send_icmp plus its precharged MemoryCharge."
    )]
    pub fn send_icmp_precharged(&mut self, source: IpAddress, destination: IpAddress, message_type: u8, code: u8,
        rest_of_header: [u8; 4], body: &[u8], charge: MemoryCharge,
    ) -> bool {
        if !valid_datagram_addresses(source, destination) { return false; }
        let Some(additional) = icmp_send_extra_bytes(source, message_type, rest_of_header, body.len()) else { return false };
        let charged_body = body.len().saturating_add(additional);
        let Some(wire_len) = icmp_send_packet_len(source, message_type, code, rest_of_header, body.len()) else { return false };
        if self.tcp_link_mtu.is_some_and(|mtu| wire_len > usize::from(mtu)) { return false; }
        let Some(memory) = self.accept_datagram_charge(charged_body, charge) else { return false };
        let flow = FlowTuple::new(IpEndpoint::new(source, 0), IpEndpoint::new(destination, 0));
        let profile = self.config.default_profile;
        let mut header = self.datagram_header(flow, &profile, if matches!(source, IpAddress::V4(_)) { 1 } else { 58 });
        match (destination, message_type) {
            // ND, Inverse ND, SEND path discovery and MPL Control (RFC 4861/3122/3971/7731).
            (IpAddress::V6(_), 133..=137 | 141 | 142 | 148 | 149 | 159) => header.hop_limit = 255,
            // RFC 5568 sections 6.1.1 and 6.1.2 identify the proxy messages by subtype.
            (IpAddress::V6(_), 154) if matches!(rest_of_header[0], 2 | 3) => header.hop_limit = 255,
            // TTL 1 serves both RFC 1256 Router Discovery and RFC 5944 Agent Discovery.
            (IpAddress::V4(_), 9 | 10) => header.hop_limit = 1,
            // RFC 8335 section 4 specifies CS0, maximum hop count and IPv4 DF.
            (IpAddress::V4(_), 43) | (IpAddress::V6(_), 161) => {
                header.hop_limit = 255;
                header.traffic_class &= 0x03;
                header.dont_fragment = matches!(destination, IpAddress::V4(_));
            }
            _ => {}
        }
        if !header.dont_fragment && matches!(source, IpAddress::V4(_)) {
            use_router_fragment_id(&mut header, Self::fragment_id(source, destination, 1));
        }
        // RFC 2710 / RFC 4286 / RFC 9777: every MLD/MRD transmission carries Router Alert value zero.
        let mut hop_options: &[u8] = &[];
        if additional != 0 {
            header.hop_limit = 1;
            header.protocol = 0;
            hop_options = &[58, 0, 5, 2, 0, 0, 1, 0];
        }
        let Some(packet) = write_icmp_with_hop_options(&header, message_type, code, rest_of_header, body, hop_options) else { return false };
        self.emit_datagram_packet(packet, memory)
    }

    fn datagram_header(&mut self, flow: FlowTuple, profile: &TcpFingerprintProfile, protocol: u8) -> IpHeader {
        IpHeader {
            source: flow.local.address, destination: flow.remote.address, protocol,
            hop_limit: match flow.local.address { IpAddress::V4(_) => profile.ipv4_ttl, IpAddress::V6(_) => profile.ipv6_hop_limit },
            traffic_class: profile.ipv4_tos, identification: self.allocate_ip_id(profile.ipv4_id_mode),
            dont_fragment: profile.ipv4_df, flow_label: 0,
        }
    }

    fn accept_datagram_charge(&self, payload: usize, charge: MemoryCharge) -> Option<MemoryLease> {
        self.accept_datagram_charge_exact(payload.saturating_add(Self::DATAGRAM_SEND_OVERHEAD), charge)
    }

    fn accept_datagram_charge_exact(&self, required: usize, mut charge: MemoryCharge) -> Option<MemoryLease> {
        let mut lease = self.governor.empty_lease();
        // The command may have reserved for fragmentation at an earlier, smaller MTU.
        if !charge.transfer_partial(&mut lease, required) {
            self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(lease)
    }

    fn emit_datagram_packet(&mut self, packet: Bytes, memory: MemoryLease) -> bool {
        let sequence = self.count_outbound(packet.len());
        self.deferred_packets.push_back(DeferredPacket::Datagram { packet, sequence, memory });
        true
    }

    fn enqueue_outbound(&mut self, packet: Bytes) {
        let sequence = self.count_outbound(packet.len());
        if self.deferred_packets.is_empty() {
            self.outbound.push_back((packet, sequence));
        } else {
            // Preserve the order of TCP, UDP and control traffic behind the first deferred packet.
            self.deferred_packets.push_back(DeferredPacket::Encoded { packet, sequence });
        }
    }

    fn count_outbound(&self, bytes: usize) -> u64 {
        let sequence = add_packet_counter(&self.metrics.packets_tx, 1);
        let _ = add_packet_counter(&self.metrics.bytes_tx, bytes as u64);
        sequence
    }

    /// # Errors
    /// Returns `Closed` or `InvalidState` when FIN cannot be started.
    pub fn close(&mut self, tuple: &FlowTuple, now_ms: u64) -> Result<(), TcpFlowError> {
        self.shutdown_write(tuple, now_ms)
    }

    /// Half-closes the writer while the application retains the reader.
    ///
    /// # Errors
    /// Returns `Closed` or `InvalidState` when FIN cannot be started.
    pub fn shutdown_write(&mut self, tuple: &FlowTuple, now_ms: u64) -> Result<(), TcpFlowError> {
        let new_output_limit = self.new_tcp_output_limit();
        let flow = self.flows.get_mut(tuple).ok_or(TcpFlowError::Closed)?;
        flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.shutdown_write(now_ms))?;
        self.after_flow(*tuple, now_ms);
        Ok(())
    }

    /// Attempts a half-close only if the active flow matches `generation` and is past handshake.
    /// Returns `Ok(true)` when FIN was started, `Ok(false)` when still half-open or generation changed.
    #[doc(hidden)]
    pub fn try_shutdown_write_generation(&mut self, tuple: &FlowTuple, generation: u64, now_ms: u64) -> Result<bool, TcpFlowError> {
        let new_output_limit = self.new_tcp_output_limit();
        let Some(flow) = self.flows.get_mut(tuple) else { return Err(TcpFlowError::Closed); };
        if flow.generation() != generation || flow.state().is_half_open() {
            return Ok(false);
        }
        flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| flow.shutdown_write(now_ms))?;
        self.after_flow(*tuple, now_ms);
        Ok(true)
    }

    /// Enables bounded close cleanup once the application has released the reader.
    pub fn mark_orphaned(&mut self, tuple: &FlowTuple, now_ms: u64) {
        if let Some(flow) = self.flows.get_mut(tuple) {
            flow.mark_orphaned(now_ms);
            self.after_flow(*tuple, now_ms);
        }
    }

    pub fn abort(&mut self, tuple: &FlowTuple, now_ms: u64) {
        if self.release_finished_flow(tuple, now_ms) { return; }
        let Some(flow) = self.flows.get_mut(tuple) else {
            self.release_with_options(tuple, true);
            return;
        };
        let generation = flow.generation();
        flow.capture_transmits(&mut self.transmit_scratch, None, |flow| {
            flow.emit_rst(now_ms);
            flow.abort();
        });
        self.after_flow(*tuple, now_ms);
        if self.flows.contains_key(tuple) {
            // The reset already settled output. A local abort also relinquishes unread data.
            self.remove_released_flow(tuple);
            self.retired_generations.insert(*tuple, generation);
        }
    }

    pub fn release(&mut self, tuple: &FlowTuple) {
        if self.flows.get(tuple).is_some_and(|flow| {
            self.retired_generations.get(tuple).is_some_and(|retired| retired != flow.generation())
        }) {
            self.retired_generations.remove(tuple);
            return;
        }
        self.retired_generations.remove(tuple);
        self.release_with_options(tuple, false);
    }

    /// Releases a reset stream without deleting its queued reset packet. On known tuple reuse,
    /// process this incarnation's Reset notification before calling this method.
    /// Use `release_after_reset_generation` for saved or batched events. The retired-generation
    /// history is bounded and a tuple alone cannot identify an arbitrarily delayed notification.
    pub fn release_after_reset(&mut self, tuple: &FlowTuple) {
        // A retired reset has already settled its output. A replacement with unread bytes
        // can itself be Closed before the old notification reaches the application.
        if self.flows.get(tuple).is_some_and(TcpFlow::can_release_after_reset) {
            self.release_with_options(tuple, true);
        }
    }

    pub fn release_generation(&mut self, tuple: &FlowTuple, generation: u64) -> bool {
        self.teardown_generation(tuple, generation, |shard| shard.release_with_options(tuple, false))
    }

    pub fn release_after_reset_generation(&mut self, tuple: &FlowTuple, generation: u64) -> bool {
        self.teardown_generation(tuple, generation, |shard| shard.release_with_options(tuple, true))
    }

    pub fn abort_generation(&mut self, tuple: &FlowTuple, generation: u64, now_ms: u64) -> bool {
        self.teardown_generation(tuple, generation, |shard| shard.abort(tuple, now_ms))
    }

    fn teardown_generation(&mut self, tuple: &FlowTuple, generation: u64, teardown: impl FnOnce(&mut Self)) -> bool {
        let Some(current) = self.flow_generation(tuple) else {
            // Retirement already settled the core's output. A late handle is
            // never entitled to change packets merely because its tuple matches.
            return self.retired_generations.get(tuple) == Some(generation);
        };
        if current != generation { return false; }
        self.retired_generations.remove(tuple);
        teardown(self);
        true
    }

    // Application teardown must not cancel the protocol's final ACK or discard
    // the TIME-WAIT record when the last unread receive bytes are abandoned.
    fn release_finished_flow(&mut self, tuple: &FlowTuple, now_ms: u64) -> bool {
        if let Some(flow) = self.flows.get(tuple) {
            if flow.state() != TcpState::TimeWait && !flow.completed_last_ack() { return false; }
            // An ingress call can finish the wire close between timer-wheel advances.
            let now_ms = now_ms.max(flow.clock_ms());
            self.discard_readable(tuple, now_ms);
            self.after_flow(*tuple, now_ms);
            return true;
        }
        self.time_wait.get(tuple).is_some() || self.send_floors.get(tuple).is_some()
    }

    fn release_with_options(&mut self, tuple: &FlowTuple, preserve_reset: bool) {
        if self.release_finished_flow(tuple, self.timers.now()) { return; }
        let output = self.flows.get(tuple).map(|flow| ResetOutput {
            start: flow.output_start, end: self.outbound_packet_sequence(),
        });
        self.retain_queued_tcp(|packet, sequence| output.is_some_and(|range| !range.contains(sequence))
            || retain_tcp_packet(packet, tuple, preserve_reset));
        self.remove_released_flow(tuple);
    }

    fn retain_queued_tcp(&mut self, keep: impl Fn(&[u8], u64) -> bool) {
        self.outbound.retain(|(packet, sequence)| keep(packet, *sequence));
        self.deferred_packets.retain(|packet| match packet {
            DeferredPacket::Datagram { .. } => true,
            DeferredPacket::Encoded { packet, sequence } => keep(packet, *sequence),
            DeferredPacket::Tcp { prefix, sequence, .. } => keep(prefix, *sequence),
        });
    }

    fn remove_released_flow(&mut self, tuple: &FlowTuple) {
        self.retired_generations.remove(tuple);
        self.deferred_acks.remove(tuple);
        if let Some(flow) = self.remove_flow(tuple) {
            if let Some(timer) = flow.shard_timer { self.timers.cancel(timer.id()); }
            if flow.registered_waiting_receive_window { self.receive_window_waiters.remove(tuple); }
        }
    }

    fn remove_flow(&mut self, tuple: &FlowTuple) -> Option<TcpFlow> {
        let flow = self.flows.remove(tuple);
        self.passive_flows.remove(tuple);
        if let Some(live) = self.metrics.live.get() {
            live.active.store(self.flows.len(), Ordering::Release);
            live.half_open.store(self.passive_flows.len(), Ordering::Release);
        }
        if flow.is_some() && self.mobile
            && self.flows.capacity() > 16 * RETAINED_TCP_FLOW_SLOTS
            && self.flows.len() <= RETAINED_TCP_FLOW_SLOTS
        {
            // Keep room for another burst while the device remains active.
            self.flows.shrink_to(4 * RETAINED_TCP_FLOW_SLOTS);
        }
        flow
    }

    #[must_use]
    pub fn poll_outbound(&mut self) -> Option<Bytes> {
        self.poll_outbound_with_sequence().map(|(packet, _)| packet)
    }

    /// Removes the next outbound packet together with its monotonic enqueue sequence.
    #[must_use]
    pub fn poll_outbound_with_sequence(&mut self) -> Option<(Bytes, u64)> {
        self.poll_outbound_for_device().map(|(packet, sequence, _memory)| (packet, sequence))
    }

    /// Enables split `(header, payload)` output for large TCP segments when the
    /// packet device supports scatter-gather writes.
    #[doc(hidden)]
    pub fn set_split_tcp_output(&mut self, enabled: bool) {
        if enabled && !self.split_tcp_output && self.device_blocked_since_ms.is_some() {
            self.compact_waiting_tcp_payloads();
        }
        self.split_tcp_output = enabled;
    }

    fn compact_waiting_tcp_payloads(&mut self) {
        // While the device waits, cumulative ACKs can retire the original write.
        for packet in &mut self.deferred_packets {
            if let DeferredPacket::Tcp { prefix, payload, .. } = packet {
                self.flows.compact_unowned_tcp_payload(prefix, payload);
            }
        }
    }

    /// Reclaims a split TCP payload after a local send stalls and TCP has released its write.
    #[doc(hidden)]
    pub fn compact_unowned_tcp_payload(&self, prefix: &[u8], payload: &mut Bytes) {
        self.flows.compact_unowned_tcp_payload(prefix, payload);
    }

    /// Transfers the datagram's existing memory credit to a driver retaining the packet after dequeue.
    #[doc(hidden)]
    pub fn poll_outbound_for_device(&mut self) -> Option<(Bytes, u64, Option<MemoryLease>)> {
        if let Some((packet, sequence)) = self.outbound.pop_front() { return Some((packet, sequence, None)); }
        match self.deferred_packets.pop_front()? {
            DeferredPacket::Datagram { packet, sequence, memory } => Some((packet, sequence, Some(memory))),
            DeferredPacket::Encoded { packet, sequence } => Some((packet, sequence, None)),
            DeferredPacket::Tcp { prefix, payload, sequence } => {
                let packet = if self.mobile {
                    join_ip_tcp_packet(&mut BytesMut::new(), &prefix, &payload, || 0)
                } else {
                    join_ip_tcp_packet(&mut self.tx_slab, &prefix, &payload, || STANDARD_SLAB_BYTES)
                };
                Some((packet, sequence, None))
            }
        }
    }

    /// Removes the next outbound packet in scatter-gather `(head, payload)` form
    /// together with its monotonic enqueue sequence and any datagram memory lease.
    /// When `payload` is empty, `head` contains the complete contiguous IP frame.
    #[doc(hidden)]
    pub fn poll_outbound_parts_for_device(&mut self) -> Option<(Bytes, Bytes, u64, Option<MemoryLease>)> {
        if let Some((packet, sequence)) = self.outbound.pop_front() {
            return Some((packet, Bytes::new(), sequence, None));
        }
        match self.deferred_packets.pop_front()? {
            DeferredPacket::Datagram { packet, sequence, memory } => Some((packet, Bytes::new(), sequence, Some(memory))),
            DeferredPacket::Encoded { packet, sequence } => Some((packet, Bytes::new(), sequence, None)),
            DeferredPacket::Tcp { prefix, payload, sequence } => Some((prefix, payload, sequence, None)),
        }
    }

    #[must_use]
    pub fn pending_outbound_packets(&self) -> usize { self.outbound.len() + self.deferred_packets.len() }

    /// Releases encoder storage and compacts oversized queues and flow tables between bursts.
    pub fn release_idle_packet_storage(&mut self) {
        self.timers.reclaim_empty_slot_storage();
        self.tx_slab = BytesMut::new();
        if self.deferred_acks.is_empty() { self.deferred_acks = FxHashMap::default(); }
        else { reclaim_sparse_map(&mut self.deferred_acks, RETAINED_OUTBOUND_PACKETS); }
        let deferred_target = self.deferred_packets.len().max(RETAINED_OUTBOUND_PACKETS);
        if self.deferred_packets.capacity() > deferred_target.saturating_mul(2) {
            self.deferred_packets.shrink_to(deferred_target);
        }
        let outbound_target = self.outbound.len().max(RETAINED_OUTBOUND_PACKETS);
        if self.outbound.capacity() > outbound_target.saturating_mul(2) {
            self.outbound.shrink_to(outbound_target);
        }
        if self.transmit_scratch.is_empty() && self.transmit_scratch.capacity() > 2 * RETAINED_OUTBOUND_PACKETS {
            self.transmit_scratch.shrink_to(RETAINED_OUTBOUND_PACKETS);
        }
        if self.batch_timer_updates.is_empty() && self.batch_timer_updates.capacity() > 2 * RETAINED_TIMER_EVENTS {
            self.batch_timer_updates.shrink_to(RETAINED_TIMER_EVENTS);
        }
        let event_target = self.events.len().max(RETAINED_SHARD_EVENTS);
        if self.events.capacity() > event_target.saturating_mul(2) {
            self.events.shrink_to(event_target);
        }
        let retained_flows = if self.mobile
            && matches!(&self.flows, FlowTable::Inline(_))
            && self.governor.pressure() != MemoryPressure::Normal
        {
            RETAINED_MOBILE_INLINE_FLOW_SLOTS
        } else {
            RETAINED_TCP_FLOW_SLOTS
        };
        let flow_target = self.flows.len().max(retained_flows);
        if self.flows.capacity() > flow_target.saturating_mul(2) {
            self.flows.shrink_to(flow_target);
        }
        self.passive_flows.shrink_excess(RETAINED_TCP_FLOW_SLOTS);
        self.receive_window_waiters.shrink_excess(RETAINED_WINDOW_WAITERS);
        self.reclaim_window_waiter_scratch();
        self.retired_generations.shrink_excess();
        if self.mobile && self.device_blocked_since_ms.is_none()
            && self.pending_outbound_packets() == 0
        {
            let mut released = (self.governor.pressure() != MemoryPressure::Normal)
                .then(|| self.governor.empty_lease());
            self.flows.for_each_mut(|flow| {
                if released.is_some() { flow.release_drained_receive_storage(); }
                flow.release_idle_send_storage(released.as_mut());
            });
        }
    }

    /// Satisfies mobile TCP memory demand using idle flows' unused send reservations.
    /// Device-owned datagrams, queued writes and outstanding TCP segments retain their credit.
    #[doc(hidden)]
    pub fn release_idle_tcp_reservations(&mut self) {
        if !self.mobile { return; }
        let mut released = self.governor.empty_lease();
        self.flows.for_each_mut(|flow| flow.donate_idle_send_reservation(&mut released));
    }

    /// Collapses pure ACKs and defers contiguous TCP packet construction while output is blocked.
    pub fn set_device_output_blocked(&mut self, blocked: bool) {
        if self.device_blocked_since_ms.is_some() != blocked {
            self.note_device_output_state(blocked, self.timers.now());
        }
    }

    /// Records a device readiness transition or an accepted prefix during a partial write.
    #[doc(hidden)]
    pub fn note_device_output_state(&mut self, blocked: bool, now_ms: u64) {
        let was_blocked = self.device_blocked_since_ms.is_some();
        self.device_blocked_since_ms = blocked.then_some(now_ms);
        if blocked && !was_blocked && self.split_tcp_output {
            self.compact_waiting_tcp_payloads();
        }
        if was_blocked && !blocked {
            if self.deferred_packets.is_empty() && self.deferred_packets.capacity() > 2 * RETAINED_OUTBOUND_PACKETS {
                self.deferred_packets.shrink_to(RETAINED_OUTBOUND_PACKETS);
            }
            let mut acknowledgements = std::mem::take(&mut self.deferred_acks);
            for (tuple, ack) in acknowledgements.drain() {
                self.emit_raw(tuple, &ack.profile, RawTcpSegment {
                    sequence: ack.sequence,
                    acknowledgment: ack.acknowledgment,
                    flags: TcpFlags::ACK,
                    window: ack.window,
                    options: ack.options.as_slice(),
                    payload: Bytes::new(),
                });
            }
            let capacity = acknowledgements.capacity();
            if capacity <= RETAINED_DEFERRED_ACKS
                || (self.mobile
                    && capacity <= self.flows.len().saturating_mul(2)
                    && self.governor.pressure() == MemoryPressure::Normal)
            {
                self.deferred_acks = acknowledgements;
            }
        }
    }

    /// Returns the wrapping sequence of the last packet appended to the shared transmit queue.
    #[must_use]
    pub fn outbound_packet_sequence(&self) -> u64 {
        self.metrics.packets_tx.load(Ordering::Relaxed)
    }

    /// Signals that reset cleanup must run before another packet can reuse its tuple.
    #[doc(hidden)]
    #[must_use]
    pub fn has_pending_reset(&self) -> bool { self.reset_pending }

    #[must_use]
    pub fn poll_event(&mut self) -> Option<ShardEvent> {
        self.poll_event_for_adapter().map(|(event, _)| event)
    }

    /// Includes the output range belonging to a reset, even if its TCB has retired.
    #[doc(hidden)]
    #[must_use]
    pub fn poll_event_for_adapter(&mut self) -> Option<(ShardEvent, Option<ResetOutput>)> {
        let queued = self.events.pop_front()?;
        if self.events.is_empty() { self.reset_pending = false; }
        let (event, output) = queued.into_parts();
        let bytes = match &event {
            ShardEvent::Udp { payload, .. } => payload.len(),
            ShardEvent::Icmp { body, .. } => body.len(),
            ShardEvent::FlowError(..) => 0,
            ShardEvent::Reset(id) => {
                if let Some(flow) = self.flows.get_mut(&id.flow) {
                    flow.set_awaiting_own_reset(flow.generation() != id.generation);
                }
                return Some((event, output));
            }
            _ => return Some((event, output)),
        };
        let charge = bytes + std::mem::size_of::<QueuedEvent>();
        self.inbound_event_memory.shrink_to(self.inbound_event_memory.reserved() - charge);
        Some((event, None))
    }

    // Lifecycle events are always delivered. Bound packet-derived datagrams and
    // diagnostics, including empty datagrams, until the driver takes ownership.
    fn reserve_inbound_event(&mut self, bytes: usize) -> bool {
        let charged = self.inbound_event_memory.reserved()
            .saturating_add(std::mem::size_of::<QueuedEvent>()).saturating_add(bytes);
        if self.inbound_event_memory.resize(charged).is_ok() { return true; }
        self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// Removes the next event when it satisfies the predicate.
    #[must_use]
    pub fn poll_event_if(&mut self, predicate: impl FnOnce(&ShardEvent) -> bool) -> Option<ShardEvent> {
        if self.events.front().is_some_and(|event| event.matches(predicate)) { self.poll_event() } else { None }
    }

    pub fn handle_packet(&mut self, raw: &[u8], now_ms: u64) {
        self.handle_packet_inner(raw, None, now_ms);
    }

    pub fn handle_packet_bytes(&mut self, raw: Bytes, now_ms: u64) {
        if self.mobile {
            self.handle_packet(&raw, now_ms);
        } else {
            with_retainable_frame(raw, |data, owned| self.handle_packet_inner(data, owned, now_ms));
        }
    }

    /// Collects updated TCP timer deadlines during a receive batch.
    pub fn begin_receive_batch(&mut self) {
        self.receiving_batch = true;
    }

    /// Applies the final TCP deadlines for the receive batch.
    pub fn finish_receive_batch(&mut self) {
        self.receiving_batch = false;
        let mut updates = std::mem::take(&mut self.batch_timer_updates);
        for tuple in updates.drain(..) {
            if let Some(flow) = self.flows.get_mut(&tuple)
                && std::mem::take(&mut flow.pending_shard_timer_update)
            {
                let deadline = flow.next_deadline();
                Self::reschedule(&mut self.timers, tuple, flow, deadline);
            }
        }
        self.batch_timer_updates = updates;
    }

    fn handle_packet_inner(&mut self, raw: &[u8], owned: Option<&Bytes>, now_ms: u64) {
        add_packet_counter(&self.metrics.packets_rx, 1);
        add_packet_counter(&self.metrics.bytes_rx, raw.len() as u64);
        let Some(packet) = IpPacket::parse(raw) else {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel); return;
        };
        if packet.is_fragment() {
            if let Some((header, payload)) = self.reassemble_fragment(&packet, now_ms) {
                self.handle_reassembled_transport(&header, payload, now_ms);
            }
        } else {
            // A retained device frame can pin its shared allocation long after adjacent frames are read.
            let owned = if packet.header.protocol == 6 { owned } else { None };
            self.handle_transport(&packet.header, packet.payload, owned, now_ms);
        }
    }

    #[doc(hidden)]
    pub fn note_ingress_queue_drop(&self) {
        self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Reassembles a fragment on its netif owner before choosing the transport worker.
    #[doc(hidden)]
    pub fn reassemble_for_dispatch(&mut self, packet: &IpPacket<'_>, wire_len: usize, now_ms: u64) -> Option<Bytes> {
        self.reassemble_for_dispatch_with_hop_limit(packet, wire_len, now_ms).map(|(payload, _)| payload)
    }

    /// Returns the reassembled payload and the TTL / Hop Limit from the offset-zero fragment.
    #[doc(hidden)]
    pub fn reassemble_for_dispatch_with_hop_limit(&mut self, packet: &IpPacket<'_>, wire_len: usize, now_ms: u64) -> Option<(Bytes, u8)> {
        self.reassemble_for_dispatch_with_header(packet, wire_len, now_ms)
            .map(|(header, payload)| (payload, header.hop_limit))
    }

    /// Returns the offset-zero header with the combined ECN field and the complete fragmentable
    /// part, before parsing final IPv6 extension headers or selecting a transport worker.
    #[doc(hidden)]
    pub fn reassemble_for_dispatch_with_header(&mut self, packet: &IpPacket<'_>, wire_len: usize, now_ms: u64) -> Option<(IpHeader, Bytes)> {
        add_packet_counter(&self.metrics.packets_rx, 1);
        add_packet_counter(&self.metrics.bytes_rx, wire_len as u64);
        self.reassemble_fragment(packet, now_ms)
    }

    /// Receives into a logical interface's reassembly bucket and accounts for this physical frame once.
    #[doc(hidden)]
    pub fn reassemble_shared_for_dispatch(&self, fragments: &SharedFragmentReassembler,
        packet: &IpPacket<'_>, wire_len: usize, now_ms: u64) -> (Option<(IpHeader, Bytes)>, Option<u64>) {
        // Shared access permits concurrent callers. Each physical frame must
        // contribute exactly once even when their counter updates overlap.
        self.metrics.packets_rx.fetch_add(1, Ordering::Release);
        self.metrics.bytes_rx.fetch_add(wire_len as u64, Ordering::Release);
        let (outcome, capacity_drop, next) = fragments.ingest(packet, now_ms);
        (self.finish_fragment(packet, outcome, capacity_drop), next)
    }

    fn reassemble_fragment(&mut self, packet: &IpPacket<'_>, now_ms: u64) -> Option<(IpHeader, Bytes)> {
        self.expire_fragments(now_ms);
        let before = self.fragments.stats().capacity_dropped;
        let outcome = self.fragments.ingest_after_expiration(packet, now_ms);
        self.finish_fragment(packet, outcome, self.fragments.stats().capacity_dropped != before)
    }

    fn finish_fragment(&self, packet: &IpPacket<'_>, outcome: FragmentIngest, capacity_drop: bool) -> Option<(IpHeader, Bytes)> {
        match outcome {
            FragmentIngest::Reassembled { payload, first } => Some((first.restore(packet.header), Bytes::from(payload))),
            FragmentIngest::Buffered => None,
            FragmentIngest::Dropped => {
                let counter = if capacity_drop {
                    &self.metrics.resource_dropped
                } else {
                    &self.metrics.malformed_dropped
                };
                counter.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Resolves the transport span of a completed datagram before choosing its worker.
    #[doc(hidden)]
    pub fn resolve_reassembled_transport(&self, mut header: IpHeader, payload: Bytes) -> Option<(IpHeader, Bytes)> {
        if header.version() != IpVersion::V6 || !matches!(header.protocol, 43 | 60) { return Some((header, payload)); }
        let Some((upper, skipped)) = ipv6_fragmentable_header(header.protocol, &payload) else {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if skipped == 0 { return Some((header, payload)); }
        header.protocol = upper;
        // A forwarded datagram is charged for the visible transport span.
        Some((header, compact_bytes(payload.slice(skipped..))))
    }

    #[doc(hidden)]
    pub fn handle_reassembled_transport(&mut self, header: &IpHeader, payload: Bytes, now_ms: u64) {
        if let Some((header, payload)) = self.resolve_reassembled_transport(*header, payload) {
            with_retainable_frame(payload, |data, owned| self.handle_transport(&header, data, owned, now_ms));
        }
    }

    /// Classifies an ingress packet for dispatch. Normal validation still runs on the owning worker.
    #[doc(hidden)]
    #[must_use]
    pub fn tcp_dispatch_key(header: &IpHeader, payload: &[u8]) -> Option<(FlowTuple, bool)> {
        if header.protocol == 6 {
            let fixed = payload.first_chunk::<20>()?;
            let header_len = usize::from(fixed[12] >> 4) * 4;
            if header_len < 20 || header_len > payload.len() { return None; }
            let source_port = u16::from_be_bytes([fixed[0], fixed[1]]);
            let destination_port = u16::from_be_bytes([fixed[2], fixed[3]]);
            let flags = TcpFlags(u16::from_be_bytes([fixed[12], fixed[13]]) & 0x01ff);
            let key = FlowTuple::new(IpEndpoint::new(header.destination, destination_port),
                IpEndpoint::new(header.source, source_port));
            let open = flags.contains(TcpFlags::SYN) && !flags.contains(TcpFlags::ACK)
                && !flags.contains(TcpFlags::RST);
            return Some((key, open));
        }
        let is_ptb = match header.protocol {
            1 => payload.starts_with(&[3, 4]),
            58 => payload.starts_with(&[2, 0]),
            _ => false,
        };
        if !is_ptb { return None; }
        parse_embedded_tcp(payload.get(8..)?, header.version()).map(|quote| (quote.tuple, false))
    }

    /// Extracts the flow tuple of an unfragmented non-SYN TCP packet without
    /// recomputing the IPv4 header checksum. Callers may only use this to skip
    /// cross-queue lookup when the shard already owns the flow; full IP/TCP
    /// validation still runs inside `handle_packet_bytes`.
    #[doc(hidden)]
    #[must_use]
    pub fn fast_local_tcp_flow(raw: &[u8]) -> Option<FlowTuple> {
        let first = *raw.first()?;
        let (source, destination, payload) = match first >> 4 {
            4 => {
                let header_len = usize::from(first & 0x0f) * 4;
                if header_len < 20 || raw.len() < header_len { return None; }
                let total_len = usize::from(read_u16(raw, 2)?);
                if total_len < header_len || total_len > raw.len() { return None; }
                if (read_u16(raw, 6)? & 0x3fff) != 0 || *raw.get(9)? != 6 { return None; }
                (IpAddress::V4(read_array(raw, 12)?), IpAddress::V4(read_array(raw, 16)?), raw.get(header_len..total_len)?)
            }
            6 => {
                if raw.len() < 40 || *raw.get(6)? != 6 { return None; }
                let total_len = 40_usize.checked_add(usize::from(read_u16(raw, 4)?))?;
                if total_len > raw.len() { return None; }
                (IpAddress::V6(read_array(raw, 8)?), IpAddress::V6(read_array(raw, 24)?), raw.get(40..total_len)?)
            }
            _ => return None,
        };
        let fixed = payload.first_chunk::<20>()?;
        let header_len = usize::from(fixed[12] >> 4) * 4;
        if header_len < 20 || header_len > payload.len() { return None; }
        let flags = TcpFlags(u16::from_be_bytes([fixed[12], fixed[13]]) & 0x01ff);
        if flags.contains(TcpFlags::SYN) && !flags.contains(TcpFlags::ACK) && !flags.contains(TcpFlags::RST) {
            return None;
        }
        let source_port = u16::from_be_bytes([fixed[0], fixed[1]]);
        let destination_port = u16::from_be_bytes([fixed[2], fixed[3]]);
        Some(FlowTuple::new(IpEndpoint::new(destination, destination_port), IpEndpoint::new(source, source_port)))
    }

    /// Returns true if this shard already holds the active routing guard for `tuple`.
    #[doc(hidden)]
    #[must_use]
    pub fn has_local_tcp_route(&self, tuple: &FlowTuple) -> bool {
        self.flows.get(tuple).is_some_and(|flow| flow.route_guard.is_some())
            || self.time_wait.has_route(tuple)
    }

    /// Keeps a routing claim alive for the installed TCP incarnation and its TIME-WAIT interval.
    #[doc(hidden)]
    pub fn hold_tcp_route(&mut self, tuple: &FlowTuple, guard: Arc<dyn std::any::Any + Send + Sync>) {
        if let Some(flow) = self.flows.get_mut(tuple) { flow.route_guard = Some(guard); }
        else if self.time_wait.get(tuple).is_some() { self.time_wait.hold_route(tuple, guard); }
        else { self.send_floors.hold_route(tuple, guard); }
    }

    fn handle_transport(&mut self, header: &IpHeader, payload: &[u8], owned: Option<&Bytes>, now_ms: u64) {
        match header.protocol {
            6 => self.handle_tcp(header, payload, owned, now_ms),
            17 => self.handle_udp(header, payload, owned),
            1 if matches!(header.source, IpAddress::V4(_)) => self.handle_icmp(header, payload, owned, now_ms),
            58 if matches!(header.source, IpAddress::V6(_)) => self.handle_icmp(header, payload, owned, now_ms),
            1 | 58 => { self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel); }
            // Includes valid IPv6 No Next Header and protocols the stack does not implement.
            _ => {}
        }
    }

    fn handle_udp(&mut self, header: &IpHeader, payload: &[u8], owned: Option<&Bytes>) {
        let Some(datagram) = UdpDatagram::parse(header.source, header.destination, payload, self.config.verify_checksums) else {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel); return;
        };
        let flow = FlowTuple::new(IpEndpoint::new(header.destination, datagram.destination_port),
            IpEndpoint::new(header.source, datagram.source_port));
        if !self.reserve_inbound_event(datagram.payload.len()) { return; }
        let payload = owned.and_then(|raw| slice_payload(raw, datagram.payload)).unwrap_or_else(|| Bytes::copy_from_slice(datagram.payload));
        self.events.push_back(QueuedEvent::Event(ShardEvent::Udp { flow, payload }));
    }

    fn handle_tcp(&mut self, header: &IpHeader, payload: &[u8], owned: Option<&Bytes>, now_ms: u64) {
        let Some(segment) = TcpSegment::parse(header.source, header.destination, payload, false) else {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel); return;
        };
        let tuple = FlowTuple::new(IpEndpoint::new(header.destination, segment.destination_port),
            IpEndpoint::new(header.source, segment.source_port));
        if !tuple.has_usable_tcp_addresses() {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let new_output_limit = self.new_tcp_output_limit();
        let flow = self.flows.get_mut(&tuple);
        if self.config.verify_checksums {
            let checksum = if let Some(flow) = flow.as_deref()
                && let Ok(length) = u16::try_from(payload.len())
            {
                // Reversing the two addresses leaves the pseudo-header sum unchanged.
                let base = flow.ip_transmit_profile().tcp_pseudo_header_base;
                checksum_with_pseudo_header(base + u32::from(length), payload)
            } else {
                transport_checksum(header.source, header.destination, 6, payload)
            };
            if checksum != 0 {
                self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        if segment.flags.contains(TcpFlags::SYN) && segment.flags.contains(TcpFlags::RST) {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        if let Some(flow) = flow {
            if flow.state() == TcpState::Closed && segment.flags.contains(TcpFlags::SYN) && !segment.flags.contains(TcpFlags::ACK) {
                // A listener can accept the retried SYN once its predecessor's unread tail is released.
                if self.lookup_listener(tuple.local).is_none() {
                    let profile = self.config.default_profile;
                    self.send_unmatched_rst(header, &segment, &profile);
                }
                return;
            }
            let source = owned.map_or(ReceivePayloadSource::Borrowed, ReceivePayloadSource::Frame);
            let input_result = flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| {
                flow.on_segment_with_payload(&segment, source, now_ms)
            });
            if input_result == Err(TcpFlowError::Budget) {
                self.metrics.resource_dropped.fetch_add(1, Ordering::AcqRel);
            }
            let diagnostic = input_result.err().map(|error|
                ShardEvent::FlowError(FlowEvent { flow: tuple, generation: flow.generation() }, error));
            let changes = Self::collect_flow_changes(
                flow, tuple, &mut self.timers, &mut self.receive_window_waiters,
                &self.transmit_scratch, &mut self.event_scratch,
                (self.receiving_batch && !segment.payload.is_empty()).then_some(&mut self.batch_timer_updates),
            );
            if let Some(event) = diagnostic && self.reserve_inbound_event(0) { self.events.push_back(QueuedEvent::Event(event)); }
            self.publish_flow_changes(tuple, &changes, now_ms);
            return;
        }
        // Device input may be dispatched before the timeout pass for this same clock tick.
        self.expire_time_wait(now_ms);
        if segment.flags.contains(TcpFlags::SYN) && !segment.flags.contains(TcpFlags::ACK) {
            self.handle_new_syn(header, &segment, tuple, now_ms);
            return;
        }
        if let Some((record, reply)) = self.time_wait.get_with_reply(&tuple) {
            self.reply_in_time_wait(tuple, &segment, record, reply, now_ms);
        } else if !segment.flags.contains(TcpFlags::RST) {
            let profile = self.config.default_profile;
            self.send_unmatched_rst(header, &segment, &profile);
        }
    }


    fn reply_in_time_wait(&mut self, tuple: FlowTuple, segment: &TcpSegment<'_>, record: TimeWaitRecord,
        mut reply: Option<TimeWaitReply>, now_ms: u64,
    ) {
        if segment.flags.contains(TcpFlags::RST) || (segment.payload.is_empty() && !segment.flags.contains(TcpFlags::FIN)) {
            return;
        }
        // Retirement preserves the timestamp negotiation of the original flow.
        let new_timestamp = if let Some(recent) = reply.and_then(|r| r.timestamp) {
            let Some(value) = crate::tcp::segment_timestamp(segment) else { return; };
            Some((recent, value))
        } else {
            None
        };
        // Only the FIN which closed this incarnation restarts its TIME-WAIT.
        if crate::tcp::repeats_closing_fin(segment, record.next_acknowledgment) {
            // Apply the same serial-clock and idle rules as a live flow before
            // restarting TIME-WAIT. A delayed copy still gets the current final ACK.
            if new_timestamp.is_none_or(|(old, new)| SeqNum(old).distance_to(SeqNum(new)).is_some()
                || now_ms.saturating_sub(record.inserted_at_ms) >= crate::tcp::PAWS_IDLE_MS) {
                if let (Some(reply), Some((_, new))) = (&mut reply, new_timestamp) {
                    reply.timestamp = Some(new);
                }
                let refreshed = TimeWaitRecord {
                    expires_at_ms: now_ms.saturating_add(self.config.time_wait_ms),
                    inserted_at_ms: now_ms,
                    ..record
                };
                self.register_time_wait(tuple, refreshed, reply);
            }
        }
        let timestamp = reply.and_then(|reply| reply.timestamp);
        let profile = reply.map_or_else(|| {
            let profile = self.lookup_listener(tuple.local).map_or(&self.config.default_profile, |listener| &listener.profile.fingerprint);
            IpTransmitProfile::from_tcp(tuple, profile)
        }, |reply| reply.profile.with_tcp_checksum(tuple));
        let tsval = u32::try_from(now_ms & u64::from(u32::MAX)).unwrap_or_default();
        // This connection already negotiated its options with the peer.
        let options = timestamp.map_or_else(StackOptions::new, |echo| StackOptions::timestamp(tsval, echo));
        self.emit_transmit(tuple, &profile, TcpTransmit {
            sequence: record.next_sequence, acknowledgment: record.next_acknowledgment,
            flags: TcpFlags::ACK, window: 0, options, payload: Bytes::new(),
        });
    }

    fn replace_time_wait(&mut self, tuple: FlowTuple) {
        let _ = self.time_wait.remove_with_timer(&tuple);
        let _ = self.send_floors.remove_with_timer(&tuple);
    }

    fn handle_new_syn(&mut self, header: &IpHeader, segment: &TcpSegment<'_>, tuple: FlowTuple, now_ms: u64) {
        if let Some(record) = self.time_wait.get(&tuple).filter(|record| record.expires_at_ms > now_ms)
            && record.next_acknowledgment.distance_to(SeqNum(segment.sequence)).is_none()
        {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let local = tuple.local;
        let Some(listener) = self.lookup_listener(local).cloned() else {
            let profile = self.config.default_profile; self.send_unmatched_rst(header, segment, &profile);
            return;
        };
        if self.passive_flows.len() >= self.config.budget.max_half_open_syn
            || self.flows.len() >= self.config.budget.max_tcp_flows
            || self.governor.pressure() == MemoryPressure::Full
        {
            self.metrics.connections_rejected.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let initial = self.fresh_iss(tuple, now_ms);
        let init = FlowInit {
            tuple,
            initial_sequence: initial,
            budget: self.config.budget,
            governor: &self.governor,
            algorithm: self.config.congestion_algorithm(),
            link_mtu: self.tcp_link_mtu,
            now_ms,
        };
        match TcpFlow::new_passive_with_transmit_buffer(&init, || Arc::clone(&listener.profile), segment, Some(&mut self.transmit_scratch)) {
            Ok(mut flow) => {
                flow.passive_listener = Some(listener);
                self.replace_time_wait(tuple);
                self.passive_flows.insert(tuple);
                self.install_flow(tuple, flow, now_ms);
            }
            Err(error) => {
                self.metrics.note_admission_failure(&error);
                self.metrics.resource_dropped.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    fn handle_icmp(&mut self, header: &IpHeader, payload: &[u8], owned: Option<&Bytes>, now_ms: u64) {
        let Some(message) = IcmpMessage::parse(header.source, header.destination, payload, self.config.verify_checksums) else {
            self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel); return;
        };
        let is_ptb = (header.protocol == 1 && message.message_type == 3 && message.code == 4)
            || (header.protocol == 58 && message.message_type == 2 && message.code == 0);
        let new_output_limit = self.new_tcp_output_limit();
        if is_ptb
            && let Some(mtu) = message.packet_too_big_mtu()
            && let Some(quote) = parse_embedded_tcp(message.body, header.version())
            && let Some(flow) = self.flows.get_mut(&quote.tuple)
            && flow.on_quoted_packet_too_big(mtu as usize, quote.sequence, quote.packet_len)
        {
            self.metrics.pmtu_updates.fetch_add(1, Ordering::AcqRel);
            flow.capture_transmits(&mut self.transmit_scratch, new_output_limit, |flow| {
                flow.retry_after_mtu_drop(quote.sequence, now_ms);
                flow.pump(now_ms);
            });
            self.after_flow(quote.tuple, now_ms);
        }
        if !self.reserve_inbound_event(message.body.len()) { return; }
        self.events.push_back(QueuedEvent::Event(ShardEvent::Icmp {
            source: IpEndpoint::new(header.source, 0), destination: IpEndpoint::new(header.destination, 0),
            message_type: message.message_type, code: message.code, rest_of_header: message.rest_of_header,
            ttl: header.hop_limit,
            body: owned.and_then(|raw| slice_payload(raw, message.body)).unwrap_or_else(|| Bytes::copy_from_slice(message.body)),
        }));
    }

    #[must_use]
    pub fn next_timer_deadline(&self) -> Option<u64> {
        [
            self.timers.next_deadline(),
            self.fragments.next_expiration(),
            self.time_wait.next_expiration(),
            self.send_floors.next_expiration(),
        ].into_iter().flatten().min()
    }

    #[doc(hidden)]
    pub fn reject_offload_packet(&self) {
        self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel);
    }

    fn expire_time_wait(&mut self, now_ms: u64) {
        if self.time_wait.next_expiration().is_some_and(|deadline| deadline <= now_ms) {
            self.time_wait.expire_up_to(now_ms);
            if let Some(live) = self.metrics.live.get() {
                live.time_wait.store(self.time_wait.len(), Ordering::Release);
            }
        }
    }

    pub fn advance_time(&mut self, now_ms: u64) {
        self.expire_fragments(now_ms);
        self.expire_time_wait(now_ms);
        self.send_floors.expire_up_to(now_ms);
        if now_ms == self.timers.now() {
            return;
        }
        if now_ms >= self.parked_reservation_scan_at_ms {
            self.reclaim_parked_reservations(now_ms);
        }
        self.timers.advance_to_into(now_ms, &mut self.expired_timers);
        if self.expired_timers.is_empty() { return; }
        let mut expired = std::mem::take(&mut self.expired_timers);
        for (id, event) in expired.drain(..) {
            match event {
                TimerEvent::Flow(tuple) => {
                    if let Some(flow) = self.flows.get_mut(&tuple)
                        && flow.shard_timer.is_some_and(|scheduled| scheduled.id() == id)
                    {
                        flow.shard_timer = None;
                        let blocked_since = self.device_blocked_since_ms;
                        flow.capture_transmits(&mut self.transmit_scratch, None, |flow| {
                            if let Some(since) = blocked_since {
                                flow.on_timer_output_blocked(now_ms, since);
                            } else {
                                flow.on_timer(now_ms);
                            }
                        });
                        let changes = Self::collect_flow_changes(
                            flow, tuple, &mut self.timers, &mut self.receive_window_waiters,
                            &self.transmit_scratch, &mut self.event_scratch, None,
                        );
                        self.publish_flow_changes(tuple, &changes, now_ms);
                    }
                }
            }
        }
        if expired.capacity() > 2 * RETAINED_TIMER_EVENTS { expired.shrink_to(RETAINED_TIMER_EVENTS); }
        self.expired_timers = expired;
    }

    fn reclaim_parked_reservations(&mut self, now_ms: u64) {
        self.parked_reservation_scan_at_ms = now_ms.saturating_add(PARKED_RESERVATION_SCAN_INTERVAL_MS);
        if !self.mobile || self.device_blocked_since_ms.is_some()
            || !matches!(self.governor.pressure(), MemoryPressure::Critical | MemoryPressure::Full)
        {
            return;
        }
        // Other flows can keep the shard busy while these reservations sit unused.
        let mut released = self.governor.empty_lease();
        self.flows.for_each_mut(|flow| flow.release_parked_send_reservation(now_ms, &mut released));
    }

    fn install_flow(&mut self, tuple: FlowTuple, mut flow: TcpFlow, now_ms: u64) {
        // Caller clocks can start at a nonzero epoch. No earlier timer needs dispatch here.
        if self.timers.is_empty() && now_ms > self.timers.now() {
            self.timers.advance_to_into(now_ms, &mut self.expired_timers);
        }
        let generation = self.next_flow_generation;
        self.next_flow_generation = self.next_flow_generation.wrapping_add(1).max(1);
        flow.set_generation(generation);
        // A final ACK retained during device backpressure belongs to the preceding connection.
        // Give it its enqueue ID before recording the new connection's output boundary.
        if let Some(ack) = self.deferred_acks.remove(&tuple) {
            self.emit_raw(tuple, &ack.profile, RawTcpSegment {
                sequence: ack.sequence,
                acknowledgment: ack.acknowledgment,
                flags: TcpFlags::ACK,
                window: ack.window,
                options: ack.options.as_slice(),
                payload: Bytes::new(),
            });
        }
        flow.output_start = self.outbound_packet_sequence();
        flow.read_ready_on_edge = self.read_ready_on_edge;
        if self.retired_generations.contains_key(&tuple) {
            flow.set_awaiting_own_reset(true);
            let has_pending_close = self.events.iter().any(|event| event.closes_previous(tuple, generation));
            if !has_pending_close {
                self.retired_generations.remove(&tuple);
            }
        }
        let changes = Self::collect_flow_changes(
            &mut flow, tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.flows.insert(tuple, flow);
        if let Some(live) = self.metrics.live.get() {
            live.active.store(self.flows.len(), Ordering::Release);
            live.half_open.store(self.passive_flows.len(), Ordering::Release);
            live.time_wait.store(self.time_wait.len(), Ordering::Release);
        }
        self.publish_flow_changes(tuple, &changes, now_ms);
    }

    fn after_flow(&mut self, tuple: FlowTuple, now_ms: u64) {
        let Some(flow) = self.flows.get_mut(&tuple) else { return };
        let changes = Self::collect_flow_changes(
            flow, tuple, &mut self.timers, &mut self.receive_window_waiters,
            &self.transmit_scratch, &mut self.event_scratch, None,
        );
        self.publish_flow_changes(tuple, &changes, now_ms);
    }

    fn collect_flow_changes(flow: &mut TcpFlow, tuple: FlowTuple,
        timers: &mut HierarchicalTimerWheel<TimerEvent>, receive_window_waiters: &mut FlowTupleSet,
        transmits: &[TcpTransmit], events: &mut Vec<TcpEvent>,
        timer_updates: Option<&mut Vec<FlowTuple>>,
    ) -> FlowChanges {
        debug_assert!(!flow.has_queued_transmits());
        events.clear();
        flow.drain_events_into(events);
        let state = flow.state();
        let waiting = flow.waiting_receive_window && state.accepts_payload();
        if waiting != flow.registered_waiting_receive_window {
            if waiting { receive_window_waiters.insert(tuple); } else { receive_window_waiters.remove(&tuple); }
            flow.registered_waiting_receive_window = waiting;
        }
        let retirement = match (state, flow.readable_bytes() == 0) {
            (TcpState::TimeWait, true) => FlowRetirement::TimeWait {
                next_sequence: flow.next_sequence(),
                next_acknowledgment: flow.next_acknowledgment(),
            },
            (TcpState::Closed, true) => FlowRetirement::Closed,
            _ => FlowRetirement::Keep,
        };
        let flow_survives = matches!(retirement, FlowRetirement::Keep);
        if let Some(updates) = timer_updates && flow_survives {
            if !flow.pending_shard_timer_update && flow.shard_timer.map(ShardTimer::deadline) != flow.next_deadline() {
                flow.pending_shard_timer_update = true;
                updates.push(tuple);
            }
        } else {
            let deadline = if flow_survives { flow.next_deadline() } else { None };
            Self::reschedule(timers, tuple, flow, deadline);
        }
        let profile = (!transmits.is_empty()).then(|| flow.ip_transmit_profile());
        FlowChanges { generation: flow.generation(), output_start: flow.output_start, profile, retirement }
    }

    fn publish_flow_changes(&mut self, tuple: FlowTuple, changes: &FlowChanges, now_ms: u64) {
        if let Some(profile) = &changes.profile {
            if self.transmit_scratch.len() > 1 {
                let mut transmits = std::mem::take(&mut self.transmit_scratch);
                for transmit in transmits.drain(..) { self.emit_transmit(tuple, profile, transmit); }
                self.transmit_scratch = transmits;
            } else if let Some(transmit) = self.transmit_scratch.pop() {
                self.emit_transmit(tuple, profile, transmit);
            }
        }
        // Backpressure also defers TCP payloads for contiguous-output devices.
        if self.device_blocked_since_ms.is_some() && !self.deferred_packets.is_empty()
            && self.event_scratch.contains(&TcpEvent::WriteReady)
        {
            self.compact_waiting_tcp_payloads();
        }
        let mut reset_output = None;
        for event in self.event_scratch.drain(..) {
            if event == TcpEvent::Connected {
                self.passive_flows.remove(&tuple);
                if let Some(live) = self.metrics.live.get() {
                    live.half_open.store(self.passive_flows.len(), Ordering::Release);
                }
                if self.retired_generations.get(&tuple).is_some_and(|retired| retired != changes.generation) {
                    let has_pending_close = self.events.iter().any(|event| event.closes_previous(tuple, changes.generation));
                    if !has_pending_close {
                        self.retired_generations.remove(&tuple);
                    }
                }
            }
            let id = FlowEvent { flow: tuple, generation: changes.generation };
            let event = match event {
                TcpEvent::Connected => ShardEvent::Connected(id), TcpEvent::ReadReady => ShardEvent::ReadReady(id),
                TcpEvent::WriteReady => ShardEvent::WriteReady(id), TcpEvent::PeerClosed => ShardEvent::PeerClosed(id),
                TcpEvent::Closed => ShardEvent::Closed(id), TcpEvent::Reset => {
                    self.reset_pending = true;
                    let output = ResetOutput { start: changes.output_start, end: self.metrics.packets_tx.load(Ordering::Relaxed) };
                    reset_output = Some(output);
                    self.events.push_back(QueuedEvent::reset(id, output));
                    continue;
                }
            };
            let repeated_readiness = matches!((&event, self.events.back()),
                (ShardEvent::ReadReady(next), Some(QueuedEvent::Event(ShardEvent::ReadReady(previous))))
                | (ShardEvent::WriteReady(next), Some(QueuedEvent::Event(ShardEvent::WriteReady(previous)))) if next == previous);
            if !repeated_readiness { self.events.push_back(QueuedEvent::Event(event)); }
        }
        if let Some(output) = reset_output {
            // Unread input can retain a closed flow. Stop its queued transmissions immediately.
            self.deferred_acks.remove(&tuple);
            self.retain_queued_tcp(|packet, sequence| output.retain_packet(packet, sequence, &tuple));
        }
        match changes.retirement {
            FlowRetirement::Keep => {}
            FlowRetirement::TimeWait { next_sequence, next_acknowledgment } => {
                self.retired_generations.insert(tuple, changes.generation);
                let mut retired = self.remove_flow(&tuple);
                let guard = retired.as_mut().and_then(|flow| flow.route_guard.take());
                let reply = retired.as_ref().map(|flow| TimeWaitReply {
                    timestamp: flow.negotiated_timestamp(),
                    profile: flow.ip_transmit_profile().header,
                });
                let expires = now_ms.saturating_add(self.config.time_wait_ms);
                self.register_time_wait(tuple, TimeWaitRecord {
                    next_sequence, next_acknowledgment, expires_at_ms: expires, inserted_at_ms: now_ms,
                }, reply);
                if let Some(guard) = guard { self.time_wait.hold_route(&tuple, guard); }
            }
            FlowRetirement::Closed => {
                self.retired_generations.insert(tuple, changes.generation);
                if let Some(mut flow) = self.remove_flow(&tuple) && flow.completed_last_ack() {
                    let expires = now_ms.saturating_add(self.config.time_wait_ms);
                    let record = TimeWaitRecord { next_sequence: flow.next_sequence(),
                        next_acknowledgment: flow.next_acknowledgment(), inserted_at_ms: now_ms, expires_at_ms: expires };
                    let _ = self.send_floors.insert_with_timer(tuple, record, None, None);
                    if let Some(guard) = flow.route_guard.take() { self.send_floors.hold_route(&tuple, guard); }
                }
            }
        }
    }

    fn reschedule(timers: &mut HierarchicalTimerWheel<TimerEvent>, tuple: FlowTuple, flow: &mut TcpFlow, deadline: Option<u64>) {
        if flow.shard_timer.map(ShardTimer::deadline) == deadline { return; }
        if let Some(timer) = flow.shard_timer.take() { timers.cancel(timer.id()); }
        if let Some(deadline) = deadline
            && let Ok(id) = timers.schedule_wakeup_at(deadline, TimerEvent::Flow(tuple))
        {
            flow.shard_timer = ShardTimer::new(id, deadline);
        }
    }

    fn register_time_wait(&mut self, tuple: FlowTuple, record: TimeWaitRecord, reply: Option<TimeWaitReply>) {
        let _ = self.time_wait.insert_with_timer(tuple, record, reply, None);
        if let Some(live) = self.metrics.live.get() {
            live.time_wait.store(self.time_wait.len(), Ordering::Release);
        }
    }

    fn new_tcp_output_limit(&self) -> Option<u16> {
        self.device_blocked_since_ms.map(|_| {
            u16::try_from(MAX_BLOCKED_TCP_PACKETS.saturating_sub(self.blocked_packet_count())).unwrap_or(u16::MAX)
        })
    }

    fn blocked_packet_count(&self) -> usize {
        self.pending_outbound_packets().saturating_add(self.deferred_acks.len())
    }

    fn emit_transmit(&mut self, tuple: FlowTuple, profile: &IpTransmitProfile, transmit: TcpTransmit) {
        if self.device_blocked_since_ms.is_some() {
            if transmit.flags == TcpFlags::ACK && transmit.payload.is_empty() {
                if self.blocked_packet_count() >= MAX_BLOCKED_TCP_PACKETS && !self.deferred_acks.contains_key(&tuple) {
                    self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.deferred_acks.insert(tuple, DeferredAck {
                    profile: *profile,
                    sequence: transmit.sequence,
                    acknowledgment: transmit.acknowledgment,
                    window: transmit.window,
                    options: transmit.options,
                });
                return;
            }
            // A newer TCP segment supersedes the pending ACK for this connection.
            self.deferred_acks.remove(&tuple);
        }
        self.emit_raw(tuple, profile, RawTcpSegment {
            sequence: transmit.sequence,
            acknowledgment: transmit.acknowledgment,
            flags: transmit.flags,
            window: transmit.window,
            options: transmit.options.as_slice(),
            payload: transmit.payload,
        });
    }

    #[inline]
    fn emit_raw(&mut self, tuple: FlowTuple, profile: &IpTransmitProfile, segment: RawTcpSegment<'_>) {
        let RawTcpSegment { sequence, acknowledgment, flags, window, options, payload } = segment;
        // FIN, SYN and data are recoverable by the TCP timers. Never grow the
        // packet backlog indefinitely while the device cannot accept packets.
        if self.device_blocked_since_ms.is_some() && self.blocked_packet_count() >= MAX_BLOCKED_TCP_PACKETS {
            self.metrics.resource_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let write = TcpWrite {
            source_port: tuple.local.port, destination_port: tuple.remote.port,
            sequence: sequence.0, acknowledgment: acknowledgment.0, flags, window,
            urgent_pointer: 0, options, payload: &payload,
        };
        let write = TcpWrite { window: if flags.contains(TcpFlags::RST) { 0 } else { write.window }, ..write };

        let ip_profile = &profile.header;
        let identification = ip_profile.id_mode.map_or(0, |mode| self.allocate_ip_id(mode));
        let mut header = IpHeader {
            source: tuple.local.address, destination: tuple.remote.address, protocol: 6, hop_limit: ip_profile.hop_limit,
            traffic_class: ip_profile.traffic_class, identification, dont_fragment: ip_profile.dont_fragment,
            flow_label: ip_profile.flow_label,
        };
        if !header.dont_fragment && matches!(header.source, IpAddress::V4(_)) {
            use_router_fragment_id(&mut header, Self::fragment_id(tuple.local.address, tuple.remote.address, 6));
        }
        // A mobile device may retain any accepted frame independently. Exact storage
        // keeps that owner from pinning a shared encoder allocation after dequeue.
        if (self.device_blocked_since_ms.is_some() || self.split_tcp_output) && payload.len() >= MIN_DEFERRED_TCP_PAYLOAD {
            let prefix = if self.mobile {
                write_ip_tcp_prefix_with_base(&header, &write, profile.tcp_pseudo_header_base)
            } else {
                write_ip_tcp_prefix_into_slab(&mut self.tx_slab, &header, &write, profile.tcp_pseudo_header_base, || STANDARD_SLAB_BYTES)
            };
            if let Some(prefix) = prefix {
                let mut payload = payload;
                if self.split_tcp_output && self.device_blocked_since_ms.is_some() {
                    self.flows.compact_unowned_tcp_payload(&prefix, &mut payload);
                }
                let sequence = self.count_outbound(prefix.len() + payload.len());
                self.deferred_packets.push_back(DeferredPacket::Tcp { prefix, payload, sequence });
                return;
            }
        } else if self.mobile || (!payload.is_empty() && self.device_blocked_since_ms.is_none()) {
            if let Some(packet) = write_ip_tcp_packet_with_base(&header, &write, profile.tcp_pseudo_header_base) {
                self.enqueue_outbound(packet);
                return;
            }
        } else if let Some(packet) = write_ip_tcp_packet_into_slab_with_reserve(&mut self.tx_slab, &header, &write, profile.tcp_pseudo_header_base, || STANDARD_SLAB_BYTES) {
            self.enqueue_outbound(packet);
            return;
        }
        self.metrics.malformed_dropped.fetch_add(1, Ordering::AcqRel);
    }

    fn send_unmatched_rst(&mut self, header: &IpHeader, segment: &TcpSegment<'_>, profile: &TcpFingerprintProfile) {
        let Some(reply) = TcpTransmit::closed_reply(segment) else { return };
        let tuple = FlowTuple::new(IpEndpoint::new(header.destination, segment.destination_port),
            IpEndpoint::new(header.source, segment.source_port));
        self.emit_raw(tuple, &IpTransmitProfile::from_tcp(tuple, profile), RawTcpSegment {
            sequence: reply.sequence,
            acknowledgment: reply.acknowledgment,
            flags: reply.flags,
            window: 0,
            options: &[],
            payload: Bytes::new(),
        });
    }

    fn expire_fragments(&mut self, now_ms: u64) {
        self.fragments.expire(now_ms);
    }

    fn previous_send_floor(&self, tuple: &FlowTuple, now_ms: u64) -> Option<SeqNum> {
        self.time_wait.get(tuple).or_else(|| self.send_floors.get(tuple))
            .filter(|record| record.expires_at_ms > now_ms).map(|record| record.next_sequence)
    }

    fn fresh_iss(&mut self, tuple: FlowTuple, now_ms: u64) -> SeqNum {
        let candidate = SeqNum(self.allocate_iss(tuple, now_ms));
        match self.previous_send_floor(&tuple, now_ms) {
            Some(floor) if floor.distance_to(candidate).is_none_or(|delta| delta == 0) => floor.advance(1),
            _ => candidate,
        }
    }

    fn allocate_iss(&mut self, tuple: FlowTuple, now_ms: u64) -> u32 {
        // Keep the high-water mark in caller milliseconds. Sampling the 4-us
        // clock modulo the wire sequence space works even at a large epoch.
        // The installation number advances successful opens within a single tick.
        self.isn_clock_ms = self.isn_clock_ms.max(now_ms);
        let clock = self.isn_clock_ms.wrapping_mul(250).wrapping_add(self.next_flow_generation);
        #[allow(
            clippy::cast_possible_truncation,
            reason = "RFC 6528 initial sequence number wraps modulo 2^32 using the low 32 bits of the hash and clock."
        )]
        let sequence = (self.isn_random.hash_one(tuple) as u32).wrapping_add(clock as u32);
        sequence
    }

    fn fragment_id(source: IpAddress, destination: IpAddress, protocol: u8) -> Option<u32> {
        // A keyed address hash randomizes both stripe and offset. Separate
        // worker clocks may have unrelated origins; IPv4 reuse uses a single
        // process-monotonic clock, independent of TCP and reassembly timers.
        static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        // Reassembly keys include the IPv4 protocol. Keep independent bounded
        // pools so a busy UDP path cannot consume TCP or ICMP identifiers.
        static V4: [[Mutex<Ipv4IdStripe>; 64]; 3] =
            [const { [const { Mutex::new(Ipv4IdStripe::new()) }; 64] }; 3];
        static V6: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];
        let [b0, b1, b2, b3, _, _, _, stripe] = KEY.hash_one((source, destination)).to_le_bytes();
        let base = u32::from_le_bytes([b0, b1, b2, b3]);
        let index = usize::from(stripe & 63);
        if matches!(source, IpAddress::V4(_)) {
            let pool = match protocol { 1 => 0, 6 => 1, 17 => 2, _ => return None };
            let mut ids = V4[pool][index].lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            while let Some(serial) = ids.take(now) {
                let id = base.wrapping_add(u32::from(serial)) & 0xffff;
                if id != 0 { return Some(id); }
            }
            return None;
        }
        loop {
            let id = base.wrapping_add(V6[index].fetch_add(1, Ordering::Relaxed));
            if id != 0 { return Some(id); }
        }
    }

    fn allocate_ip_id(&mut self, mode: IpIdMode) -> u32 {
        match mode {
            IpIdMode::Zero => 0,
            IpIdMode::Random => {
                let counter = self.next_ip_id;
                self.next_ip_id = self.next_ip_id.wrapping_add(1);
                let value = self.ip_id_random.hash_one(counter) % (u64::from(u16::MAX) + 1);
                u32::from(u16::try_from(value).unwrap_or(u16::MAX))
            }
            IpIdMode::PerFlowSequential => {
                let id = self.next_ip_id;
                self.next_ip_id = self.next_ip_id.wrapping_add(1);
                u32::from(id)
            }
        }
    }

}

#[derive(Clone, Copy)]
struct StageReadArgs<'a> {
    tuple: &'a FlowTuple,
    max_bytes: usize,
    checked_out: usize,
    now_ms: u64,
    report_at_limit: bool,
}

struct RawTcpSegment<'a> {
    sequence: SeqNum,
    acknowledgment: SeqNum,
    flags: TcpFlags,
    window: u16,
    options: &'a [u8],
    payload: Bytes,
}

fn valid_datagram_addresses(source: IpAddress, destination: IpAddress) -> bool {
    source.version() == destination.version() && !source.is_multicast_or_limited_broadcast() && !destination.is_unspecified()
}

// TCP and ICMP may still send an atomic packet when every fragment ID is in use.
// This keeps ACKs and other control packets moving without exposing a reused key.
fn use_router_fragment_id(header: &mut IpHeader, id: Option<u32>) {
    header.identification = id.unwrap_or(0);
    header.dont_fragment = id.is_none();
}

fn slice_payload(raw: &Bytes, payload: &[u8]) -> Option<Bytes> {
    if !can_retain_packet_payload(raw.len(), payload.len()) { return None; }
    slice_packet_payload(raw, payload)
}


fn parse_oversized_tcp_parts(head: &[u8], payload: &[u8]) -> Option<(FlowTuple, SeqNum)> {
    let frame_len = head.len().checked_add(payload.len())?;
    let (source, destination, protocol, tcp_offset, total_len) = match *head.first()? >> 4 {
        4 => {
            let header_len = usize::from(*head.first()? & 0x0f).checked_mul(4)?;
            if header_len < 20 || head.len() < header_len { return None; }
            let total_len = usize::from(read_u16(head, 2)?);
            if total_len < header_len || total_len > frame_len { return None; }
            if checksum_bytes(head.get(..header_len)?) != 0 { return None; }
            let flags_offset = read_u16(head, 6)?;
            if flags_offset & 0x3fff != 0 { return None; }
            (
                IpAddress::V4(read_array(head, 12)?),
                IpAddress::V4(read_array(head, 16)?),
                *head.get(9)?,
                header_len,
                total_len,
            )
        }
        6 => {
            if head.len() < 40 { return None; }
            let total_len = 40_usize.checked_add(usize::from(read_u16(head, 4)?))?;
            if total_len > frame_len { return None; }
            let (protocol, payload_offset, fragment_offset, more_fragments, _) =
                ipv6_upper_header(head, total_len.min(head.len()))?;
            if fragment_offset != 0 || more_fragments { return None; }
            (
                IpAddress::V6(read_array(head, 8)?),
                IpAddress::V6(read_array(head, 24)?),
                protocol,
                payload_offset,
                total_len,
            )
        }
        _ => return None,
    };
    if protocol != 6 { return None; }
    let tcp_total_len = total_len.checked_sub(tcp_offset)?;
    let tcp_head = head.get(tcp_offset..total_len.min(head.len()))?;
    let fixed = tcp_head.first_chunk::<20>()?;
    let tcp_header_len = usize::from(fixed[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp_head.len() || tcp_total_len <= tcp_header_len {
        return None;
    }
    let tuple = FlowTuple::new(
        IpEndpoint::new(source, u16::from_be_bytes([fixed[0], fixed[1]])),
        IpEndpoint::new(destination, u16::from_be_bytes([fixed[2], fixed[3]])),
    );
    let sequence = SeqNum(u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]));
    Some((tuple, sequence))
}

fn retain_tcp_packet(raw: &[u8], released: &FlowTuple, preserve_reset: bool) -> bool {
    let Some((flow, flags)) = tcp_packet_flow_and_flags(raw) else { return true };
    flow != *released || (preserve_reset && flags.contains(TcpFlags::RST))
}

fn tcp_packet_flow_and_flags(raw: &[u8]) -> Option<(FlowTuple, TcpFlags)> {
    let (source, destination, protocol, offset) = match raw.first()? >> 4 {
        4 => {
            let offset = usize::from(raw.first()? & 0x0f).checked_mul(4)?;
            if offset < 20 || checksum_bytes(raw.get(..offset)?) != 0 { return None; }
            (IpAddress::V4(read_array(raw, 12)?), IpAddress::V4(read_array(raw, 16)?), *raw.get(9)?, offset)
        }
        6 => {
            let (protocol, offset, ..) = ipv6_upper_header(raw, raw.len())?;
            (IpAddress::V6(read_array(raw, 8)?), IpAddress::V6(read_array(raw, 24)?), protocol, offset)
        }
        _ => return None,
    };
    if protocol != 6 { return None; }
    let tcp = raw.get(offset..)?;
    let tuple = FlowTuple::new(IpEndpoint::new(source, read_u16(tcp, 0)?), IpEndpoint::new(destination, read_u16(tcp, 2)?));
    Some((tuple, TcpFlags(read_u16(tcp, 12)? & 0x01ff)))
}

struct QuotedTcp {
    tuple: FlowTuple,
    sequence: SeqNum,
    packet_len: usize,
}

fn parse_embedded_tcp(raw: &[u8], expected_version: IpVersion) -> Option<QuotedTcp> {
    let (source, destination, protocol, offset, packet_len) = match (expected_version, raw.first()? >> 4) {
        (IpVersion::V4, 4) => {
            let offset = usize::from(raw.first()? & 0x0f).checked_mul(4)?;
            if offset < 20 || checksum_bytes(raw.get(..offset)?) != 0 { return None; }
            if (read_u16(raw, 6)? & 0x1fff) != 0 { return None; }
            let packet_len = usize::from(read_u16(raw, 2)?);
            (IpAddress::V4(read_array(raw, 12)?), IpAddress::V4(read_array(raw, 16)?), *raw.get(9)?, offset, packet_len)
        }
        (IpVersion::V6, 6) => {
            let (protocol, offset, fragment_offset, ..) = ipv6_upper_header(raw, raw.len())?;
            if fragment_offset != 0 { return None; }
            let packet_len = 40 + usize::from(read_u16(raw, 4)?);
            (IpAddress::V6(read_array(raw, 8)?), IpAddress::V6(read_array(raw, 24)?), protocol, offset, packet_len)
        }
        _ => return None,
    };
    if protocol != 6 || packet_len < offset + 8 { return None; }
    let tcp = raw.get(offset..)?;
    let tuple = FlowTuple::new(IpEndpoint::new(source, read_u16(tcp, 0)?), IpEndpoint::new(destination, read_u16(tcp, 2)?));
    Some(QuotedTcp { tuple, sequence: SeqNum(read_u32(tcp, 4)?), packet_len })
}

fn add_packet_counter(counter: &AtomicU64, amount: u64) -> u64 {
    // Exclusive shard paths have one writer. The shared reassembly entry uses
    // atomic read-modify-write instead; an exported metrics handle only reads.
    let updated = counter.load(Ordering::Relaxed).wrapping_add(amount);
    counter.store(updated, Ordering::Release);
    updated
}

#[cfg(test)]
mod flow_table_tests {
    use super::*;

    #[test]
    fn the_sixty_fifth_flow_migrates_without_losing_or_duplicating_entries() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let flows: Vec<_> = (20_000..20_065_u16).map(|port| {
            let (source, destination) = if port.is_multiple_of(2) {
                (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2]))
            } else {
                (IpAddress::V6([0x21; 16]), IpAddress::V6([0x32; 16]))
            };
            shard.connect(IpEndpoint::new(source, port), IpEndpoint::new(destination, 443),
                TcpFingerprintProfile::default(), 0).expect("connect")
        }).collect();
        assert_eq!(shard.active_flow_count(), INLINE_FLOW_LIMIT + 1);
        let states = shard.flow_states();
        assert_eq!(states.len(), flows.len());
        for flow in &flows {
            assert_eq!(shard.flow_state(flow), Some(TcpState::SynSent));
            assert!(states.contains(&(*flow, TcpState::SynSent)));
        }
        for flow in flows { shard.release(&flow); }
        assert!(shard.flows.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::FlowLabelMode;

    #[test]
    fn flows_keep_their_profiles_when_the_recent_profile_changes() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let remote = IpEndpoint::new(IpAddress::V4([198, 51, 100, 2]), 443);
        let local = |port| IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
        let default = TcpFingerprintProfile::default();
        let custom = TcpFingerprintProfile { ipv4_ttl: 90, ..default };
        let replacement = TcpFingerprintProfile { ipv4_ttl: 111, ..default };
        let first = shard.connect(local(1_000), remote, custom, 0).expect("first flow");
        let repeated = shard.connect(local(1_001), remote, custom, 0).expect("second flow");
        let changed = shard.connect(local(1_002), remote, replacement, 0).expect("changed flow");
        let profile = |flow| shard.flows.get(&flow).expect("registered flow").profile();
        assert_eq!(profile(first), &custom);
        assert_eq!(profile(changed), &replacement);
        assert!(std::ptr::eq(profile(first), profile(repeated)));
    }

    #[test]
    fn reclaiming_encoder_storage_keeps_queued_packets_valid() {
        let mut shard = NetstackShard::new(ShardConfig {
            budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default()
        });
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        shard.connect(local, remote, TcpFingerprintProfile::default(), 0).expect("queue SYN");
        assert!(shard.send_udp(FlowTuple::new(local, remote), b"pending datagram"));
        shard.flows.reserve(1024);
        shard.outbound.reserve(1024);
        assert!(shard.outbound.capacity() > 2 * RETAINED_OUTBOUND_PACKETS);
        assert_eq!(shard.tx_slab.capacity(), 0);
        shard.release_idle_packet_storage();
        assert_eq!(shard.tx_slab.capacity(), 0);
        assert_eq!(shard.outbound.capacity(), RETAINED_OUTBOUND_PACKETS);
        assert_eq!(shard.flows.len(), 1);
        assert!(shard.flows.capacity() <= 2 * RETAINED_TCP_FLOW_SLOTS);

        let syn = shard.poll_outbound().expect("queued SYN");
        let packet = IpPacket::parse(&syn).expect("IP");
        let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true).expect("TCP");
        assert!(tcp.flags.contains(TcpFlags::SYN));
        let datagram = shard.poll_outbound().expect("queued datagram");
        let packet = IpPacket::parse(&datagram).expect("IP");
        let udp = UdpDatagram::parse(packet.header.source, packet.header.destination, packet.payload, true).expect("UDP");
        assert_eq!(udp.payload, b"pending datagram");
        shard.release_idle_packet_storage();
        assert_eq!(shard.outbound.capacity(), RETAINED_OUTBOUND_PACKETS);
    }

    #[test]
    fn mobile_tcp_frames_keep_exact_capacity_and_desktop_controls_share() {
        for (mobile, sparse) in [(true, true), (true, false), (false, false)] {
            let budget = if mobile { NetstackBudgetConfig::mobile() } else { NetstackBudgetConfig::desktop_server() };
            let mut shard = NetstackShard::new(ShardConfig { budget, ..ShardConfig::default() });
            let mut frames = Vec::new();
            let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
            for port in 12_000..12_008 {
                let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port);
                shard.connect(local, remote, TcpFingerprintProfile::default(), 0).expect("SYN");
                frames.push(shard.poll_outbound().expect("device-owned frame"));
                if sparse { shard.release_idle_packet_storage(); }
            }
            assert_eq!(shard.tx_slab.capacity() == 0, mobile);
            shard.release_idle_packet_storage();
            assert_eq!(shard.tx_slab.capacity(), 0);
            let visible = frames[0].len();
            assert!(frames.iter().all(|frame| frame.len() == visible));
            if mobile {
                for frame in frames {
                    assert!(frame.is_unique());
                    assert_eq!(Vec::<u8>::from(frame).capacity(), visible);
                }
            } else {
                assert!(frames.iter().all(|frame| !frame.is_unique()));
                let last = frames.pop().expect("last frame in shared allocation");
                drop(frames);
                assert!(last.is_unique());
                assert_eq!(Vec::<u8>::from(last).capacity(), STANDARD_SLAB_BYTES);
            }
        }
    }

    #[test]
    fn mobile_frame_and_its_deferred_prefix_keep_only_wire_capacity() {
        let pairs = [(IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])),
            (IpAddress::V6([0x20; 16]), IpAddress::V6([0x21; 16]))];
        for (source, destination) in pairs {
            let tuple = FlowTuple::new(IpEndpoint::new(source, 12_000), IpEndpoint::new(destination, 443));
            let profile = IpTransmitProfile::from_tcp(tuple, &TcpFingerprintProfile::default());
            for blocked in [false, true] {
                let mut shard = NetstackShard::new(ShardConfig {
                    budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default()
                });
                for n in [0, 1, 128, 129, 511, 512, 1_200, 1_440, 1_448, 1_460] {
                    shard.release_idle_packet_storage();
                    shard.set_device_output_blocked(blocked);
                    let body = Bytes::from(vec![0x6d; n]);
                    shard.emit_raw(tuple, &profile, RawTcpSegment { sequence: SeqNum(1), acknowledgment: SeqNum(2),
                        flags: TcpFlags::ACK, window: 8_192, options: &[], payload: body.clone() });
                    if blocked && n >= MIN_DEFERRED_TCP_PAYLOAD {
                        let Some(DeferredPacket::Tcp { prefix, payload, .. }) = shard.deferred_packets.front_mut() else {
                            panic!("large blocked payload must remain deferred");
                        };
                        assert_eq!(payload.as_ptr(), body.as_ptr());
                        let header = std::mem::take(prefix);
                        assert!(header.is_unique());
                        let wire_len = header.len();
                        let allocation = Vec::<u8>::from(header);
                        assert_eq!(allocation.capacity(), wire_len);
                        *prefix = Bytes::from(allocation);
                    }
                    shard.set_device_output_blocked(false);
                    let wire = shard.poll_outbound().expect("one intact TCP frame");
                    let ip = IpPacket::parse(&wire).expect("valid IP");
                    let tcp = TcpSegment::parse(source, destination, ip.payload, true).expect("valid TCP");
                    assert_eq!(tcp.payload, body.as_ref());
                    assert!(wire.is_unique());
                    let length = wire.len();
                    assert_eq!(Vec::<u8>::from(wire).capacity(), length);
                    assert!(shard.poll_outbound().is_none());
                }
            }
        }
    }

    #[test]
    fn idle_release_compacts_only_a_drained_event_queue() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        for _ in 0..1_024 { shard.events.push_back(QueuedEvent::Event(ShardEvent::ReadReady(FlowEvent { flow, generation: 1 }))); }
        let allocated = shard.events.capacity();
        assert!(allocated > 256);
        shard.release_idle_packet_storage();
        assert_eq!(shard.events.capacity(), allocated, "pending events retain their storage");

        while shard.poll_event().is_some() {}
        shard.release_idle_packet_storage();
        assert_eq!(shard.events.capacity(), 128);
    }
    #[test]
    fn ipv6_transmit_uses_the_profile_hop_limit_and_per_flow_label() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V6([0x21; 16]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V6([0x42; 16]), 443);
        let profile = TcpFingerprintProfile {
            ipv6_hop_limit: 43,
            ipv6_flow_label_mode: FlowLabelMode::PerFlowRandom,
            ipv4_tos: 0x21,
            ..TcpFingerprintProfile::default()
        };
        let flow = shard.connect(local, remote, profile, 0).expect("connect");
        let raw = shard.poll_outbound().expect("SYN packet");
        let packet = IpPacket::parse(&raw).expect("IPv6 packet");
        assert_eq!(packet.header.hop_limit, 43);
        assert_eq!(packet.header.traffic_class, 0x20, "preserve DSCP with ECN disabled");
        assert_eq!(u64::from(packet.header.flow_label), flow.symmetric_hash() & 0x000f_ffff);
        let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true).expect("TCP checksum");
        assert!(tcp.flags.contains(TcpFlags::SYN));
    }

    #[test]
    fn a_released_flow_timer_cannot_poll_the_next_connection_on_the_tuple() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 2_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        let tuple = shard.connect_with_isn(local, remote, profile, SeqNum(10), 0).expect("first connect");
        assert_eq!(shard.next_timer_deadline(), Some(300));
        shard.release(&tuple);
        assert_eq!(shard.next_timer_deadline(), None);
        assert_eq!(shard.connect_with_isn(local, remote, profile, SeqNum(20), 10).expect("reconnect"), tuple);
        shard.advance_time(300);
        assert_eq!(shard.flow_state(&tuple), Some(TcpState::SynSent));
        assert_eq!(shard.next_timer_deadline(), Some(310));
    }

    #[test]
    fn icmp_requires_the_protocol_for_the_ip_family() {
        for (source, destination, protocol) in [
            (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2]), 58),
            (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]), 1),
        ] {
            let message = crate::wire::transport::write_icmp(source, destination, 8, 0, [0; 4], b"probe").expect("ICMP");
            let frame = crate::wire::ip::write_ip_packet(&IpHeader {
                source, destination, protocol, hop_limit: 64,
                traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
            }, &message).expect("wrong-family frame");
            let mut shard = NetstackShard::new(ShardConfig::default());
            shard.handle_packet(&frame, 0);
            assert!(shard.poll_event().is_none());
            assert_eq!(shard.metrics_snapshot().malformed_dropped, 1);
        }
    }

    #[test]
    fn release_purges_the_old_syn_before_a_tuple_is_reused() {
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let tuple = FlowTuple::new(local, remote);
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.set_device_output_blocked(true);
        shard.connect_with_isn(local, remote, TcpFingerprintProfile::default(), SeqNum(10), 0).expect("old connection");
        shard.release(&tuple);
        shard.connect_with_isn(local, remote, TcpFingerprintProfile::default(), SeqNum(20), 10).expect("new connection");
        shard.set_device_output_blocked(false);
        let raw = shard.poll_outbound().expect("new SYN");
        let ip = IpPacket::parse(&raw).expect("IP");
        let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
        assert_eq!(tcp.sequence, 20);
        assert!(tcp.flags.contains(TcpFlags::SYN));
        assert!(shard.poll_outbound().is_none());
    }

    #[test]
    fn abort_purges_old_data_but_preserves_the_reset() {
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let tuple = FlowTuple::new(local, remote);
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.set_device_output_blocked(true);
        shard.connect_with_isn(local, remote, TcpFingerprintProfile::default(), SeqNum(10), 0).expect("connection");
        shard.abort(&tuple, 1);
        shard.set_device_output_blocked(false);
        let raw = shard.poll_outbound().expect("RST");
        let ip = IpPacket::parse(&raw).expect("IP");
        let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("RST TCP");
        assert!(tcp.flags.contains(TcpFlags::RST));
        assert!(!tcp.flags.contains(TcpFlags::SYN));
        assert!(shard.poll_outbound().is_none());
    }

    #[test]
    fn ipv6_time_wait_reply_preserves_header_and_valid_checksum() {
        check_time_wait_reply(TcpFingerprintProfile::default());
    }

    #[test]
    fn time_wait_preserves_negotiated_timestamp_when_shard_default_disables_it() {
        check_time_wait_reply(TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() });
    }

    fn check_time_wait_reply(default_profile: TcpFingerprintProfile) {
        use crate::fingerprint::FlowLabelMode;
        use crate::wire::ip::write_ip_packet;
        use crate::wire::transport::{TcpOption, write_tcp};

        let mut local_bytes = [0; 16];
        local_bytes[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        local_bytes[15] = 1;
        let mut remote_bytes = local_bytes;
        remote_bytes[15] = 2;
        let local = IpEndpoint::new(IpAddress::V6(local_bytes), 12_000);
        let remote = IpEndpoint::new(IpAddress::V6(remote_bytes), 443);
        let tuple = FlowTuple::new(local, remote);
        let profile = TcpFingerprintProfile {
            ipv6_hop_limit: 43, ipv6_flow_label_mode: FlowLabelMode::PerFlowRandom,
            ipv4_tos: 0x20, ..TcpFingerprintProfile::default()
        };
        let expected = IpTransmitProfile::from_tcp(tuple, &profile);
        let mut shard = NetstackShard::new(ShardConfig { default_profile, ..ShardConfig::default() });
        shard.register_time_wait(tuple, TimeWaitRecord {
            next_sequence: SeqNum(5), next_acknowledgment: SeqNum(9), expires_at_ms: 101, inserted_at_ms: 1,
        }, Some(TimeWaitReply { profile: expected.header, timestamp: Some(0) }));
        let fin = write_tcp(remote.address, local.address, &TcpWrite {
            source_port: remote.port, destination_port: local.port, sequence: 8, acknowledgment: 5,
            flags: TcpFlags::FIN.union(TcpFlags::ACK), window: 1_000, urgent_pointer: 0,
            options: StackOptions::timestamp(37, 0).as_slice(), payload: &[],
        }).expect("encode remote FIN");
        let frame = write_ip_packet(&IpHeader {
            source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
            traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0,
        }, &fin).expect("encode IPv6 frame");
        shard.handle_packet(&frame, 2);

        let raw = shard.poll_outbound().expect("repeat final ACK");
        let ack = IpPacket::parse(&raw).expect("valid IPv6");
        assert_eq!(ack.header.hop_limit, 43);
        assert_eq!(ack.header.traffic_class, 0x20);
        assert_eq!(ack.header.flow_label, expected.header.flow_label);
        let tcp = TcpSegment::parse(ack.header.source, ack.header.destination, ack.payload, true)
            .expect("valid TCP checksum");
        assert_eq!((tcp.flags, tcp.sequence, tcp.acknowledgment), (TcpFlags::ACK, 5, 9));
        assert!(tcp.option_iter().any(|option| matches!(option, TcpOption::Timestamp { echo_reply: 37, .. })));
    }

    #[test]
    fn dispatch_classifies_a_router_mtu_reply_by_its_quoted_outgoing_tcp_tuple() {
        use crate::wire::transport::write_icmp;
        for (local, remote, router, proto, kind, code) in [
            (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2]), IpAddress::V4([192, 0, 2, 254]), 1, 3, 4),
            (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]), IpAddress::V6([3; 16]), 58, 2, 0),
        ] {
            let mut shard = NetstackShard::new(ShardConfig::default());
            let tuple = shard.connect(IpEndpoint::new(local, 32000), IpEndpoint::new(remote, 443),
                TcpFingerprintProfile::default(), 0).unwrap();
            let outgoing = shard.poll_outbound().unwrap();
            let icmp = write_icmp(router, local, kind, code, 1280_u32.to_be_bytes(), &outgoing).unwrap();
            let header = IpHeader { source: router, destination: local, protocol: proto, hop_limit: 64,
                traffic_class: 0, identification: 1, dont_fragment: false, flow_label: 0 };
            assert_eq!(NetstackShard::tcp_dispatch_key(&header, &icmp), Some((tuple, false)));
        }
    }

    #[test]
    fn active_reuse_keeps_time_wait_until_admission_succeeds() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let tuple = FlowTuple::new(local, remote);
        let floor = SeqNum(u32::MAX - 1);
        let profile = TcpFingerprintProfile::default();
        shard.register_time_wait(tuple, TimeWaitRecord { next_sequence: floor,
            next_acknowledgment: SeqNum(20), expires_at_ms: 1000, inserted_at_ms: 0 }, None);
        for seq in [floor, floor + 0x8000_0000, floor + u32::MAX] {
            assert_eq!(shard.connect_with_isn(local, remote, profile, seq, 1), Err(TcpFlowError::InvalidState));
        }
        let hold = shard.governor.try_reserve(shard.governor.available()).unwrap();
        assert_eq!(shard.connect(local, remote, profile, 2), Err(TcpFlowError::Budget));
        assert_eq!(shard.time_wait_count(), 1);
        assert_eq!(shard.next_timer_deadline(), Some(1000));
        drop(hold);
        assert_eq!(shard.connect_with_isn(local, remote, profile, SeqNum(0), 3), Ok(tuple));
        assert_eq!(shard.time_wait_count(), 0);
        assert_eq!(shard.flow_state(&tuple), Some(TcpState::SynSent));
    }

    #[test]
    fn mixed_family_active_open_allocates_no_state_or_timer() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V6([1; 16]), 12000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        assert_eq!(shard.connect(local, remote, TcpFingerprintProfile::default(), 0), Err(TcpFlowError::InvalidState));
        assert_eq!(shard.active_flow_count(), 0);
        assert_eq!(shard.governor.used(), 0);
        assert_eq!(shard.next_timer_deadline(), None);
        assert!(shard.poll_outbound().is_none());
    }

    #[test]
    fn blocked_device_has_one_bound_across_ack_and_encoded_tcp_queues() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12000);
        shard.set_device_output_blocked(true);
        for index in 0..(MAX_BLOCKED_TCP_PACKETS + 10) {
            let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), u16::try_from(index + 1000).unwrap());
            let flow = FlowTuple::new(local, remote);
            let profile = IpTransmitProfile::from_tcp(flow, &TcpFingerprintProfile::default());
            let flags = if index % 2 == 0 { TcpFlags::ACK } else { TcpFlags::FIN.union(TcpFlags::ACK) };
            shard.emit_transmit(flow, &profile, TcpTransmit { sequence: SeqNum(7), acknowledgment: SeqNum(5),
                flags, window: 4096, options: StackOptions::new(), payload: Bytes::new() });
        }
        assert_eq!(shard.blocked_packet_count(), MAX_BLOCKED_TCP_PACKETS);
        assert_eq!(shard.metrics_snapshot().resource_dropped, 10);
        shard.set_device_output_blocked(false);
        assert_eq!(shard.pending_outbound_packets(), MAX_BLOCKED_TCP_PACKETS);
        while shard.poll_outbound().is_some() {}
        assert_eq!(shard.blocked_packet_count(), 0);
    }

    #[test]
    fn time_wait_eviction_and_replacement_cancel_old_deadlines() {
        let budget = NetstackBudgetConfig { max_time_wait_flows: 1, ..NetstackBudgetConfig::mobile() };
        let mut shard = NetstackShard::new(ShardConfig { budget, ..ShardConfig::default() });
        let local = |port| IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let first = FlowTuple::new(local(2000), remote);
        let second = FlowTuple::new(local(2001), remote);
        let record = |expires_at_ms| TimeWaitRecord {
            next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2),
            expires_at_ms, inserted_at_ms: 0,
        };
        shard.register_time_wait(first, record(20), None);
        shard.register_time_wait(second, record(30), None);
        assert_eq!(shard.next_timer_deadline(), Some(30));
        assert!(shard.time_wait.get(&first).is_none());
        shard.register_time_wait(second, record(40), None);
        assert_eq!(shard.next_timer_deadline(), Some(40));
        shard.advance_time(30);
        assert!(shard.time_wait.get(&second).is_some());
        shard.advance_time(40);
        assert_eq!(shard.time_wait.len(), 0);
        assert!(shard.timers.is_empty());
        assert_eq!(shard.next_timer_deadline(), None);
    }

    #[test]
    fn idle_passive_flow_index_reclaims_only_excess_capacity() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.passive_flows.ipv4.reserve(1_024);
        shard.release_idle_packet_storage();
        assert!(shard.passive_flows.ipv4.capacity() <= 2 * RETAINED_TCP_FLOW_SLOTS);

        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12_000),
            IpEndpoint::new(IpAddress::V4([198, 51, 100, 2]), 443),
        );
        let flow_v6 = FlowTuple::new(
            IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()), 12_000),
            IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes()), 443),
        );
        shard.passive_flows.insert(flow);
        shard.passive_flows.insert(flow_v6);
        shard.passive_flows.ipv4.reserve(1_024);
        shard.passive_flows.other.reserve(1_024);
        shard.release_idle_packet_storage();
        assert_eq!(shard.passive_flows.iter().collect::<Vec<_>>(), [flow, flow_v6]);
        assert!(shard.passive_flows.ipv4.capacity() + shard.passive_flows.other.capacity()
            <= 2 * RETAINED_TCP_FLOW_SLOTS);
    }


    #[test]
    fn deregistered_tcp_listeners_release_sparse_binding_tables() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let profile = TcpFingerprintProfile::default();
        let exact = |port| IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
        let wildcard = |port| IpEndpoint::new(IpAddress::V6([0; 16]), port);
        for port in 12_000..=13_024 {
            assert!(shard.listen(exact(port), profile));
            assert!(shard.listen(wildcard(port), profile));
        }
        for port in 12_000..13_024 {
            assert!(shard.unlisten(exact(port)));
            assert!(shard.unlisten(wildcard(port)));
        }
        shard.release_idle_packet_storage();
        assert!(shard.lookup_listener(exact(13_024)).is_some());
        assert!(shard.lookup_listener(IpEndpoint::new(IpAddress::V6([1; 16]), 13_024)).is_some());
        assert!(shard.lookup_listener(exact(12_000)).is_none());
        let slots = (shard.listeners.capacity(), shard.wildcard_listeners.capacity());
        assert!(slots.0 <= 128 && slots.1 <= 128, "retained listener slots: {slots:?}");
        assert!(shard.unlisten(exact(13_024)));
        assert!(shard.unlisten(wildcard(13_024)));
    }

    #[test]
    fn idle_window_waiter_index_reclaims_only_excess_capacity() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.receive_window_waiters.ipv4.reserve(1_024);
        shard.release_idle_packet_storage();
        assert!(shard.receive_window_waiters.ipv4.capacity() <= 2 * RETAINED_WINDOW_WAITERS);
        shard.window_waiter_scratch.reserve(1_024);
        shard.reopen_memory_blocked_windows(0);
        assert!(shard.window_waiter_scratch.capacity() <= 2 * RETAINED_WINDOW_WAITERS);

        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12_000),
            IpEndpoint::new(IpAddress::V4([198, 51, 100, 2]), 443),
        );
        let flow_v6 = FlowTuple::new(
            IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()), 12_000),
            IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes()), 443),
        );
        shard.receive_window_waiters.insert(flow);
        shard.receive_window_waiters.insert(flow_v6);
        shard.receive_window_waiters.ipv4.reserve(1_024);
        shard.receive_window_waiters.other.reserve(1_024);
        shard.release_idle_packet_storage();
        assert_eq!(shard.receive_window_waiters.iter().collect::<Vec<_>>(), [flow, flow_v6]);
        assert!(shard.receive_window_waiters.ipv4.capacity() + shard.receive_window_waiters.other.capacity()
            <= 2 * RETAINED_WINDOW_WAITERS);
    }


    #[test]
    fn idle_shard_retires_removed_generation_markers_but_keeps_survivor_order() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpAddress::V4([192, 0, 2, 1]);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let mut markers = Vec::new();
        for port in 20_000..21_024 {
            let tuple = shard.connect(IpEndpoint::new(local, port), remote, TcpFingerprintProfile::default(), 0).unwrap();
            let generation = shard.flow_generation(&tuple).unwrap();
            shard.abort(&tuple, 1);
            while shard.poll_event().is_some() {}
            while shard.poll_outbound().is_some() {}
            markers.push((tuple, generation));
        }
        for (i, (tuple, _)) in markers.iter().enumerate() {
            if i != 5 && i != 1019 { shard.release(tuple); }
        }
        shard.release_idle_packet_storage();
        let retired = &shard.retired_generations;
        assert_eq!(retired.entries.len(), 2);
        assert_eq!(retired.get(&markers[5].0), Some(markers[5].1));
        assert_eq!(retired.get(&markers[1019].0), Some(markers[1019].1));
        let footprint = (retired.order.len(), retired.order.capacity(), retired.entries.capacity());
        assert!(footprint.0 <= 128 && footprint.1 <= 128 && footprint.2 <= 128, "retired markers: {footprint:?}");
        let survivors: Vec<_> = retired.order.iter().copied().filter(|(tuple,generation)| retired.get(tuple) == Some(*generation)).collect();
        assert_eq!(survivors, [markers[5], markers[1019]]);
    }

    #[test]
    fn retired_generations_stays_bounded_and_allows_reused_tuple_release() {
        use crate::wire::ip::write_ip_packet;
        use crate::wire::transport::write_tcp;

        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 443);
        let peer_rst = |src: IpEndpoint, dst: IpEndpoint, ack: u32| {
            let tcp = write_tcp(src.address, dst.address, &TcpWrite {
                source_port: src.port, destination_port: dst.port, sequence: 0, acknowledgment: ack,
                flags: TcpFlags::RST.union(TcpFlags::ACK), window: 0, urgent_pointer: 0, options: &[], payload: &[],
            }).expect("rst tcp");
            write_ip_packet(&IpHeader {
                source: src.address, destination: dst.address, protocol: 6, hop_limit: 64,
                traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
            }, &tcp).expect("rst ip")
        };
        for port in 10_000_u16..11_500_u16 {
            let src = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), port);
            let tuple = shard.connect(src, local, TcpFingerprintProfile::default(), 0).expect("connect");
            let snd = shard.flow_sequence_numbers(&tuple).expect("seq").0;
            shard.handle_packet(&peer_rst(local, src, snd.0), 1);
            while shard.poll_event().is_some() {}
            while shard.poll_outbound().is_some() {}
        }
        assert!(shard.retired_generations.entries.len() <= MAX_RETIRED_GENERATIONS);
        assert_eq!(shard.retired_generations.entries.len(), MAX_RETIRED_GENERATIONS);

        // Reuse a tuple where an older generation died via peer RST (leaving its Reset/Closed event
        // unpolled when gen2 installs, mirroring M3), then verify first untyped release spares gen2
        // and consumes the retired marker so the subsequent untyped release frees gen2 cleanly.
        let src = IpEndpoint::new(IpAddress::V4([10, 0, 0, 9]), 20_000);
        let tuple = shard.connect(src, local, TcpFingerprintProfile::default(), 10).expect("gen1");
        let gen1 = shard.flow_generation(&tuple).expect("gen1 id");
        let snd1 = shard.flow_sequence_numbers(&tuple).expect("seq1").0;
        shard.handle_packet(&peer_rst(local, src, snd1.0), 11);
        assert!(shard.retired_generations.contains_key(&tuple));
        let _ = shard.connect(src, local, TcpFingerprintProfile::default(), 12).expect("gen2");
        let gen2 = shard.flow_generation(&tuple).expect("gen2 id");
        assert_ne!(gen1, gen2);
        shard.release(&tuple);
        assert_eq!(shard.flow_generation(&tuple), Some(gen2), "first stale release spares gen2");
        shard.release(&tuple);
        assert_eq!(shard.flow_generation(&tuple), None, "subsequent release must free gen2");
    }

    #[test]
    fn fast_local_tcp_flow_skips_syns_fragments_and_ipv6_extensions() {
        use crate::wire::ip::write_ip_packet;
        use crate::wire::transport::write_tcp;

        let src = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let dst = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 20_000);
        let expected = FlowTuple::new(dst, src);
        let make_v4 = |flags: TcpFlags, frag: bool| {
            let tcp = write_tcp(src.address, dst.address, &TcpWrite {
                source_port: src.port, destination_port: dst.port, sequence: 1, acknowledgment: 1,
                flags, window: 4096, urgent_pointer: 0, options: &[], payload: b"hi",
            }).expect("tcp");
            let mut pkt = write_ip_packet(&IpHeader {
                source: src.address, destination: dst.address, protocol: 6, hop_limit: 64,
                traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
            }, &tcp).expect("ip");
            if frag { pkt[6] |= 0x20; }
            pkt
        };
        assert_eq!(NetstackShard::fast_local_tcp_flow(&make_v4(TcpFlags::ACK, false)), Some(expected));
        assert_eq!(NetstackShard::fast_local_tcp_flow(&make_v4(TcpFlags::SYN.union(TcpFlags::ACK), false)), Some(expected));
        assert_eq!(NetstackShard::fast_local_tcp_flow(&make_v4(TcpFlags::SYN, false)), None);
        assert_eq!(NetstackShard::fast_local_tcp_flow(&make_v4(TcpFlags::ACK, true)), None);

        let src6 = IpEndpoint::new(IpAddress::V6([1; 16]), 443);
        let dst6 = IpEndpoint::new(IpAddress::V6([2; 16]), 20_000);
        let tcp6 = write_tcp(src6.address, dst6.address, &TcpWrite {
            source_port: src6.port, destination_port: dst6.port, sequence: 1, acknowledgment: 1,
            flags: TcpFlags::ACK, window: 4096, urgent_pointer: 0, options: &[], payload: b"hi",
        }).expect("tcp6");
        let mut pkt6 = write_ip_packet(&IpHeader {
            source: src6.address, destination: dst6.address, protocol: 6, hop_limit: 64,
            traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0,
        }, &tcp6).expect("ip6");
        assert_eq!(NetstackShard::fast_local_tcp_flow(&pkt6), Some(FlowTuple::new(dst6, src6)));
        pkt6[6] = 44; // Fragment extension header falls back to full parser.
        assert_eq!(NetstackShard::fast_local_tcp_flow(&pkt6), None);
    }
}

#[cfg(test)]
mod fragment_id_tests {
    use super::{Duration, Instant, Ipv4IdStripe, IPV4_ID_LIFETIME};

    #[test]
    fn exhausted_router_ids_produce_an_atomic_control_header() {
        use crate::wire::{IpAddress, IpHeader, IpPacket};
        use crate::wire::ip::write_ip_packet;

        let mut ids = Ipv4IdStripe::new();
        let now = Instant::now();
        ids.last_use[0] = Some(now);
        for proto in [1, 6] {
            let mut header = IpHeader { source: IpAddress::V4([192, 0, 2, 37]),
                destination: IpAddress::V4([198, 51, 100, 38]), protocol: proto,
                hop_limit: 64, traffic_class: 0, identification: 123, dont_fragment: false, flow_label: 0 };
            super::use_router_fragment_id(&mut header, ids.take(now).map(u32::from));
            let frame = write_ip_packet(&header, &[0; 56]).unwrap();
            let wire = IpPacket::parse(&frame).unwrap();
            assert!(wire.header.dont_fragment);
            assert_eq!(wire.header.identification, 0);
            assert_eq!(wire.header.protocol, proto);
        }
    }

    #[test]
    fn wrap_waits_for_the_last_id_in_a_block_to_age() {
        let mut ids = Ipv4IdStripe::new();
        let start = Instant::now();
        let last = start + Duration::from_secs(4);
        for expected in 0..=u16::MAX {
            let now = if expected == 0 { start } else { last };
            assert_eq!(ids.take(now), Some(expected));
        }
        assert_eq!(ids.take(start + IPV4_ID_LIFETIME), None);
        assert_eq!(ids.take(last + IPV4_ID_LIFETIME.saturating_sub(Duration::from_millis(1))), None);
        assert_eq!(ids.take(last + IPV4_ID_LIFETIME), Some(0));
        assert_eq!(ids.take(last + IPV4_ID_LIFETIME), Some(1));
    }
}

#[cfg(test)]
mod datagram_idle_tests {
    use super::*;

    #[test]
    fn idle_shard_reclaims_event_slots_while_a_datagram_is_still_pending() {
        let source = IpAddress::V4([192, 0, 2, 1]);
        let destination = IpAddress::V4([192, 0, 2, 2]);
        let header = IpHeader { source, destination, protocol: 17, hop_limit: 64,
            traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0 };
        let mut shard = NetstackShard::new(ShardConfig::default());
        for record in 0..513_u16 {
            let raw = crate::wire::transport::write_udp_ip_packet(&header, 6001, 6002, &record.to_be_bytes()).unwrap();
            shard.handle_packet(&raw, 0);
        }
        for record in 0..512_u16 {
            let Some(ShardEvent::Udp { payload, .. }) = shard.poll_event() else { panic!("datagram expected") };
            assert_eq!(&payload[..], &record.to_be_bytes());
        }
        let before = shard.events.capacity();
        let charge = shard.governor().used();
        shard.release_idle_packet_storage();
        println!("event slots before={} after={} pending={} held={}", before, shard.events.capacity(), shard.events.len(), charge);
        assert!(before > 2 * RETAINED_SHARD_EVENTS);
        assert!(shard.events.capacity() <= 2 * RETAINED_SHARD_EVENTS);
        assert_eq!(shard.governor().used(), charge);
        let Some(ShardEvent::Udp { payload, .. }) = shard.poll_event() else { panic!("last datagram expected") };
        assert_eq!(&payload[..], &512_u16.to_be_bytes());
        assert_eq!(shard.governor().used(), 0);
    }
}

#[cfg(test)]
mod close_path_regression_tests {
    use super::*;
    use crate::wire::ip::write_ip_packet;
    use crate::wire::transport::{TcpOption, write_tcp};

    #[test]
    fn final_fin_retransmission_refreshes_negotiated_echo_without_rewinding_its_clock() {
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 9000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 9001);
        let tuple = FlowTuple::new(local, remote);
        let profile = IpTransmitProfile::from_tcp(tuple, &TcpFingerprintProfile::default());
        let mut shard = NetstackShard::new(ShardConfig { time_wait_ms: 100, ..ShardConfig::default() });
        shard.register_time_wait(tuple, TimeWaitRecord {
            next_sequence: SeqNum(4), next_acknowledgment: SeqNum(0), expires_at_ms: 101, inserted_at_ms: 1,
        }, Some(TimeWaitReply { profile: profile.header, timestamp: Some(u32::MAX - 10) }));
        for (now, seq, clock, want_echo, expiry) in [
            (2, u32::MAX, u32::MAX-1, u32::MAX-1, 102),
            (3, u32::MAX, 2, 2, 103),
            (4, u32::MAX, 1, 2, 103),
            (5, 1, 3, 2, 103),
            (6, u32::MAX, 2, 2, 106),
        ] {
            let options = StackOptions::timestamp(clock, 0);
            let tcp = write_tcp(remote.address, local.address, &TcpWrite {
                source_port: remote.port, destination_port: local.port, sequence: seq, acknowledgment: 4,
                flags: TcpFlags::FIN.union(TcpFlags::ACK), window: 0, urgent_pointer: 0,
                options: options.as_slice(), payload: &[],
            }).unwrap();
            let frame = write_ip_packet(&IpHeader { source: remote.address, destination: local.address,
                protocol: 6, hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0 }, &tcp).unwrap();
            shard.handle_packet(&frame, now);
            let raw = shard.poll_outbound().unwrap();
            let ip = IpPacket::parse(&raw).unwrap();
            let response = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            assert!(response.option_iter().any(|opt| matches!(opt, TcpOption::Timestamp { echo_reply, .. } if echo_reply == want_echo)), "at {now}");
            assert_eq!(shard.time_wait.get(&tuple).unwrap().expires_at_ms, expiry, "at {now}");
        }
    }
}

#[cfg(test)]
mod sparse_output_review {
    use super::*;

    fn tuple(port: u16) -> FlowTuple {
        FlowTuple::new(IpEndpoint::new(IpAddress::V4([192,0,2,1]), port),
                       IpEndpoint::new(IpAddress::V4([192,0,2,2]), 443))
    }

    #[test]
    fn idle_output_retains_fifo_and_one_datagram_lease_after_mixed_burst() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        for port in 1000..1513 {
            let key = tuple(port);
            shard.connect(key.local, key.remote, TcpFingerprintProfile::default(), 0).unwrap();
        }
        assert_eq!(shard.outbound.len(), 513);
        for i in 0..513_u16 { assert!(shard.send_udp(tuple(2000), &i.to_be_bytes())); }
        for _ in 0..512 { assert!(shard.poll_outbound().is_some()); }
        let out_peak = shard.outbound.capacity();
        let before = shard.pending_outbound_packets();
        shard.release_idle_packet_storage();
        assert_eq!(shard.pending_outbound_packets(),before);
        let tcp_sparse = shard.outbound.capacity();
        assert!(shard.poll_outbound().is_some());
        for i in 0..512_u16 {
            let packet=shard.poll_outbound().unwrap();
            assert_eq!(packet.get(packet.len()-2..),Some(i.to_be_bytes().as_slice()));
        }
        let udp_peak = shard.deferred_packets.capacity();
        let charge = shard.governor.used();
        shard.release_idle_packet_storage();
        assert_eq!(shard.pending_outbound_packets(),1);
        let udp_sparse = shard.deferred_packets.capacity();
        let (pkt,_,lease) = shard.poll_outbound_for_device().unwrap();
        assert_eq!(pkt.get(pkt.len()-2..),Some(512_u16.to_be_bytes().as_slice()));
        assert_eq!(shard.governor.used(),charge);
        assert!(lease.unwrap().reserved()>0);
        eprintln!("tcp slots {out_peak}->{tcp_sparse} ; udp slots {udp_peak}->{udp_sparse}");
        assert!(out_peak>256 && udp_peak>256);
        assert!(tcp_sparse<=RETAINED_OUTBOUND_PACKETS && udp_sparse<=RETAINED_OUTBOUND_PACKETS);
    }

    #[test]
    fn idle_blocked_ack_map_releases_sparse_buckets_without_losing_the_last_ack() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.set_device_output_blocked(true);
        for port in 1000..1512 {
            let key = tuple(port);
            let profile = IpTransmitProfile::from_tcp(key,&TcpFingerprintProfile::default());
            shard.emit_transmit(key,&profile,TcpTransmit {sequence:SeqNum(10),acknowledgment:SeqNum(15),
                flags:TcpFlags::ACK,window:128,options:StackOptions::new(),payload:Bytes::new()});
        }
        let peak=shard.deferred_acks.capacity();
        for port in 1000..1511 {
            let key=tuple(port);
            let profile = IpTransmitProfile::from_tcp(key,&TcpFingerprintProfile::default());
            shard.emit_transmit(key,&profile,TcpTransmit {sequence:SeqNum(10),acknowledgment:SeqNum(15),
                flags:TcpFlags::ACK.union(TcpFlags::FIN),window:128,options:StackOptions::new(),payload:Bytes::new()});
        }
        assert_eq!(shard.deferred_acks.len(),1);
        shard.release_idle_packet_storage();
        let reduced=shard.deferred_acks.capacity();
        assert!(shard.deferred_acks.contains_key(&tuple(1511)));
        eprintln!("ACK buckets {peak}->{reduced}");
        assert!(peak>2*RETAINED_OUTBOUND_PACKETS && reduced<=2*RETAINED_OUTBOUND_PACKETS);
    }
}

#[cfg(test)]
mod ba_batch_storage {
    use super::*;

    #[test]
    fn idle_shard_releases_a_finished_batch_of_per_flow_timer_updates() {
        let config = ShardConfig::default();
        let mut sender = NetstackShard::new(config.clone());
        let mut receiver = NetstackShard::new(config);
        let peer = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(receiver.listen(peer, profile));
        let mut flows = Vec::new();
        for port in 10_000..10_513 {
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
            flows.push(sender.connect(local, peer, profile, 0).unwrap());
            while let Some(frame) = sender.poll_outbound() { receiver.handle_packet(&frame, 1); }
            while let Some(frame) = receiver.poll_outbound() { sender.handle_packet(&frame, 2); }
            while let Some(frame) = sender.poll_outbound() { receiver.handle_packet(&frame, 3); }
        }
        while sender.poll_event().is_some() {}
        while receiver.poll_event().is_some() {}
        receiver.begin_receive_batch();
        for tuple in &flows {
            sender.send(tuple, Bytes::from_static(b"X"), 10).unwrap();
            while let Some(frame) = sender.poll_outbound() { receiver.handle_packet(&frame, 11); }
        }
        assert_eq!(receiver.batch_timer_updates.len(), flows.len());
        receiver.release_idle_packet_storage();
        assert_eq!(receiver.batch_timer_updates.len(), flows.len());
        receiver.finish_receive_batch();
        let peak = receiver.batch_timer_updates.capacity();
        assert_eq!(receiver.batch_timer_updates.as_slice(), &[] as &[FlowTuple]);
        let due = receiver.next_timer_deadline().unwrap();
        receiver.release_idle_packet_storage();
        let idle = receiver.batch_timer_updates.capacity();
        assert_eq!(receiver.next_timer_deadline(), Some(due));
        receiver.advance_time(due);
        let mut acks = 0;
        while receiver.poll_outbound().is_some() { acks += 1; }
        assert_eq!(acks, flows.len());
        for tuple in &flows {
            assert_eq!(receiver.read(&tuple.reversed(), 1, due).as_deref(), Some(&b"X"[..]));
        }
        eprintln!("finished batch: flows={} peak={} idle={} acks={}", flows.len(), peak, idle, acks);
        assert!(peak > 2 * RETAINED_TIMER_EVENTS);
        assert!(idle <= 2 * RETAINED_TIMER_EVENTS, "drained batch retained {idle} timer-update slots");
    }
}

#[cfg(test)]
mod scatter_send_parts_tests {
    use super::*;


    #[test]
    fn split_tcp_queue_detaches_write_backing_on_local_backpressure() {
        for blocked_before_enqueue in [false, true] {
            let mut shard = NetstackShard::new(ShardConfig::default());
            shard.set_split_tcp_output(true);
            if blocked_before_enqueue { shard.note_device_output_state(true, 10); }
            let tuple = FlowTuple::new(IpEndpoint::new(IpAddress::V4([192,0,2,1]), 3000),
                IpEndpoint::new(IpAddress::V4([192,0,2,2]), 80));
            let profile = IpTransmitProfile::from_tcp(tuple, &TcpFingerprintProfile::default());
            let write = Bytes::from(vec![7; 65536]);
            let tail = write.slice(65000..);
            let expected = tail.len();
            shard.emit_raw(tuple, &profile, RawTcpSegment {
                sequence: SeqNum(65000), acknowledgment: SeqNum(0), flags: TcpFlags::ACK,
                window: 8192, options: &[], payload: tail,
            });
            shard.note_device_output_state(true, 11);
            drop(write);
            let (_, payload, _, _) = shard.poll_outbound_parts_for_device().unwrap();
            assert!(payload.is_unique());
            assert_eq!(payload.len(), expected);
            assert_eq!(Vec::<u8>::from(payload).capacity(), expected, "waiting frame retained write backing");
        }
    }

    #[test]
    fn legacy_blocked_repair_releases_acked_write_backing() {
        let mut sender = NetstackShard::new(ShardConfig::default());
        let mut peer = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 41]), 4912);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 42]), 5610);
        let profile = TcpFingerprintProfile { sack_permitted: false, ..TcpFingerprintProfile::default() };
        assert!(peer.listen(remote, profile));
        let flow = sender.connect(local, remote, profile, 1).unwrap();
        while let Some(frame) = sender.poll_outbound() { peer.handle_packet(&frame, 2); }
        while let Some(frame) = peer.poll_outbound() { sender.handle_packet(&frame, 3); }
        while let Some(frame) = sender.poll_outbound() { peer.handle_packet(&frame, 4); }

        let data = Bytes::from(vec![31; 8192]);
        let original = data.as_ptr();
        sender.send(&flow, data, 30).unwrap();
        let first = sender.poll_outbound().unwrap();
        // Ordinary reordering prompts a repair before the first transmission is acknowledged.
        while let Some(frame) = sender.poll_outbound() { peer.handle_packet(&frame, 31); }
        sender.note_device_output_state(true, 32);
        while let Some(ack) = peer.poll_outbound() { sender.handle_packet(&ack, 33); }
        assert_eq!(sender.pending_outbound_packets(), 1);
        let Some(DeferredPacket::Tcp { payload, .. }) = sender.deferred_packets.front() else {
            panic!("the busy device should hold a single pending repair");
        };
        assert_eq!(payload.as_ptr(), original);

        peer.handle_packet(&first, 34);
        peer.advance_time(550);
        while let Some(ack) = peer.poll_outbound() { sender.handle_packet(&ack, 551); }
        assert_eq!(sender.flow_delivered_bytes(&flow), Some(8192));
        let (_, payload, _, _) = sender.poll_outbound_parts_for_device().unwrap();
        assert!(payload.is_unique());
        assert!(payload.iter().all(|&byte| byte == 31));
        let visible = payload.len();
        assert!((MIN_DEFERRED_TCP_PAYLOAD..8192).contains(&visible));
        assert_eq!(Vec::<u8>::from(payload).capacity(), visible);
    }

    #[test]
    fn split_tcp_output_adds_zero_bytes_to_hot_structs() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<NetstackShard>(), 1824);
            // DeliveryRateEstimator reuses the delivered counter for validity.
            assert_eq!(std::mem::size_of::<crate::congestion::DeliveryRateEstimator>(), 32);
            assert_eq!(std::mem::size_of::<TcpFlow>(), 952);
        }
        assert!(std::mem::size_of::<DeferredPacket>() <= 80);
    }

    #[test]
    fn split_tcp_output_matches_contiguous_wire_bytes_for_ipv4_and_ipv6() {
        let pairs = [
            (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])),
            (IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
             IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])),
        ];
        let option_sets: [&[u8]; 3] = [
            &[],
            // 12-byte NOP+NOP+Timestamp
            &[1, 1, 8, 10, 0, 0, 0x12, 0x34, 0, 0, 0x56, 0x78],
            // 20-byte NOP+NOP+SACK(1 block)+NOP+NOP+NOP+NOP (aligned to 4)
            &[1, 1, 5, 10, 0, 0, 0, 100, 0, 0, 0, 200, 1, 1, 8, 10, 0, 1, 2, 3, 4, 5, 6, 7],
        ];
        for (source, destination) in pairs {
            let tuple = FlowTuple::new(IpEndpoint::new(source, 23_456), IpEndpoint::new(destination, 443));
            let fingerprint = TcpFingerprintProfile { ipv4_id_mode: IpIdMode::PerFlowSequential, ..TcpFingerprintProfile::default() };
            let profile = IpTransmitProfile::from_tcp(tuple, &fingerprint);
            for mobile in [false, true] {
                let budget = if mobile { NetstackBudgetConfig::mobile() } else { NetstackBudgetConfig::desktop_server() };
                for options in option_sets {
                    for pattern in [0x00_u8, 0xff_u8, 0xa5_u8] {
                        for len in [0, 1, 127, 511, 512, 513, 515, 1_447, 1_448, 1_459, 1_460] {
                            let mut contiguous_shard = NetstackShard::new(ShardConfig {
                                budget, ..ShardConfig::default()
                            });
                            let mut split_shard = NetstackShard::new(ShardConfig {
                                budget, ..ShardConfig::default()
                            });
                            split_shard.set_split_tcp_output(true);
                            // The sequential ID mode makes an exact IPv4 header comparison reproducible.
                            split_shard.next_ip_id = contiguous_shard.next_ip_id;

                            let payload_vec: Vec<u8> = (0..len)
                                .map(|i| pattern.wrapping_add(u8::try_from(i & 0xff).unwrap_or(0)))
                                .collect();
                            let body = Bytes::from(payload_vec);
                            let seg = RawTcpSegment {
                                sequence: SeqNum(0x1122_3344),
                                acknowledgment: SeqNum(0x5566_7788),
                                flags: TcpFlags::ACK.union(TcpFlags::PSH),
                                window: 32_768,
                                options,
                                payload: body.clone(),
                            };
                            contiguous_shard.emit_raw(tuple, &profile, seg);
                            split_shard.emit_raw(tuple, &profile, RawTcpSegment {
                                sequence: SeqNum(0x1122_3344),
                                acknowledgment: SeqNum(0x5566_7788),
                                flags: TcpFlags::ACK.union(TcpFlags::PSH),
                                window: 32_768,
                                options,
                                payload: body.clone(),
                            });

                            let (expected, seq_c, lease_c) = contiguous_shard.poll_outbound_for_device().expect("contiguous frame");
                            let (head, tail, seq_s, lease_s) = split_shard.poll_outbound_parts_for_device().expect("parts frame");
                            assert_eq!(seq_c, seq_s);
                            assert!(lease_c.is_none());
                            assert!(lease_s.is_none());

                            if len >= MIN_DEFERRED_TCP_PAYLOAD {
                                assert_eq!(tail.len(), len);
                                assert_eq!(tail.as_ptr(), body.as_ptr(), "split TCP payload must zero-copy reference original buffer");
                            } else {
                                assert!(tail.is_empty(), "small TCP segment (<512B) must stay contiguous");
                            }

                            let mut joined = Vec::with_capacity(head.len() + tail.len());
                            joined.extend_from_slice(&head);
                            joined.extend_from_slice(&tail);
                            assert_eq!(joined.as_slice(), expected.as_ref(), "split and contiguous IP frames differ");
                            let ip = IpPacket::parse(&joined).expect("valid joined IP");
                            let tcp = TcpSegment::parse(source, destination, ip.payload, true).expect("valid joined TCP");
                            assert_eq!(tcp.payload, body.as_ref());
                            if mobile && !tail.is_empty() {
                                assert!(head.is_unique(), "mobile split prefix must not pin shared slab");
                                let head_len = head.len();
                                // Consuming the unique owner exposes its backing capacity. Cloning first can copy.
                                assert_eq!(Vec::<u8>::from(head).capacity(), head_len, "mobile prefix backing exceeds its bytes");
                            }
                            assert!(split_shard.poll_outbound_parts_for_device().is_none());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn split_tcp_output_preserves_fifo_order_and_datagram_leases() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.set_split_tcp_output(true);
        let src = IpAddress::V4([192, 0, 2, 1]);
        let dst = IpAddress::V4([192, 0, 2, 2]);
        let tcp_tuple = FlowTuple::new(IpEndpoint::new(src, 10_000), IpEndpoint::new(dst, 443));
        let udp_tuple = FlowTuple::new(IpEndpoint::new(src, 10_001), IpEndpoint::new(dst, 53));
        let profile = IpTransmitProfile::from_tcp(tcp_tuple, &TcpFingerprintProfile::default());

        // 1: pure ACK (goes to self.outbound while deferred_packets is empty)
        shard.emit_raw(tcp_tuple, &profile, RawTcpSegment {
            sequence: SeqNum(1), acknowledgment: SeqNum(1), flags: TcpFlags::ACK, window: 4096,
            options: &[], payload: Bytes::new(),
        });
        // 2: large TCP (>= 512 B, goes to deferred_packets::Tcp)
        let big1 = Bytes::from(vec![0x11; 600]);
        shard.emit_raw(tcp_tuple, &profile, RawTcpSegment {
            sequence: SeqNum(1), acknowledgment: SeqNum(1), flags: TcpFlags::ACK, window: 4096,
            options: &[], payload: big1.clone(),
        });
        // 3: small TCP (goes to deferred_packets::Encoded to stay behind #2!)
        shard.emit_raw(tcp_tuple, &profile, RawTcpSegment {
            sequence: SeqNum(601), acknowledgment: SeqNum(1), flags: TcpFlags::ACK, window: 4096,
            options: &[], payload: Bytes::from_static(b"tiny"),
        });
        // 4: UDP datagram with memory lease (goes to deferred_packets::Datagram)
        let udp_payload = vec![0x22_u8; 100];
        let udp_mem = shard.governor().try_charge(udp_payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).expect("charge");
        assert!(shard.send_udp_precharged(udp_tuple, &udp_payload, udp_mem));
        // 5: large TCP #2
        let big2 = Bytes::from(vec![0x33; 1024]);
        shard.emit_raw(tcp_tuple, &profile, RawTcpSegment {
            sequence: SeqNum(605), acknowledgment: SeqNum(1), flags: TcpFlags::ACK, window: 4096,
            options: &[], payload: big2.clone(),
        });
        // 6: ICMP echo with memory lease
        let icmp_payload = vec![0x44_u8; 64];
        let icmp_mem = shard.governor().try_charge(icmp_payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).expect("charge");
        assert!(shard.send_icmp_precharged(src, dst, 8, 0, [0, 1, 0, 2], &icmp_payload, icmp_mem));

        assert_eq!(shard.pending_outbound_packets(), 6);
        let mut drained = Vec::new();
        while let Some((head, payload, seq, lease)) = shard.poll_outbound_parts_for_device() {
            drained.push((head, payload, seq, lease.is_some()));
            drop(lease);
        }
        assert_eq!(drained.len(), 6);
        let seqs: Vec<u64> = drained.iter().map(|entry| entry.2).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6]);
        // Only #2 and #5 are split; only #4 and #6 carry datagram leases.
        let splits: Vec<bool> = drained.iter().map(|entry| !entry.1.is_empty()).collect();
        assert_eq!(splits, vec![false, true, false, false, true, false]);
        let leases: Vec<bool> = drained.iter().map(|entry| entry.3).collect();
        assert_eq!(leases, vec![false, false, false, true, false, true]);
        assert_eq!(drained[1].1.as_ptr(), big1.as_ptr());
        assert_eq!(drained[4].1.as_ptr(), big2.as_ptr());
        assert_eq!(shard.governor().used(), 0);
    }

    #[test]
    fn on_device_packet_parts_too_big_reduces_split_ipv4_and_ipv6_without_joining() {
        let pairs = [
            (IpAddress::V4([192, 0, 2, 10]), IpAddress::V4([192, 0, 2, 20])),
            (IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]),
             IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20])),
        ];
        for (client_ip, server_ip) in pairs {
            for reported in [Some(1280_u16), None] {
                let mut client = NetstackShard::new(ShardConfig::default());
                let mut server = NetstackShard::new(ShardConfig::default());
                client.set_split_tcp_output(true);
                let local = IpEndpoint::new(client_ip, 30_000);
                let remote = IpEndpoint::new(server_ip, 443);
                let profile = TcpFingerprintProfile::default();
                assert!(server.listen(remote, profile));
                let flow = client.connect(local, remote, profile, 1).expect("connect");
                while let Some(frame) = client.poll_outbound() { server.handle_packet(&frame, 2); }
                while let Some(frame) = server.poll_outbound() { client.handle_packet(&frame, 3); }
                while let Some(frame) = client.poll_outbound() { server.handle_packet(&frame, 4); }

                let body = Bytes::from(vec![0x7a; 4096]);
                client.send(&flow, body, 10).expect("send");
                let (head, payload, _, _) = client.poll_outbound_parts_for_device().expect("first split segment");
                assert!(!payload.is_empty(), "expected split TCP data segment");
                let original_len = head.len() + payload.len();
                assert!(original_len > 1280, "expected segment > 1280, got {original_len}");
                // Drain remaining original oversized segments from queue so we observe the immediate retry.
                while client.poll_outbound_parts_for_device().is_some() {}

                client.on_device_packet_parts_too_big(&head, &payload, reported, 11);
                let (retry_head, retry_payload, _, _) = client
                    .poll_outbound_parts_for_device()
                    .expect("immediate reduced-MTU retransmission");
                let retry_len = retry_head.len() + retry_payload.len();
                let expected_cap = usize::from(reported.unwrap_or(1400));
                assert!(retry_len <= expected_cap && retry_len < original_len,
                    "expected retry <= {expected_cap} and < {original_len}, got {retry_len}");

                // Malformed inputs must never panic and must not spuriously trigger retransmits.
                while client.poll_outbound_parts_for_device().is_some() {}
                client.on_device_packet_parts_too_big(&[], &[1; 64], None, 12);
                client.on_device_packet_parts_too_big(&[0x45, 0, 0, 40], &[1; 64], None, 12);
                // Bad IPv4 checksum
                let mut bad_head = head.to_vec();
                if matches!(client_ip, IpAddress::V4(_)) {
                    bad_head[10] ^= 0xff;
                    client.on_device_packet_parts_too_big(&bad_head, &payload, None, 12);
                    // IPv4 fragment flag (MF)
                    let mut frag_head = head.to_vec();
                    frag_head[6] |= 0x20;
                    client.on_device_packet_parts_too_big(&frag_head, &payload, None, 12);
                } else {
                    // Truncated total_len > head + payload
                    bad_head[4] = 0xff;
                    bad_head[5] = 0xff;
                    client.on_device_packet_parts_too_big(&bad_head, &payload, None, 12);
                }
                assert!(client.poll_outbound_parts_for_device().is_none());
            }
        }
    }
}

#[cfg(test)]
mod window_retry_storage_tests {
    use super::*;

    fn transfer_packets(from: &mut NetstackShard, to: &mut NetstackShard, now: u64) {
        while let Some(packet) = from.poll_outbound() {
            to.handle_packet_bytes(packet, now);
        }
    }

    #[test]
    fn retry_scratch_releases_the_burst_with_one_blocked_window_left() {
        check_sparse_window_retry_storage(false);
    }

    #[test]
    fn idle_reclaim_compacts_window_retry_scratch_before_another_retry() {
        check_sparse_window_retry_storage(true);
    }

    fn check_sparse_window_retry_storage(idle_only: bool) {
        let mut peer = NetstackShard::new(ShardConfig::default());
        let mut receiver = NetstackShard::new(ShardConfig::default());
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(receiver.listen(remote, profile));
        let mut flows = Vec::new();
        for port in 24000..24320 {
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
            let flow = peer.connect(local, remote, profile, 1).unwrap();
            transfer_packets(&mut peer, &mut receiver, 2);
            transfer_packets(&mut receiver, &mut peer, 3);
            transfer_packets(&mut peer, &mut receiver, 4);
            assert_eq!(receiver.flow_state(&flow.reversed()), Some(TcpState::Established));
            peer.send(&flow, Bytes::from_static(b"w"), 10).unwrap();
            transfer_packets(&mut peer, &mut receiver, 11);
            flows.push(flow.reversed());
        }
        let mut held = receiver.governor().try_reserve(receiver.governor().available()).unwrap();
        receiver.advance_time(100);
        assert!(receiver.has_memory_blocked_windows());
        receiver.reopen_memory_blocked_windows(101);
        let peak = receiver.window_waiter_scratch.capacity();
        assert!(peak >= flows.len(), "peak {peak}, flows {}", flows.len());
        for flow in flows.iter().skip(1) {
            receiver.release(flow);
        }
        held.resize(held.reserved() + receiver.governor().available()).unwrap();
        if idle_only {
            receiver.release_idle_packet_storage();
        } else {
            receiver.reopen_memory_blocked_windows(102);
        }
        let live = receiver.receive_window_waiters.iter().count();
        let retained = receiver.window_waiter_scratch.capacity();
        eprintln!("window retry scratch: peak={peak} live={live} retained={retained}");
        assert_eq!(live, 1);
        assert!(retained <= 2 * RETAINED_WINDOW_WAITERS, "retained {retained}");
        while receiver.poll_outbound().is_some() {}
        drop(held);
        receiver.reopen_memory_blocked_windows(103);
        assert!(!receiver.has_memory_blocked_windows());
        let frame = receiver.poll_outbound().expect("surviving window update");
        let ip = IpPacket::parse(&frame).unwrap();
        let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
        assert!(tcp.window > 0);
        assert_eq!(tcp.destination_port, flows[0].remote.port);
        assert_eq!(receiver.read_buffered(&flows[0], 1, 104).as_deref(), Some(&b"w"[..]));
    }
}

#[cfg(test)]
mod cancelled_timer_storage_tests {
    use super::*;

    fn open(shard: &mut NetstackShard, port: u16, now: u64) -> FlowTuple {
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 18]), port);
        let remote = IpEndpoint::new(IpAddress::V4([198, 51, 100, 28]), 443);
        let flow = shard.connect(local, remote, TcpFingerprintProfile::default(), now).unwrap();
        assert!(shard.poll_outbound().is_some());
        flow
    }

    #[test]
    fn idle_storage_releases_empty_buckets_across_cancelled_open_batches() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        for batch in 0..32 {
            let now = batch * 64;
            shard.advance_time(now);
            let flows = (0..140).map(|n| open(&mut shard, 32_000 + n, now)).collect::<Vec<_>>();
            assert_eq!(shard.timers.len(), flows.len());
            for flow in flows { shard.release(&flow); }
        }
        assert!(shard.timers.is_empty());
        assert_eq!(shard.next_timer_deadline(), None);
        let (buckets, before) = shard.timers.cancelled_slot_storage();
        shard.release_idle_packet_storage();
        shard.release_idle_packet_storage();
        let (_, after) = shard.timers.cancelled_slot_storage();
        eprintln!("cancelled_shard_timers peak_live=140 empty_buckets={buckets} before={before} after={after}");
        assert!(buckets >= 32 && before >= 32 * 140);
        assert!(after <= 128);
    }

    #[test]
    fn sparse_live_slot_idle_collection_preserves_four_staggered_tcp_retries() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let mut survivors = Vec::new();
        for batch in 0..4_u16 {
            let now = u64::from(batch) * 64;
            shard.advance_time(now);
            let keep = open(&mut shard, 45_000 + batch, now);
            survivors.push((shard.flow_next_deadline(&keep).unwrap(), keep));
            let peers: Vec<_> = (0..140).map(|n| open(&mut shard, 46_000 + n, now)).collect();
            for peer in peers { shard.release(&peer); }
        }
        assert_eq!(shard.timers.len(), 4);
        let before = shard.timers.slot_storage_capacity();
        shard.release_idle_packet_storage();
        let after = shard.timers.slot_storage_capacity();
        for (deadline, keep) in survivors {
            assert_eq!(shard.next_timer_deadline(), Some(deadline));
            shard.advance_time(deadline);
            let packet = shard.poll_outbound().unwrap();
            let ip = IpPacket::parse(&packet).unwrap();
            let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            assert_eq!((tcp.source_port, tcp.flags), (keep.local.port, TcpFlags::SYN));
            assert!(shard.poll_outbound().is_none());
            shard.release(&keep);
        }
        eprintln!("kept_tcp_opens live=4 before={before} after={after}");
        assert!(before >= 4 * 140);
        assert!(after <= 128 + 4 * 4);
    }

    #[test]
    fn idle_storage_preserves_reusable_capacity_after_one_small_cancelled_batch() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let flow = open(&mut shard, 41_000, 0);
        shard.release(&flow);
        let warm = shard.timers.cancelled_slot_storage();
        assert_eq!(warm.0, 1);
        assert!((1..=128).contains(&warm.1));
        shard.release_idle_packet_storage();
        assert_eq!(shard.timers.cancelled_slot_storage(), warm);
        let again = open(&mut shard, 41_001, 0);
        shard.release(&again);
        assert_eq!(shard.timers.cancelled_slot_storage(), warm);
    }

    #[test]
    fn idle_storage_keeps_the_live_open_and_its_retransmission_deadline() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 18]), 42_000);
        let peer = IpEndpoint::new(IpAddress::V4([198, 51, 100, 28]), 443);
        let flow = shard.connect(local, peer, TcpFingerprintProfile::default(), 0).unwrap();
        let first = shard.poll_outbound().unwrap();
        let deadline = shard.next_timer_deadline().unwrap();
        let others = (0..140).map(|n| open(&mut shard, 43_000 + n, 0)).collect::<Vec<_>>();
        for tuple in others { shard.release(&tuple); }
        shard.release_idle_packet_storage();
        assert_eq!(shard.next_timer_deadline(), Some(deadline));
        shard.advance_time(deadline - 1);
        assert!(shard.poll_outbound().is_none());
        shard.advance_time(deadline);
        let retry = shard.poll_outbound().unwrap();
        let opening = |raw: &[u8]| {
            let ip = IpPacket::parse(raw).unwrap();
            let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            (ip.header.source, ip.header.destination, tcp.source_port, tcp.destination_port, tcp.sequence, tcp.flags)
        };
        assert_eq!(opening(&first), opening(&retry));
        assert_eq!(opening(&retry).2, flow.local.port);
        assert_eq!(opening(&retry).5, TcpFlags::SYN);
        assert!(shard.poll_outbound().is_none());
    }
}

#[cfg(test)]
mod retired_timestamp_policy_tests {
    use super::*;

    fn observe(recent: Option<u32>, options: &[u8], flags: TcpFlags, data: &[u8]) -> (u64, usize) {
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 9000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 9001);
        let tuple = FlowTuple::new(local, remote);
        let profile = IpTransmitProfile::from_tcp(tuple, &TcpFingerprintProfile::default());
        let record = TimeWaitRecord {
            next_sequence: SeqNum(8), next_acknowledgment: SeqNum(7), expires_at_ms: 100, inserted_at_ms: 0,
        };
        let reply = Some(TimeWaitReply { profile: profile.header, timestamp: recent });
        let mut shard = NetstackShard::new(ShardConfig { time_wait_ms: 100, ..ShardConfig::default() });
        shard.register_time_wait(tuple, record, reply);
        let segment = TcpSegment {
            source_port: remote.port, destination_port: local.port, sequence: 6, acknowledgment: 8,
            flags, window: 0, urgent_pointer: 0, options, payload: data,
        };
        shard.reply_in_time_wait(tuple, &segment, record, reply, 5);
        (shard.time_wait.get(&tuple).unwrap().expires_at_ms, shard.pending_outbound_packets())
    }

    #[test]
    fn missing_negotiated_timestamp_preserves_retirement_deadline() {
        assert_eq!(observe(Some(0), &[], TcpFlags::FIN.union(TcpFlags::ACK), &[]), (100, 0));
    }

    #[test]
    fn negotiated_timestamp_remains_required_for_acknowledging_data() {
        assert_eq!(observe(Some(7), &[], TcpFlags::ACK, b"a"), (100, 0));
    }

    #[test]
    fn optional_timestamp_and_valid_zero_clock_remain_distinct() {
        let fin = TcpFlags::FIN.union(TcpFlags::ACK);
        assert_eq!(observe(None, &[], fin, &[]), (105, 1));
        assert_eq!(observe(Some(0), StackOptions::timestamp(0, 0).as_slice(), fin, &[]), (105, 1));
        assert_eq!(observe(Some(2), StackOptions::timestamp(1, 0).as_slice(), fin, &[]), (100, 1));
    }
}
