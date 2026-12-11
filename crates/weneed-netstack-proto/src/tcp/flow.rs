// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::Arc;
use bytes::{Buf, Bytes, BytesMut};
use super::input::parse_peer_options;
use super::receive_buffer::ReceiveBuffer;
use super::send_buffer::SendBuffer;
use super::recovery::{RackTlp, RtoEstimator};
use super::sack::{SackScoreboard, SeqRange};
use super::seq::SeqNum;
use super::types::{FlowTuple, TcpState};
use crate::budget::{MemoryCharge, MemoryGovernor, MemoryLease, MemoryPressure, NetstackBudgetConfig};
use crate::congestion::{BbrController, CongestionController, CubicController, DeliveryRateEstimator, FlowController, LocalNoControl, SentSegmentMeta};
use crate::engine::CongestionAlgorithm;
use crate::fingerprint::{IpTransmitProfile, StackOptions, TcpFingerprintProfile};
use crate::timer::TimerId;
use crate::wire::ip::IpAddress;
use crate::wire::{can_retain_packet_payload, compact_bytes, slice_packet_payload};
use crate::wire::transport::{SackBlocks, TcpFlags, TcpSegment};

pub(super) const BUFFER_IDLE_DURATION: NonZeroU64 = NonZeroU64::MIN.saturating_add(4_999);
pub(super) const BUFFER_IDLE_MS: u64 = BUFFER_IDLE_DURATION.get();
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClassicRecovery {
    Inactive,
    Active,
    WaitingForWindow,
}

pub(super) const RETAINED_FLOW_TRANSMITS: usize = 1;
pub(super) const SMALL_RECEIVE_CHUNK_BYTES: usize = 64;
pub(super) const INLINE_TCP_EVENTS: usize = 3;
pub(super) const INITIAL_PERSIST_BACKOFF_MS: NonZeroU16 = NonZeroU16::MIN.saturating_add(999);
pub(super) const MAX_PERSIST_BACKOFF_MS: NonZeroU16 = NonZeroU16::MIN.saturating_add(59_999);
pub(super) const ORPHAN_ZERO_WINDOW_DURATION: NonZeroU64 = NonZeroU64::MIN.saturating_add(59_999);
pub(super) const ORPHAN_ZERO_WINDOW_TIMEOUT_MS: u64 = ORPHAN_ZERO_WINDOW_DURATION.get();
pub(super) const MAX_RETRANSMISSION_DURATION_MS: u64 = 180_000;
pub(super) const FIN_WAIT_2_TIMEOUT_MS: u64 = 60_000;
const HALF_OPEN_BASE_MEMORY_BYTES: usize = 1_024;
// Ordinary budgets retain two regular packets. Small explicit budgets still
// admit useful flows, whose receive path may accept a partial segment.
pub(super) fn admission_headroom(limit: usize) -> usize {
    (limit / 8).clamp(1_024, 2 * 1_500).min(limit.div_ceil(2))
}
// RFC 7323 maximum scaled window (65535 << 14), strictly less than 1 GiB (RFC 5961 §5.2).
pub(super) const MAX_ACK_DUPLICATE_BYTES: usize = (u16::MAX as usize) << 14;

// Slices of a large write or a coalesced receive segment may live across
// a closed window. Re-home the retained suffix only at geometric size steps.
pub(super) fn compact_reduced_tail(tail: &mut Bytes, previous_len: usize) {
    if !tail.is_empty() && (previous_len - 1).leading_zeros() != (tail.len() - 1).leading_zeros() {
        *tail = compact_bytes(std::mem::take(tail));
    }
}

pub(crate) enum ReceivePayloadSource<'a> {
    Borrowed,
    Owned(&'a mut Bytes),
    Frame(&'a Bytes),
}

enum PrechargedSend<'a> {
    None,
    Lease(&'a mut MemoryLease),
    Charge(&'a mut MemoryCharge),
}

impl ReceivePayloadSource<'_> {
    pub(super) fn payload_slice<'a>(&'a self, borrowed: &'a [u8], skipped: usize) -> &'a [u8] {
        match self {
            Self::Owned(bytes) => &bytes[skipped..skipped + borrowed.len()],
            Self::Borrowed | Self::Frame(_) => borrowed,
        }
    }

    pub(super) fn into_bytes(self, payload: &[u8], skipped: usize) -> Bytes {
        match self {
            Self::Owned(bytes) => {
                let mut owned = std::mem::take(bytes);
                owned.advance(skipped);
                owned.truncate(payload.len());
                compact_bytes(owned)
            }
            Self::Frame(packet) if can_retain_packet_payload(packet.len(), payload.len()) => slice_packet_payload(packet, payload)
                .unwrap_or_else(|| Bytes::copy_from_slice(payload)),
            Self::Borrowed | Self::Frame(_) => Bytes::copy_from_slice(payload),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TcpFlowError { Budget, Closed, InvalidPacket, InvalidState, WouldBlock }

impl Display for TcpFlowError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Budget => "flow memory budget exhausted", Self::Closed => "flow is closed",
            Self::InvalidPacket => "invalid TCP segment for flow", Self::InvalidState => "operation is invalid in the current TCP state",
            Self::WouldBlock => "flow send buffer is full",
        })
    }
}
impl Error for TcpFlowError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpEvent { Connected, ReadReady, WriteReady, PeerClosed, Closed, Reset }

#[derive(Clone, Debug)]
pub struct TcpTransmit {
    pub sequence: SeqNum, pub acknowledgment: SeqNum, pub flags: TcpFlags,
    pub window: u16, pub options: StackOptions, pub payload: Bytes,
}

impl TcpTransmit {
    pub(crate) fn closed_reply(segment: &TcpSegment<'_>) -> Option<Self> {
        if segment.flags.contains(TcpFlags::RST) { return None; }
        let (sequence, acknowledgment, flags) = if segment.flags.contains(TcpFlags::ACK) {
            (SeqNum(segment.acknowledgment), SeqNum(0), TcpFlags::RST)
        } else {
            let length = segment.payload.len() + usize::from(segment.flags.contains(TcpFlags::SYN))
                + usize::from(segment.flags.contains(TcpFlags::FIN));
            (SeqNum(0), SeqNum(segment.sequence).advance(length), TcpFlags::RST.union(TcpFlags::ACK))
        };
        Some(Self { sequence, acknowledgment, flags, window: 0, options: StackOptions::default(), payload: Bytes::new() })
    }
}

// Ceiling log2 gives a next cutoff between one quarter and one half of
// the current byte count, including non-power-of-two application writes.
pub(super) fn allocation_order(length: usize) -> u8 {
    u8::try_from(length.saturating_sub(1).bit_width()).unwrap_or(u8::MAX)
}

/// Application backing boundary, or the number of bytes to ACK before shrinking it.
/// TCP payload length is smaller than 65,535 once headers are accounted for.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct SendAllocation(u16);

impl SendAllocation {
    pub(super) const END: Self = Self(0);
    const SHARED_END: Self = Self(1);
    const SHARED: Self = Self(u16::MAX);

    pub(super) fn is_end(self) -> bool { matches!(self, Self::END | Self::SHARED_END) }
    pub(super) fn finish_shared_write(&mut self) {
        if !self.is_end() { *self = Self::SHARED_END; }
    }
    pub(super) fn needs_shrink(self) -> bool { !self.is_end() && self != Self::SHARED }

    pub(super) fn after_split(original: usize, tail: usize, order: &mut u8) -> Self {
        if tail == 0 {
            return if *order == 0 { Self::END } else { Self::SHARED_END };
        }
        if *order == 0 { *order = allocation_order(original); }
        let cutoff = 1_usize << order.saturating_sub(2);
        if tail > cutoff { return Self::SHARED; }
        *order = allocation_order(tail);
        let offset = original.saturating_sub(cutoff).max(1);
        Self(u16::try_from(offset).unwrap_or(u16::MAX).saturating_add(1).min(u16::MAX - 1))
    }

    pub(super) fn acknowledge_prefix(&mut self, payload: &mut Bytes, previous_len: usize, consumed: usize) -> bool {
        if *self == Self::SHARED_END {
            // The last slice may still own the preceding, now acknowledged, slices.
            *payload = compact_bytes(std::mem::take(payload));
            *self = Self::END;
        } else if *self == Self::END {
            compact_reduced_tail(payload, previous_len);
        } else if self.needs_shrink() {
            let offset = usize::from(self.0 - 1);
            if consumed >= offset { return true; }
            self.0 -= u16::try_from(consumed).unwrap_or(0);
        }
        false
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "In-flight segment metadata tracks orthogonal delivery, SACK, and persist-probe state flags compactly."
)]
#[derive(Debug)]
pub(super) struct SentSegment {
    pub(super) sequence: SeqNum, pub(super) end: SeqNum, pub(super) flags: TcpFlags, pub(super) payload: Bytes,
    pub(super) last_sent_ms: u64, pub(super) retransmissions: u32,
    pub(super) first_sent_ms: u64, pub(super) delivered_at_send: u64, pub(super) delivered_time_at_send_ms: u64, transmission_state: u8,
    pub(super) newly_sacked: bool,
    pub(super) allocation: SendAllocation,
    // The most recent transmission can split this flight entry into smaller packets.
    last_packet_payload: u16,
    // Bytes beyond a single-packet repair, measured backwards from end.
    pub(super) repair_suffix: u16,
    last_option_bytes: u8,
    pub(super) probe_packet_len: u8,
}
impl SentSegment {
    const APP_LIMITED: u8 = 1;
    const FIRST_BYTE_PROBED: u8 = 2;
    const TAIL_SLICE: u8 = 4;

    fn set_transmission_flag(&mut self, flag: u8, enabled: bool) {
        if enabled { self.transmission_state |= flag; } else { self.transmission_state &= !flag; }
    }

    pub(super) fn first_byte_was_probed(&self) -> bool { self.transmission_state & Self::FIRST_BYTE_PROBED != 0 }

    pub(super) fn mark_first_byte_probed(&mut self, probed: bool) {
        self.set_transmission_flag(Self::FIRST_BYTE_PROBED, probed);
    }

    pub(super) fn new(transmit: &TcpTransmit, now_ms: u64, meta: SentSegmentMeta) -> Self {
        let TcpTransmit { sequence, flags, ref payload, .. } = *transmit;
        let end = sequence.advance(Self::wire_length(flags, payload.len()));
        Self {
            sequence, end, flags, payload: payload.clone(), last_sent_ms: now_ms, retransmissions: 0,
            first_sent_ms: meta.sent_time_ms, delivered_at_send: meta.delivered_bytes,
            delivered_time_at_send_ms: meta.delivered_time_ms, transmission_state: u8::from(meta.is_app_limited) * Self::APP_LIMITED,
            newly_sacked: false, allocation: SendAllocation::END, repair_suffix: 0, last_packet_payload: u16::try_from(payload.len()).unwrap_or(u16::MAX),
            last_option_bytes: u8::try_from(transmit.options.len()).unwrap_or(40), probe_packet_len: 0,
        }
    }

    pub(super) fn note_wire_packets(&mut self, transmit: &TcpTransmit, payload_limit: usize) {
        self.last_packet_payload = u16::try_from(transmit.payload.len().min(payload_limit)).unwrap_or(u16::MAX);
        self.last_option_bytes = u8::try_from(transmit.options.len()).unwrap_or(40);
        self.set_transmission_flag(Self::TAIL_SLICE, transmit.sequence != self.sequence);
        self.repair_suffix = if self.transmission_state & Self::TAIL_SLICE != 0 { 0 } else {
            u16::try_from(self.payload.len().saturating_sub(transmit.payload.len())).unwrap_or(u16::MAX)
        };
        self.probe_packet_len = 0;
    }

    pub(super) fn packet_len_at(&self, sequence: SeqNum, fixed_header: usize) -> Option<usize> {
        let offset = usize::try_from(self.sequence.distance_to(sequence)?).ok()?;
        if offset == 0 && self.probe_packet_len != 0 {
            return Some(usize::from(self.probe_packet_len));
        }
        let remaining = self.payload.len().saturating_sub(offset);
        let packet_payload = usize::from(self.last_packet_payload);
        if self.repair_suffix != 0 || self.transmission_state & Self::TAIL_SLICE != 0 {
            // An earlier emission outside the known slice can have a different size.
            // Without the quoted IP length only the latest packet start is unambiguous.
            if remaining != usize::from(self.repair_suffix) + packet_payload { return None; }
            return Some(fixed_header + usize::from(self.last_option_bytes) + packet_payload);
        }
        Some(fixed_header + usize::from(self.last_option_bytes) + remaining.min(packet_payload))
    }

    pub(super) const fn delivery_meta(&self) -> SentSegmentMeta {
        SentSegmentMeta {
            sent_time_ms: self.first_sent_ms, delivered_bytes: self.delivered_at_send,
            delivered_time_ms: self.delivered_time_at_send_ms, is_app_limited: self.transmission_state & Self::APP_LIMITED != 0,
        }
    }

    pub(super) fn wire_length(flags: TcpFlags, payload_len: usize) -> usize {
        payload_len + usize::from(flags.contains(TcpFlags::SYN)) + usize::from(flags.contains(TcpFlags::FIN))
    }

    pub(super) fn unambiguous_loss_range(&self) -> Option<super::sack::SeqRange> {
        let skipped = usize::from(self.first_byte_was_probed());
        (self.retransmissions == 1 && self.payload.len() > skipped
            && self.payload.len() == usize::from(self.last_packet_payload))
            .then_some(super::sack::SeqRange { left: self.sequence.advance(skipped), right: self.end() })
    }

    pub(super) fn wire_len(&self) -> usize { Self::wire_length(self.flags, self.payload.len()) }
    pub(super) const fn end(&self) -> SeqNum { self.end }
}

pub(super) const fn low_u32(ms: u64) -> u32 {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "RFC 7323 TCP timestamp values intentionally wrap modulo 2^32 milliseconds."
    )]
    { ms as u32 }
}

pub(super) fn pacing_burst(rate: u64, mss: usize) -> usize {
    usize::try_from(rate / 1_000).unwrap_or(usize::MAX).max(4 * mss)
}

pub(super) fn pacing_delay_ms(burst: usize, rate: u64) -> u64 {
    let rate = rate.max(1);
    u64::try_from(burst).unwrap_or(u64::MAX).saturating_mul(1_000)
        .checked_div(rate).unwrap_or(1).max(1)
}

#[derive(Debug)]
pub(super) enum ReceivedPayload {
    Shared(Bytes),
    Growing(BytesMut),
}
impl ReceivedPayload {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Shared(bytes) => bytes.len(),
            Self::Growing(buffer) => buffer.len(),
        }
    }

    pub(super) fn append(&mut self, suffix: &[u8]) {
        match self {
            Self::Growing(buffer) => buffer.extend_from_slice(suffix),
            Self::Shared(bytes) => {
                let mut buffer = match std::mem::take(bytes).try_into_mut() {
                    Ok(buffer) => buffer,
                    Err(original) => {
                        let mut buffer = BytesMut::with_capacity(original.len() + suffix.len());
                        buffer.extend_from_slice(&original);
                        buffer
                    }
                };
                buffer.extend_from_slice(suffix);
                *self = Self::Growing(buffer);
            }
        }
    }

    pub(super) fn into_bytes(self) -> Bytes {
        match self {
            Self::Shared(bytes) => bytes,
            Self::Growing(buffer) => buffer.freeze(),
        }
    }
}

#[derive(Debug)]
pub(super) struct ReceivedSegment { pub(super) sequence: SeqNum, pub(super) end: SeqNum, pub(super) payload: ReceivedPayload }

#[derive(Clone, Copy, Debug, Default)]
pub(super) enum SackOptions {
    #[default]
    Absent,
    Single(SackBlocks),
    Multiple,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PeerOptions {
    pub(super) mss: Option<u16>, pub(super) window_scale: Option<u8>, pub(super) timestamps: bool,
    pub(super) timestamp_value: Option<u32>, pub(super) timestamp_echo: Option<u32>, pub(super) sack_permitted: bool, pub(super) sacks: SackOptions,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SackDelivery {
    pub(super) newly_sacked: usize,
    pub(super) latest_sent_ms: Option<u64>,
    pub(super) latest_end: Option<SeqNum>,
    pub(super) latest_meta: Option<SentSegmentMeta>,
    latest_rack_xmit_ms: Option<u64>,
}
impl SackDelivery {
    pub(super) fn note_rack_delivery(&mut self, rack: &mut RackTlp, segment: &SentSegment,
        now_ms: u64, timestamp_echo: Option<u32>,
    ) -> bool {
        let (reordered, valid_timing) = rack.note_acked_with_echo(segment.end(), segment.last_sent_ms,
            now_ms, segment.retransmissions, timestamp_echo);
        if valid_timing {
            // One ACK can cover retransmissions in arbitrary sequence order,
            // through both its SACK blocks and its cumulative acknowledgment.
            let latest = self.latest_rack_xmit_ms.map_or(segment.last_sent_ms,
                |previous| previous.max(segment.last_sent_ms));
            self.latest_rack_xmit_ms = Some(latest);
            rack.rack_rtt_ms = Some(now_ms.saturating_sub(latest));
        }
        reordered
    }

    pub(super) fn note_segment(&mut self, segment: &SentSegment) {
        let newer = self.latest_sent_ms.is_none_or(|sent_ms| {
            segment.last_sent_ms > sent_ms
                || (segment.last_sent_ms == sent_ms && self.latest_end.is_none_or(|end| end.is_before(segment.end())))
        });
        if newer {
            self.latest_sent_ms = Some(segment.last_sent_ms);
            self.latest_end = Some(segment.end());
            self.latest_meta = Some(segment.delivery_meta());
        }
    }
}

pub(super) struct TcpFlowBudget {
    pub(super) per_flow_max_rx_bytes: usize,
    pub(super) per_flow_max_tx_bytes: usize,
    pub(super) delayed_ack_ms: u64,
}

pub(crate) struct PassiveListener {
    pub(crate) profile: Arc<SharedTcpFlowProfile>,
    pub(crate) owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

pub(crate) struct SharedTcpFlowProfile {
    pub(crate) fingerprint: TcpFingerprintProfile,
    pub(super) initial_rx_bytes: usize,
    pub(super) initial_tx_bytes: usize,
    pub(super) retained_base_memory: usize,
    pub(super) max_ooo_segments_per_flow: usize,
    pub(super) max_ooo_bytes_global: usize,
}

impl SharedTcpFlowProfile {
    pub(crate) fn new(fingerprint: TcpFingerprintProfile, budget: &NetstackBudgetConfig) -> Self {
        let (receive, send) = budget.initial_tcp_buffers();
        Self {
            fingerprint,
            initial_rx_bytes: receive, initial_tx_bytes: send,
            retained_base_memory: receive.saturating_add(send.div_ceil(2)),
            max_ooo_segments_per_flow: budget.max_ooo_segments_per_flow,
            max_ooo_bytes_global: budget.max_ooo_bytes_global,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ShardTimer {
    id: NonZeroU64,
    deadline: u64,
}
impl ShardTimer {
    pub(crate) fn new(id: TimerId, deadline: u64) -> Option<Self> {
        Some(Self { id: NonZeroU64::new(id.0)?, deadline })
    }
    pub(crate) const fn id(self) -> TimerId { TimerId(self.id.get()) }
    pub(crate) const fn deadline(self) -> u64 { self.deadline }
}

pub(crate) struct FlowInit<'a> {
    pub(crate) tuple: FlowTuple,
    pub(crate) initial_sequence: SeqNum,
    pub(crate) budget: NetstackBudgetConfig,
    pub(crate) governor: &'a MemoryGovernor,
    pub(crate) algorithm: CongestionAlgorithm,
    pub(crate) link_mtu: Option<u16>,
    pub(crate) now_ms: u64,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "TCP control block tracks independent RFC protocol state, option negotiation, and shard scheduling flags."
)]
pub struct TcpFlow {
    pub(crate) passive_listener: Option<Arc<PassiveListener>>,
    pub(crate) output_start: u64,
    pub(crate) route_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
    pub(crate) shard_timer: Option<ShardTimer>,
    pub(crate) pending_shard_timer_update: bool,
    pub(crate) waiting_receive_window: bool,
    pub(crate) registered_waiting_receive_window: bool,
    pub(crate) read_ready_on_edge: bool,
    generation: u64,
    pub(super) tuple: FlowTuple, pub(super) state: TcpState, pub(super) profile: Arc<SharedTcpFlowProfile>, ip_transmit: IpTransmitProfile,
    pub(super) budget: TcpFlowBudget, pub(super) memory: MemoryLease, pub(super) base_memory: usize,
    pub(super) snd_una: SeqNum, pub(super) snd_nxt: SeqNum, pub(super) snd_wl1: SeqNum, pub(super) snd_wl2: SeqNum, pub(super) rcv_nxt: SeqNum,
    pub(super) challenge_ack_window_start: u64, pub(super) challenge_ack_count: u8,
    pub(super) send_queue: SendBuffer, pub(super) send_queue_bytes: usize, pub(super) in_flight: VecDeque<SentSegment>, pub(super) in_flight_bytes: usize,
    pub(super) unordered_flight_through: Option<SeqNum>,
    pub(super) mobile: bool,
    pub(super) recv_buffer: ReceiveBuffer, pub(super) recv_buffer_bytes: usize, pub(super) staged_receive_bytes: usize,
    pub(super) out_of_order: VecDeque<ReceivedSegment>, pub(super) out_of_order_bytes: usize,
    pub(super) receive_credit_remaining: usize,
    pub(super) orphan_close_deadline: Option<NonZeroU64>,
    close_flags: u8, pub(super) recv_capacity: usize, pub(super) bytes_read_since_growth: usize, pub(super) fin_queued: bool, pub(super) fin_sent: bool,
    pub(super) peer_window: u32, pub(super) peer_window_scale: Option<u8>, pub(super) local_window_shift: u8,
    pub(super) effective_mss: u16, pub(super) path_mtu: Option<NonZeroUsize>,
    pub(super) timestamps_enabled: bool, pub(super) sack_permissions: u8, pub(super) recent_timestamp: u32,
    pub(super) recent_timestamp_at_ms: u64,
    // Retain pre-timeout delivery credits while recovery rebuilds confirmed SACK ranges.
    pub(super) sack_delivery_history: Option<Box<SackScoreboard>>,
    pub(super) scoreboard: SackScoreboard, pub(super) peer_scoreboard: SackScoreboard, pub(super) duplicate_acks: u32, pub(super) rto: RtoEstimator, pub(super) rack_tlp: RackTlp,
    pub(super) pending_dsack: Option<SeqRange>, pub(super) recent_ooo_sequence: SeqNum, pub(super) reordering_seen: bool,
    pub(super) retransmit_deadline: Option<NonZeroU64>, pub(super) retransmission_since_ms: Option<u64>, pub(super) fin_wait_2_deadline: Option<NonZeroU64>,
    pub(super) delayed_ack_deadline: Option<u64>, pub(super) persist_deadline: Option<NonZeroU64>, pub(super) persist_since_ms: Option<u64>, pub(super) zero_window_probe_pending: bool, pub(super) handshake_deadline: Option<NonZeroU64>,
    pub(super) persist_backoff_ms: NonZeroU16, pub(super) full_segments_since_ack: u32, pub(super) clock_ms: u64,
    pub(super) next_pacing_ms: Option<NonZeroU64>, pub(super) pacing_credit_bytes: usize, pub(super) pacing_from_idle: bool,
    pub(super) pace_rack_retransmissions: bool,
    pub(super) last_ack_sent: SeqNum,
    pub(super) last_advertised_edge: SeqNum, pub(super) recovery_active: bool, pub(super) recover_seq: Option<SeqNum>, pub(super) recovery_inflight_acks: u32, pub(super) classic_recovery: ClassicRecovery,
    pub(super) congestion: FlowController, pub(super) delivery_rate: DeliveryRateEstimator,
    pub(super) transmits: Vec<TcpTransmit>, pub(super) new_output_limit: Option<NonZeroU16>, pub(super) retains_transmit_storage: bool,
    pub(super) inline_events: [TcpEvent; INLINE_TCP_EVENTS],
    pub(super) inline_event_count: u8,
    #[allow(clippy::box_collection, reason = "Keep the uncommon event overflow field to one pointer.")]
    pub(super) extra_events: Option<Box<Vec<TcpEvent>>>,
    pub(super) last_receive_ms: u64, pub(super) receive_shrink_deadline: Option<NonZeroU64>,
    pub(super) send_storage_deadline: Option<NonZeroU64>,
}

impl TcpFlow {
    /// # Errors
    /// Returns `InvalidState` for unusable TCP addresses or `Budget` if admission fails.
    pub fn new_active(tuple: FlowTuple, profile: TcpFingerprintProfile, initial_sequence: SeqNum,
        budget: NetstackBudgetConfig, governor: &MemoryGovernor, algorithm: CongestionAlgorithm, now_ms: u64,
    ) -> Result<Self, TcpFlowError> {
        if !tuple.has_usable_tcp_addresses() { return Err(TcpFlowError::InvalidState); }
        let create_profile = || Arc::new(SharedTcpFlowProfile::new(profile, &budget));
        let init = FlowInit { tuple, initial_sequence, budget, governor, algorithm, link_mtu: None, now_ms };
        Self::new_active_with_transmit_buffer(&init, create_profile, None)
    }

    pub(crate) fn new_active_with_transmit_buffer(
        init: &FlowInit<'_>,
        create_profile: impl FnOnce() -> Arc<SharedTcpFlowProfile>,
        output: Option<&mut Vec<TcpTransmit>>,
    ) -> Result<Self, TcpFlowError> {
        let mut flow = Self::new(init, create_profile, TcpState::SynSent)?;
        flow.queue_initial_syn(false, init.now_ms, output)?;
        Ok(flow)
    }

    /// # Errors
    /// Returns `InvalidState` for unusable addresses, `InvalidPacket` for an invalid
    /// opening segment, or `Budget` when admission fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "Stable public constructor exposing explicit passive TCP connection parameters without a wrapper struct."
    )]
    pub fn new_passive(tuple: FlowTuple, profile: TcpFingerprintProfile, initial_sequence: SeqNum,
        budget: NetstackBudgetConfig, governor: &MemoryGovernor, algorithm: CongestionAlgorithm,
        syn: &TcpSegment<'_>, now_ms: u64,
    ) -> Result<Self, TcpFlowError> {
        if !tuple.has_usable_tcp_addresses() { return Err(TcpFlowError::InvalidState); }
        if !syn.flags.contains(TcpFlags::SYN) || syn.flags.contains(TcpFlags::ACK) || syn.flags.contains(TcpFlags::RST) {
            return Err(TcpFlowError::InvalidPacket);
        }
        let create_profile = || Arc::new(SharedTcpFlowProfile::new(profile, &budget));
        let init = FlowInit { tuple, initial_sequence, budget, governor, algorithm, link_mtu: None, now_ms };
        Self::new_passive_with_transmit_buffer(&init, create_profile, syn, None)
    }

    pub(crate) fn new_passive_with_transmit_buffer(
        init: &FlowInit<'_>,
        create_profile: impl FnOnce() -> Arc<SharedTcpFlowProfile>,
        syn: &TcpSegment<'_>,
        output: Option<&mut Vec<TcpTransmit>>,
    ) -> Result<Self, TcpFlowError> {
        let mut flow = Self::new(init, create_profile, TcpState::SynReceived)?;
        flow.rcv_nxt = SeqNum(syn.sequence) + 1;
        flow.snd_wl1 = SeqNum(syn.sequence);
        flow.snd_wl2 = init.initial_sequence;
        flow.peer_window = u32::from(syn.window);
        let options = parse_peer_options(syn)?;
        flow.apply_peer_options(&options)?;
        flow.recent_timestamp = options.timestamp_value.unwrap_or(0);
        flow.queue_initial_syn(true, init.now_ms, output)?;
        Ok(flow)
    }

    pub(super) fn new(
        init: &FlowInit<'_>,
        create_profile: impl FnOnce() -> Arc<SharedTcpFlowProfile>,
        state: TcpState,
    ) -> Result<Self, TcpFlowError> {
        let &FlowInit { tuple, initial_sequence, budget, governor, algorithm, link_mtu, now_ms } = init;
        let (recv_capacity, initial_tx_bytes) = budget.initial_tcp_buffers();
        let full_base_memory = recv_capacity.saturating_add(initial_tx_bytes);
        let base_memory = if state == TcpState::SynReceived { full_base_memory.min(HALF_OPEN_BASE_MEMORY_BYTES) } else { full_base_memory };
        let mobile = budget.max_total_memory_bytes <= NetstackBudgetConfig::mobile().max_total_memory_bytes;
        let memory = governor.try_reserve_with_headroom(base_memory, admission_headroom(governor.limit())).map_err(|_| TcpFlowError::Budget)?;
        let profile = create_profile();
        debug_assert_eq!(profile.initial_rx_bytes, recv_capacity);
        debug_assert_eq!(profile.initial_tx_bytes, initial_tx_bytes);
        let ip_transmit = IpTransmitProfile::from_tcp(tuple, &profile.fingerprint);
        let receive_credit_remaining = usize::from(profile.fingerprint.initial_window).min(budget.per_flow_max_rx_bytes);
        let path_mtu = link_mtu.and_then(|mtu| NonZeroUsize::new(usize::from(mtu)));
        let fixed_header = if matches!(tuple.local.address, IpAddress::V4(_)) { 40 } else { 60 };
        let mtu_mss = u16::try_from(path_mtu.map_or(1_500, NonZeroUsize::get).saturating_sub(fixed_header))
            .unwrap_or(u16::MAX).max(1);
        let effective_mss = profile.fingerprint.mss.max(536).min(mtu_mss);
        let mss = usize::from(effective_mss);
        let initial_window = crate::congestion::initial_window(mss);
        let congestion = match algorithm {
            CongestionAlgorithm::Cubic => FlowController::Cubic(Box::new(CubicController::with_window(mss, initial_window))),
            CongestionAlgorithm::Bbr => FlowController::Bbr(Box::new(BbrController::with_window(mss, initial_window))),
            CongestionAlgorithm::LocalNoControl => FlowController::Local(LocalNoControl),
        };
        let max_sack = budget.max_sack_blocks_tracked;
        let budget = TcpFlowBudget {
            per_flow_max_rx_bytes: budget.per_flow_max_rx_bytes,
            per_flow_max_tx_bytes: budget.per_flow_max_tx_bytes,
            delayed_ack_ms: budget.delayed_ack_ms.min(NetstackBudgetConfig::MAX_DELAYED_ACK_MS),
        };
        Ok(Self {
            passive_listener: None, output_start: 0, route_guard: None,
            shard_timer: None,
            pending_shard_timer_update: false,
            waiting_receive_window: false,
            registered_waiting_receive_window: false,
            read_ready_on_edge: false,
            generation: 0,
            tuple, state, recv_capacity, profile, memory, base_memory, orphan_close_deadline: None, close_flags: 0,
            ip_transmit,
            snd_una: initial_sequence, snd_nxt: initial_sequence, snd_wl1: SeqNum(0), snd_wl2: initial_sequence,
            rcv_nxt: SeqNum(0), challenge_ack_window_start: 0, challenge_ack_count: 0,
            send_queue: SendBuffer::default(), send_queue_bytes: 0, in_flight: VecDeque::new(), in_flight_bytes: 0,
            unordered_flight_through: None,
            mobile,
            recv_buffer: ReceiveBuffer::default(), recv_buffer_bytes: 0, staged_receive_bytes: 0,
            receive_credit_remaining,
            out_of_order: VecDeque::new(), out_of_order_bytes: 0, bytes_read_since_growth: 0, fin_queued: false, fin_sent: false,
            peer_window: 65_535, peer_window_scale: None, local_window_shift: 0, effective_mss, path_mtu,
            timestamps_enabled: false, sack_permissions: 0, recent_timestamp: 0, recent_timestamp_at_ms: now_ms,
            sack_delivery_history: None,
            scoreboard: SackScoreboard::new(max_sack), peer_scoreboard: SackScoreboard::new(max_sack), duplicate_acks: 0, rto: RtoEstimator::default(), rack_tlp: RackTlp::default(),
            pending_dsack: None, recent_ooo_sequence: SeqNum(0), reordering_seen: false,
            retransmit_deadline: None, retransmission_since_ms: None, fin_wait_2_deadline: None,
            delayed_ack_deadline: None, persist_deadline: None, persist_since_ms: None, zero_window_probe_pending: false,
            handshake_deadline: NonZeroU64::new(now_ms.saturating_add(10_000)), persist_backoff_ms: INITIAL_PERSIST_BACKOFF_MS,
            full_segments_since_ack: 0, clock_ms: 0, next_pacing_ms: None, pacing_credit_bytes: 0, pacing_from_idle: false,
            pace_rack_retransmissions: algorithm == CongestionAlgorithm::Cubic,
            last_ack_sent: SeqNum(0),
            last_advertised_edge: SeqNum(0), recovery_active: false, recover_seq: None, recovery_inflight_acks: 0, classic_recovery: ClassicRecovery::Inactive,
            congestion, delivery_rate: DeliveryRateEstimator::default(),
            transmits: Vec::new(), new_output_limit: None, retains_transmit_storage: true,
            inline_events: [TcpEvent::Reset; INLINE_TCP_EVENTS], inline_event_count: 0, extra_events: None,
            last_receive_ms: now_ms, receive_shrink_deadline: None,
            send_storage_deadline: None, budget,
        })
    }

    #[must_use] pub const fn tuple(&self) -> FlowTuple { self.tuple }
    #[must_use] pub const fn state(&self) -> TcpState { self.state }
    pub(crate) const fn clock_ms(&self) -> u64 { self.clock_ms }
    pub(super) const SACK_SEND_PERMITTED: u8 = 1;
    pub(super) const SACK_RECEIVE_PERMITTED: u8 = 2;
    pub(super) const SACK_FEEDBACK_SEEN: u8 = 4;
    pub(super) const fn can_send_sack(&self) -> bool { self.sack_permissions & Self::SACK_SEND_PERMITTED != 0 }
    pub(super) const fn can_receive_sack(&self) -> bool { self.sack_permissions & Self::SACK_RECEIVE_PERMITTED != 0 }
    pub(super) fn uses_sack_recovery(&self) -> bool {
        // A peer that omitted SACK-Permitted may still send permitted SACKs.
        // Until it reports a gap, retain the conservative no-SACK repair path.
        self.can_send_sack() || (self.can_receive_sack() && self.sack_permissions & Self::SACK_FEEDBACK_SEEN != 0)
    }
    const COMPLETED_LAST_ACK: u8 = 1;
    const AWAITING_OWN_RESET: u8 = 2;
    pub(crate) const fn completed_last_ack(&self) -> bool { self.close_flags & Self::COMPLETED_LAST_ACK != 0 }
    pub(super) fn mark_last_ack_complete(&mut self) { self.close_flags |= Self::COMPLETED_LAST_ACK; }
    pub(crate) fn set_awaiting_own_reset(&mut self, waiting: bool) {
        if waiting { self.close_flags |= Self::AWAITING_OWN_RESET; } else { self.close_flags &= !Self::AWAITING_OWN_RESET; }
    }
    pub(crate) fn can_release_after_reset(&self) -> bool { self.state == TcpState::Closed && self.close_flags == 0 }
    #[must_use] pub fn profile(&self) -> &TcpFingerprintProfile { &self.profile.fingerprint }
    pub(crate) const fn ip_transmit_profile(&self) -> IpTransmitProfile { self.ip_transmit }
    pub(crate) fn negotiated_timestamp(&self) -> Option<u32> {
        self.timestamps_enabled.then_some(self.recent_timestamp)
    }
    #[must_use] pub const fn generation(&self) -> u64 { self.generation }
    pub(crate) fn set_generation(&mut self, generation: u64) { self.generation = generation; }
    #[must_use] pub const fn effective_mss(&self) -> usize { self.effective_mss as usize }
    #[must_use] pub const fn srtt_ms(&self) -> Option<u64> { self.rto.srtt_ms() }
    #[must_use] pub const fn delivered_bytes(&self) -> u64 { self.delivery_rate.delivered_bytes() }
    #[must_use] pub const fn delivery_rate_bytes_per_second(&self) -> Option<u64> { self.delivery_rate.estimated_rate_bytes_per_second() }
    #[must_use] pub fn congestion_window(&self) -> usize { self.congestion.congestion_window() }
    #[must_use] pub fn reorder_window(&self) -> u64 { self.rack_tlp.current_reorder_window(self.rto.srtt_ms()) }
    #[must_use] pub const fn receive_capacity(&self) -> usize { self.recv_capacity }
    #[must_use] pub const fn is_recovering(&self) -> bool { self.recovery_active }
    #[must_use]
    pub fn diagnostic(&self) -> String {
        let front = self.in_flight.front().map(|segment| (segment.sequence, segment.retransmissions, segment.last_sent_ms));
        let buffer_metadata_bytes = self.send_queue.capacity() * std::mem::size_of::<Bytes>()
            + self.recv_buffer.heap_bytes()
            + self.in_flight.capacity() * std::mem::size_of::<SentSegment>()
            + self.out_of_order.capacity() * std::mem::size_of::<ReceivedSegment>();
        format!(
            "state={:?} clock={} cwnd={} snd_una={:?} snd_nxt={:?} rcv_nxt={:?} last_ack_sent={:?} recent_ts={} rx_bytes={} staged_rx={} ooo_bytes={} rx_capacity={} flight={} flight_bytes={} queued={} sacked={} peer_window={} recovery={} recover={:?} dup={} srtt={:?} rack_rtt={:?} reo={} rack={:?} tlp={:?} rto={} rto_at={:?} next={:?} front={:?} cc={} delivery_rate={:?} buffer_metadata_bytes={buffer_metadata_bytes}",
            self.state, self.clock_ms, self.congestion.congestion_window(), self.snd_una, self.snd_nxt,
            self.rcv_nxt, self.last_ack_sent, self.recent_timestamp, self.recv_buffer_bytes, self.staged_receive_bytes,
            self.out_of_order_bytes, self.recv_capacity,
            self.in_flight.len(), self.in_flight_bytes, self.send_queue_bytes, self.peer_scoreboard.ranges().len(),
            self.peer_window, self.recovery_active, self.recover_seq, self.duplicate_acks, self.rto.srtt_ms(),
            self.rack_tlp.rack_rtt_ms, self.reorder_window(), self.rack_tlp.rack_deadline, self.rack_tlp.tlp_deadline,
            self.rto.rto_ms(), self.rto_deadline(), self.next_deadline(), front, self.congestion.diagnostic(), self.delivery_rate.estimated_rate_bytes_per_second(),
        )
    }
    #[must_use] pub const fn next_sequence(&self) -> SeqNum { self.snd_nxt }
    #[must_use] pub const fn next_acknowledgment(&self) -> SeqNum { self.rcv_nxt }
    #[must_use] pub const fn readable_bytes(&self) -> usize { self.recv_buffer_bytes }
    #[must_use] pub const fn peer_window(&self) -> usize {
        #[allow(
            clippy::cast_possible_truncation,
            reason = "Supported targets are 32-bit or 64-bit, where TCP scaled u32 windows fit in usize."
        )]
        { self.peer_window as usize }
    }
    #[must_use]
    pub fn writable_bytes(&self) -> usize {
        let mut retained = self.send_queue_bytes;
        if self.mobile {
            retained = retained.saturating_add(self.in_flight_bytes);
        }
        self.budget.per_flow_max_tx_bytes.saturating_sub(retained)
    }

    /// # Errors
    /// Returns `InvalidState`, `WouldBlock`, or `Budget` when bytes cannot be queued.
    pub fn queue_send(&mut self, data: Bytes) -> Result<(), TcpFlowError> {
        self.queue_send_with_budget(data, false).map(|_| ()).map_err(|(error, _)| error)
    }

    pub(crate) fn queue_send_with_budget(&mut self, data: Bytes, allow_partial: bool)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        self.queue_send_with_charge(data, allow_partial, PrechargedSend::None)
    }

    pub(crate) fn queue_send_precharged(&mut self, data: Bytes, charge: &mut MemoryLease, allow_partial: bool)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        self.queue_send_with_charge(data, allow_partial, PrechargedSend::Lease(charge))
    }

    pub(crate) fn queue_send_precharged_charge(&mut self, data: Bytes, charge: &mut MemoryCharge, allow_partial: bool)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        self.queue_send_with_charge(data, allow_partial, PrechargedSend::Charge(charge))
    }

    fn queue_send_with_charge(&mut self, mut data: Bytes, allow_partial: bool, precharged: PrechargedSend<'_>)
        -> Result<(usize, Option<Bytes>), (TcpFlowError, Bytes)>
    {
        if data.is_empty() { return Ok((0, None)); }
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) || self.fin_queued {
            return Err((TcpFlowError::InvalidState, data));
        }
        let queue_slot_budget = self.base_memory / 4 + self.send_queue_bytes / 2;
        if data.len() > self.writable_bytes()
            || self.send_queue.len() >= (queue_slot_budget / std::mem::size_of::<Bytes>()).max(4)
        {
            return Err((TcpFlowError::WouldBlock, data));
        }
        if self.in_flight_bytes != 0
            && self.mobile
            && self.in_flight_bytes.saturating_add(self.send_queue_bytes).saturating_add(data.len()) > 32 * 1024
            && matches!(self.memory.pressure(), MemoryPressure::Critical | MemoryPressure::Full)
        {
            return Err((TcpFlowError::WouldBlock, data));
        }
        let current = self.memory.reserved();
        debug_assert_eq!(current, self.tracked_memory());
        let amount = match precharged {
            PrechargedSend::Lease(charge) => {
                let amount = if allow_partial { data.len().min(charge.reserved()) } else { data.len() };
                if amount == 0 || !charge.transfer_to(&mut self.memory, amount) {
                    return Err((TcpFlowError::Budget, data));
                }
                amount
            }
            PrechargedSend::Charge(charge) => {
                let amount = if allow_partial { data.len().min(charge.reserved()) } else { data.len() };
                if amount == 0 || !charge.transfer_partial(&mut self.memory, amount) {
                    return Err((TcpFlowError::Budget, data));
                }
                amount
            }
            PrechargedSend::None => {
                let Some(target) = current.checked_add(data.len()) else { return Err((TcpFlowError::Budget, data)); };
                let Ok(reserved) = self.memory.resize_with_budget(target, allow_partial) else { return Err((TcpFlowError::Budget, data)); };
                reserved - current
            }
        };
        let previous_len = data.len();
        let remaining = (amount < previous_len).then(|| {
            let mut tail = data.split_off(amount);
            compact_reduced_tail(&mut tail, previous_len);
            tail
        });
        if self.in_flight.is_empty() && self.send_queue.is_empty() {
            self.pacing_from_idle = true;
        }
        // A new write reuses the sender's storage. A separately drained output
        // batch still needs its existing deadline, even when the peer stops reading.
        if self.send_storage_deadline.is_some()
            && (!self.retains_transmit_storage || self.transmits.capacity() <= 8)
            && self.extra_events.as_ref().is_none_or(|events| events.capacity() <= 8)
        {
            self.send_storage_deadline = None;
        }
        self.send_queue_bytes = self.send_queue_bytes.saturating_add(amount);
        self.send_queue.push_back(compact_bytes(data), self.effective_mss());
        Ok((amount, remaining))
    }

    pub(super) fn compact_acked_allocation(&mut self) {
        // The cumulative ACK may span many writes. Only the partially acknowledged
        // allocation can have abandoned a prefix. Its last slice is explicitly tagged.
        let mut count = 0;
        let mut length = 0;
        let mut includes_queue_front = true;
        for segment in &self.in_flight {
            count += 1;
            length += segment.payload.len();
            if segment.allocation.is_end() {
                includes_queue_front = false;
                break;
            }
        }
        if count == 0 {
            if let Some(front) = self.send_queue.front_mut() {
                *front = compact_bytes(std::mem::take(front));
                self.send_queue.reset_allocation_order();
            }
            return;
        }
        let queue_front = if includes_queue_front { self.send_queue.front_mut() } else { None };
        length += queue_front.as_ref().map_or(0, |front| front.len());
        if count == 1 && queue_front.is_none() {
            if let Some(first) = self.in_flight.front_mut() {
                first.payload = compact_bytes(std::mem::take(&mut first.payload));
                first.allocation = SendAllocation::END;
            }
            return;
        }
        let mut retained = BytesMut::with_capacity(length);
        for segment in self.in_flight.iter().take(count) { retained.extend_from_slice(&segment.payload); }
        if let Some(front) = &queue_front { retained.extend_from_slice(front); }
        let mut retained = retained.freeze();
        let mut order = 0;
        for segment in self.in_flight.iter_mut().take(count) {
            let original = retained.len();
            segment.payload = retained.split_to(segment.payload.len());
            segment.allocation = SendAllocation::after_split(original, retained.len(), &mut order);
        }
        if let Some(front) = queue_front {
            *front = retained;
            self.send_queue.set_allocation_order(order);
        }
    }

    pub fn read(&mut self, max_bytes: usize) -> Option<Bytes> {
        let result = self.take_readable(max_bytes)?;
        self.note_read_bytes(result.len());
        self.sync_memory();
        Some(result)
    }

    fn take_readable(&mut self, max_bytes: usize) -> Option<Bytes> {
        if self.recv_buffer_bytes == 0 || max_bytes == 0 { return None; }
        let result = self.recv_buffer.take(max_bytes)?;
        self.recv_buffer_bytes = self.recv_buffer_bytes.saturating_sub(result.len());
        Some(result)
    }

    fn note_read_bytes(&mut self, amount: usize) {
        if matches!(self.state, TcpState::Closed | TcpState::TimeWait) {
            self.recv_buffer.reclaim_terminal_storage();
            return;
        }
        if self.receive_shrink_deadline.is_none() && (self.recv_buffer.has_sparse_storage()
            || (self.recv_capacity > self.profile.initial_rx_bytes && self.unread_receive_bytes() == 0 && self.out_of_order.is_empty()))
        {
            self.receive_shrink_deadline = Some(BUFFER_IDLE_DURATION.saturating_add(self.last_receive_ms));
        }
        let ceiling = self.budget.per_flow_max_rx_bytes;
        if amount == 0 || self.recv_capacity >= ceiling { return; }
        self.bytes_read_since_growth = self.bytes_read_since_growth.saturating_add(amount);
        while self.recv_capacity < ceiling {
            let threshold = (self.recv_capacity / 2).max(1);
            if self.bytes_read_since_growth < threshold || self.memory.pressure() != MemoryPressure::Normal { break; }
            self.bytes_read_since_growth -= threshold;
            self.recv_capacity = self.recv_capacity.saturating_mul(2).max(1).min(ceiling);
            self.receive_shrink_deadline.get_or_insert(BUFFER_IDLE_DURATION.saturating_add(self.last_receive_ms));
        }
    }

    pub fn drain_readable_into(&mut self, max_bytes: usize, output: &mut VecDeque<Bytes>) -> usize {
        let requested = max_bytes.min(self.recv_buffer_bytes);
        // Before a possible window increase, account for each released chunk in order.
        let release_each_chunk = self.recv_capacity < self.budget.per_flow_max_rx_bytes
            && self.bytes_read_since_growth.saturating_add(requested) >= (self.recv_capacity / 2).max(1);
        let mut drained = 0_usize;
        while drained < requested {
            let remaining = requested - drained;
            let next = if release_each_chunk { self.read(remaining) } else { self.take_readable(remaining) };
            let Some(bytes) = next else { break };
            drained = drained.saturating_add(bytes.len());
            output.push_back(bytes);
        }
        if !release_each_chunk && drained != 0 {
            self.note_read_bytes(drained);
            self.sync_memory();
        }
        drained
    }

    pub(crate) fn drain_readable_into_with_lease(&mut self, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease,
    ) -> Result<usize, TcpFlowError> {
        let drained = self.transfer_readable(max_bytes, output, lease)?;
        self.note_read_bytes(drained);
        Ok(drained)
    }

    pub(crate) fn stage_readable_into_with_lease(&mut self, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease, checked_out_bytes: usize,
    ) -> Result<(usize, bool), TcpFlowError> {
        let retained = lease.reserved().saturating_add(checked_out_bytes);
        let drained = self.transfer_readable(max_bytes, output, lease)?;
        let shrink_deadline = self.receive_shrink_deadline;
        self.update_staged_receive(retained);
        self.staged_receive_bytes = lease.reserved().saturating_add(checked_out_bytes);
        Ok((drained, shrink_deadline != self.receive_shrink_deadline))
    }

    pub(crate) fn update_staged_receive(&mut self, retained: usize) {
        let consumed = self.staged_receive_bytes.saturating_sub(retained);
        self.staged_receive_bytes = retained;
        self.note_read_bytes(consumed);
    }

    pub(crate) fn discard_readable(&mut self, now_ms: u64) -> bool {
        if self.unread_receive_bytes() == 0 { return false; }
        self.recv_buffer.clear();
        self.recv_buffer_bytes = 0;
        self.staged_receive_bytes = 0;
        self.sync_memory();
        self.on_app_read(now_ms);
        true
    }

    pub(super) fn unread_receive_bytes(&self) -> usize {
        self.recv_buffer_bytes.saturating_add(self.staged_receive_bytes)
    }

    fn transfer_readable(&mut self, max_bytes: usize, output: &mut VecDeque<Bytes>,
        lease: &mut MemoryLease,
    ) -> Result<usize, TcpFlowError> {
        let target = max_bytes.min(self.recv_buffer_bytes);
        if target == 0 { return Ok(0); }
        if !self.memory.transfer_to(lease, target) { return Err(TcpFlowError::Budget); }
        let mut drained = 0;
        while drained < target {
            let Some(bytes) = self.recv_buffer.take(target - drained) else { break };
            drained += bytes.len();
            output.push_back(bytes);
        }
        // The lease already moved the batch charge; update the byte count once after draining.
        self.recv_buffer_bytes = self.recv_buffer_bytes.saturating_sub(drained);
        debug_assert_eq!(drained, target);
        Ok(drained)
    }

    /// # Errors
    /// Returns `Closed` or `InvalidState` if FIN is not valid in the current state.
    pub fn close(&mut self, now_ms: u64) -> Result<(), TcpFlowError> {
        self.shutdown_write(now_ms)
    }

    /// Sends FIN after queued writes, leaving the receive half owned by the caller.
    ///
    /// # Errors
    /// Returns an error if the write half can no longer be closed.
    pub fn shutdown_write(&mut self, now_ms: u64) -> Result<(), TcpFlowError> {
        match self.state {
            TcpState::Established => self.state = TcpState::FinWait1,
            TcpState::CloseWait => self.state = TcpState::LastAck,
            TcpState::Closed | TcpState::TimeWait => return Err(TcpFlowError::Closed),
            _ => return Err(TcpFlowError::InvalidState),
        }
        self.fin_queued = true;
        self.pump(now_ms);
        Ok(())
    }

    pub(crate) fn mark_orphaned(&mut self, now_ms: u64) {
        if self.orphan_close_deadline.is_some() { return; }
        self.orphan_close_deadline = NonZeroU64::new(now_ms.saturating_add(MAX_RETRANSMISSION_DURATION_MS));
        if self.state == TcpState::FinWait2 {
            self.fin_wait_2_deadline = NonZeroU64::new(now_ms.saturating_add(FIN_WAIT_2_TIMEOUT_MS));
        }
        if self.persist_deadline.is_some() {
            self.persist_since_ms = Some(now_ms);
            let expiry = ORPHAN_ZERO_WINDOW_DURATION.saturating_add(now_ms);
            self.persist_deadline = self.persist_deadline.map(|deadline| deadline.min(expiry));
        }
    }

    pub(super) fn clear_out_of_order(&mut self) {
        if self.out_of_order_bytes != 0 {
            self.memory.release_ooo(self.out_of_order_bytes);
            self.out_of_order_bytes = 0;
        }
        self.out_of_order.clear();
        self.scoreboard.clear();
    }

    pub(super) fn finish_terminal_storage_and_timers(&mut self) {
        // The reader may keep this flow alive after its last protocol timer.
        // Release the sender and reassembly queues without touching unread data or pending output.
        self.send_queue.clear();
        self.send_queue_bytes = 0;
        self.in_flight = VecDeque::new();
        self.in_flight_bytes = 0;
        self.recv_buffer.reclaim_storage();
        self.reclaim_output_batches();
        self.unordered_flight_through = None;
        self.clear_out_of_order();
        self.out_of_order = VecDeque::new();
        self.scoreboard.release_storage();
        self.peer_scoreboard.release_storage();
        self.sack_delivery_history = None;
        self.retransmit_deadline = None;
        self.retransmission_since_ms = None;
        self.fin_wait_2_deadline = None;
        self.delayed_ack_deadline = None;
        self.persist_deadline = None;
        self.persist_since_ms = None;
        self.zero_window_probe_pending = false;
        self.handshake_deadline = None;
        self.next_pacing_ms = None;
        self.receive_shrink_deadline = None;
        self.send_storage_deadline = None;
        self.rack_tlp = RackTlp::default();
        self.waiting_receive_window = false;
    }

    pub fn abort(&mut self) {
        if matches!(self.state, TcpState::Closed | TcpState::TimeWait) { return; }
        self.transmits.retain(|packet| packet.flags.contains(TcpFlags::RST));
        self.state = TcpState::Closed;
        self.finish_terminal_storage_and_timers();
        self.sync_memory();
        self.queue_event(TcpEvent::Reset);
        self.queue_event(TcpEvent::Closed);
    }

}

#[cfg(test)]
mod peer_option_tests {
    use super::*;
    use crate::wire::transport::SackBlock;

    #[test]
    fn device_frame_source_uses_the_trimmed_payload_bounds() {
        let frame = Bytes::from_static(b"headabcdefTAIL");
        let trimmed = &frame[6..9];
        let received = ReceivePayloadSource::Frame(&frame).into_bytes(trimmed, 2);
        assert_eq!(received, Bytes::from_static(b"cde"));
        assert_eq!(received.as_ptr(), trimmed.as_ptr());

        let separate = Bytes::copy_from_slice(b"separate allocation");
        let received = ReceivePayloadSource::Frame(&frame).into_bytes(&separate, 0);
        assert_eq!(received, separate);
    }

    #[test]
    fn canonical_timestamp_options_preserve_both_timestamp_values() {
        let options = [1, 1, 8, 10, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
        let segment = TcpSegment {
            source_port: 443, destination_port: 12_000, sequence: 1, acknowledgment: 1,
            flags: TcpFlags::ACK, window: 4096, urgent_pointer: 0, options: &options, payload: &[],
        };
        let parsed = parse_peer_options(&segment).expect("canonical timestamp");
        assert!(parsed.timestamps);
        assert_eq!(parsed.timestamp_value, Some(0));
        assert_eq!(parsed.timestamp_echo, Some(0x7fff_ffff));
        assert!(matches!(parsed.sacks, SackOptions::Absent));
    }
    #[test]
    fn caches_a_single_sack_option_and_keeps_multiple_groups_distinct() {
        let first = [1, 1, 5, 10, 0, 0, 0, 16, 0, 0, 0, 32];
        let second = [1, 1, 5, 10, 0, 0, 0, 48, 0, 0, 0, 64];
        let mut segment = TcpSegment {
            source_port: 443, destination_port: 12000, sequence: 1, acknowledgment: 1,
            flags: TcpFlags::ACK, window: 4096, urgent_pointer: 0, options: &first, payload: &[],
        };
        let parsed = parse_peer_options(&segment).expect("single SACK");
        assert!(matches!(parsed.sacks, SackOptions::Single(blocks)
            if blocks.as_ref() == [SackBlock { left: 16, right: 32 }]));
        let multiple = [first, second].concat();
        segment.options = &multiple;
        assert!(matches!(parse_peer_options(&segment).expect("two SACK options").sacks, SackOptions::Multiple));
    }
}
