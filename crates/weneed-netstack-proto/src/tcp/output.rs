// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use bytes::{Buf, Bytes, BytesMut};
use super::flow::{
    admission_headroom, ClassicRecovery, BUFFER_IDLE_DURATION, BUFFER_IDLE_MS, INLINE_TCP_EVENTS, INITIAL_PERSIST_BACKOFF_MS,
    MAX_PERSIST_BACKOFF_MS, MAX_RETRANSMISSION_DURATION_MS, ORPHAN_ZERO_WINDOW_DURATION,
    ORPHAN_ZERO_WINDOW_TIMEOUT_MS, PeerOptions, RETAINED_FLOW_TRANSMITS, SentSegment, TcpEvent,
    TcpFlow, TcpFlowError, TcpTransmit, SendAllocation, compact_reduced_tail, low_u32, pacing_burst, pacing_delay_ms,
};
use super::recovery::RackTlp;
use super::sack::SeqRange;
use super::seq::SeqNum;
use super::types::TcpState;
use crate::budget::{MemoryLease, MemoryPressure};
use crate::congestion::{CongestionController, FlowController};
use crate::fingerprint::{StackOptions, SynOption, TcpFingerprintProfile};
use crate::wire::transport::{SackBlock, TcpFlags, TcpOption, TcpOptionIter};

impl TcpFlow {
    pub fn pump(&mut self, now_ms: u64) {
        self.clock_ms = now_ms;
        self.maybe_shrink_receive(now_ms);
        self.reclaim_send_storage(now_ms);
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck) { return; }
        let pending = self.has_pending_transmit();
        if !self.prepare_pump_for_send(now_ms, pending) { return; }
        if self.in_flight.is_empty() && !self.send_queue.is_empty()
            && let FlowController::Cubic(controller) = &mut self.congestion
        {
            controller.restart_after_idle(now_ms, self.rto.rto_ms());
        }
        let available = self.compute_pump_allowance();
        if available == 0 { return; }
        let pacing_rate = if pending { self.active_pacing_rate() } else { None };
        let option_room = self.data_option_room();
        let regular_segment_limit = if self.can_send_sack() && !self.scoreboard.ranges().is_empty() {
            self.path_payload_limit(self.build_ack_options(now_ms, None, option_room).len())
        } else {
            self.regular_data_payload_limit()
        };
        let may_send_dsack = self.can_send_sack() && self.pending_dsack.is_some();
        let mut remaining = available;
        let mut sent = false;
        while remaining > 0 && !self.send_queue.is_empty() {
            if self.wait_for_output_room(now_ms) { break; }
            // Acknowledgements release slots and drive pump again. Scale with
            // useful payload while keeping tiny packets bounded by the reservation.
            let slot_budget = self.base_memory / 4 + self.in_flight_bytes / 2;
            if self.in_flight.len() >= (slot_budget / std::mem::size_of::<SentSegment>()).max(4) {
                self.next_pacing_ms = None;
                break;
            }
            let segment_limit = if may_send_dsack && self.pending_dsack.is_some() {
                self.path_payload_limit(self.build_ack_options(now_ms, self.pending_dsack, option_room).len())
            } else {
                regular_segment_limit
            };
            let limit = segment_limit.min(remaining);
            let front_len = self.send_queue.front().map_or(0, Bytes::len);
            let segment_len = if front_len < limit && self.send_queue_bytes >= limit {
                limit
            } else {
                front_len.min(limit)
            };
            if segment_len == 0 || !self.can_emit_now(now_ms, pacing_rate) { break; }
            let (payload, allocation) = if front_len < segment_len {
                (self.coalesce_queued_payload(segment_len), SendAllocation::END)
            } else {
                let Some(split) = self.send_queue.split_front(segment_len) else { break };
                split
            };
            let segment_len = payload.len();
            self.send_queue_bytes = self.send_queue_bytes.saturating_sub(segment_len);
            self.emit_new_segment(TcpFlags::ACK.union(TcpFlags::PSH), payload, allocation, now_ms, pacing_rate);
            sent = true;
            remaining = remaining.saturating_sub(segment_len);
        }
        if sent && let FlowController::Cubic(controller) = &mut self.congestion {
            controller.note_data_sent(now_ms);
        }
        if self.fin_queued && !self.fin_sent && self.send_queue.is_empty() && remaining > 0 && !self.wait_for_output_room(now_ms) {
            self.emit_new_segment(TcpFlags::ACK.union(TcpFlags::FIN), Bytes::new(), SendAllocation::END, now_ms, pacing_rate);
            sent = true;
        }
        if sent { self.refresh_tail_probe_after_send(now_ms); }
    }

    fn wait_for_output_room(&mut self, now_ms: u64) -> bool {
        if self.new_output_limit.is_none_or(|encoded| self.transmits.len() < usize::from(encoded.get() - 1)) { return false; }
        // Keep the unsent bytes and FIN queued. The existing flow timer retries
        // after local output recovers, including when there is no outstanding ACK.
        let retry = NonZeroU64::MIN.saturating_add(now_ms);
        self.next_pacing_ms = Some(self.next_pacing_ms.map_or(retry, |current| current.max(retry)));
        true
    }

    #[inline]
    fn prepare_pump_for_send(&mut self, now_ms: u64, pending: bool) -> bool {
        if self.peer_window == 0 && (pending || !self.in_flight.is_empty()) {
            self.next_pacing_ms = None;
            self.retransmit_deadline = None;
            self.rack_tlp.rack_deadline = None;
            self.rack_tlp.reset_tlp();
            if let FlowController::Cubic(controller) = &mut self.congestion
                && !self.recovery_active && self.in_flight_bytes < controller.congestion_window()
            {
                controller.set_flow_limited(true, now_ms);
            }
            self.arm_persist(now_ms);
            return false;
        }
        if self.persist_deadline.take().is_some() {
            self.persist_backoff_ms = INITIAL_PERSIST_BACKOFF_MS;
            self.persist_since_ms = None;
            self.retransmission_since_ms = None;
            // A window update can overtake a sent peek. Its byte remains
            // ambiguous until an ACK or the first ordinary data transmission.
            if !self.in_flight.is_empty() {
                self.retransmit_deadline = Some(self.rto.deadline_after(now_ms));
            }
        }
        if let Some(deadline) = self.next_pacing_ms && now_ms < deadline.get() {
            if self.congestion.bypass_low_latency_pacing() {
                self.next_pacing_ms = None;
            } else {
                // ACKs can raise the delivery rate while a burst is waiting. Bound
                // the remaining wait by the time one burst costs at the new rate.
                if let Some(rate) = self.congestion.pacing_rate() {
                    let burst = pacing_burst(rate, self.regular_data_payload_limit());
                    let revised = now_ms.saturating_add(pacing_delay_ms(burst, rate));
                    self.next_pacing_ms = NonZeroU64::new(deadline.get().min(revised));
                }
                return false;
            }
        }
        pending || self.next_pacing_ms.is_some()
    }

    #[inline]
    fn compute_pump_allowance(&mut self) -> usize {
        let outstanding = usize::try_from(self.snd_una.distance_to(self.snd_nxt).unwrap_or(0)).unwrap_or(usize::MAX);
        let sacked = self.peer_scoreboard.bytes_between(self.snd_una, self.snd_nxt);
        let pipe = outstanding.saturating_sub(sacked);
        // Classic fast recovery estimates departures from duplicate ACKs. A SACK
        // scoreboard already subtracts the confirmed bytes from pipe.
        let recovery_inflation = if self.recovery_active && self.classic_recovery != ClassicRecovery::Inactive
            && matches!(self.congestion, FlowController::Cubic(_)) && self.peer_scoreboard.ranges().is_empty()
        {
            usize::try_from(self.recovery_inflight_acks).unwrap_or(usize::MAX).saturating_mul(self.regular_data_payload_limit())
        } else { 0 };
        let cwnd = self.congestion.congestion_window();
        let flow_control_available = self.peer_window().saturating_sub(outstanding);
        let flow_control_available = if cwnd == usize::MAX {
            flow_control_available.min(128 * 1024)
        } else { flow_control_available };
        let available = cwnd.saturating_add(recovery_inflation).saturating_sub(pipe)
            .min(flow_control_available);
        // A full application queue cannot validate cwnd when the peer admits
        // only a small flight. Distinguish the sender/receiver limits from loss recovery.
        if let FlowController::Cubic(controller) = &mut self.congestion {
            let sendable = self.send_queue_bytes.min(flow_control_available);
            controller.set_flow_limited(!self.recovery_active && pipe.saturating_add(sendable) < cwnd, self.clock_ms);
        }
        if available == 0 {
            self.next_pacing_ms = None;
            return 0;
        }
        let application_limited = self.send_queue_bytes < available && !self.recovery_active;
        if application_limited {
            self.delivery_rate.mark_app_limited();
        } else {
            self.delivery_rate.clear_app_limited();
        }
        available
    }

    fn arm_persist(&mut self, now_ms: u64) {
        let next_probe = NonZeroU64::from(self.persist_backoff_ms).saturating_add(now_ms);
        let next_deadline = if self.orphan_close_deadline.is_some() {
            let since = *self.persist_since_ms.get_or_insert(now_ms);
            next_probe.min(ORPHAN_ZERO_WINDOW_DURATION.saturating_add(since))
        } else {
            next_probe
        };
        self.persist_deadline.get_or_insert(next_deadline);
        self.retransmission_since_ms.get_or_insert(now_ms);
    }

    fn coalesce_queued_payload(&mut self, length: usize) -> Bytes {
        // Coalescing copies the rest of the previous write into a distinct allocation.
        if let Some(last) = self.in_flight.back_mut() { last.allocation.finish_shared_write(); }
        self.send_queue.reset_allocation_order();
        let mut payload = BytesMut::with_capacity(length);
        while payload.len() < length {
            let Some(front) = self.send_queue.front_mut() else { break };
            let front_len = front.len();
            let amount = (length - payload.len()).min(front_len);
            payload.extend_from_slice(&front[..amount]);
            front.advance(amount);
            compact_reduced_tail(front, front_len);
            if front.is_empty() { self.send_queue.discard_empty_front(); }
        }
        debug_assert_eq!(payload.len(), length);
        payload.freeze()
    }

    fn emit_new_segment(&mut self, flags: TcpFlags, payload: Bytes, allocation: SendAllocation, now_ms: u64, pacing_rate: Option<u64>) {
        let wire_bytes = payload.len();
        let first_data = wire_bytes != 0 && self.in_flight.is_empty();
        if first_data { self.congestion.on_send_resume(now_ms); }
        // A regular transmission after a zero-window peek repeats its first byte.
        // Keep the delivery epoch that already started when that byte went out.
        let meta = if first_data && !self.zero_window_probe_pending {
            self.delivery_rate.start_flight(now_ms)
        } else {
            self.delivery_rate.snapshot(now_ms)
        };
        if flags.contains(TcpFlags::FIN) { self.fin_sent = true; }
        let transmit = self.make_transmit(self.snd_nxt, flags, payload, now_ms);
        let mut segment = SentSegment::new(&transmit, now_ms, meta);
        segment.allocation = allocation;
        if self.zero_window_probe_pending && wire_bytes != 0 {
            segment.mark_first_byte_probed(true);
            // A one-byte emission repeats the entire persist probe, so its ACK is Karn-ambiguous.
            if wire_bytes == 1 { segment.retransmissions = 1; }
            self.zero_window_probe_pending = false;
        }
        self.snd_nxt = segment.end();
        self.retransmit_deadline.get_or_insert(self.rto.deadline_after(now_ms));
        self.record_sent_segment(segment);
        self.update_pacing(now_ms, wire_bytes, pacing_rate);
        debug_assert!(self.path_mtu.is_none() || wire_bytes <= self.path_payload_limit(transmit.options.len()));
        self.transmits.push(transmit);
    }

    fn refresh_tail_probe_after_send(&mut self, now_ms: u64) {
        if !self.recovery_active && self.peer_scoreboard.ranges().is_empty() {
            self.schedule_tlp(now_ms);
        } else {
            self.rack_tlp.tlp_deadline = None;
        }
    }

    fn record_sent_segment(&mut self, segment: SentSegment) {
        if !self.mobile && self.rto.srtt_ms().is_some_and(|rtt| rtt < 8) && self.in_flight.is_empty() && self.in_flight.capacity() <= 4 && !segment.payload.is_empty() {
            let unsent = self.send_queue_bytes.saturating_add(segment.payload.len());
            let estimate = unsent.div_ceil(self.effective_mss()).clamp(1, 10);
            self.in_flight.reserve(estimate);
        }
        if let Some(last) = self.in_flight.back() && last.last_sent_ms > segment.last_sent_ms {
            self.unordered_flight_through = Some(last.end());
        }
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(segment.payload.len());
        self.in_flight.push_back(segment);
    }

    fn mark_unordered_flight_through(&mut self, end: SeqNum) {
        if self.unordered_flight_through.is_none_or(|previous| previous.is_before(end)) {
            self.unordered_flight_through = Some(end);
        }
    }

    fn queue_path_transmit(&mut self, position: usize, mut transmit: TcpTransmit) {
        let limit = self.path_payload_limit(transmit.options.len());
        self.in_flight[position].note_wire_packets(&transmit, limit);
        if !transmit.payload.is_empty() {
            if let FlowController::Cubic(controller) = &mut self.congestion {
                controller.note_data_sent(self.in_flight[position].last_sent_ms);
            }
            let prefix_flags = TcpFlags(transmit.flags.0 & !(TcpFlags::FIN.0 | TcpFlags::PSH.0));
            while transmit.payload.len() > limit {
                let payload = transmit.payload.split_to(limit);
                self.transmits.push(TcpTransmit {
                    sequence: transmit.sequence, acknowledgment: transmit.acknowledgment,
                    flags: prefix_flags, window: transmit.window, options: transmit.options, payload,
                });
                transmit.sequence = transmit.sequence.advance(limit);
            }
        }
        self.transmits.push(transmit);
    }

    fn syn_advertised_mss(&self) -> u16 {
        let mtu = self.path_mtu.map_or(1_500, NonZeroUsize::get);
        let max_mss = u16::try_from(mtu.saturating_sub(self.fixed_ip_tcp_header())).unwrap_or(u16::MAX).max(1);
        self.profile().mss.min(max_mss).max(1)
    }

    fn syn_profile(&self) -> TcpFingerprintProfile {
        let mut profile = *self.profile();
        let end = profile.syn_option_order.iter().position(|option| *option == SynOption::Eol)
            .unwrap_or(profile.syn_option_order.len());
        let offered = &profile.syn_option_order[..end];
        let initial_room = self.profile.initial_rx_bytes.min(self.budget.per_flow_max_rx_bytes);
        let max_shift = u8::try_from(initial_room.max(1).ilog2()).unwrap_or(14).min(14);
        profile.window_scale = profile.window_scale.filter(|_| offered.contains(&SynOption::WindowScale))
            .map(|shift| shift.min(max_shift));
        profile.timestamps_enabled &= offered.contains(&SynOption::Timestamp);
        profile.sack_permitted &= offered.contains(&SynOption::SackPermitted);
        profile
    }

    fn syn_window(&self) -> u16 {
        self.profile().initial_window.min(u16::try_from(self.budget.per_flow_max_rx_bytes).unwrap_or(u16::MAX))
    }

    fn encode_syn_segment_options(&self, ack: bool, now_ms: u64) -> Option<StackOptions> {
        let mss = self.syn_advertised_mss();
        let tsval = low_u32(now_ms);
        let mut profile = self.syn_profile();
        let encode = |profile: &TcpFingerprintProfile| profile.encode_syn_options_with_mss(
            mss, tsval, if ack { self.recent_timestamp } else { 0 },
            !ack || self.peer_window_scale.is_some(), !ack || self.can_send_sack(), !ack || self.timestamps_enabled,
        );
        let options = encode(&profile)?;
        if self.path_mtu.is_none_or(|mtu| self.fixed_ip_tcp_header() + options.len() <= mtu.get()) {
            return Some(options);
        }
        // The four negotiation options fit in an IPv4 minimum-size datagram.
        profile.syn_option_order = profile.syn_option_order.negotiation_options();
        encode(&profile)
    }

    fn make_transmit(&mut self, sequence: SeqNum, flags: TcpFlags, payload: Bytes, now_ms: u64) -> TcpTransmit {
        let syn = flags.contains(TcpFlags::SYN);
        let shift = if syn { 0 } else { self.receive_window_shift() };
        let (window, waiting) = if syn { (self.syn_window(), false) } else { self.advertised_window(shift) };
        self.note_advertisement(window, shift, flags.contains(TcpFlags::ACK), waiting);
        TcpTransmit {
            sequence, acknowledgment: self.rcv_nxt, flags,
            window,
            options: if syn {
                self.encode_syn_segment_options(flags.contains(TcpFlags::ACK), now_ms).unwrap_or_default()
            } else {
                let room = if payload.is_empty() { self.path_payload_limit(0) } else { self.data_option_room() };
                self.ack_options(now_ms, room)
            },
            payload,
        }
    }

    pub(super) fn queue_initial_syn(&mut self, ack: bool, now_ms: u64, output: Option<&mut Vec<TcpTransmit>>) -> Result<(), TcpFlowError> {
        if let Some(output) = output {
            self.retains_transmit_storage = false;
            self.capture_transmits(output, None, |flow| flow.queue_syn(ack, now_ms))
        } else {
            self.queue_syn(ack, now_ms)
        }
    }

    pub(super) fn queue_syn(&mut self, ack: bool, now_ms: u64) -> Result<(), TcpFlowError> {
        // ECN requires CE feedback and CWR processing throughout the connection.
        let flags = if ack { TcpFlags::SYN.union(TcpFlags::ACK) } else { TcpFlags::SYN };
        let sequence = if ack { self.snd_una } else { self.snd_nxt };
        let options = self.encode_syn_segment_options(ack, now_ms).ok_or(TcpFlowError::InvalidState)?;
        // RFC 2018 permission is directional. Preserve an active SYN's offer
        // even if a simultaneous-open SYN-ACK omits the reverse-direction offer.
        if TcpOptionIter::from_bytes(options.as_slice()).any(|option| matches!(option, TcpOption::SackPermitted)) {
            self.sack_permissions |= Self::SACK_RECEIVE_PERMITTED;
        }
        let transmit = TcpTransmit {
            sequence, acknowledgment: self.rcv_nxt, flags,
            window: self.syn_window(), options, payload: Bytes::new(),
        };
        self.note_advertisement(transmit.window, 0, ack, false);
        if let Some(sent) = self.in_flight.iter_mut().find(|sent| sent.sequence == sequence && sent.flags.contains(TcpFlags::SYN)) {
            // A simultaneous open upgrades the outstanding SYN to a SYN-ACK.
            sent.flags = flags;
            sent.note_wire_packets(&transmit, 0);
            sent.last_sent_ms = now_ms;
            sent.retransmissions = sent.retransmissions.saturating_add(1);
        } else {
            self.snd_nxt = sequence.advance(1);
            self.record_sent_segment(SentSegment::new(&transmit, now_ms, self.delivery_rate.snapshot(now_ms)));
        }
        self.retransmit_deadline = Some(self.rto.deadline_after(now_ms));
        self.transmits.push(transmit);
        Ok(())
    }

    pub(super) fn queue_challenge_ack(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.challenge_ack_window_start) >= 100 {
            self.challenge_ack_window_start = now_ms;
            self.challenge_ack_count = 0;
        }
        if self.challenge_ack_count >= 1 { return; }
        self.challenge_ack_count = self.challenge_ack_count.saturating_add(1);
        self.queue_ack(now_ms);
    }

    pub(super) fn queue_ack(&mut self, now_ms: u64) {
        let shift = self.receive_window_shift();
        let (window, waiting) = self.advertised_window(shift);
        self.queue_ack_with_window(now_ms, window, shift, waiting);
    }

    fn queue_ack_with_window(&mut self, now_ms: u64, window: u16, shift: u8, waiting_for_memory: bool) {
        let now_ms = if now_ms == 0 { self.clock_ms } else { now_ms };
        self.note_advertisement(window, shift, true, waiting_for_memory);
        let options = self.ack_options(now_ms, self.path_payload_limit(0));
        self.transmits.push(TcpTransmit {
            sequence: self.snd_nxt, acknowledgment: self.rcv_nxt, flags: TcpFlags::ACK,
            window, options,
            payload: Bytes::new(),
        });
    }

    pub(super) fn activate_established_memory(&mut self) -> Result<(), TcpFlowError> {
        let full = self.recv_capacity.saturating_add(self.profile.initial_tx_bytes);
        if full > self.base_memory {
            let target = self.memory.reserved().checked_add(full - self.base_memory).ok_or(TcpFlowError::Budget)?;
            let headroom = admission_headroom(self.memory.governor().limit());
            self.memory.resize_with_headroom(target, headroom).map_err(|_| TcpFlowError::Budget)?;
            self.base_memory = full;
        }
        Ok(())
    }

    pub(crate) fn reopen_memory_blocked_window(&mut self, now_ms: u64) {
        if !self.state.accepts_payload() {
            self.waiting_receive_window = false;
            return;
        }
        let shift = self.receive_window_shift();
        let (window, waiting) = self.advertised_window(shift);
        if window == 0 {
            self.waiting_receive_window = waiting;
        } else {
            self.queue_ack_with_window(now_ms, window, shift, waiting);
        }
    }

    pub(super) fn defer_ack(&mut self, deadline: u64) {
        self.delayed_ack_deadline = Some(self.delayed_ack_deadline.map_or(deadline, |current| current.min(deadline)));
    }

    /// Expire local state while the device cannot accept network transmissions.
    pub(crate) fn on_timer_output_blocked(&mut self, now_ms: u64, blocked_since_ms: u64) {
        if self.state == TcpState::Closed { return; }
        self.clock_ms = now_ms;
        let handshake_expired = self.state.is_half_open()
            && self.handshake_deadline.is_some_and(|deadline| deadline.get() <= now_ms);
        let fin_wait_expired = self.fin_wait_2_deadline.is_some_and(|deadline| deadline.get() <= now_ms);
        let orphan_window_expired = self.orphan_close_deadline.is_some() && self.persist_since_ms.is_some_and(|since|
            now_ms.saturating_sub(since) >= ORPHAN_ZERO_WINDOW_TIMEOUT_MS);
        // A detached FIN can no longer make progress when the device stops accepting
        // packets. Give it a full close interval after both detach and the last device progress.
        let blocked_close_deadline = self.orphan_close_deadline
            .filter(|_| matches!(self.state, TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck))
            .map(|deadline| deadline.get().max(blocked_since_ms.saturating_add(MAX_RETRANSMISSION_DURATION_MS)));
        if handshake_expired || fin_wait_expired || orphan_window_expired
            || blocked_close_deadline.is_some_and(|deadline| now_ms >= deadline)
        {
            self.abort();
            return;
        }
        self.reclaim_small_receive_storage(now_ms);
        self.maybe_shrink_receive(now_ms);
        self.reclaim_send_storage(now_ms);
        self.reclaim_stalled_send_storage();

        // Local output delay is not evidence of an unresponsive peer. Resume
        // loss and probe timeout accounting when a retransmission can be sent.
        self.retransmission_since_ms = None;
        let next = now_ms.saturating_add(250).min(blocked_close_deadline.unwrap_or(u64::MAX));
        let retry = (next > now_ms).then_some(next);
        for deadline in [&mut self.delayed_ack_deadline, &mut self.rack_tlp.rack_deadline, &mut self.rack_tlp.tlp_deadline] {
            if deadline.is_some_and(|at| at <= now_ms) { *deadline = retry; }
        }
        for deadline in [&mut self.retransmit_deadline, &mut self.next_pacing_ms, &mut self.persist_deadline] {
            if deadline.is_some_and(|at| at.get() <= now_ms) { *deadline = retry.and_then(NonZeroU64::new); }
        }
        if let (Some(deadline), Some(since)) = (&mut self.persist_deadline, self.persist_since_ms) {
            *deadline = (*deadline).min(ORPHAN_ZERO_WINDOW_DURATION.saturating_add(since));
        }
    }

    pub fn on_timer(&mut self, now_ms: u64) {
        if self.state == TcpState::Closed { return; }
        self.clock_ms = now_ms;
        if self.handshake_deadline.is_some_and(|deadline| deadline.get() <= now_ms) && self.state.is_half_open() {
            self.abort();
            return;
        }
        if self.delayed_ack_deadline.is_some_and(|deadline| deadline <= now_ms) { self.queue_ack(now_ms); }
        if self.rack_tlp.rack_deadline.is_some_and(|deadline| deadline <= now_ms) {
            self.rack_tlp.rack_deadline = None;
            self.detect_rack_losses(now_ms);
        }
        if self.rack_tlp.tlp_deadline.is_some_and(|deadline| deadline <= now_ms) {
            self.rack_tlp.tlp_deadline = None;
            if self.queue_tlp_probe(now_ms) {
                self.retransmit_deadline = Some(self.rto.deadline_after(now_ms));
            }
        }
        if self.state == TcpState::FinWait2
            && self.fin_wait_2_deadline.is_some_and(|deadline| deadline.get() <= now_ms)
        {
            self.abort();
            return;
        }
        if self.retransmit_deadline.is_some_and(|deadline| deadline.get() <= now_ms) {
            self.retransmit_first(now_ms, true);
            if self.state == TcpState::Closed { return; }
            self.retransmit_deadline = (!self.in_flight.is_empty()).then(|| self.rto.deadline_after(now_ms));
        }
        if self.persist_deadline.is_some_and(|deadline| deadline.get() <= now_ms) {
            self.persist_deadline = None;
            if self.peer_window == 0 && (self.has_pending_transmit() || !self.in_flight.is_empty()) {
                let orphan_expired = self.orphan_close_deadline.is_some() && self.persist_since_ms.is_some_and(|since|
                    now_ms.saturating_sub(since) >= ORPHAN_ZERO_WINDOW_TIMEOUT_MS);
                let peer_silent = self.retransmission_since_ms.is_some_and(|since|
                    now_ms.saturating_sub(since) >= MAX_RETRANSMISSION_DURATION_MS);
                if orphan_expired || peer_silent {
                    self.abort();
                    return;
                }
                self.queue_zero_window_probe(now_ms);
                self.persist_backoff_ms = self.persist_backoff_ms
                    .saturating_add(self.persist_backoff_ms.get()).min(MAX_PERSIST_BACKOFF_MS);
                self.arm_persist(now_ms);
            }
            if self.persist_deadline.is_none() { self.persist_backoff_ms = INITIAL_PERSIST_BACKOFF_MS; }
        }
        self.reclaim_small_receive_storage(now_ms);
        self.pump(now_ms);
    }

    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if self.state == TcpState::Closed { return None; }
        let pacing = self.next_pacing_ms.filter(|_| self.has_pending_transmit());
        let positive = [self.retransmit_deadline, self.persist_deadline, self.handshake_deadline, pacing,
            self.fin_wait_2_deadline, self.receive_shrink_deadline, self.send_storage_deadline]
            .into_iter().flatten().min().map(NonZeroU64::get);
        [positive, self.delayed_ack_deadline, self.rack_tlp.rack_deadline, self.rack_tlp.tlp_deadline]
            .into_iter().flatten().min()
    }

    fn has_pending_transmit(&self) -> bool {
        !self.send_queue.is_empty() || (self.fin_queued && !self.fin_sent)
    }

    #[must_use]
    pub const fn rto_deadline(&self) -> Option<u64> {
        match self.retransmit_deadline {
            Some(deadline) => Some(deadline.get()),
            None => None,
        }
    }

    #[must_use]
    pub(crate) fn holds_payload_slice(&self, sequence: SeqNum, payload: &[u8]) -> bool {
        // Flights are ordered by sequence even if their retransmission timestamps are not.
        let index = self.in_flight.partition_point(|segment| segment.end().is_before_or_equal(sequence));
        let Some(segment) = self.in_flight.get(index) else { return false };
        let Some(offset) = segment.sequence.distance_to(sequence).and_then(|n| usize::try_from(n).ok()) else { return false };
        segment.payload.get(offset..).is_some_and(|suffix| suffix.len() >= payload.len() && suffix.as_ptr() == payload.as_ptr())
    }

    #[must_use]
    pub fn earliest_unacked_sequence(&self) -> Option<SeqNum> { self.in_flight.front().map(|segment| segment.sequence) }

    fn active_pacing_rate(&self) -> Option<u64> {
        let rate = self.congestion.pacing_rate().filter(|_| !self.congestion.bypass_low_latency_pacing());
        if rate.is_some() || !self.recovery_active || !self.pace_rack_retransmissions || !self.mobile { return rate; }
        let srtt = self.rto.srtt_ms()?;
        let minimum = self.rack_tlp.minimum_rtt_ms()?;
        // Require the excess delay to stand out from ordinary RTT variation.
        let delay = (minimum / 8).clamp(4, 16).max(2 * self.rto.variation_ms());
        if srtt < 8 || minimum == 0 || srtt < minimum.saturating_add(delay) { return None; }
        // Apply the fallback when a mobile shard is sharing a pressured budget.
        if self.memory.pressure() == MemoryPressure::Normal { return None; }
        let window = u64::try_from(self.congestion.congestion_window()).unwrap_or(u64::MAX);
        Some((window.saturating_mul(1_200) / srtt).max(1))
    }

    fn can_emit_now(&mut self, now_ms: u64, pacing_rate: Option<u64>) -> bool {
        let Some(rate) = pacing_rate else {
            self.next_pacing_ms = None;
            self.pacing_from_idle = false;
            return true;
        };
        if self.next_pacing_ms.is_some_and(|deadline| now_ms < deadline.get()) {
            return false;
        }
        let burst = pacing_burst(rate, self.regular_data_payload_limit());
        if let Some(deadline) = self.next_pacing_ms.take() {
            let elapsed = now_ms.saturating_sub(deadline.get()).max(1);
            let owed = rate.saturating_mul(elapsed) / 1_000;
            self.pacing_credit_bytes = burst.max(usize::try_from(owed).unwrap_or(usize::MAX));
        } else if self.pacing_credit_bytes == 0 {
            self.pacing_credit_bytes = burst;
        }
        // A late busy sender can catch up. Time before the next application
        // write cannot earn send credit for that new flight.
        if std::mem::take(&mut self.pacing_from_idle) {
            self.pacing_credit_bytes = self.pacing_credit_bytes.min(burst);
        }
        true
    }

    fn update_pacing(&mut self, now_ms: u64, bytes: usize, pacing_rate: Option<u64>) {
        if let Some(rate) = pacing_rate {
            self.pacing_credit_bytes = self.pacing_credit_bytes.saturating_sub(bytes);
            if self.pacing_credit_bytes == 0 {
                let delay = pacing_delay_ms(pacing_burst(rate, self.regular_data_payload_limit()), rate);
                let base = self.next_pacing_ms.map_or(now_ms, NonZeroU64::get);
                let deadline = base.saturating_add(delay);
                debug_assert_ne!(deadline, 0);
                self.next_pacing_ms = NonZeroU64::new(deadline);
            } else {
                self.next_pacing_ms = None;
            }
        } else {
            self.next_pacing_ms = None;
        }
    }

    pub(super) fn retransmit_first(&mut self, now_ms: u64, backoff: bool) {
        if backoff {
            let since = *self.retransmission_since_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= MAX_RETRANSMISSION_DURATION_MS {
                self.abort();
                return;
            }
            // With IW10 a single SYN timeout is not sufficient evidence to reduce
            // the initial data window (RFC 6928 §2). Repeated SYN timeouts and
            // data timeouts still enter the controller's loss response.
            let first_syn_timeout = self.state.is_half_open() && self.rto.rto_ms() == super::recovery::INITIAL_RTO_MS;
            self.rack_tlp.reset_tlp();
            self.rto.back_off();
            if !self.peer_scoreboard.ranges().is_empty() {
                // RFC 2018 §8 permits the receiver to discard selective data. Only
                // post-timeout SACKs may suppress a retry; delivery credits survive.
                self.sack_delivery_history.get_or_insert_with(|| Box::new(self.peer_scoreboard.clone()));
                self.peer_scoreboard.clear();
            }
            if !first_syn_timeout { self.congestion.on_rto(now_ms); }
            self.duplicate_acks = 0;
            self.recovery_inflight_acks = 0;
            self.classic_recovery = ClassicRecovery::Inactive;
            self.recovery_active = true;
            // RFC 6582 section 4 starts each timeout at the current highest sent byte.
            self.recover_seq = Some(self.snd_nxt);
            if self.retransmit_at(0, now_ms) { self.record_loss_retransmission(0); }
        } else {
            let cooldown = self.rto.srtt_ms().unwrap_or(20).max(10);
            let Some(position) = self.in_flight.iter().position(|segment| {
                !(self.peer_scoreboard.covers(SeqRange { left: segment.sequence, right: segment.end() })
                    || (segment.retransmissions > 0 && now_ms.saturating_sub(segment.last_sent_ms) < cooldown))
            }) else { return };
            if !self.retransmit_at(position, now_ms) { return; }
            if !self.recovery_active {
                self.rack_tlp.reset_tlp();
                self.congestion.on_congestion(now_ms);
                self.classic_recovery = ClassicRecovery::Active;
                self.recovery_active = true;
                self.recover_seq.get_or_insert(self.snd_nxt);
                self.recovery_inflight_acks = self.duplicate_acks;
            }
            self.record_loss_retransmission(position);
            self.retransmit_deadline = self.in_flight.front().map(|_| self.rto.deadline_after(self.clock_ms));
        }
    }

    fn record_loss_retransmission(&mut self, index: usize) {
        if let FlowController::Cubic(controller) = &mut self.congestion {
            controller.record_loss_retransmission(self.in_flight.get(index).and_then(SentSegment::unambiguous_loss_range));
        }
    }

    fn discard_ambiguous_undo(&mut self) {
        if let FlowController::Cubic(controller) = &mut self.congestion {
            controller.record_loss_retransmission(None);
        }
    }

    pub(super) fn continue_partial_repair(&mut self, now_ms: u64) -> bool {
        if self.peer_window == 0 || !self.in_flight.front().is_some_and(|segment|
            segment.repair_suffix != 0 && segment.payload.len() <= usize::from(segment.repair_suffix))
        {
            return false;
        }
        let sent = self.retransmit_at(0, now_ms);
        if sent { self.record_loss_retransmission(0); }
        sent
    }

    pub(super) fn continue_classic_repair(&mut self, crossed_head: bool, now_ms: u64) -> bool {
        // A partial ACK below recover identifies one more hole. A zero window
        // postpones its repair. A one-byte persist probe cannot repair the whole hole.
        let deferred = self.recovery_active && self.classic_recovery == ClassicRecovery::WaitingForWindow;
        if !crossed_head && !deferred { return false; }
        self.classic_recovery = ClassicRecovery::Active;
        if self.in_flight.front().is_none_or(|seg| seg.retransmissions != 0 && (!deferred || crossed_head)) {
            return false;
        }
        if self.peer_window == 0 {
            self.classic_recovery = ClassicRecovery::WaitingForWindow;
            return false;
        }
        if !self.retransmit_at(0, now_ms) { return false; }
        self.record_loss_retransmission(0);
        true
    }

    fn retransmit_at(&mut self, position: usize, now_ms: u64) -> bool {
        self.retransmit_packet(position, now_ms, true)
    }

    fn retransmit_packet(&mut self, position: usize, now_ms: u64, one_packet: bool) -> bool {
        let Some(segment) = self.in_flight.get_mut(position) else { return false };
        if position == 0 && self.peer_window != 0 && self.classic_recovery == ClassicRecovery::WaitingForWindow {
            // A path-MTU repair can send the deferred head before the classic ACK handler.
            self.classic_recovery = ClassicRecovery::Active;
        }
        segment.last_sent_ms = now_ms;
        segment.retransmissions = segment.retransmissions.saturating_add(1);
        let end = segment.end();
        let (sequence, flags, payload) = (segment.sequence, segment.flags, segment.payload.clone());
        self.mark_unordered_flight_through(end);
        let mut transmit = self.make_transmit(sequence, flags, payload, now_ms);
        // A retained segment from before a route change may now span many datagrams.
        // Repair one current-path segment per advancing ACK after the initial repair.
        if one_packet {
            let mut limit = self.path_payload_limit(transmit.options.len()).min(self.peer_window().max(1));
            if let Some(sack) = self.peer_scoreboard.ranges().first()
                && let Some(gap) = sequence.distance_to(sack.left).filter(|gap| *gap != 0)
            {
                limit = limit.min(usize::try_from(gap).unwrap_or(usize::MAX));
            }
            if transmit.payload.len() > limit {
                transmit.payload.truncate(limit);
                transmit.flags.0 &= !(TcpFlags::FIN.0 | TcpFlags::PSH.0);
            }
        }
        self.queue_path_transmit(position, transmit);
        true
    }

    pub(super) fn detect_rack_losses(&mut self, now_ms: u64) -> bool {
        // RFC 8985 section 4 requires a negotiated SACK scoreboard. Without
        // it, a repaired head says nothing about which later segments arrived.
        if !self.uses_sack_recovery() || self.peer_window == 0 {
            self.rack_tlp.rack_deadline = None;
            return false;
        }
        let Some(earliest) = self.in_flight.front() else {
            self.rack_tlp.rack_deadline = None;
            return false;
        };
        let sack_empty = self.peer_scoreboard.ranges().is_empty();
        let local = self.congestion.congestion_window() == usize::MAX;
        if local && sack_empty {
            // Local flows without a reported gap still have fast retransmit and RTO.
            self.rack_tlp.rack_deadline = None;
            return false;
        }
        let (Some(rack_end), Some(rack_xmit)) = (self.rack_tlp.rack_end_seq, self.rack_tlp.rack_xmit_ms) else { return false };
        // The unvisited suffix after this sequence boundary is ordered by send time.
        let unordered_through = self.unordered_flight_through;
        let ordered = unordered_through.is_none_or(|end| end.is_before(earliest.end()));
        if ordered && (earliest.last_sent_ms > rack_xmit
            || (earliest.last_sent_ms == rack_xmit && !earliest.end().is_before(rack_end)))
        {
            self.rack_tlp.rack_deadline = None;
            return false;
        }
        let rack_rtt = self.rack_tlp.rack_rtt_ms.unwrap_or(0);
        let reorder_window = if local {
            RackTlp::reorder_window(self.rto.srtt_ms())
        } else {
            self.rack_tlp.current_reorder_window(self.rto.srtt_ms())
        };
        let loss_delay = rack_rtt.saturating_add(reorder_window);
        let mut remaining = self.rack_retransmit_budget(now_ms, rack_xmit, rack_end, loss_delay, sack_empty);
        let mut next_deadline: Option<u64> = None;
        let mut retransmitted = false;
        let mut sack_index = 0;
        let already_recovering = self.recovery_active;
        let pacing_rate = if self.pace_rack_retransmissions { self.active_pacing_rate() } else { None };
        for index in 0..self.in_flight.len() {
            let Some(segment) = self.in_flight.get(index) else { break };
            let end = segment.end();
            let sent_before_reference = segment.last_sent_ms < rack_xmit
                || (segment.last_sent_ms == rack_xmit && end.is_before(rack_end));
            if !sent_before_reference {
                if ordered || unordered_through.is_some_and(|boundary| boundary.is_before(end)) { break; }
                continue;
            }
            if !sack_empty {
                // Flight segments and SACK ranges stay in sequence order through retransmission.
                let ranges = self.peer_scoreboard.ranges();
                while ranges.get(sack_index).is_some_and(|range| range.right.is_before(segment.sequence)) {
                    sack_index += 1;
                }
                if ranges.get(sack_index).is_some_and(|range| {
                    range.left.is_before_or_equal(segment.sequence) && end.is_before_or_equal(range.right)
                }) {
                    continue;
                }
            }
            let deadline = segment.last_sent_ms.saturating_add(loss_delay);
            if deadline > now_ms {
                next_deadline = Some(match next_deadline {
                    Some(previous) if already_recovering => previous.min(deadline),
                    Some(previous) => previous.max(deadline),
                    None => deadline,
                });
                continue;
            }
            // Recovery emits at most one segment under the current path geometry.
            let payload_bytes = segment.payload.len().min(self.regular_data_payload_limit());
            if payload_bytes > remaining { break; }
            if pacing_rate.is_some() && !self.can_emit_now(now_ms, pacing_rate) && (already_recovering || retransmitted) {
                let earliest_pacing = now_ms.saturating_add(1);
                let pacing_at = self.next_pacing_ms.map_or(earliest_pacing, |time| time.get().max(earliest_pacing));
                next_deadline = Some(next_deadline.map_or(pacing_at, |previous| previous.min(pacing_at)));
                break;
            }
            if self.retransmit_at(index, now_ms) {
                if !already_recovering && !retransmitted {
                    let previous_window = self.congestion.congestion_window();
                    self.congestion.on_congestion(now_ms);
                    // The first repair enters recovery. Apply its window reduction to
                    // the rest of this batch before admitting another retransmission.
                    let reduction = previous_window.saturating_sub(self.congestion.congestion_window());
                    remaining = remaining.saturating_sub(reduction);
                }
                self.record_loss_retransmission(index);
                if pacing_rate.is_some() { self.update_pacing(now_ms, payload_bytes, pacing_rate); }
                remaining = remaining.saturating_sub(payload_bytes);
                retransmitted = true;
            }
        }
        self.rack_tlp.rack_deadline = next_deadline;
        if !retransmitted { return false; }
        self.classic_recovery = ClassicRecovery::Inactive;
        if !self.recovery_active {
            self.rack_tlp.reset_tlp();
            self.recovery_active = true;
            self.recover_seq.get_or_insert(self.snd_nxt);
            self.recovery_inflight_acks = self.duplicate_acks;
        }
        self.rack_tlp.tlp_deadline = None;
        self.retransmit_deadline = self.in_flight.front().map(|_| self.rto.deadline_after(self.clock_ms));
        true
    }

    fn rack_retransmit_budget(&self, now_ms: u64, rack_xmit: u64, rack_end: SeqNum, loss_delay: u64, sack_empty: bool) -> usize {
        let outstanding = usize::try_from(self.snd_una.distance_to(self.snd_nxt).unwrap_or(0)).unwrap_or(usize::MAX);
        let sacked = self.peer_scoreboard.bytes_between(self.snd_una, self.snd_nxt);
        let lost = self.in_flight.iter().filter(|segment| {
            let end = segment.end();
            let sent_before_reference = segment.last_sent_ms < rack_xmit
                || (segment.last_sent_ms == rack_xmit && end.is_before(rack_end));
            if !sent_before_reference { return false; }
            segment.last_sent_ms.saturating_add(loss_delay) <= now_ms
        }).map(|segment| {
            let bytes = segment.payload.len();
            if sack_empty || bytes == 0 { return bytes; }
            // Selective ACKs can cover only part of a lost segment after resegmentation.
            // Count just the lost payload not already subtracted from pipe as delivered.
            let start = segment.sequence.advance(usize::from(segment.flags.contains(TcpFlags::SYN)));
            bytes.saturating_sub(self.peer_scoreboard.bytes_between(start, start.advance(bytes)))
        }).sum::<usize>();
        let pipe = outstanding.saturating_sub(sacked).saturating_sub(lost);
        // Both confirmed delivery and RACK-declared losses are already removed.
        self.congestion.congestion_window().saturating_sub(pipe)
    }

    pub(super) fn schedule_tlp(&mut self, now_ms: u64) {
        let flight = self.in_flight.len();
        let single_segment = flight == 1;
        if self.congestion.congestion_window() == usize::MAX
            || self.peer_window == 0
            || flight == 0
            || (!single_segment && !self.send_queue.is_empty() && !self.blocked_two_segment_window())
            || !self.rack_tlp.can_send_tlp()
        {
            self.rack_tlp.tlp_deadline = None;
            return;
        }
        let retransmit_deadline = self.rto_deadline();
        self.rack_tlp.arm_tlp(now_ms, self.rto.srtt_ms(), single_segment, self.budget.delayed_ack_ms, retransmit_deadline);
    }

    fn blocked_two_segment_window(&self) -> bool {
        let outstanding = usize::try_from(self.snd_una.distance_to(self.snd_nxt).unwrap_or(0)).unwrap_or(usize::MAX);
        self.in_flight.len() == 2 && !self.send_queue.is_empty()
            && self.peer_window().saturating_sub(outstanding) < self.effective_mss()
    }

    fn queue_tlp_probe(&mut self, now_ms: u64) -> bool {
        if self.recovery_active || !self.peer_scoreboard.ranges().is_empty() || !self.rack_tlp.can_send_tlp() { return false; }
        // Probe the receive edge when two segments cover all of a small peer window.
        let first = self.blocked_two_segment_window();
        let position = if first { 0 } else { self.in_flight.len().saturating_sub(1) };
        let Some(segment) = self.in_flight.get_mut(position) else { return false };
        let end = segment.end();
        let changes_order = first || now_ms < segment.last_sent_ms;
        segment.last_sent_ms = now_ms;
        segment.retransmissions = segment.retransmissions.saturating_add(1);
        let (sequence, flags, payload) = (segment.sequence, segment.flags, segment.payload.clone());
        let retransmitted_tail = !first && !payload.is_empty();
        self.discard_ambiguous_undo();
        if changes_order { self.mark_unordered_flight_through(end); }
        let mut transmit = self.make_transmit(sequence, flags, payload, now_ms);
        let limit = self.path_payload_limit(transmit.options.len());
        if transmit.payload.len() > limit {
            if first {
                transmit.payload.truncate(limit);
                transmit.flags.0 &= !(TcpFlags::FIN.0 | TcpFlags::PSH.0);
            } else {
                let offset = transmit.payload.len() - limit;
                transmit.payload.advance(offset);
                transmit.sequence = sequence.advance(offset);
            }
        }
        let probe_end = transmit.sequence.advance(SentSegment::wire_length(transmit.flags, transmit.payload.len()));
        self.queue_path_transmit(position, transmit);
        self.rack_tlp.mark_probe_sent(probe_end, retransmitted_tail);
        true
    }

    // Either peer flow control or device backpressure can keep one byte parked
    // indefinitely. Reclaim burst descriptor storage on timers outside the packet path.
    fn reclaim_stalled_send_storage(&mut self) {
        self.send_queue.reclaim_sparse_storage();
        let starter = self.profile.initial_tx_bytes.div_ceil(self.effective_mss()).max(4);
        let keep = self.in_flight.len().max(starter);
        if self.in_flight.capacity() > keep.saturating_mul(2) { self.in_flight.shrink_to(self.in_flight.len().max(1)); }
    }

    fn queue_zero_window_probe(&mut self, now_ms: u64) {
        self.reclaim_stalled_send_storage();
        if let Some(front) = self.in_flight.front_mut() {
            let sequence = front.sequence;
            let end = front.end();
            front.last_sent_ms = now_ms;
            front.retransmissions = front.retransmissions.saturating_add(1);
            let (flags, payload) = if front.payload.is_empty() {
                (front.flags, Bytes::new())
            } else {
                (TcpFlags::ACK, front.payload.slice(..1))
            };
            self.discard_ambiguous_undo();
            self.mark_unordered_flight_through(end);
            let transmit = self.make_transmit(sequence, flags, payload, now_ms);
            let packet_len = self.fixed_ip_tcp_header() + transmit.options.len() + transmit.payload.len();
            self.in_flight[0].probe_packet_len = u8::try_from(packet_len).unwrap_or(u8::MAX);
            self.transmits.push(transmit);
        } else if let Some(front) = self.send_queue.front() && !front.is_empty() {
            // This byte can be acknowledged before the window reopens. Repeated
            // peeks are retransmissions of the same delivery flight.
            if !self.zero_window_probe_pending { self.delivery_rate.start_flight(now_ms); }
            let payload = front.slice(..1);
            let transmit = self.make_transmit(self.snd_nxt, TcpFlags::ACK, payload, now_ms);
            self.transmits.push(transmit);
            self.zero_window_probe_pending = true;
        } else if self.fin_queued && !self.fin_sent {
            let pacing_rate = self.active_pacing_rate();
            self.emit_new_segment(TcpFlags::ACK.union(TcpFlags::FIN), Bytes::new(), SendAllocation::END, now_ms, pacing_rate);
        }
    }
    /// Applies feedback for an outstanding sequence. For a legacy IPv4 zero-MTU
    /// report, estimates the size from the most recent emission of that sequence.
    /// Use [`Self::on_quoted_packet_too_big`] when the quoted IP header is available.
    pub fn on_packet_too_big(&mut self, mtu: usize, embedded_sequence: SeqNum) -> bool {
        let packet_len = if mtu == 0 {
            let Some(segment) = self.in_flight.iter().find(|segment|
                (SeqRange { left: segment.sequence, right: segment.end() }).contains(embedded_sequence))
            else { return false };
            let Some(len) = segment.packet_len_at(embedded_sequence, self.fixed_ip_tcp_header()) else { return false };
            len
        } else { usize::MAX };
        self.on_quoted_packet_too_big(mtu, embedded_sequence, packet_len)
    }

    /// Applies feedback using the original total IP datagram length declared by the
    /// quoted header. ICMP can carry only a prefix of that datagram.
    pub fn on_quoted_packet_too_big(&mut self, mtu: usize, embedded_sequence: SeqNum, packet_len: usize) -> bool {
        if !(SeqRange { left: self.snd_una, right: self.snd_nxt }).contains(embedded_sequence) { return false; }
        let new_mtu = match self.tuple.local.address {
            crate::wire::ip::IpAddress::V4(_) if mtu == 0 => {
                // RFC 1191 Table 7. Old routers omit the next-hop MTU.
                let Some(smaller) = [65_535, 32_000, 17_914, 8_166, 4_352, 2_002, 1_492, 1_006, 508, 296, 68]
                    .into_iter().find(|&plateau| plateau < packet_len) else { return false };
                smaller
            }
            crate::wire::ip::IpAddress::V4(_) => mtu.max(68),
            crate::wire::ip::IpAddress::V6(_) if mtu >= 1_280 => mtu,
            crate::wire::ip::IpAddress::V6(_) => return false,
        };
        let current_mtu = self.path_mtu.map_or(1_500, NonZeroUsize::get);
        if new_mtu >= current_mtu.min(packet_len) { return false; }
        self.apply_path_mtu(new_mtu);
        true
    }

    pub(crate) fn clamp_link_mtu(&mut self, mtu: u16) {
        let mtu = usize::from(mtu);
        if mtu < self.path_mtu.map_or(1_500, NonZeroUsize::get) {
            self.apply_path_mtu(mtu);
        }
    }

    pub(crate) fn apply_path_mtu(&mut self, mtu: usize) {
        let Some(mtu) = NonZeroUsize::new(mtu) else { return };
        self.path_mtu = Some(mtu);
        let limit = u16::try_from(mtu.get().saturating_sub(self.fixed_ip_tcp_header())).unwrap_or(u16::MAX).max(1);
        self.effective_mss = self.effective_mss.min(limit);
        self.congestion.on_mss_update(self.regular_data_payload_limit());
    }

    /// Local EMSGSIZE refers to our actual encoded link frame. It can arrive
    /// after a retransmission or after the tuple has been reused.
    pub(crate) fn reduce_device_mtu(&mut self, mtu: usize, sequence: SeqNum, now_ms: u64) {
        let Some(segment) = self.in_flight.iter().find(|segment| !segment.payload.is_empty()
            && (SeqRange { left: segment.sequence, right: segment.end() }).contains(sequence))
        else { return };
        if let Some(current) = self.path_mtu.filter(|current| current.get() <= mtu) {
            // A link notification can precede rejection of an already queued frame.
            // A previous repair that fits the current limit accounts for this report.
            if segment.packet_len_at(sequence, self.fixed_ip_tcp_header()).is_none_or(|len| len <= current.get()) {
                return;
            }
        } else {
            self.apply_path_mtu(mtu);
        }
        self.retry_after_mtu_drop(sequence, now_ms);
        self.pump(now_ms);
    }

    pub(crate) fn retry_after_mtu_drop(&mut self, embedded_sequence: SeqNum, now_ms: u64) {
        let Some(position) = self.in_flight.iter().position(|segment| {
            let range = SeqRange { left: segment.sequence, right: segment.end() };
            !segment.payload.is_empty() && range.contains(embedded_sequence) && !self.peer_scoreboard.covers(range)
        }) else { return };
        // PTB or local EMSGSIZE can arrive for the recovery transmission itself.
        // Replacing it on a smaller path does not grant another flight of data.
        let single_packet = self.recovery_active
            || self.in_flight[position].payload.len() > self.congestion.congestion_window();
        if self.retransmit_packet(position, now_ms, single_packet) {
            self.discard_ambiguous_undo();
            self.rack_tlp.reset_tlp();
            if position == 0 {
                self.retransmit_deadline = Some(self.rto.deadline_after(now_ms));
            }
        }
    }

    fn fixed_ip_tcp_header(&self) -> usize {
        if matches!(self.tuple.local.address, crate::wire::ip::IpAddress::V4(_)) { 40 } else { 60 }
    }

    fn path_payload_limit(&self, option_bytes: usize) -> usize {
        let mss = self.effective_mss();
        let mtu = self.path_mtu.map_or(1_500, NonZeroUsize::get);
        mss.min(mtu.saturating_sub(self.fixed_ip_tcp_header())).saturating_sub(option_bytes).max(1)
    }

    pub(crate) fn regular_data_payload_limit(&self) -> usize {
        // A timestamp has two NOP bytes for alignment.
        self.path_payload_limit(usize::from(self.timestamps_enabled) * 12)
    }

    pub(super) fn apply_peer_options(&mut self, options: &PeerOptions) -> Result<(), TcpFlowError> {
        let default_mss = if matches!(self.tuple.local.address, crate::wire::ip::IpAddress::V4(_)) { 536 } else { 1_220 };
        let peer_mss = options.mss.filter(|&mss| mss != 0).unwrap_or(default_mss);
        let effective_mss = self.effective_mss.min(peer_mss);
        let profile = self.syn_profile();
        let timestamps = profile.timestamps_enabled && options.timestamps;
        // A negotiated timestamp must fit on every data segment.
        if timestamps && effective_mss <= 12 { return Err(TcpFlowError::InvalidPacket); }
        self.effective_mss = effective_mss;
        self.peer_window_scale = profile.window_scale.and(options.window_scale);
        self.local_window_shift = if self.peer_window_scale.is_some() {
            profile.window_scale.unwrap_or(0)
        } else { 0 };
        self.timestamps_enabled = timestamps;
        self.sack_permissions = (self.sack_permissions & !Self::SACK_SEND_PERMITTED)
            | if profile.sack_permitted && options.sack_permitted { Self::SACK_SEND_PERMITTED } else { 0 };
        let payload_mss = self.regular_data_payload_limit();
        match &mut self.congestion {
            FlowController::Cubic(controller) => controller.set_negotiated_mss(payload_mss),
            FlowController::Bbr(controller) => controller.set_negotiated_mss(payload_mss),
            FlowController::Local(_) => {}
        }
        Ok(())
    }

    fn data_option_room(&self) -> usize {
        self.path_payload_limit(0).saturating_sub(1).min(40)
    }

    fn sack_block_limit(&self, room: usize) -> usize {
        let aligned = room.min(40) & !3;
        let timestamp_bytes = usize::from(self.timestamps_enabled) * 12;
        aligned.saturating_sub(timestamp_bytes + 2) / 8
    }

    fn ack_options(&mut self, now_ms: u64, room: usize) -> StackOptions {
        let dsack = if self.can_send_sack() && self.sack_block_limit(room) != 0 { self.pending_dsack.take() } else { None };
        self.build_ack_options(now_ms, dsack, room)
    }

    fn build_ack_options(&self, now_ms: u64, dsack: Option<SeqRange>, room: usize) -> StackOptions {
        let tsval = low_u32(now_ms);
        if !self.can_send_sack() || (dsack.is_none() && self.scoreboard.ranges().is_empty()) {
            return self.profile().encode_ack_options(self.timestamps_enabled, false, tsval, self.recent_timestamp, &[])
                .unwrap_or_default();
        }
        let mut blocks = [SackBlock::default(); 4];
        let mut count = 0;
        let limit = self.sack_block_limit(room);
        let above_ack = dsack.filter(|range| !range.left.is_before(self.rcv_nxt));
        let first = self.buffered_sack_range(above_ack.map_or(self.recent_ooo_sequence, |range| range.left));
        // A duplicate above the cumulative ACK needs its covering block in slot two.
        if let Some(dsack) = dsack && (above_ack.is_none()
            || (limit >= 2 && first.is_some_and(|range| dsack.right.is_before_or_equal(range.right)))) {
            blocks[0] = SackBlock { left: dsack.left.0, right: dsack.right.0 };
            count = 1;
        }
        count += self.scoreboard.wire_blocks_with_first(&mut blocks, count, first);
        count = count.min(limit);
        self.profile().encode_ack_options(self.timestamps_enabled, true, tsval, self.recent_timestamp, blocks.get(..count).unwrap_or(&[])).unwrap_or_default()
    }

    fn buffered_sack_range(&self, sequence: SeqNum) -> Option<SeqRange> {
        let ranges = self.scoreboard.ranges();
        let index = ranges.partition_point(|range| range.right.is_before_or_equal(sequence));
        if let Some(range) = ranges.get(index).filter(|range| range.contains(sequence)) { return Some(*range); }

        // The receive queue can hold more disjoint ranges than the cached scoreboard.
        let queue = &self.out_of_order;
        let index = queue.partition_point(|segment| segment.end.is_before_or_equal(sequence));
        let segment = queue.get(index)?;
        if sequence.is_before(segment.sequence) { return None; }
        let mut range = SeqRange { left: segment.sequence, right: segment.end };
        for previous in queue.range(..index).rev() {
            if previous.end != range.left { break; }
            range.left = previous.sequence;
        }
        for next in queue.range(index + 1..) {
            if next.sequence != range.right { break; }
            range.right = next.end;
        }
        Some(range)
    }

    fn receive_window_shift(&self) -> u8 {
        self.local_window_shift
    }

    fn advertised_window(&self, shift: u8) -> (u16, bool) {
        let pressure = self.memory.pressure();
        let window = u16::try_from(self.receive_window_at_pressure(pressure) >> shift).unwrap_or(u16::MAX);
        let waiting = pressure == MemoryPressure::Full
            && (self.receive_window_at_pressure(MemoryPressure::Critical) >> shift) != 0;
        (window, waiting)
    }

    pub(super) fn receive_window_bytes(&self) -> usize {
        self.receive_window_at_pressure(self.memory.pressure())
    }

    fn receive_window_at_pressure(&self, pressure: MemoryPressure) -> usize {
        // Out-of-order data occupies sequence space inside the advertised window.
        let mut window = self.recv_capacity.min(self.budget.per_flow_max_rx_bytes).saturating_sub(self.unread_receive_bytes());
        // A pressure cap below one negotiated wire unit would encode zero even
        // with a drained receive queue. Keep that unit only if actual room permits.
        let unit = 1_usize << self.receive_window_shift();
        match pressure {
            MemoryPressure::Elevated => window = window.min((self.recv_capacity / 2).max(unit)),
            MemoryPressure::Critical => window = window.min((self.recv_capacity / 4).max(unit)),
            MemoryPressure::Full => window = 0,
            MemoryPressure::Normal => {}
        }
        window
    }

    pub(super) fn reserve_growth(&mut self, additional: usize) -> Result<(), TcpFlowError> {
        self.reserve_receive_bytes(additional, false).map(|_| ())
    }

    pub(super) fn reserve_receive_bytes(&mut self, additional: usize, allow_partial: bool) -> Result<usize, TcpFlowError> {
        let current = self.memory.reserved();
        debug_assert_eq!(current, self.tracked_memory());
        let next = current.checked_add(additional).ok_or(TcpFlowError::Budget)?;
        self.memory.resize_with_budget(next, allow_partial).map(|reserved| reserved - current)
            .map_err(|_| TcpFlowError::Budget)
    }

    pub(super) fn sync_memory(&mut self) {
        let tracked = self.tracked_memory();
        self.memory.shrink_to(tracked);
    }

    pub(crate) fn release_idle_send_storage(&mut self, released: Option<&mut MemoryLease>) {
        if !self.idle_sender() { return; }
        // Reclaim small queues after the shard has gone quiet and keep a slot for the next send.
        if (2..=4).contains(&self.in_flight.capacity()) { self.in_flight.shrink_to(1); }
        if (2..=4).contains(&self.send_queue.capacity()) { self.send_queue.release_empty_storage(); }
        if let Some(released) = released { self.release_unused_send_reservation(released); }
    }

    pub(crate) fn release_drained_receive_storage(&mut self) {
        if self.recv_buffer_bytes == 0 { self.recv_buffer.reclaim_storage(); }
    }

    pub(crate) fn release_parked_send_reservation(&mut self, now_ms: u64, released: &mut MemoryLease) {
        if now_ms.saturating_sub(self.clock_ms) >= BUFFER_IDLE_MS {
            self.donate_idle_send_reservation(released);
        }
    }

    fn idle_sender(&self) -> bool {
        matches!(self.state, TcpState::Established | TcpState::CloseWait | TcpState::FinWait2)
            && self.in_flight.is_empty() && self.send_queue.is_empty()
    }

    pub(crate) fn donate_idle_send_reservation(&mut self, released: &mut MemoryLease) {
        if self.idle_sender() { self.release_unused_send_reservation(released); }
    }

    fn release_unused_send_reservation(&mut self, released: &mut MemoryLease) {
        // Keep the initial receive reservation and part of the initial send headroom.
        let retained = self.profile.retained_base_memory;
        if self.base_memory > retained {
            self.base_memory = retained;
            let amount = self.memory.reserved().saturating_sub(self.tracked_memory());
            if !self.memory.transfer_to(released, amount) {
                self.sync_memory();
            }
        }
    }

    pub(super) fn tracked_memory(&self) -> usize {
        self.base_memory.saturating_add(self.in_flight_bytes).saturating_add(self.send_queue_bytes)
            .saturating_add(self.recv_buffer_bytes).saturating_add(self.out_of_order_bytes)
    }

    pub fn on_app_read(&mut self, now_ms: u64) {
        self.update_after_app_read(now_ms, false);
    }

    pub(crate) fn on_unbatched_app_read(&mut self, now_ms: u64) {
        self.update_after_app_read(now_ms, true);
    }

    fn update_after_app_read(&mut self, now_ms: u64, coalesce: bool) {
        if !self.state.accepts_payload() {
            self.pump(now_ms);
            return;
        }
        let (window, increment) = self.receive_window_growth();
        let remaining = self.advertised_window_remaining();
        let local = self.congestion.congestion_window() == usize::MAX;
        if increment >= self.effective_mss() || self.window_update_pending_for(window, increment, remaining, local) {
            if coalesce && !local && remaining > 0 && window > 0 && self.rto.srtt_ms().is_some_and(|rtt| rtt >= 20) {
                self.defer_ack(now_ms.saturating_add(1));
            } else {
                self.queue_ack(now_ms);
            }
        }
        self.pump(now_ms);
    }

    #[must_use]
    pub fn window_update_pending(&self) -> bool {
        if !self.state.accepts_payload() { return false; }
        let (window, increment) = self.receive_window_growth();
        self.window_update_pending_for(
            window, increment, self.advertised_window_remaining(), self.congestion.congestion_window() == usize::MAX,
        )
    }

    fn receive_window_growth(&self) -> (usize, usize) {
        let shift = self.receive_window_shift();
        let window = usize::from(self.advertised_window(shift).0) << shift;
        let edge = self.rcv_nxt.advance(window);
        let increment = usize::try_from(self.last_advertised_edge.distance_to(edge).unwrap_or(0)).unwrap_or(usize::MAX);
        (window, increment)
    }

    fn advertised_window_remaining(&self) -> usize {
        usize::try_from(self.rcv_nxt.distance_to(self.last_advertised_edge).unwrap_or(0)).unwrap_or(usize::MAX)
    }

    fn window_update_pending_for(&self, window: usize, increment: usize, remaining: usize, local: bool) -> bool {
        if remaining == 0 && window > 0 { return true; }
        if local {
            increment >= self.effective_mss() && remaining < self.effective_mss()
        } else {
            let threshold = (2 * self.effective_mss()).min(self.recv_capacity / 4).max(1);
            increment >= threshold && remaining < self.recv_capacity / 2
        }
    }

    fn maybe_shrink_receive(&mut self, now_ms: u64) {
        let initial = self.profile.initial_rx_bytes;
        if self.recv_capacity <= initial { return; }
        let idle_deadline = BUFFER_IDLE_DURATION.saturating_add(self.last_receive_ms);
        let idle = now_ms >= idle_deadline.get();
        let review_due = self.receive_shrink_deadline.is_some_and(|deadline| deadline.get() <= now_ms);
        if !idle && !review_due { return; }
        if self.unread_receive_bytes() == 0 && self.out_of_order_bytes == 0
            && (idle || (review_due && matches!(self.memory.pressure(), MemoryPressure::Elevated | MemoryPressure::Critical)))
        {
            self.recv_capacity = (self.recv_capacity / 2).max(initial);
            self.bytes_read_since_growth = 0;
            if idle {
                self.reclaim_receive_queue_storage();
            }
            self.receive_shrink_deadline = (self.recv_capacity > initial)
                .then(|| BUFFER_IDLE_DURATION.saturating_add(now_ms));
        } else if review_due {
            // An unread tail or a remaining gap can stay parked indefinitely. Revisit
            // capacity when a read drains it, without waking each idle interval.
            if idle { self.reclaim_receive_queue_storage(); }
            self.receive_shrink_deadline = (!idle).then_some(idle_deadline);
        }
    }

    fn reclaim_small_receive_storage(&mut self, now_ms: u64) {
        if self.recv_capacity > self.profile.initial_rx_bytes
            || self.receive_shrink_deadline.is_none_or(|deadline| deadline.get() > now_ms)
        {
            return;
        }
        self.receive_shrink_deadline = None;
        let idle_deadline = BUFFER_IDLE_DURATION.saturating_add(self.last_receive_ms);
        if idle_deadline.get() <= now_ms {
            self.reclaim_receive_queue_storage();
        } else {
            self.receive_shrink_deadline = Some(idle_deadline);
        }
    }

    fn reclaim_receive_queue_storage(&mut self) {
        self.recv_buffer.reclaim_storage();
        self.out_of_order.shrink_to_fit();
        self.scoreboard.reclaim_storage();
    }

    pub(super) fn schedule_send_storage_reclaim(&mut self, now_ms: u64) {
        let starter_flight = self.profile.initial_tx_bytes.div_ceil(self.effective_mss()).max(4);
        if self.in_flight.capacity() > starter_flight.saturating_mul(2) || self.send_queue.capacity() > 4
            // Ordinary four-slot storage must not add an idle timer.
            || (self.retains_transmit_storage && self.transmits.capacity() > 8)
        {
            self.send_storage_deadline.get_or_insert(BUFFER_IDLE_DURATION.saturating_add(now_ms));
        }
    }

    fn reclaim_send_storage(&mut self, now_ms: u64) {
        if self.send_storage_deadline.is_some_and(|deadline| deadline.get() <= now_ms) {
            self.send_storage_deadline = None;
            self.reclaim_output_batches();
            if self.in_flight.is_empty() && self.send_queue.is_empty() {
                self.in_flight.shrink_to(1);
                self.send_queue.release_empty_storage();
                if self.retains_transmit_storage { self.transmits.shrink_to(RETAINED_FLOW_TRANSMITS); }
                self.peer_scoreboard.reclaim_storage();
            }
        }
    }

    fn note_advertisement(&mut self, window: u16, shift: u8, acknowledges: bool, waiting_for_memory: bool) {
        if acknowledges {
            self.delayed_ack_deadline = None;
            self.full_segments_since_ack = 0;
            self.waiting_receive_window = waiting_for_memory;
        }
        self.last_ack_sent = self.rcv_nxt;
        let advertised = usize::from(window) << shift;
        self.last_advertised_edge = self.rcv_nxt.advance(advertised);
        self.receive_credit_remaining = self.receive_credit_remaining.max(advertised.min(self.budget.per_flow_max_rx_bytes));
    }

    pub fn emit_rst(&mut self, now_ms: u64) {
        if matches!(self.state, TcpState::Closed | TcpState::TimeWait) { return; }
        let options = self.profile().encode_ack_options(self.timestamps_enabled, self.can_send_sack(), low_u32(now_ms), self.recent_timestamp, &[]).unwrap_or_default();
        self.transmits.push(TcpTransmit {
            sequence: self.snd_nxt, acknowledgment: self.rcv_nxt, flags: TcpFlags::RST.union(TcpFlags::ACK),
            window: 0, options,
            payload: Bytes::new(),
        });
    }

    pub(crate) fn has_queued_transmits(&self) -> bool { !self.transmits.is_empty() }

    pub(crate) fn capture_transmits<R>(&mut self, output: &mut Vec<TcpTransmit>, new_output_limit: Option<u16>, run: impl FnOnce(&mut Self) -> R) -> R {
        // A shard drives one flow at a time and publishes this batch before the next operation.
        debug_assert!(!self.retains_transmit_storage && self.transmits.is_empty() && output.is_empty());
        std::mem::swap(&mut self.transmits, output);
        // Encode a finite slot count plus one so a zero-slot limit and unlimited output
        // share two bytes in the flow. The shard caps finite limits at 512.
        self.new_output_limit = new_output_limit.map(|slots| NonZeroU16::MIN.saturating_add(slots));
        let result = run(self);
        self.new_output_limit = None;
        std::mem::swap(&mut self.transmits, output);
        result
    }
    pub(super) fn queue_event(&mut self, event: TcpEvent) {
        if let Some(slot) = self.inline_events.get_mut(usize::from(self.inline_event_count)) {
            *slot = event;
            self.inline_event_count += 1;
        } else {
            self.extra_events.get_or_insert_with(Box::default).push(event);
        }
    }

    pub(super) fn reclaim_output_batches(&mut self) {
        // The shard owns the transmit scratch while a flow operation is running.
        let terminal = matches!(self.state, TcpState::Closed | TcpState::TimeWait);
        if self.retains_transmit_storage && self.transmits.capacity() > 8
            && (self.transmits.is_empty() || (terminal && self.transmits.len() <= self.transmits.capacity() / 2))
        {
            self.transmits.shrink_to_fit();
        }
        if let Some(events) = &mut self.extra_events && events.capacity() > 8 {
            if events.is_empty() {
                self.extra_events = None;
            } else if terminal && events.len() <= events.capacity() / 2 {
                events.shrink_to_fit();
            }
        }
    }

    fn note_drained_output_batch(&mut self) {
        if matches!(self.state, TcpState::Closed | TcpState::TimeWait) {
            self.reclaim_output_batches();
        } else {
            // A receive-only batch can empty both queues without an outbound data ACK.
            self.send_storage_deadline.get_or_insert(BUFFER_IDLE_DURATION.saturating_add(self.clock_ms));
        }
    }

    /// Appends pending wire transmissions in order for callers driving a standalone flow.
    pub fn drain_transmits_into(&mut self, output: &mut Vec<TcpTransmit>) {
        output.append(&mut self.transmits);
        if self.transmits.capacity() > 8 { self.note_drained_output_batch(); }
    }

    pub fn drain_events_into(&mut self, output: &mut Vec<TcpEvent>) {
        let count = usize::from(std::mem::take(&mut self.inline_event_count));
        match count {
            0 => return,
            1 => output.push(self.inline_events[0]),
            _ => output.extend_from_slice(&self.inline_events[..count]),
        }
        if count == INLINE_TCP_EVENTS && let Some(extra) = &mut self.extra_events {
            output.append(extra);
            if extra.capacity() > 8 { self.note_drained_output_batch(); }
        }
    }
}
#[cfg(test)]
#[path = "output/pacing_tests.rs"]
mod pacing_tests;

#[cfg(test)]
mod persist_storage_review {
    use super::*;
    use crate::budget::{MemoryGovernor, NetstackBudgetConfig};
    use crate::engine::CongestionAlgorithm;
    use crate::tcp::{FlowTuple, IpEndpoint};
    use crate::wire::{IpAddress, transport::TcpSegment};

    fn wire(packet: &TcpTransmit, tuple: FlowTuple) -> TcpSegment<'_> {
        TcpSegment {
            source_port: tuple.local.port, destination_port: tuple.remote.port,
            sequence: packet.sequence.0, acknowledgment: packet.acknowledgment.0,
            flags: packet.flags, window: packet.window, urgent_pointer: 0,
            options: packet.options.as_slice(), payload: &packet.payload,
        }
    }
    fn exchange(from: &mut TcpFlow, to: &mut TcpFlow, now: u64) {
        let mut packets = Vec::new();
        from.drain_transmits_into(&mut packets);
        for packet in packets {
            to.on_segment(&wire(&packet, from.tuple()), now).unwrap();
        }
    }
    fn connected(rx_budget: NetstackBudgetConfig) -> (TcpFlow, TcpFlow, MemoryGovernor) {
        let tx_budget = NetstackBudgetConfig::desktop_server();
        let tuple = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 31003),
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443),
        );
        let tx_governor = MemoryGovernor::new(tx_budget.max_total_memory_bytes);
        let rx_governor = MemoryGovernor::new(rx_budget.max_total_memory_bytes);
        let profile = TcpFingerprintProfile { window_scale: Some(0), ..TcpFingerprintProfile::default() };
        let mut tx = TcpFlow::new_active(tuple, profile, SeqNum(40), tx_budget, &tx_governor, CongestionAlgorithm::LocalNoControl, 0).unwrap();
        let mut opening = Vec::new();
        tx.drain_transmits_into(&mut opening);
        let mut rx = TcpFlow::new_passive(tuple.reversed(), profile, SeqNum(90), rx_budget, &rx_governor,
            CongestionAlgorithm::LocalNoControl, &wire(&opening[0],tuple), 1).unwrap();
        exchange(&mut rx, &mut tx, 2);
        exchange(&mut tx, &mut rx, 3);
        (tx, rx, rx_governor)
    }

    #[test]
    fn persist_probe_releases_retired_write_descriptors_and_keeps_the_last_byte() {
        for busy in [false, true] { check_pending_writes(busy); }
    }

    fn run_due_receive_timers(flow: &mut TcpFlow, until: u64) {
        let mut iterations = 0;
        while let Some(next) = flow.next_deadline().filter(|next| *next <= until) {
            iterations += 1;
            assert!(iterations <= 32, "receive housekeeping failed to quiesce");
            flow.on_timer(next);
        }
    }

    fn retain_last_received_byte(fixed: bool, close: bool) {
        let mut budget = NetstackBudgetConfig::desktop_server();
        budget.delayed_ack_ms = 0;
        if fixed { budget.per_flow_max_rx_bytes = budget.per_flow_initial_rx_bytes; }
        let (mut tx, mut rx, governor) = connected(budget);
        let floor = governor.used();
        for value in 0_u8..96 {
            tx.queue_send(Bytes::from(vec![value; 96])).unwrap();
            tx.pump(4);
            exchange(&mut tx, &mut rx, 4);
            exchange(&mut rx, &mut tx, 4);
        }
        let peak = rx.recv_buffer.heap_bytes();
        assert!(peak >= 96 * std::mem::size_of::<Bytes>());
        if close { rx.abort(); }
        for value in 0_u8..95 { assert_eq!(rx.read(96).unwrap().as_ref(), &[value;96]); }
        assert_eq!(rx.read(95).unwrap().as_ref(), &[95;95]);
        rx.on_app_read(5);
        assert_eq!(rx.readable_bytes(),1);
        if !close { assert_eq!(rx.receive_capacity() == budget.per_flow_initial_rx_bytes, fixed); }
        run_due_receive_timers(&mut rx, 45_000);
        let parked = rx.recv_buffer.heap_bytes();
        eprintln!("fixed={fixed} peak={peak} parked={parked} readable={}",rx.readable_bytes());
        assert_eq!(parked,0,"single retained application byte has an inline representation");
        assert!(rx.next_deadline().is_none(), "idle unread tail should not poll indefinitely");
        assert_eq!(rx.read(1).unwrap().as_ref(), &[95]);
        if !close {
            run_due_receive_timers(&mut rx, 60_000);
            assert_eq!(rx.receive_capacity(), budget.per_flow_initial_rx_bytes);
            assert!(rx.next_deadline().is_none());
        }
        assert_eq!(governor.used(),floor);
    }

    #[test]
    fn grown_receive_window_retires_descriptors_while_last_byte_is_unread() {
        retain_last_received_byte(false, false);
    }

    #[test]
    fn fixed_receive_window_retires_descriptors_while_last_byte_is_unread() {
        retain_last_received_byte(true, false);
    }

    #[test]
    fn terminal_receive_queue_retires_as_the_application_drains_it() {
        retain_last_received_byte(true, true);
    }

    #[test]
    fn parked_receive_gap_retires_drained_descriptors_and_supports_later_delivery() {
        let budget = NetstackBudgetConfig { delayed_ack_ms: 0, ..NetstackBudgetConfig::desktop_server() };
        let (mut tx,mut rx,governor) = connected(budget);
        let floor = governor.used();
        let mut packets = Vec::new();
        for value in 0_u8..80 {
            tx.queue_send(Bytes::from(vec![value])).unwrap();
            tx.pump(4);
            tx.drain_transmits_into(&mut packets);
        }
        assert_eq!(packets.len(),80);
        for index in (1..80).step_by(2) {
            rx.on_segment(&wire(&packets[index],tx.tuple()),5).unwrap();
        }
        let peak=rx.out_of_order.capacity();
        assert!(peak>=40);
        for index in (0..78).step_by(2) {
            rx.on_segment(&wire(&packets[index],tx.tuple()),6).unwrap();
        }
        let mut data=Vec::new();
        while let Some(chunk)=rx.read(80) { data.extend_from_slice(&chunk); }
        assert_eq!(data,(0_u8..78).collect::<Vec<_>>());
        assert_eq!(rx.out_of_order.len(),1);
        assert_eq!(governor.ooo_used(),1);
        run_due_receive_timers(&mut rx,45_000);
        let parked=rx.out_of_order.capacity();
        eprintln!("out_of_order_peak={peak} parked={parked} live={} charge={}",rx.out_of_order.len(),governor.ooo_used());
        assert!(rx.next_deadline().is_none());
        assert_eq!(parked,1,"one receive gap retains only its live descriptor");
        rx.on_segment(&wire(&packets[78],tx.tuple()),45_001).unwrap();
        while let Some(chunk)=rx.read(80) { data.extend_from_slice(&chunk); }
        assert_eq!(data,(0_u8..80).collect::<Vec<_>>());
        assert_eq!(governor.ooo_used(),0);
        assert_eq!(governor.used(),floor);
    }
    #[test]
    fn discarding_unread_burst_releases_descriptors_before_the_next_receive() {
        let budget = NetstackBudgetConfig {
            per_flow_initial_rx_bytes: 16_384, per_flow_max_rx_bytes: 16_384, delayed_ack_ms: 0,
            ..NetstackBudgetConfig::desktop_server()
        };
        let (mut tx, mut rx, governor) = connected(budget);
        let floor = governor.used();
        for value in 0_u8..96 {
            tx.queue_send(Bytes::from(vec![value; 96])).unwrap();
            tx.pump(4);
            exchange(&mut tx, &mut rx, 4);
            exchange(&mut rx, &mut tx, 4);
        }
        let peak = rx.recv_buffer.heap_bytes();
        assert!(peak >= 96 * std::mem::size_of::<Bytes>());
        assert!(rx.discard_readable(5));
        run_due_receive_timers(&mut rx, 45_000);
        let parked = rx.recv_buffer.heap_bytes();
        eprintln!("discarded_peak={peak} parked={parked} readable={}",rx.readable_bytes());
        assert_eq!(parked,0,"discarded application data should retire its burst descriptors");
        assert_eq!(rx.readable_bytes(),0);
        assert_eq!(governor.used(),floor);
        tx.queue_send(Bytes::from_static(b"next")).unwrap();
        tx.pump(45_001);
        exchange(&mut tx, &mut rx, 45_002);
        assert_eq!(rx.read(4).as_deref(),Some(&b"next"[..]));
    }


    fn check_pending_writes(busy: bool) {
        let rx_budget = NetstackBudgetConfig {
            per_flow_initial_rx_bytes: 128, per_flow_max_rx_bytes: 128, delayed_ack_ms: 0,
            ..NetstackBudgetConfig::desktop_server()
        };
        let (mut tx, mut rx, _) = connected(rx_budget);
        assert_eq!(tx.peer_window(), 128);
        for _ in 0..128 {
            tx.queue_send(Bytes::from_static(b"b")).unwrap();
        }
        tx.queue_send(Bytes::from_static(b"!")).unwrap();
        let peak = tx.send_queue.capacity();
        assert!(peak >= 129);
        tx.pump(4);
        exchange(&mut tx, &mut rx, 5);
        exchange(&mut rx, &mut tx, 6);
        assert_eq!((tx.send_queue_bytes, tx.in_flight_bytes, tx.peer_window()), (1, 0, 0));
        let mut now = 0;
        for _ in 0..8 {
            now = tx.persist_deadline.expect("window probe").get();
            if busy {
                tx.on_timer_output_blocked(now, 6);
                assert!(tx.transmits.is_empty());
            } else {
                tx.on_timer(now);
                exchange(&mut tx, &mut rx, now+1);
                exchange(&mut rx, &mut tx, now+2);
            }
        }
        assert_eq!((tx.send_queue.len(),rx.readable_bytes()), (1,128));
        let remaining = tx.send_queue.capacity();
        eprintln!("queued_peak={peak} queued_live=1 persist_slots={remaining} local_blocked={busy}");
        assert!(remaining <= 8, "sparse write descriptors after persist: {remaining}");
        assert_eq!(rx.read(128).unwrap().as_ref(), &[b'b';128]);
        rx.on_app_read(now+3);
        exchange(&mut rx, &mut tx, now+4);
        exchange(&mut tx, &mut rx, now+5);
        exchange(&mut rx, &mut tx, now+6);
        assert_eq!(rx.read(1).as_deref(), Some(&b"!"[..]));
        assert_eq!(tx.delivered_bytes(), 129);
    }

    #[test]
    fn persist_probe_reclaims_sparse_in_flight_slots_before_the_last_segment_returns() {
        for busy in [false, true] { check_in_flight(busy); }
    }

    fn check_in_flight(busy: bool) {
        const COUNT: usize = 48;
        let rx_budget = NetstackBudgetConfig { delayed_ack_ms: 0, ..NetstackBudgetConfig::desktop_server() };
        let (mut tx, mut rx, governor) = connected(rx_budget);
        let mut emitted = Vec::new();
        for _ in 0..COUNT-1 {
            tx.queue_send(Bytes::from_static(b"f")).unwrap();
            tx.pump(10);
            tx.drain_transmits_into(&mut emitted);
        }
        tx.queue_send(Bytes::from_static(b"!")).unwrap();
        tx.pump(10);
        tx.drain_transmits_into(&mut emitted);
        assert_eq!(emitted.len(),COUNT);
        assert_eq!(emitted.pop().unwrap().payload.as_ref(), b"!");
        let peak = tx.in_flight.capacity();
        let reservation = governor.try_reserve(governor.available() - (COUNT-1)).unwrap();
        for packet in emitted {
            rx.on_segment(&wire(&packet, tx.tuple()), 11).unwrap();
        }
        exchange(&mut rx, &mut tx, 12);
        assert_eq!((tx.in_flight.len(),tx.peer_window(),rx.readable_bytes()),(1,0,COUNT-1));
        for _ in 0..8 {
            let now = tx.persist_deadline.expect("persist").get();
            if busy {
                tx.on_timer_output_blocked(now, 12);
                assert!(tx.transmits.is_empty());
            } else {
                tx.on_timer(now);
                let mut probes = Vec::new();
                tx.drain_transmits_into(&mut probes);
                assert_eq!(probes.len(),1);
                assert_eq!(rx.on_segment(&wire(&probes[0],tx.tuple()),now+1),Err(TcpFlowError::Budget));
                exchange(&mut rx,&mut tx,now+2);
            }
        }
        let slots = tx.in_flight.capacity();
        eprintln!("flight_peak={peak} flight_live=1 persist_slots={slots} local_blocked={busy}");
        assert!(slots <= 2 * tx.profile.initial_tx_bytes.div_ceil(tx.effective_mss()).max(4), "sparse flight descriptors: {slots}");
        drop(reservation);
        let now = tx.persist_deadline.expect("next probe after memory is available").get();
        tx.on_timer(now);
        exchange(&mut tx,&mut rx,now+1);
        exchange(&mut rx,&mut tx,now+2);
        let mut received = Vec::new();
        while let Some(bytes) = rx.read(COUNT) {received.extend_from_slice(&bytes);}
        assert_eq!(received.len(),COUNT);
        assert_eq!(&received[..COUNT-1], &[b'f';COUNT-1]);
        assert_eq!(received[COUNT-1],b'!');
        assert_eq!(tx.delivered_bytes(),COUNT as u64);
    }

    #[test]
    fn a_device_blocked_with_an_open_peer_window_reclaims_sparse_flight_without_network_output() {
        const COUNT: usize = 48;
        let budget = NetstackBudgetConfig { delayed_ack_ms: 0, ..NetstackBudgetConfig::desktop_server() };
        let (mut tx, mut rx, _) = connected(budget);
        let mut frames = Vec::new();
        for n in 0..COUNT {
            let payload = if n + 1 == COUNT { b"!" } else { b"f" };
            tx.queue_send(Bytes::from_static(payload)).unwrap();
            tx.pump(10);
            tx.drain_transmits_into(&mut frames);
        }
        assert_eq!(frames.len(), COUNT);
        let last = frames.pop().unwrap();
        for frame in frames { rx.on_segment(&wire(&frame,tx.tuple()), 11).unwrap(); }
        exchange(&mut rx, &mut tx, 12);
        assert!(tx.peer_window() > 0);
        assert_eq!(tx.in_flight.len(),1);
        assert!(tx.persist_deadline.is_none());
        let peak = tx.in_flight.capacity();
        assert!(peak >= COUNT);
        let mut now = 12;
        for _ in 0..8 {
            now = tx.next_deadline().unwrap();
            tx.on_timer_output_blocked(now,12);
            assert!(tx.transmits.is_empty());
            assert_eq!(tx.state(), TcpState::Established);
        }
        let retained = tx.in_flight.capacity();
        eprintln!("open_window_device_peak={peak} flight_live=1 device_slots={retained}");
        assert!(retained <= 2 * tx.profile.initial_tx_bytes.div_ceil(tx.effective_mss()).max(4),
            "open-window device retained: {retained}");
        rx.on_segment(&wire(&last,tx.tuple()),now+1).unwrap();
        exchange(&mut rx,&mut tx,now+2);
        let mut received = Vec::new();
        while let Some(bytes) = rx.read(COUNT) { received.extend_from_slice(&bytes); }
        assert_eq!(&received[..COUNT-1],&[b'f';COUNT-1]);
        assert_eq!(&received[COUNT-1..],b"!");
        assert_eq!(tx.delivered_bytes(),COUNT as u64);
    }
}
