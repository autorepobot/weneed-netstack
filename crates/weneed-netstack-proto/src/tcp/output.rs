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
mod pacing_tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use super::*;
    use crate::budget::{MemoryGovernor, NetstackBudgetConfig};
    use crate::congestion::{BbrController, CongestionController, RateSample};
    use crate::engine::CongestionAlgorithm;
    use crate::fingerprint::TcpFingerprintProfile;
    use crate::tcp::flow::{BUFFER_IDLE_MS, FlowInit, SharedTcpFlowProfile};
    use crate::tcp::send_buffer::SendBuffer;
    use crate::tcp::{FlowTuple, IpEndpoint};
    use crate::wire::ip::IpAddress;
    use crate::wire::transport::TcpSegment;

    #[test]
    fn duplicate_acks_below_timeout_boundary_do_not_resend_a_second_segment() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.queue_send(Bytes::from(vec![0x39; 32_000])).unwrap();
        flow.pump(1);
        let old_ack = flow.snd_una;
        let high = flow.snd_nxt;
        let timeout = flow.rto_deadline().unwrap();
        flow.on_timer(timeout);
        assert_eq!(flow.recover_seq, Some(high));
        flow.transmits.clear();
        for now in (timeout + 1)..=(timeout + 3) {
            flow.on_segment(&reply(&flow, old_ack, 65_535), now).unwrap();
        }
        let repairs = flow.transmits.iter().filter(|frame| !frame.payload.is_empty()).count();
        assert_eq!(repairs, 0, "duplicate ACKs of the old flight gave no new loss information");
        assert!(flow.rto_deadline().is_some());
        flow.on_segment(&reply(&flow, high, 65_535), timeout + 4).unwrap();
        assert!(!flow.recovery_active);
    }


    #[test]
    fn timeout_after_fast_recovery_extends_the_recovery_boundary_to_new_flight() {
        for origin in [SeqNum(0), SeqNum(u32::MAX - 3_000)] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            flow.snd_nxt = origin;
            flow.snd_una = origin;
            flow.snd_wl2 = origin;
            flow.peer_window = 65_535;
            flow.queue_send(Bytes::from(vec![0x36; 40_000])).unwrap();
            flow.pump(1);
            let old_edge = flow.snd_nxt;
            for t in 2..14 {
                flow.on_segment(&reply(&flow, origin, 65_535), t).unwrap();
            }
            assert_eq!(flow.recover_seq, Some(old_edge));
            let timeout_edge = flow.snd_nxt;
            assert!(old_edge.is_before(timeout_edge));
            let timeout = flow.rto_deadline().unwrap();
            flow.on_timer(timeout);
            assert_eq!(flow.recover_seq, Some(timeout_edge), "RTO starts a new recovery boundary");
            flow.on_segment(&reply(&flow, old_edge, 65_535), timeout + 1).unwrap();
            assert!(flow.recovery_active);
            flow.on_segment(&reply(&flow, timeout_edge, 65_535), timeout + 2).unwrap();
            assert!(!flow.recovery_active);
        }
    }

    #[test]
    fn advertised_right_edge_defers_the_fin_until_its_own_sequence_slot_opens() {
        for (origin, arrival) in [(SeqNum(100), 0), (SeqNum(u32::MAX - 2), 1), (SeqNum(0), 2)] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            flow.rcv_nxt = origin;
            flow.recv_capacity = 4;
            flow.budget.per_flow_max_rx_bytes = 4;
            flow.receive_credit_remaining = 4;
            flow.last_advertised_edge = origin.advance(4);
            let mut part = reply(&flow, flow.snd_una, 4096);
            part.sequence = origin.0;
            if arrival == 2 {
                part.payload = b"abcd";
                flow.on_segment(&part, 1).unwrap();
            }
            part.flags = TcpFlags::ACK.union(TcpFlags::FIN);
            if arrival == 1 {
                part.sequence = origin.advance(2).0;
                part.payload = b"cd";
                flow.on_segment(&part, 2).unwrap();
                part.sequence = origin.0;
                part.flags = TcpFlags::ACK;
                part.payload = b"ab";
            } else {
                part.payload = b"abcd";
            }
            flow.on_segment(&part, 3).unwrap();
            assert_eq!(flow.rcv_nxt, origin.advance(4), "arrival={arrival}");
            assert_eq!(flow.state, TcpState::Established);
            let mut received = Vec::new();
            while let Some(bytes) = flow.read(4) { received.extend_from_slice(&bytes); }
            assert_eq!(&received, b"abcd");
            flow.on_app_read(4);
            part.sequence = origin.advance(4).0;
            part.flags = TcpFlags::ACK.union(TcpFlags::FIN);
            part.payload = &[];
            flow.on_segment(&part, 5).unwrap();
            assert_eq!(flow.rcv_nxt, origin.advance(5));
            assert_eq!(flow.state, TcpState::CloseWait);
        }
    }

    #[test]
    fn time_wait_direct_flow_echoes_a_repeated_fin_with_the_same_rules_as_the_shard() {
        let mut f = established_flow(CongestionAlgorithm::Cubic);
        f.state = TcpState::TimeWait;
        f.timestamps_enabled = true;
        f.rcv_nxt = SeqNum(0);
        f.last_ack_sent = f.rcv_nxt;
        f.recent_timestamp = u32::MAX - 1;
        let mut seg = reply(&f, f.snd_una, 0);
        seg.sequence = u32::MAX;
        seg.flags = TcpFlags::ACK.union(TcpFlags::FIN);
        let options = StackOptions::timestamp(3, 0);
        let seg = TcpSegment { options: options.as_slice(), ..seg };
        f.on_segment(&seg, 10).unwrap();
        let ack = f.transmits.last().unwrap();
        assert_eq!(ack.acknowledgment, SeqNum(0));
        assert_eq!(ack.options.as_slice(), StackOptions::timestamp(10, 3).as_slice());
        assert_eq!(f.negotiated_timestamp(), Some(3));
    }

    #[test]
    fn review_half_open_replies_to_ack_for_other_incarnation_without_losing_syn() {
        for isn in [100, u32::MAX] {
            for wrong in [isn, isn.wrapping_add(2)] {
                let template = established_flow(CongestionAlgorithm::Cubic);
                let mut peer = reply(&template, SeqNum(0), 4096);
                peer.flags = TcpFlags::SYN;
                peer.sequence = 700;
                let budget = NetstackBudgetConfig::desktop_server();
                let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
                let mut f = TcpFlow::new_passive(template.tuple(), TcpFingerprintProfile::default(),
                    SeqNum(isn), budget, &governor, CongestionAlgorithm::Cubic, &peer, 0).unwrap();
                f.transmits.clear();
                let timer = f.rto_deadline();
                let wnd = f.peer_window();
                let ack = reply(&f, SeqNum(wrong), 123);
                let _ = f.on_segment(&ack, 1);
                let responses: Vec<_> = f.transmits.iter().map(|p| (p.flags,p.sequence)).collect();
                assert_eq!(responses, [(TcpFlags::RST,SeqNum(wrong))], "stale half-open ACK");
                assert_eq!(f.state(), TcpState::SynReceived);
                assert_eq!(f.rto_deadline(), timer);
                assert_eq!(f.peer_window(), wnd);
                f.on_segment(&reply(&f, SeqNum(isn) + 1, 4096), 2).unwrap();
                assert_eq!(f.state(), TcpState::Established);
            }
        }
    }

    #[test]
    fn review_terminal_flow_releases_send_descriptors_while_final_received_byte_is_owned() {
        let mut retained = Vec::new();
        for ending in 0..3 {
            let mut f = established_flow(CongestionAlgorithm::LocalNoControl);
            let byte = TcpSegment { payload: b"z", ..reply(&f, f.snd_una, 65535) };
            f.on_segment(&byte, 1).unwrap();
            for offset in (2..66).step_by(2) {
                let later = TcpSegment {sequence:(f.rcv_nxt + offset).0,payload:b"x",..reply(&f,f.snd_una,65535)};
                f.on_segment(&later, 1).unwrap();
            }
            assert!(f.out_of_order.capacity()>=16);
            for _ in 0..256 { f.queue_send(Bytes::from_static(&[8;512])).unwrap(); }
            f.pump(2);
            let peak = (f.send_queue.capacity(),f.in_flight.capacity());
            assert!(peak.0>=128 && peak.1>=16, "burst reached both queues: {peak:?}");
            if ending==0 {
                let rst = TcpSegment { flags: TcpFlags::RST, ..reply(&f, f.snd_una, 65535) };
                f.on_segment(&rst, 3).unwrap();
            } else {
                if ending==2 {
                    let fin = TcpSegment { flags: TcpFlags::FIN.union(TcpFlags::ACK), ..reply(&f, f.snd_una, 65535) };
                    f.on_segment(&fin, 3).unwrap();
                    assert_eq!(f.state(),TcpState::CloseWait);
                }
                f.shutdown_write(4).unwrap();
                for t in 5..32 {
                    let ack=reply(&f, f.snd_nxt,65535);
                    f.on_segment(&ack,t).unwrap();
                    if matches!(f.state(),TcpState::Closed|TcpState::FinWait2) {break;}
                }
                if ending==1 {
                    assert_eq!(f.state(), TcpState::FinWait2);
                    let fin=TcpSegment{flags:TcpFlags::FIN.union(TcpFlags::ACK), ..reply(&f,f.snd_una,65535)};
                    f.on_segment(&fin,35).unwrap();
                }
            }
            assert!(matches!(f.state(),TcpState::TimeWait|TcpState::Closed));
            assert_eq!(f.readable_bytes(),1);
            let final_slots=(f.send_queue.capacity(), f.in_flight.capacity(), f.out_of_order.capacity());
            retained.push(final_slots);
            assert_eq!(f.read(1),Some(Bytes::from_static(b"z")));
        }
        assert_eq!(retained,[(0,0,0);3], "retained terminal queue slots");
    }

    fn buffered_receiver() -> TcpFlow {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.budget.delayed_ack_ms = 0;
        for _ in 0..128 {
            let mut part = reply(&flow, flow.snd_una, 8192);
            part.payload = b"ab";
            flow.on_segment(&part, 100).unwrap();
            assert_eq!(flow.read(2).unwrap().as_ref(), b"ab");
        }
        let mut tail = reply(&flow, flow.snd_una, 8192);
        tail.payload = b"z";
        flow.on_segment(&tail, 100).unwrap();
        assert!(flow.transmits.capacity() >= 129);
        assert!(flow.extra_events.as_ref().is_some_and(|extra| extra.capacity() >= 126));
        flow
    }

    fn take_receiver_batch(flow: &mut TcpFlow) {
        let mut packets = Vec::new();
        let mut events = Vec::new();
        flow.drain_transmits_into(&mut packets);
        flow.drain_events_into(&mut events);
        assert_eq!(packets.len(), 129);
        assert_eq!(events.iter().filter(|e| **e == TcpEvent::ReadReady).count(), 129);
    }

    fn assert_output_reclaimed(flow: &mut TcpFlow, label: &str) {
        let transmissions = flow.transmits.capacity();
        let events = flow.extra_events.as_ref().map_or(0, |extra| extra.capacity());
        eprintln!("{label} idle_tx_slots={transmissions} idle_event_slots={events} retained_readable={}",flow.readable_bytes());
        assert!(transmissions <= 1 && events == 0);
        assert_eq!(flow.read(1).unwrap().as_ref(),b"z");
    }

    #[test]
    fn standalone_receive_only_batch_retires_idle_output_and_event_capacity() {
        let mut flow = buffered_receiver();
        take_receiver_batch(&mut flow);
        if let Some(next) = flow.next_deadline().filter(|t| *t <= 10_000) { flow.on_timer(next); }
        assert!(flow.next_deadline().is_none());
        assert_output_reclaimed(&mut flow, "live");
    }

    #[test]
    fn terminal_after_drained_standalone_batch_releases_output_storage() {
        let mut flow = buffered_receiver();
        take_receiver_batch(&mut flow);
        flow.abort();
        assert!(flow.next_deadline().is_none());
        assert_output_reclaimed(&mut flow, "closed");
    }

    #[test]
    fn standalone_terminal_with_pending_events_drains_once_in_order_and_frees_capacity() {
        let mut flow = buffered_receiver();
        flow.emit_rst(101);
        flow.abort();
        let pending = flow.transmits.capacity();
        eprintln!("final pending_tx_slots={pending} len={}", flow.transmits.len());
        let mut packets = Vec::new();
        let mut events = Vec::new();
        flow.drain_transmits_into(&mut packets);
        flow.drain_events_into(&mut events);
        assert!(packets.len()==1 && packets[0].flags.contains(TcpFlags::RST));
        assert_eq!(events.len(),131);
        assert_eq!(&events[129..],&[TcpEvent::Reset,TcpEvent::Closed]);
        assert_output_reclaimed(&mut flow, "terminal-final-drain");
        assert_eq!(pending, 1);
    }

    #[test]
    fn standalone_small_batches_do_not_arm_a_housekeeping_timer() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.budget.delayed_ack_ms = 0;
        let mut part = reply(&flow, flow.snd_una, 8192);
        part.payload = b"ok";
        flow.on_segment(&part, 1).unwrap();
        let mut packets = Vec::new();
        let mut events = Vec::new();
        flow.drain_transmits_into(&mut packets);
        flow.drain_events_into(&mut events);
        assert_eq!((packets.len(), events.len()), (1, 1));
        assert_eq!(flow.next_deadline(), None);
    }

    #[test]
    fn standalone_batch_reuses_capacity_until_the_due_timer_and_keeps_pending_work() {
        let mut flow = buffered_receiver();
        let original = flow.transmits.capacity();
        take_receiver_batch(&mut flow);
        flow.on_timer(104);
        assert_eq!(flow.transmits.capacity(), original);
        let mut part = reply(&flow, flow.snd_una, 8192);
        part.payload = b"new";
        flow.on_segment(&part, 105).unwrap();
        flow.on_timer(5_100);
        let mut packets = Vec::new();
        let mut events = Vec::new();
        flow.drain_transmits_into(&mut packets);
        flow.drain_events_into(&mut events);
        assert_eq!(packets.len(), 1);
        assert_eq!(events.as_slice(), &[TcpEvent::ReadReady]);
        assert_eq!(flow.read(1).unwrap().as_ref(), b"z");
        assert_eq!(flow.read(3).unwrap().as_ref(), b"new");
    }

    #[test]
    fn standalone_cleanup_preserves_borrowed_shard_batch_capacity_and_entries() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.retains_transmit_storage = false;
        let mut scratch = Vec::with_capacity(256);
        let old = scratch.capacity();
        flow.capture_transmits(&mut scratch, None, |flow| {
            flow.emit_rst(100);
            flow.abort();
        });
        assert_eq!((scratch.capacity(), scratch.len()), (old, 1));
        assert!(scratch[0].flags.contains(TcpFlags::RST));
        assert_eq!(flow.transmits.capacity(), 0);
    }

    fn standalone_drained_event_batch() -> TcpFlow {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.budget.delayed_ack_ms = 0;
        let mut packets = Vec::new();
        for _ in 0..129 {
            let mut part = reply(&flow, flow.snd_una, 8192);
            part.payload = b"ab";
            flow.on_segment(&part, 100).unwrap();
            flow.drain_transmits_into(&mut packets);
            packets.clear();
            assert_eq!(flow.read(2).unwrap().as_ref(), b"ab");
        }
        let mut ev = Vec::new();
        flow.drain_events_into(&mut ev);
        assert_eq!(ev.iter().filter(|e| **e == TcpEvent::ReadReady).count(), 129);
        assert!(flow.transmits.capacity() <= 8);
        assert!(flow.extra_events.as_ref().is_some_and(|q| q.is_empty() && q.capacity() >= 126));
        flow
    }

    #[test]
    fn drained_event_batch_can_retire_after_a_short_write() {
        let mut flow = standalone_drained_event_batch();
        let mut packets = Vec::new();
        let mut ev = Vec::new();
        flow.queue_send(Bytes::from_static(b"x")).unwrap();
        flow.pump(101);
        flow.drain_transmits_into(&mut packets);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payload.as_ref(), b"x");
        let ack = reply(&flow, flow.snd_nxt, 8192);
        flow.on_segment(&ack, 104).unwrap();
        flow.drain_events_into(&mut ev);
        assert_eq!(ev, &[TcpEvent::WriteReady]);
        let next = flow.next_deadline();
        if let Some(due) = next { flow.on_timer(due); }
        let retained = flow.extra_events.as_ref().map_or(0, |q| q.capacity());
        eprintln!("event_batch next={next:?} retained={retained} delivered={}",flow.delivered_bytes());
        assert_eq!(retained, 0);
        assert_eq!(flow.next_deadline(), None);
    }

    #[test]
    fn drained_event_batch_can_retire_during_a_zero_window_write() {
        let mut flow = standalone_drained_event_batch();
        let ack = reply(&flow, flow.snd_una, 0);
        flow.on_segment(&ack, 101).unwrap();
        flow.queue_send(Bytes::from_static(b"resume")).unwrap();
        flow.pump(102);
        let mut packets = Vec::new();
        let mut probes = 0;
        let mut timer_polls = 0;
        while let Some(next) = flow.next_deadline().filter(|&t| t <= 5_200) {
            timer_polls += 1;
            assert!(timer_polls < 16);
            flow.on_timer(next);
            flow.drain_transmits_into(&mut packets);
            for packet in packets.drain(..) {
                assert_eq!(packet.payload.as_ref(), b"r");
                probes += 1;
            }
        }
        assert!(probes > 0);
        let retained = flow.extra_events.as_ref().map_or(0, |q| q.capacity());
        eprintln!("parked_batch retained={retained} pending={} delivered={}",flow.send_queue_bytes,flow.delivered_bytes());
        assert_eq!(retained, 0);
        assert_eq!(flow.send_storage_deadline, None);
        assert_eq!(flow.send_queue_bytes, 6);
        assert_eq!(flow.delivered_bytes(), 0);
        assert!(flow.next_deadline().is_some());
        let opened = reply(&flow, flow.snd_una, 8192);
        flow.on_segment(&opened, 5_201).unwrap();
        flow.drain_transmits_into(&mut packets);
        assert_eq!(packets.iter().flat_map(|p|p.payload.iter().copied()).collect::<Vec<_>>(), b"resume");
    }

    #[test]
    fn drained_event_batch_change_preserves_ordinary_send_storage_reuse() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.in_flight.reserve(256);
        flow.schedule_send_storage_reclaim(100);
        assert!(flow.send_storage_deadline.is_some());
        assert!(flow.extra_events.is_none() && flow.transmits.capacity() <= 8);
        flow.queue_send(Bytes::from_static(b"next")).unwrap();
        assert!(flow.send_storage_deadline.is_none());
        flow.pump(101);
        assert!(flow.transmits.last().is_some_and(|p| p.payload.as_ref() == b"next"));
    }

    fn established_flow(algorithm: CongestionAlgorithm) -> TcpFlow {
        let endpoint = |address, port| IpEndpoint::new(IpAddress::V4(address), port);
        let tuple = FlowTuple::new(endpoint([10, 0, 0, 1], 1000), endpoint([10, 0, 0, 2], 443));
        let budget = NetstackBudgetConfig::desktop_server();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let profile = || Arc::new(SharedTcpFlowProfile::new(TcpFingerprintProfile::default(), &budget));
        let mut flow = TcpFlow::new(
            &FlowInit {
                tuple,
                initial_sequence: SeqNum(0),
                budget,
                governor: &governor,
                algorithm,
                link_mtu: None,
                now_ms: 0,
            },
            profile,
            TcpState::Established,
        ).expect("flow");
        flow.handshake_deadline = None;
        flow
    }

    #[test]
    fn pressure_limited_scaled_window_reopens_only_when_one_wire_unit_fits() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.local_window_shift = 7;
        flow.recv_capacity = 128;
        let governor = flow.memory.governor();
        let mut held = governor.try_reserve(governor.available()).expect("hold ordinary pool");
        assert_eq!(flow.advertised_window(7), (0, true));
        flow.reopen_memory_blocked_window(1);
        assert!(flow.transmits.is_empty());
        assert!(flow.waiting_receive_window);

        held.shrink_to(held.reserved() - 128);
        assert_eq!(governor.pressure(), MemoryPressure::Critical);
        flow.reopen_memory_blocked_window(2);
        assert_eq!(flow.transmits.pop().expect("window update").window, 1);
        assert!(!flow.waiting_receive_window);
        flow.staged_receive_bytes = 1;
        assert_eq!(flow.advertised_window(7), (0, false));
        flow.staged_receive_bytes = 0;
        flow.recv_capacity = 8_192;
        assert_eq!(flow.advertised_window(7), (16, false));
    }

    #[test]
    fn probe_ambiguity_ends_with_its_first_byte_and_does_not_carry_to_later_flights() {
        enum ProbeAck { BeforeSend, AfterSend, WithFinalAck }
        for timing in [ProbeAck::BeforeSend, ProbeAck::AfterSend, ProbeAck::WithFinalAck] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            let start = SeqNum(u32::MAX);
            flow.snd_una = start;
            flow.snd_nxt = start;
            flow.snd_wl2 = start;
            flow.peer_window = 0;
            flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
            flow.queue_send(Bytes::from(vec![9; 800])).unwrap();
            flow.pump(1);
            flow.on_timer(1001);
            assert_eq!(flow.transmits.last().unwrap().payload.len(), 1);
            flow.transmits.clear();

            let reopen = if matches!(timing, ProbeAck::BeforeSend) { start + 1 } else { start };
            flow.on_segment(&reply(&flow, reopen, 4096), 1020).unwrap();
            assert_eq!(flow.transmits.last().unwrap().sequence, reopen);
            if matches!(timing, ProbeAck::AfterSend) {
                flow.on_segment(&reply(&flow, start + 1, 4096), 1030).unwrap();
            }
            let original_cwnd = flow.congestion_window();
            flow.retransmit_first(1080, true);
            let evidence = flow.in_flight.front().unwrap().unambiguous_loss_range().unwrap();
            assert_eq!(evidence, SeqRange { left: start + 1, right: start + 800 });

            // Bytes 0..16 (relative to the wrapping sequence number) were never peeked.
            // The legacy partial-DSACK positive case still restores this reduction.
            let mut duplicate = reply(&flow, start + 800, 4096);
            duplicate.options = &[5, 10, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0];
            flow.on_segment(&duplicate, 1100).unwrap();
            assert!(flow.congestion_window() >= original_cwnd);
            flow.queue_send(Bytes::from_static(b"next")).unwrap();
            flow.pump(1110);
            assert!(!flow.in_flight.front().unwrap().first_byte_was_probed());
        }
    }

    #[test]
    fn queued_persist_byte_does_not_prove_a_lost_data_packet_was_delivered() {
        use crate::wire::transport::{TcpOption, SackBlocks, decode_sack_blocks};

        fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
            let mut packets = Vec::new();
            flow.drain_transmits_into(&mut packets);
            packets
        }

        fn on_wire<'a>(to: &TcpFlow, packet: &'a TcpTransmit) -> TcpSegment<'a> {
            let endpoints = to.tuple();
            TcpSegment {
                source_port: endpoints.remote.port, destination_port: endpoints.local.port,
                sequence: packet.sequence.0, acknowledgment: packet.acknowledgment.0,
                flags: packet.flags, window: packet.window, urgent_pointer: 0,
                options: packet.options.as_slice(), payload: &packet.payload,
            }
        }

        let mut sender = established_flow(CongestionAlgorithm::Cubic);
        let mut receiver = established_flow(CongestionAlgorithm::Cubic);
        receiver.tuple = sender.tuple().reversed();
        sender.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        receiver.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        let original_window = sender.congestion_window();
        let body = Bytes::from(vec![0x42; 48 * 1024]);

        // The receiver has reopened its window, but its window update is still in transit.
        sender.peer_window = 0;
        receiver.queue_ack(1);
        let reopen = drain(&mut receiver).pop().unwrap();
        assert_eq!(reopen.acknowledgment, SeqNum(0));
        assert!(reopen.window > 0);
        sender.queue_send(body.clone()).unwrap();
        sender.pump(1);
        assert!(drain(&mut sender).is_empty());
        let probe_at = sender.persist_deadline.unwrap().get();
        sender.on_timer(probe_at);
        let probe = drain(&mut sender).pop().unwrap();
        assert_eq!((probe.sequence, probe.payload.len()), (SeqNum(0), 1));
        receiver.on_segment(&on_wire(&receiver, &probe), probe_at + 1).unwrap();
        assert_eq!(receiver.rcv_nxt, SeqNum(1));
        receiver.on_timer(probe_at + 51);
        drop(drain(&mut receiver)); // This ACK of the probe byte never reaches the sender.

        sender.on_segment(&on_wire(&sender, &reopen), probe_at + 60).unwrap();
        sender.pump(probe_at + 60);
        let originals = drain(&mut sender);
        assert!(originals.len() >= 3);
        let first = originals.iter().find(|p| !p.payload.is_empty()).unwrap();
        let first_len = first.payload.len();
        assert!(first_len > 1);
        assert_eq!(first.sequence, SeqNum(0));
        // Lose the first regular flight. A queued suffix and several in-flight segments
        // make the retransmission timeout, not a tail probe, recover the first packet.
        assert!(sender.rack_tlp.tlp_deadline.is_none());
        let retry_at = sender.retransmit_deadline.unwrap().get();
        sender.on_timer(retry_at);
        let reduced_window = sender.congestion_window();
        assert!(reduced_window < original_window);
        let retry = drain(&mut sender).into_iter().find(|p| !p.payload.is_empty()).unwrap();
        assert_eq!((retry.sequence, retry.payload.len()), (SeqNum(0), first_len));
        receiver.on_segment(&on_wire(&receiver, &retry), retry_at + 10).unwrap();
        receiver.on_timer(retry_at + 60);
        let mut saw_duplicate_byte = false;
        for packet in drain(&mut receiver) {
            let ack = on_wire(&sender, &packet);
            for option in ack.option_iter() {
                if let TcpOption::Sack(encoded) = option {
                    let mut blocks = SackBlocks::new();
                    assert!(decode_sack_blocks(encoded, &mut blocks));
                    if blocks.first().is_some_and(|block| block.left == 0 && block.right == 1) {
                        assert_eq!(ack.acknowledgment, u32::try_from(first_len).unwrap());
                        saw_duplicate_byte = true;
                    }
                }
            }
            sender.on_segment(&ack, retry_at + 70).unwrap();
        }
        assert!(saw_duplicate_byte);
        assert_eq!(receiver.rcv_nxt, SeqNum(0).advance(first_len));
        assert!(sender.congestion_window() < original_window,
            "only one of {first_len} bytes was duplicated; cwnd {original_window} -> {reduced_window} -> {}",
            sender.congestion_window());
    }

    #[test]
    fn repeated_or_probe_retransmissions_do_not_authorize_cubic_undo() {
        enum Retry { TailProbeBeforeLoss, Mtu, Persist, SecondTimeout }
        for retry in [Retry::TailProbeBeforeLoss, Retry::Mtu, Retry::Persist, Retry::SecondTimeout] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
            flow.queue_send(Bytes::from(vec![7; 1460])).unwrap();
            flow.pump(1);
            let original_cwnd = flow.congestion_window();
            if matches!(retry, Retry::TailProbeBeforeLoss) {
                flow.rack_tlp.note_rtt_sample(); // This fixture bypasses the handshake.
                assert!(flow.queue_tlp_probe(20));
                assert_eq!(flow.congestion_window(), original_cwnd);
            }
            flow.retransmit_first(50, true);
            assert!(flow.congestion_window() < original_cwnd);
            match retry {
                Retry::TailProbeBeforeLoss => {}
                Retry::Mtu => {
                    assert!(flow.on_packet_too_big(1000, SeqNum(0)));
                    flow.retry_after_mtu_drop(SeqNum(0), 60);
                }
                Retry::Persist => {
                    flow.peer_window = 0;
                    flow.pump(60);
                    flow.queue_zero_window_probe(70);
                }
                Retry::SecondTimeout => flow.retransmit_first(80, true),
            }
            let mut ack = reply(&flow, flow.snd_nxt, 4096);
            ack.options = &[5, 10, 0, 0, 0, 0, 0, 0, 5, 180, 0, 0];
            flow.on_segment(&ack, 100).unwrap();
            assert!(flow.congestion_window() < original_cwnd);
        }
    }

    #[test]
    fn packet_too_big_requires_an_outstanding_sequence() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let start = flow.next_sequence();
        assert!(!flow.on_packet_too_big(1_200, start));
        flow.queue_send(Bytes::from_static(b"data")).unwrap();
        flow.pump(1);
        assert!(!flow.on_packet_too_big(1_200, flow.next_sequence()));
        assert!(flow.on_packet_too_big(1_200, start));
    }

    #[test]
    fn legacy_mtu_tracks_the_actual_retransmission_and_ignores_an_immediate_duplicate() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let start = flow.next_sequence();
        flow.queue_send(Bytes::from(vec![42; 1_460])).unwrap();
        flow.pump(1);
        let mut packets = Vec::new();
        flow.drain_transmits_into(&mut packets);
        assert_eq!(packets[0].payload.len(), 1_460);
        for next in [1_492, 1_006, 508, 296, 68] {
            assert!(flow.on_packet_too_big(0, start), "expected MTU {next}");
            assert_eq!(flow.path_mtu.map(NonZeroUsize::get), Some(next));
            assert!(!flow.on_packet_too_big(0, start), "duplicate before retry");
            packets.clear();
            // The engine retries the complete quoted datagram immediately on PTB.
            flow.retry_after_mtu_drop(start, 2);
            flow.drain_transmits_into(&mut packets);
            let packet = packets.iter().find(|p| p.sequence == start).unwrap();
            assert_eq!(40 + packet.options.len() + packet.payload.len(), next);
            if next == 1_492 {
                let tail = packets.last().unwrap();
                assert_eq!(tail.payload.len(), 8);
                assert!(!flow.on_packet_too_big(0, tail.sequence), "short final piece");
            }
        }
    }

    #[test]
    fn legacy_mtu_uses_only_the_known_packet_after_a_single_slice_repair() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let start = flow.next_sequence();
        flow.queue_send(Bytes::from(vec![42; 1_460])).unwrap();
        flow.pump(1);
        flow.apply_path_mtu(1_492);

        flow.rack_tlp.note_rtt_sample(); // This fixture bypasses the handshake.
        assert!(flow.queue_tlp_probe(50));
        let segment = flow.in_flight.front().unwrap();
        assert_eq!(segment.packet_len_at(start, 40), None);
        assert_eq!(segment.packet_len_at(start.advance(8), 40), Some(1_492));

        flow.retransmit_first(250, true);
        let segment = flow.in_flight.front().unwrap();
        assert_eq!(segment.packet_len_at(start, 40), Some(1_492));
        assert_eq!(segment.packet_len_at(start.advance(1_452), 40), None);
        assert!(flow.on_packet_too_big(0, start));
        assert_eq!(flow.path_mtu.map(NonZeroUsize::get), Some(1_006));
    }

    #[test]
    fn repeated_device_mtu_decreases_keep_timeout_repair_ack_clocked() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let start = flow.next_sequence();
        let mut output = Vec::new();
        flow.queue_send(Bytes::from(vec![42; 1_460])).unwrap();
        flow.pump(1);
        flow.drain_transmits_into(&mut output);
        flow.retransmit_first(250, true);
        flow.drain_transmits_into(&mut output);
        for mtu in [1_300, 1_200, 1_000] {
            output.clear();
            flow.reduce_device_mtu(mtu, start, 251);
            flow.drain_transmits_into(&mut output);
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].sequence, start);
            assert_eq!(output[0].payload.len(), mtu - 40);
            assert_eq!(flow.congestion_window(), mtu - 40);
            output.clear();
            flow.reduce_device_mtu(mtu, start, 251);
            flow.drain_transmits_into(&mut output);
            assert!(output.is_empty(), "duplicate MTU report produced another repair");
        }
        let partial = start.advance(960);
        flow.on_segment(&reply(&flow, partial, 4096), 270).unwrap();
        flow.drain_transmits_into(&mut output);
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].sequence, partial);
        assert_eq!(output[0].payload.len(), 500);
    }

    #[test]
    fn legacy_mtu_counts_padded_syn_options() {
        use crate::fingerprint::profile::SynOptionList;
        let mut options = [SynOption::Nop; 16];
        options[..4].copy_from_slice(&[SynOption::Mss, SynOption::WindowScale, SynOption::Timestamp, SynOption::SackPermitted]);
        let profile = TcpFingerprintProfile { syn_option_order: SynOptionList::from_slice(&options), ..TcpFingerprintProfile::default() };
        let tuple = FlowTuple::new(IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 50000),
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
        let budget = NetstackBudgetConfig::desktop_server();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let mut flow = TcpFlow::new_active(tuple, profile, SeqNum(10), budget, &governor, CongestionAlgorithm::Cubic, 0).unwrap();
        let mut packets = Vec::new();
        flow.drain_transmits_into(&mut packets);
        assert!(40 + packets[0].options.len() > 68);
        assert!(flow.on_packet_too_big(0, packets[0].sequence));
        assert!(!flow.on_packet_too_big(0, packets[0].sequence));
        flow.on_timer(flow.rto_deadline().unwrap());
        packets.clear();
        flow.drain_transmits_into(&mut packets);
        assert!(40 + packets[0].options.len() <= 68);
    }

    #[test]
    fn legacy_mtu_includes_sack_options_on_a_fin_and_the_last_probe_size() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.timestamps_enabled = true;
        flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        for left in [10, 20] {
            flow.scoreboard.insert(SeqRange { left: SeqNum(left), right: SeqNum(left + 2) });
        }
        flow.shutdown_write(1).unwrap();
        let mut packets = Vec::new();
        flow.drain_transmits_into(&mut packets);
        let fin = packets.iter().find(|packet| packet.flags.contains(TcpFlags::FIN)).unwrap();
        assert!(40 + fin.options.len() > 68);
        assert!(flow.on_packet_too_big(0, fin.sequence));
        assert_eq!(flow.path_mtu.map(NonZeroUsize::get), Some(68));

        let mut data = established_flow(CongestionAlgorithm::Cubic);
        data.queue_send(Bytes::from(vec![5; 1_460])).unwrap();
        data.pump(1);
        let start = data.earliest_unacked_sequence().unwrap();
        data.queue_zero_window_probe(2);
        assert!(!data.on_packet_too_big(0, start));
        assert!(data.on_quoted_packet_too_big(0, start, 1_500));
        assert!(!data.on_quoted_packet_too_big(0, start, 1_500));
    }

    #[test]
    fn startup_flight_reservation_only_applies_to_low_latency_desktop() {
        let mut low = established_flow(CongestionAlgorithm::Cubic);
        low.rto.sample(1);
        let mut high = established_flow(CongestionAlgorithm::Cubic);
        high.rto.sample(40);
        let mut mobile = established_flow(CongestionAlgorithm::Cubic);
        mobile.mobile = true;
        mobile.rto.sample(1);
        for flow in [&mut low, &mut high, &mut mobile] {
            flow.queue_send(Bytes::from(vec![0x5a; 16_384])).expect("queue");
            flow.pump(10);
            assert_eq!(flow.in_flight.len(), 10);
        }
        assert!(low.in_flight.capacity() < high.in_flight.capacity());
        assert!(low.in_flight.capacity() < mobile.in_flight.capacity());
    }
    #[test]
    fn flow_event_overflow_keeps_order_and_the_next_drain_starts_empty() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let events = [
            TcpEvent::Connected, TcpEvent::WriteReady, TcpEvent::ReadReady,
            TcpEvent::PeerClosed, TcpEvent::ReadReady, TcpEvent::Closed,
        ];
        for event in events { flow.queue_event(event); }
        let mut output = vec![TcpEvent::Reset];
        flow.drain_events_into(&mut output);
        assert_eq!(output[0], TcpEvent::Reset);
        assert_eq!(output[1..], events);
        flow.drain_events_into(&mut output);
        assert_eq!(output.len(), events.len() + 1);
        flow.queue_event(TcpEvent::WriteReady);
        flow.drain_events_into(&mut output);
        assert_eq!(output.as_slice().last(), Some(&TcpEvent::WriteReady));
    }

    #[test]
    fn parked_send_reservation_requires_an_inactive_flow_with_an_empty_send_buffer() {
        let budget = NetstackBudgetConfig::mobile();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let tuple = established_flow(CongestionAlgorithm::Cubic).tuple();
        let profile = || Arc::new(SharedTcpFlowProfile::new(TcpFingerprintProfile::default(), &budget));
        let mut flow = TcpFlow::new(
            &FlowInit {
                tuple,
                initial_sequence: SeqNum(0),
                budget,
                governor: &governor,
                algorithm: CongestionAlgorithm::Cubic,
                link_mtu: None,
                now_ms: 0,
            },
            profile,
            TcpState::Established,
        ).expect("flow");
        flow.pump(100);
        let mut released = governor.empty_lease();
        flow.release_parked_send_reservation(BUFFER_IDLE_MS + 99, &mut released);
        assert_eq!(released.reserved(), 0);
        flow.release_parked_send_reservation(BUFFER_IDLE_MS + 100, &mut released);
        let freed = budget.per_flow_initial_tx_bytes / 2;
        assert_eq!(released.reserved(), freed);
        assert_eq!(governor.used(), budget.per_flow_initial_tx_bytes + budget.per_flow_initial_rx_bytes);
        drop(released);
        assert_eq!(flow.memory.reserved(), governor.used());

        let mut pending = TcpFlow::new(
            &FlowInit {
                tuple,
                initial_sequence: SeqNum(0),
                budget,
                governor: &governor,
                algorithm: CongestionAlgorithm::Cubic,
                link_mtu: None,
                now_ms: 0,
            },
            profile,
            TcpState::Established,
        ).expect("pending flow");
        pending.queue_send(Bytes::from_static(b"pending")).expect("queue write");
        let mut held = governor.empty_lease();
        pending.release_parked_send_reservation(BUFFER_IDLE_MS, &mut held);
        assert_eq!(held.reserved(), 0);
    }

    #[test]
    fn an_idle_recovered_flow_reclaims_both_sack_allocations() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        for i in 0..64 {
            let range = SeqRange { left: SeqNum(i * 2), right: SeqNum(i * 2 + 1) };
            flow.scoreboard.insert(range);
            flow.peer_scoreboard.insert(range);
        }
        assert!(flow.scoreboard.capacity() >= 32);
        assert!(flow.peer_scoreboard.capacity() >= 32);
        flow.scoreboard.clear();
        flow.peer_scoreboard.clear();
        flow.recv_capacity *= 2;
        flow.receive_shrink_deadline = Some(BUFFER_IDLE_DURATION);
        flow.send_storage_deadline = Some(BUFFER_IDLE_DURATION);

        flow.on_timer(BUFFER_IDLE_MS);
        assert!(flow.scoreboard.capacity() <= 4);
        assert!(flow.peer_scoreboard.capacity() <= 4);
    }

    #[test]
    fn idle_send_queues_keep_only_one_slot() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.in_flight.reserve(64);
        flow.send_queue = SendBuffer::Queue(VecDeque::with_capacity(64), 0);
        flow.transmits.reserve(64);
        flow.send_storage_deadline = Some(BUFFER_IDLE_DURATION);

        flow.on_timer(BUFFER_IDLE_MS);
        assert!(flow.in_flight.capacity() <= 1);
        assert!(flow.send_queue.capacity() <= 1);
        assert!(flow.transmits.capacity() <= 1);
    }

    #[test]
    fn local_rack_requires_a_reported_gap_before_retransmitting() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        flow.queue_send(Bytes::from(vec![0x31; 3 * 1_460])).expect("queue");
        flow.pump(10);
        flow.rack_tlp.rack_xmit_ms = Some(20);
        flow.rack_tlp.rack_end_seq = Some(flow.next_sequence());
        flow.rack_tlp.rack_rtt_ms = Some(1);
        assert!(!flow.detect_rack_losses(80));
        assert_eq!(flow.in_flight.front().expect("oldest segment").retransmissions, 0);

        let last = flow.in_flight.back().expect("newest segment");
        flow.peer_scoreboard.insert(SeqRange { left: last.sequence, right: last.end() });
        assert!(flow.detect_rack_losses(80));
        assert_eq!(flow.in_flight.front().expect("oldest segment").retransmissions, 1);
    }

    #[test]
    fn duplicate_ack_credit_is_exclusive_to_classic_fast_recovery() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let mss = flow.regular_data_payload_limit();
        flow.queue_send(Bytes::from(vec![0x31; 6 * mss])).expect("queue");
        flow.pump(10);
        flow.duplicate_acks = 3;
        flow.retransmit_first(35, false);
        let cwnd = flow.congestion.congestion_window();
        assert_eq!(flow.compute_pump_allowance(), cwnd + 3 * mss - 6 * mss);

        let segment = flow.in_flight.back().expect("last segment");
        flow.peer_scoreboard.insert(SeqRange { left: segment.sequence, right: segment.end() });
        assert_eq!(flow.compute_pump_allowance(), cwnd - 5 * mss);

        flow.retransmit_first(400, true);
        assert_eq!(flow.peer_scoreboard.ranges(), []);
        flow.recovery_inflight_acks = 7;
        assert_eq!(flow.compute_pump_allowance(), 0);
    }

    #[test]
    fn rack_finds_older_transmits_behind_a_retransmitted_prefix() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        flow.queue_send(Bytes::from(vec![0x31; 3 * 1_460])).expect("queue");
        flow.pump(10);
        // Exercise traversal with a real fast-recovery window and a retried prefix.
        flow.retransmit_first(35, false);
        flow.rack_tlp.rack_xmit_ms = Some(20);
        flow.rack_tlp.rack_end_seq = Some(flow.next_sequence());
        flow.rack_tlp.rack_rtt_ms = Some(1);
        assert!(flow.detect_rack_losses(80));
        assert_eq!(flow.in_flight.get(1).expect("older segment").retransmissions, 1);
    }

    #[test]
    fn rack_ordered_suffix_matches_a_full_scan_after_wrap_and_clock_regression() {
        for last_send in [15, 35] {
            let run = |complete_scan| {
                let mut flow = established_flow(CongestionAlgorithm::Cubic);
                flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
                flow.snd_una = SeqNum(u32::MAX - 4096);
                flow.snd_nxt = flow.snd_una;
                for (now, count) in [(10, 4), (30, 4), (last_send, 2)] {
                    flow.queue_send(Bytes::from(vec![0x31; count * 1_460])).expect("queue");
                    flow.pump(now);
                }
                assert!(flow.retransmit_at(1, 50));
                assert!(flow.retransmit_at(2, 55));
                let oldest_outside_suffix = if last_send < 30 { 7 } else { 2 };
                assert_eq!(flow.unordered_flight_through, flow.in_flight.get(oldest_outside_suffix).map(SentSegment::end));
                if complete_scan {
                    flow.unordered_flight_through = flow.in_flight.back().map(SentSegment::end);
                }
                let sacked = flow.in_flight.get(3).expect("SACKed segment");
                flow.peer_scoreboard.insert(SeqRange { left: sacked.sequence, right: sacked.end() });
                flow.rack_tlp.rack_xmit_ms = Some(20);
                flow.rack_tlp.rack_end_seq = Some(flow.next_sequence());
                flow.rack_tlp.rack_rtt_ms = Some(1);
                flow.recovery_active = true;
                flow.recovery_inflight_acks = 10;
                flow.transmits.clear();

                assert!(flow.detect_rack_losses(80));
                let sequences: Vec<_> = flow.transmits.iter().map(|segment| segment.sequence).collect();
                assert_eq!(sequences.len(), if last_send < 30 { 3 } else { 1 });
                (sequences, flow.rack_tlp.rack_deadline, flow.retransmit_deadline)
            };
            assert_eq!(run(false), run(true));
        }
    }

    #[test]
    fn ordered_rack_keeps_later_transmits_when_the_peer_reorders() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        flow.queue_send(Bytes::from(vec![0x31; 6 * 1460])).expect("queue");
        flow.pump(10);
        assert!(flow.unordered_flight_through.is_none());
        flow.reordering_seen = true;
        let first = flow.in_flight.front().expect("first segment");
        flow.peer_scoreboard.insert(SeqRange { left: first.sequence, right: first.end() });
        let reference = flow.in_flight.get(2).expect("RACK reference").end();
        flow.rack_tlp.rack_xmit_ms = Some(10);
        flow.rack_tlp.rack_end_seq = Some(reference);
        flow.rack_tlp.rack_rtt_ms = Some(1);

        assert!(flow.detect_rack_losses(80));
        let retries: Vec<_> = flow.in_flight.iter().map(|segment| segment.retransmissions).collect();
        assert_eq!(retries, [0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn rack_walks_disjoint_sack_ranges_across_sequence_wrap() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        flow.snd_una = SeqNum(u32::MAX - 4096);
        flow.snd_nxt = flow.snd_una;
        flow.queue_send(Bytes::from(vec![0x73; 6 * 1460])).expect("queue");
        flow.pump(10);
        // Exercise traversal with a real fast-recovery window and a retried prefix.
        flow.retransmit_first(40, false);
        assert!(flow.unordered_flight_through.is_some());
        for index in [1, 4] {
            let segment = flow.in_flight.get(index).expect("SACKed segment");
            flow.peer_scoreboard.insert(SeqRange { left: segment.sequence, right: segment.end() });
        }
        flow.rack_tlp.rack_xmit_ms = Some(20);
        flow.rack_tlp.rack_end_seq = Some(flow.next_sequence());
        flow.rack_tlp.rack_rtt_ms = Some(1);

        assert!(flow.detect_rack_losses(80));
        let retries: Vec<_> = flow.in_flight.iter().map(|segment| segment.retransmissions).collect();
        assert_eq!(retries, [1, 0, 1, 1, 0, 1]);
    }

    #[test]
    fn rack_budget_counts_partially_sacked_lost_payload_only_once() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.snd_una = SeqNum(u32::MAX - 1900);
        flow.snd_nxt = flow.snd_una;
        let mss = flow.regular_data_payload_limit();
        flow.queue_send(Bytes::from(vec![5; 6 * mss])).unwrap();
        flow.pump(10);
        assert_eq!(flow.in_flight.len(), 6);

        // Only the first three segments precede the delivered fourth segment.
        let second = flow.in_flight[1].sequence;
        let fourth = flow.in_flight[3].sequence;
        let reference = flow.in_flight[3].end();
        let cwnd = flow.congestion_window();
        assert_eq!(flow.rack_retransmit_budget(30, 10, reference, 5, true), cwnd - 3 * mss);
        flow.peer_scoreboard.insert(SeqRange { left: second.advance(mss / 2), right: second.advance(mss) });
        flow.peer_scoreboard.insert(SeqRange { left: fourth, right: reference });
        // The last two segments are still in flight; a partial SACK on the
        // second cannot release any of their credit.
        assert_eq!(flow.rack_retransmit_budget(30, 10, reference, 5, false), cwnd - 2 * mss);
    }

    #[test]
    fn a_drained_receive_queue_reports_new_read_readiness() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.read_ready_on_edge = true;
        flow.buffer_received_payload(Bytes::from_static(b"one"));
        flow.buffer_received_payload(Bytes::from_static(b"two"));
        let mut events = Vec::new();
        flow.drain_events_into(&mut events);
        assert_eq!(events.iter().filter(|event| **event == TcpEvent::ReadReady).count(), 1);
        assert_eq!(flow.read(3).expect("first").as_ref(), b"one");
        assert_eq!(flow.read(3).expect("second").as_ref(), b"two");
        events.clear();
        flow.buffer_received_payload(Bytes::from_static(b"three"));
        flow.drain_events_into(&mut events);
        assert!(events.contains(&TcpEvent::ReadReady));
    }

    #[test]
    fn pacing_delays_a_rack_retry_without_losing_it() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.sack_permissions = TcpFlow::SACK_SEND_PERMITTED | TcpFlow::SACK_RECEIVE_PERMITTED;
        let mut controller = BbrController::new(1_460, 14_600);
        let sample = RateSample { delivered: 65_536, interval: 40, rtt: 40, ..RateSample::default() };
        controller.on_ack(1, 65_536, &sample);
        flow.congestion = crate::congestion::FlowController::Bbr(Box::new(controller));
        flow.queue_send(Bytes::from(vec![0x31; 3 * 1_460])).expect("queue");
        flow.pump(10);
        flow.recovery_active = true;
        flow.next_pacing_ms = NonZeroU64::new(120);
        flow.rack_tlp.rack_xmit_ms = Some(20);
        flow.rack_tlp.rack_end_seq = Some(flow.next_sequence());
        flow.rack_tlp.rack_rtt_ms = Some(1);
        assert!(!flow.detect_rack_losses(80));
        assert_eq!(flow.rack_tlp.rack_deadline, Some(120));
        flow.on_timer(120);
        assert_eq!(flow.in_flight.front().expect("oldest segment").retransmissions, 1);
    }

    #[test]
    fn an_ineligible_tail_probe_does_not_replace_the_retransmission_timer() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.queue_send(Bytes::from_static(b"tail")).expect("queue");
        flow.pump(10);
        let retransmission = flow.rto_deadline();
        assert!(retransmission.is_some());
        flow.rack_tlp.mark_tlp_sent(flow.next_sequence());
        flow.schedule_tlp(100);
        assert_eq!(flow.rack_tlp.tlp_deadline, None);
        assert_eq!(flow.rto_deadline(), retransmission);
    }

    #[test]
    fn an_expired_but_ineligible_tail_probe_keeps_the_existing_rto() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.queue_send(Bytes::from_static(b"tail")).unwrap();
        flow.pump(10);
        let original = flow.rto_deadline();
        flow.rack_tlp.mark_tlp_sent(flow.next_sequence());
        flow.rack_tlp.tlp_deadline = Some(50);
        flow.on_timer(50);
        assert_eq!(flow.rto_deadline(), original);
    }

    #[test]
    fn a_fin_probe_stays_in_persist_while_the_window_is_zero() {
        for (now, deadline) in [(10, 1_010), (u64::MAX - 500, u64::MAX)] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            flow.peer_window = 0;
            flow.close(now).expect("close");
            assert_eq!(flow.next_deadline(), Some(deadline));
            flow.on_timer(deadline);
            assert!(flow.fin_sent);
            assert!(flow.persist_deadline.is_some());
            assert!(flow.rto_deadline().is_none());
        }
    }

    #[test]
    fn zero_window_probe_backoff_stops_at_sixty_seconds() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.peer_window = 0;
        flow.queue_send(Bytes::from_static(b"keep probes pending")).expect("queue");
        let mut now = 0;
        flow.pump(now);
        for delay in [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000] {
            let deadline = flow.persist_deadline.expect("persist timer").get();
            assert_eq!(deadline - now, delay);
            flow.on_timer(deadline);
            let window_reply = reply(&flow, flow.snd_una, 0);
            flow.on_segment(&window_reply, deadline).expect("receiver is alive");
            now = deadline;
        }
    }

    #[test]
    fn segment_and_window_limits_keep_the_full_wire_range() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.effective_mss = u16::MAX;
        flow.apply_path_mtu(usize::MAX);
        assert_eq!(flow.effective_mss(), usize::from(u16::MAX));
        flow.apply_path_mtu(1_500);
        assert_eq!(flow.effective_mss(), 1_460);

        flow.peer_window_scale = Some(14);
        let ack = TcpSegment {
            source_port: flow.tuple().remote.port,
            destination_port: flow.tuple().local.port,
            sequence: flow.next_acknowledgment().0,
            acknowledgment: flow.next_sequence().0,
            flags: TcpFlags::ACK,
            window: u16::MAX,
            urgent_pointer: 0,
            options: &[],
            payload: &[],
        };
        flow.on_segment(&ack, 1).expect("maximum advertised window");
        assert_eq!(flow.peer_window(), usize::from(u16::MAX) << 14);
    }

    #[test]
    fn earliest_deadline_preserves_zero_and_maximum_timestamps() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        assert_eq!(flow.next_deadline(), None);
        flow.persist_deadline = NonZeroU64::new(u64::MAX);
        assert_eq!(flow.next_deadline(), Some(u64::MAX));
        flow.rack_tlp.tlp_deadline = Some(25);
        flow.delayed_ack_deadline = Some(0);
        assert_eq!(flow.next_deadline(), Some(0));
        flow.delayed_ack_deadline = None;
        assert_eq!(flow.next_deadline(), Some(25));
    }

    #[test]
    fn empty_probe_bw_flight_resumes_at_the_estimated_bandwidth_in_every_gain_phase() {
        for phase in 0..8 {
            let mut flow = established_flow(CongestionAlgorithm::Bbr);
            let mss = flow.regular_data_payload_limit();
            let bdp = 16 * mss;
            let mut controller = BbrController::new(mss, 10 * mss);
            let sample = RateSample { delivered: u64::try_from(bdp).unwrap(), interval: 60, rtt: 60,
                ..RateSample::default() };
            for round in 0..=4 + phase { controller.on_ack(60 * round, bdp, &sample); }
            assert_eq!(controller.state(), crate::congestion::BbrState::ProbeBw);
            controller.on_send_idle(60 * (4 + phase));
            flow.congestion = FlowController::Bbr(Box::new(controller));
            let window = flow.congestion_window();
            flow.queue_send(Bytes::from(vec![0x5a; 32 * mss])).unwrap();
            // No returning ACK until a full round trip has elapsed.
            for now in 30_000..30_060 { flow.pump(now); }
            let bytes: usize = flow.transmits.iter().map(|seg| seg.payload.len()).sum();
            assert_eq!(bytes, bdp, "ProbeBW phase {phase}");
            assert_eq!(flow.congestion_window(), window);
        }
    }

    #[test]
    fn idle_writes_keep_the_pacing_deadline_and_cannot_bank_unused_time() {
        let rate = 100_000;
        let mut flow = established_flow(CongestionAlgorithm::Bbr);
        let burst = pacing_burst(rate, flow.regular_data_payload_limit());
        flow.next_pacing_ms = NonZeroU64::new(110);
        flow.queue_send(Bytes::from_static(b"first request")).expect("accept");

        assert!(!flow.can_emit_now(100, Some(rate)));
        assert_eq!(flow.next_pacing_ms.map(NonZeroU64::get), Some(110));
        assert_eq!(flow.pacing_credit_bytes, 0);
        assert!(flow.can_emit_now(2_110, Some(rate)));
        assert_eq!(flow.pacing_credit_bytes, burst);

        // A pending write still counts as backlog even if an ACK drained flight.
        flow.queue_send(Bytes::from_static(b"still queued")).expect("accept");
        flow.next_pacing_ms = NonZeroU64::new(2_111);
        flow.pacing_credit_bytes = 0;
        assert!(flow.can_emit_now(3_111, Some(rate)));
        assert_eq!(flow.pacing_credit_bytes, 100_000);
    }

    #[test]
    fn an_idle_write_cannot_reuse_excess_credit_left_over_from_a_busy_flight() {
        let mut flow = established_flow(CongestionAlgorithm::Bbr);
        let rate = 100_000;
        flow.pacing_credit_bytes = 50_000;
        flow.queue_send(Bytes::from_static(b"new reply")).expect("accept");
        assert!(flow.can_emit_now(20_000, Some(rate)));
        assert_eq!(flow.pacing_credit_bytes, pacing_burst(rate, flow.regular_data_payload_limit()));
    }

    #[test]
    fn idle_or_window_blocked_flows_do_not_keep_the_pacing_timer() {
        let mut flow = established_flow(CongestionAlgorithm::Bbr);
        flow.next_pacing_ms = NonZeroU64::new(10);
        assert_eq!(flow.next_deadline(), None);
        flow.close(5).expect("close");
        assert_eq!(flow.next_deadline(), Some(10));
        flow.peer_window = 0;
        flow.pump(10);
        assert_eq!(flow.next_deadline(), Some(1_010));
    }

    #[test]
    fn high_rate_uses_whole_millisecond_before_sleeping() {
        let burst = pacing_burst(1_000_000_000, 1_460);
        assert_eq!(burst, 1_000_000);
        assert_eq!(pacing_delay_ms(burst, 1_000_000_000), 1);
        assert!(burst > 4 * 1_460);
    }

    #[test]
    fn low_rate_minimum_burst_uses_exact_longer_delay() {
        let burst = pacing_burst(1_000_000, 1_460);
        assert_eq!(burst, 5_840);
        assert_eq!(pacing_delay_ms(burst, 1_000_000), 5);
    }

    #[test]
    fn sequence_wrap_past_2gib_keeps_pure_ack_and_rst_working() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let peer_isn = SeqNum(100);
        flow.rcv_nxt = peer_isn.advance(1);
        flow.last_ack_sent = flow.rcv_nxt;
        flow.last_advertised_edge = flow.rcv_nxt.advance(flow.recv_capacity);
        let local = flow.tuple().local;
        let remote = flow.tuple().remote;

        // Advance receive sequence past peer_isn + 2 GiB + 64 KiB via in-order 32 KiB chunks.
        let chunk = vec![0x42_u8; 32 * 1024];
        let mut rcv = flow.rcv_nxt;
        let our_snd = flow.snd_nxt;
        let steps = (1_u64 << 31) / (32 * 1024) + 2;
        for step in 0..steps {
            let seg = TcpSegment {
                source_port: remote.port, destination_port: local.port,
                sequence: rcv.0, acknowledgment: our_snd.0,
                flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 65_535,
                urgent_pointer: 0, options: &[], payload: &chunk,
            };
            flow.on_segment(&seg, 10 + step).expect("in-order chunk");
            rcv = rcv.advance(chunk.len());
            let drained = flow.read(chunk.len()).expect("read chunk");
            assert_eq!(drained.len(), chunk.len());
            flow.transmits.clear();
        }
        assert_eq!(flow.next_acknowledgment(), rcv);

        // Queue outbound data and verify pure ACK after >2 GiB advances snd_una cleanly.
        flow.queue_send(Bytes::from_static(b"after-2gib")).expect("queue");
        flow.pump(200_000);
        let sent = flow.transmits.pop().expect("sent");
        let pure_ack = TcpSegment {
            source_port: remote.port, destination_port: local.port,
            sequence: rcv.0, acknowledgment: sent.sequence.advance(sent.payload.len()).0,
            flags: TcpFlags::ACK, window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
        };
        flow.on_segment(&pure_ack, 200_010).expect("pure ACK past 2 GiB must succeed");
        assert_eq!(flow.earliest_unacked_sequence(), None);

        // Keepalive probe at rcv_nxt - 1 after >2 GiB still gets ACKed.
        let keepalive = TcpSegment {
            source_port: remote.port, destination_port: local.port,
            sequence: rcv.0.wrapping_sub(1), acknowledgment: flow.snd_nxt.0,
            flags: TcpFlags::ACK, window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
        };
        flow.transmits.clear();
        flow.on_segment(&keepalive, 200_015).expect("keepalive past 2 GiB");
        assert_eq!(flow.transmits.len(), 1);

        // Spoofed RST at rcv_nxt - 1 must not reset; far out-of-window RST must return Err.
        let bad_rst = TcpSegment {
            source_port: remote.port, destination_port: local.port,
            sequence: rcv.0.wrapping_sub(1), acknowledgment: 0,
            flags: TcpFlags::RST, window: 0, urgent_pointer: 0, options: &[], payload: &[],
        };
        let _ = flow.on_segment(&bad_rst, 200_020);
        assert_eq!(flow.state(), TcpState::Established);

        let far_rst = TcpSegment {
            source_port: remote.port, destination_port: local.port,
            sequence: rcv.0.wrapping_add(1 << 29), acknowledgment: 0,
            flags: TcpFlags::RST, window: 0, urgent_pointer: 0, options: &[], payload: &[],
        };
        assert!(flow.on_segment(&far_rst, 200_025).is_err());
        assert_eq!(flow.state(), TcpState::Established);

        let good_rst = TcpSegment {
            source_port: remote.port, destination_port: local.port,
            sequence: rcv.0, acknowledgment: 0,
            flags: TcpFlags::RST, window: 0, urgent_pointer: 0, options: &[], payload: &[],
        };
        flow.on_segment(&good_rst, 200_030).expect("valid RST past 2 GiB");
        assert_eq!(flow.state(), TcpState::Closed);
    }

    #[test]
    fn bbr_mtu_change_measures_the_first_post_change_flight() {
        let mut sender = established_flow(CongestionAlgorithm::Bbr);
        sender.peer_window = 65_535;
        let previous_mss = sender.regular_data_payload_limit();
        sender.queue_send(Bytes::from(vec![0x44; 6 * previous_mss])).unwrap();
        sender.pump(1);
        sender.transmits.clear();
        sender.on_segment(&reply(&sender, sender.snd_nxt, 65_535), 2).unwrap();
        assert!(sender.in_flight.is_empty());
        let previous_window = sender.congestion_window();

        // The first local RTT has a measured bandwidth model. No new ACK arrives
        // between the link change and the first burst using the smaller MTU.
        sender.clamp_link_mtu(u16::try_from(40 + previous_mss / 2).unwrap());
        let new_mss = sender.regular_data_payload_limit();
        let new_window = sender.congestion_window();
        sender.transmits.clear();
        sender.queue_send(Bytes::from(vec![0x55; 63_000])).unwrap();
        sender.pump(3);
        let packets = sender.transmits.iter().filter(|packet| !packet.payload.is_empty()).count();
        let total: usize = sender.transmits.iter().map(|packet| packet.payload.len()).sum();
        println!("BBR SMSS {previous_mss} -> {new_mss}, cwnd {previous_window} -> {new_window}, emitted {packets} packets / {total} bytes before another ACK");
        assert_eq!(new_mss, previous_mss / 2);
        assert_eq!(total, new_window);
        assert_eq!(packets, previous_window.div_ceil(previous_mss));
    }

    #[test]
    fn bbr_first_data_flight_obeys_the_mtu_change_after_a_jumbo_handshake() {
        let budget = NetstackBudgetConfig::desktop_server();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let fingerprint = TcpFingerprintProfile { mss: 8_960, ..TcpFingerprintProfile::default() };
        let tuple = FlowTuple::new(IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443),
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 8443));
        let init = FlowInit { tuple, initial_sequence: SeqNum(10), budget, governor: &governor,
            algorithm: CongestionAlgorithm::Bbr, link_mtu: Some(9_000), now_ms: 0 };
        let mut flow = TcpFlow::new_active_with_transmit_buffer(&init,
            || Arc::new(SharedTcpFlowProfile::new(fingerprint, &budget)), None).unwrap();
        let mut syn_ack = reply(&flow, flow.snd_nxt, 65_535);
        syn_ack.flags = TcpFlags::SYN.union(TcpFlags::ACK);
        syn_ack.options = &[2, 4, 0x23, 0x00];
        flow.on_segment(&syn_ack, 1).unwrap();
        assert_eq!(flow.state(), TcpState::Established);
        assert_eq!((flow.regular_data_payload_limit(), flow.congestion_window()), (8_960, 17_920));
        flow.clamp_link_mtu(1_500);
        flow.transmits.clear();
        flow.queue_send(Bytes::from(vec![0x42; 32_000])).unwrap();
        flow.pump(2);
        let outgoing = flow.transmits.iter().map(|frame| frame.payload.len()).collect::<Vec<_>>();
        println!("negotiated 2 x 8960; effective SMSS={}, cwnd={}, first payloads={outgoing:?}",
            flow.regular_data_payload_limit(), flow.congestion_window());
        assert_eq!(outgoing, [1_460, 1_460]);
    }

    fn reply(flow: &TcpFlow, acknowledgment: SeqNum, window: u16) -> TcpSegment<'static> {
        TcpSegment {
            source_port: flow.tuple.remote.port,
            destination_port: flow.tuple.local.port,
            sequence: flow.rcv_nxt.0,
            acknowledgment: acknowledgment.0,
            flags: TcpFlags::ACK,
            window, urgent_pointer: 0, payload: &[], options: &[],
        }
    }

    #[test]
    fn first_flight_rate_spans_both_writes_before_the_first_ack() {
        let mut flow = established_flow(CongestionAlgorithm::Bbr);
        flow.queue_send(Bytes::from(vec![1; 1_000])).unwrap();
        flow.pump(0);
        flow.queue_send(Bytes::from(vec![2; 1_000])).unwrap();
        flow.pump(90);
        assert_eq!(flow.in_flight.len(), 2);
        flow.on_segment(&reply(&flow, flow.snd_nxt, 4096), 100).unwrap();
        assert_eq!(flow.delivered_bytes(), 2_000);
        assert_eq!(flow.delivery_rate_bytes_per_second(), Some(20_000));
    }

    #[test]
    fn one_byte_persist_copy_requires_distinct_timing_evidence() {
        let mut samples = Vec::new();
        for (length, timestamps) in [(1, false), (1, true), (2, false)] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            flow.queue_send(Bytes::from_static(b"warm")).unwrap();
            flow.pump(1);
            flow.on_segment(&reply(&flow, flow.snd_nxt, 0), 21).unwrap();
            assert_eq!(flow.rack_tlp.minimum_rtt_ms(), Some(20));
            flow.timestamps_enabled = timestamps;
            flow.queue_send(Bytes::from(vec![1; length])).unwrap();
            flow.pump(30);
            flow.on_timer(1030);
            let probe = flow.transmits.last().unwrap();
            assert_eq!(probe.payload.len(), 1);
            let probed_sequence = probe.sequence;

            // A window update overtakes the probe's ACK. Only its one byte was sent twice.
            let mut reopen = reply(&flow, flow.snd_una, 4096);
            let reopen_options = [8, 10, 0, 0, 0, 1, 0, 0, 0, 1];
            if timestamps { reopen.options = &reopen_options; }
            flow.on_segment(&reopen, 1045).unwrap();
            let normal = flow.transmits.last().unwrap();
            assert_eq!((normal.sequence, normal.payload.len()), (probed_sequence, length));
            let mut ack = reply(&flow, flow.snd_nxt, 4096);
            let ack_options = [8, 10, 0, 0, 0, 2, 0, 0, 4, 21]; // Echo the normal copy at 1045.
            if timestamps { ack.options = &ack_options; }
            flow.on_segment(&ack, 1050).unwrap();
            samples.push((flow.srtt_ms().unwrap(), flow.rack_tlp.minimum_rtt_ms().unwrap()));
        }
        assert_eq!(samples, [(20, 20), (18, 20), (18, 5)]);
    }

    #[test]
    fn last_accepted_persist_byte_releases_idle_queue_storage() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        for _ in 0..16 { flow.queue_send(Bytes::from_static(b"x")).unwrap(); }
        assert!(flow.send_queue.capacity() >= 16);
        flow.peer_window = 15;
        flow.pump(10);
        assert_eq!(flow.send_queue_bytes, 1);
        flow.on_segment(&reply(&flow, flow.snd_nxt, 0), 20).unwrap();
        assert!(flow.send_storage_deadline.is_none());
        let probe_at = flow.next_deadline().unwrap();
        flow.on_timer(probe_at);
        assert_eq!(flow.transmits.last().unwrap().payload.len(), 1);
        flow.on_segment(&reply(&flow, flow.snd_nxt + 1, 0), probe_at + 10).unwrap();
        assert_eq!(flow.send_queue_bytes, 0);
        flow.on_timer(probe_at + 10 + BUFFER_IDLE_MS);
        assert_eq!(flow.send_queue.capacity(), 0);
    }

    #[test]
    fn mixed_cumulative_ack_does_not_time_the_packet_behind_a_retransmitted_gap() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.rto.sample(20);
        flow.queue_send(Bytes::from(vec![1; flow.effective_mss() * 2])).unwrap();
        flow.pump(10);
        assert_eq!(flow.in_flight.len(), 2);
        flow.on_timer(210);
        assert_eq!(flow.in_flight[0].retransmissions, 1);
        assert_eq!(flow.in_flight[1].retransmissions, 0);
        assert_eq!(flow.rto.rto_ms(), 400);
        flow.on_segment(&reply(&flow, flow.snd_nxt, 4096), 230).unwrap();
        assert!(flow.in_flight.is_empty());
        assert_eq!(flow.srtt_ms(), Some(20));
        assert_eq!(flow.rto.rto_ms(), 400);
        flow.queue_send(Bytes::from_static(b"fresh")).unwrap();
        flow.pump(300);
        flow.on_segment(&reply(&flow, flow.snd_nxt, 4096), 320).unwrap();
        assert_eq!(flow.rto.rto_ms(), 200);
    }

    #[test]
    fn ambiguous_ack_preserves_backoff_until_a_fresh_sample() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.rto.sample(20);
        flow.queue_send(Bytes::from_static(b"a")).unwrap();
        flow.pump(10);
        flow.on_timer(210);
        assert_eq!(flow.rto.rto_ms(), 400);
        flow.on_segment(&reply(&flow, flow.snd_nxt, 4096), 350).unwrap();
        assert_eq!(flow.rto.rto_ms(), 400);
        flow.queue_send(Bytes::from_static(b"b")).unwrap();
        flow.pump(500);
        flow.on_segment(&reply(&flow, flow.snd_nxt, 4096), 520).unwrap();
        assert_eq!(flow.rto.rto_ms(), 200);
    }

    #[test]
    fn syn_timeout_carries_a_conservative_data_timer_even_through_device_backpressure() {
        for blocked in [false, true] {
            let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
            flow.state = TcpState::SynSent;
            flow.queue_syn(false, 0).unwrap();
            flow.on_timer(300);
            if blocked { flow.on_timer_output_blocked(400, 310); }
            let mut syn_ack = reply(&flow, flow.snd_nxt, 4096);
            syn_ack.flags = TcpFlags::SYN.union(TcpFlags::ACK);
            flow.on_segment(&syn_ack, 700).unwrap();
            assert_eq!(flow.state, TcpState::Established);
            assert_eq!(flow.rto.rto_ms(), 3_000);
        }
    }

    #[test]
    fn only_the_first_syn_timeout_preserves_the_initial_window() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.state = TcpState::SynSent;
        let initial_window = flow.congestion_window();
        flow.queue_syn(false, 0).unwrap();
        flow.on_timer(300);
        assert_eq!(flow.congestion_window(), initial_window);
        assert_eq!(flow.rto.rto_ms(), 600);
        flow.on_timer(900);
        assert!(flow.congestion_window() < initial_window);
        assert_eq!(flow.rto.rto_ms(), 1_200);
    }

    #[test]
    fn timestamp_on_a_retried_syn_preserves_srtt_and_a_fresh_data_ack_refines_the_timer() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.state = TcpState::SynSent;
        flow.queue_syn(false, 1).unwrap();
        flow.on_timer(301);
        let mut syn_ack = reply(&flow, flow.snd_nxt, 4096);
        syn_ack.flags = TcpFlags::SYN.union(TcpFlags::ACK);
        syn_ack.options = &[8, 10, 0, 0, 0, 77, 0, 0, 1, 45]; // Echo 301 (the second SYN).
        flow.on_segment(&syn_ack, 700).unwrap();
        assert_eq!(flow.srtt_ms(), Some(399));
        assert_eq!(flow.rto.rto_ms(), 3_000);
        flow.queue_send(Bytes::from_static(b"data")).unwrap();
        flow.pump(800);
        let mut data_ack = reply(&flow, flow.snd_nxt, 4096);
        data_ack.options = &[8, 10, 0, 0, 0, 90, 0, 0, 3, 32]; // Echo 800.
        flow.on_segment(&data_ack, 1_200).unwrap();
        assert_eq!(flow.srtt_ms(), Some(399));
        assert!(flow.rto.rto_ms() < 3_000);
    }

    #[test]
    fn acknowledging_a_retried_syn_ends_its_loss_episode_before_an_idle_period() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.state = TcpState::SynSent;
        flow.queue_syn(false, 0).unwrap();
        flow.on_timer(300);
        let mut syn_ack = reply(&flow, flow.snd_nxt, 4096);
        syn_ack.flags = TcpFlags::SYN.union(TcpFlags::ACK);
        flow.on_segment(&syn_ack, 700).unwrap();
        assert_eq!(flow.retransmission_since_ms, None);
        flow.queue_send(Bytes::from_static(b"fresh")).unwrap();
        flow.pump(201_000);
        flow.on_timer(flow.rto_deadline().unwrap());
        assert_eq!(flow.state, TcpState::Established);
        assert_eq!(flow.transmits.last().unwrap().payload.as_ref(), b"fresh");
    }

    #[test]
    fn stale_window_advertisements_do_not_count_as_fast_retransmit_evidence() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.rcv_nxt = SeqNum(1000);
        flow.snd_wl1 = flow.rcv_nxt;
        flow.peer_window_scale = Some(2);
        flow.peer_window = 4096;
        flow.queue_send(Bytes::from_static(b"outstanding")).unwrap();
        flow.pump(10);
        let initial = flow.congestion_window();

        for offset in 1_u16..=3 {
            let mut old = reply(&flow, flow.snd_una, 1000 + offset);
            old.sequence = flow.rcv_nxt.0 - u32::from(4 - offset);
            flow.on_segment(&old, 10 + u64::from(offset)).unwrap();
        }
        assert_eq!(flow.peer_window(), 4096);
        assert_eq!(flow.congestion_window(), initial, "three reordered window updates are not duplicate ACKs");

        let duplicate = reply(&flow, flow.snd_una, 1024);
        for now in 14..=16 { flow.on_segment(&duplicate, now).unwrap(); }
        assert!(flow.congestion_window() < initial);
    }

    #[test]
    fn idle_restart_uses_last_regular_transmit_and_waits_for_open_window() {
        for (repeat, wait_at_zero) in [(false, false), (true, false), (false, true)] {
            let mut flow = established_flow(CongestionAlgorithm::Cubic);
            let mss = flow.regular_data_payload_limit();
            let old = 30 * mss;
            flow.congestion = FlowController::Cubic(Box::new(crate::congestion::CubicController::new(mss, old)));
            flow.queue_send(Bytes::from_static(b"warm")).unwrap();
            flow.pump(10);
            if repeat { assert!(flow.retransmit_at(0, 210)); }
            let delivered = flow.snd_nxt;
            let window = if wait_at_zero { 0 } else { u16::MAX };
            let ack_time = if repeat { 211 } else { 150 };
            flow.on_segment(&reply(&flow, delivered, window), ack_time).unwrap();

            // A delayed ACK, a data retransmission, and a one-byte persist probe
            // give distinct timestamps. Only ordinary data transmission validates the clock.
            let rto = flow.rto.rto_ms();
            let send_time = 10 + rto + 1;
            flow.queue_send(Bytes::from(vec![9; 64 * 1024])).unwrap();
            flow.pump(send_time);
            if wait_at_zero {
                assert_eq!(flow.snd_nxt, delivered);
                assert_eq!(flow.congestion_window(), old);
                let probe_at = flow.persist_deadline.unwrap().get();
                flow.on_timer(probe_at);
                assert_eq!(flow.snd_nxt, delivered);
                let reopened = reply(&flow, delivered, u16::MAX);
                flow.on_segment(&reopened, probe_at + 1).unwrap();
            }
            let expected = if repeat { old } else { 10 * mss };
            assert_eq!(flow.congestion_window(), expected);
            assert_eq!(delivered.distance_to(flow.snd_nxt), Some(u32::try_from(expected).unwrap()));
        }
    }

    #[test]
    fn half_closed_stream_keeps_its_reader_until_detached() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.shutdown_write(0).expect("write EOF");
        let ack = reply(&flow, flow.snd_nxt, 4_096);
        flow.on_segment(&ack, 1).expect("FIN acknowledged");
        flow.on_timer(90_000);
        assert_eq!(flow.state(), TcpState::FinWait2);
        let mut response = reply(&flow, flow.snd_nxt, 4_096);
        response.payload = b"complete";
        flow.on_segment(&response, 90_001).expect("late response");
        assert_eq!(flow.read(8).as_deref(), Some(&b"complete"[..]));
        flow.mark_orphaned(90_002);
        flow.on_timer(150_002);
        assert_eq!(flow.state(), TcpState::Closed);
    }

    #[test]
    fn blocked_output_pauses_peer_loss_accounting_and_resumes_retransmission() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.queue_send(Bytes::from_static(b"retained")).expect("queue");
        flow.pump(1);
        flow.on_timer(flow.rto_deadline().expect("first RTO"));
        assert!(flow.retransmission_since_ms.is_some());
        flow.transmits.clear();
        for now in [1_000, 120_000, 240_000, 240_250] {
            flow.on_timer_output_blocked(now, 0);
            assert!(flow.transmits.is_empty());
            assert_eq!(flow.state(), TcpState::Established);
            assert!(flow.rto_deadline().is_some_and(|deadline| deadline > now));
        }
        flow.on_timer(flow.rto_deadline().expect("device recovered"));
        assert_eq!(flow.state(), TcpState::Established);
        assert_eq!(flow.transmits.last().expect("retry").payload.as_ref(), b"retained");
    }

    #[test]
    fn blocked_output_still_expires_half_open_and_orphaned_connections() {
        let budget = NetstackBudgetConfig::mobile();
        let tuple = established_flow(CongestionAlgorithm::LocalNoControl).tuple();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let mut syn = TcpFlow::new_active(tuple, TcpFingerprintProfile::default(), SeqNum(10), budget,
            &governor, CongestionAlgorithm::LocalNoControl, 0).expect("open");
        syn.transmits.clear();
        syn.on_timer_output_blocked(1_000, 0);
        assert_eq!(syn.state(), TcpState::SynSent);
        syn.on_timer_output_blocked(10_000, 0);
        assert_eq!(syn.state(), TcpState::Closed);
        assert!(syn.transmits.is_empty());

        let mut orphan = established_flow(CongestionAlgorithm::LocalNoControl);
        orphan.peer_window = 0;
        orphan.queue_send(Bytes::from_static(b"queued")).expect("queue");
        orphan.shutdown_write(10).expect("close");
        orphan.mark_orphaned(20);
        orphan.on_timer_output_blocked(60_020, 0);
        assert_eq!(orphan.state(), TcpState::Closed);
        assert!(orphan.transmits.is_empty());
    }

    #[test]
    fn partially_charged_write_returns_an_independent_short_remainder() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let mut credit = flow.memory.governor().try_reserve(65_535).unwrap();
        let (sent, rest) = flow.queue_send_precharged(Bytes::from(vec![0x47; 65_536]), &mut credit, true).unwrap();
        assert_eq!(sent, 65_535);
        assert_eq!(credit.reserved(), 0);
        assert_eq!(flow.send_queue_bytes, sent);
        let rest = Vec::from(rest.unwrap());
        assert_eq!(rest, [0x47]);
        assert_eq!(rest.capacity(), 1, "the unsent tail retained the entire offered allocation");
    }

    #[test]
    fn pmtu_repair_on_reopen_consumes_the_deferred_classic_repair() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.peer_window = 32_000;
        let mss = flow.regular_data_payload_limit();
        flow.queue_send(Bytes::from(vec![0x31; mss * 6])).unwrap();
        flow.pump(1);
        flow.transmits.clear();
        let start = flow.snd_una;
        for t in 20..=23 { flow.on_segment(&reply(&flow, start, 32_000), t).unwrap(); }
        assert_eq!(flow.transmits.len(), 1);
        flow.transmits.clear();
        let second = start.advance(mss);
        flow.on_segment(&reply(&flow, second, 0), 42).unwrap();
        assert!(flow.transmits.is_empty());
        // A local device MTU report can resegment the outstanding repair
        // while the peer has closed its window.
        flow.reduce_device_mtu(1_000, second, 43);
        assert_eq!(flow.transmits.len(), 1);
        assert_eq!(flow.transmits.pop().unwrap().payload.len(), 1);
        let next = second.advance(1);
        flow.on_segment(&reply(&flow, next, 500), 44).unwrap();
        assert_eq!(flow.transmits.len(), 1);
        let repair = flow.transmits.pop().unwrap();
        assert_eq!(repair.sequence, next);
        assert_eq!(repair.payload.len(), 500);
        flow.on_segment(&reply(&flow, next, 950), 45).unwrap();
        assert!(flow.transmits.is_empty(), "a second window advertisement duplicated the same repair");
    }

    #[test]
    fn a_single_unacknowledged_write_shares_its_original_allocation() {
        for window in [9_000, 32_000, 64_000] {
            let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
            flow.peer_window = window;
            let length = 64_000;
            flow.queue_send(Bytes::from(vec![0x74; length])).unwrap();
            flow.pump(1);
            flow.transmits.clear();
            assert_eq!(flow.snd_una, SeqNum(0));
            let transmitted = flow.in_flight_bytes;
            assert!(transmitted > 0 && transmitted <= window as usize);
            assert_eq!(transmitted + flow.send_queue_bytes, length);
            let mut backing = 0;
            let mut owners = 0;
            let mut data = Vec::new();
            let mut take = |bytes: Bytes| {
                data.extend_from_slice(&bytes);
                if bytes.is_unique() {
                    backing += Vec::from(bytes).capacity();
                    owners += 1;
                }
            };
            while let Some(sent) = flow.in_flight.pop_front() { take(sent.payload); }
            while let Some(front) = flow.send_queue.front_mut() {
                take(std::mem::take(front));
                flow.send_queue.discard_empty_front();
            }
            assert_eq!(data, vec![0x74; length]);
            eprintln!("length={length} window={window} flight={transmitted} backing={backing} owners={owners}");
            assert_eq!((backing, owners), (length, 1));
        }
    }

    #[test]
    fn a_separate_queued_write_does_not_mask_a_sparse_previous_write() {
        for window in [0, 1] {
            let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
            flow.snd_una = SeqNum(u32::MAX - 300);
            flow.snd_nxt = flow.snd_una;
            flow.peer_window = 65_536;
            flow.queue_send(Bytes::from(vec![0x61; 65_536])).unwrap();
            flow.pump(1);
            flow.transmits.clear();
            assert!(flow.send_queue.is_empty());
            let next = vec![0x62; 65_536];
            let next_start = next.as_ptr();
            flow.queue_send(Bytes::from(next)).unwrap();
            let ack = flow.snd_una.advance(65_535);
            flow.on_segment(&reply(&flow, ack, window), 21).unwrap();
            flow.transmits.clear();
            assert_eq!(flow.in_flight_bytes, 1);
            let tail = Vec::from(flow.in_flight.pop_front().unwrap().payload);
            let queued = flow.send_queue.front().unwrap();
            eprintln!("second_write=65536 window={window} first_tail_backing={} second_bytes={}", tail.capacity(), queued.len());
            assert_eq!(tail, [0x61]);
            assert_eq!(tail.capacity(), 1);
            assert_eq!(queued.len(), 65_536);
            assert_eq!(queued.as_ptr(), next_start, "the independent write was copied during the first write's ACK");
        }
    }

    #[test]
    fn a_partial_ack_of_the_first_flight_releases_the_shared_queued_suffix() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        let size = 1_401;
        flow.peer_window = 1_400;
        flow.queue_send(Bytes::from(vec![0x73; size])).unwrap();
        flow.pump(1);
        flow.transmits.clear();
        assert_eq!(flow.in_flight.len(), 1);
        let ack = flow.snd_una.advance(1_399);
        flow.on_segment(&reply(&flow, ack, 0), 21).unwrap();
        flow.transmits.clear();
        assert_eq!((flow.in_flight_bytes, flow.send_queue_bytes), (1, 1));
        let flight = flow.in_flight.pop_front().unwrap().payload;
        let queued = std::mem::take(flow.send_queue.front_mut().unwrap());
        let mut backing = 0;
        for bytes in [flight, queued] {
            assert_eq!(&bytes[..], &[0x73]);
            if bytes.is_unique() { backing += Vec::from(bytes).capacity(); }
        }
        eprintln!("partial_ack={} flight=1 queued=1 backing={backing}", size - 2);
        assert!((2..=8).contains(&backing));
    }

    #[test]
    fn accepted_persist_byte_preserves_the_original_cutoff_after_reopen() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.peer_window = 40_000;
        let length = 65_536;
        flow.queue_send(Bytes::from(vec![0x51; length])).unwrap();
        flow.pump(1);
        flow.transmits.clear();
        flow.on_segment(&reply(&flow, flow.snd_nxt, 0), 21).unwrap();
        let t = flow.persist_deadline.unwrap().get();
        flow.on_timer(t);
        flow.transmits.clear();
        flow.on_segment(&reply(&flow, flow.snd_nxt.advance(1), 0), t + 1).unwrap();
        assert_eq!(flow.send_queue_bytes, 25_535);
        flow.on_segment(&reply(&flow, flow.snd_nxt, u16::MAX), t + 2).unwrap();
        flow.transmits.clear();
        assert!(flow.send_queue.is_empty());
        let remaining = 15_000;
        let target = SeqNum(u32::try_from(length - remaining).unwrap());
        flow.on_segment(&reply(&flow, target, 0), t + 3).unwrap();
        flow.transmits.clear();
        assert_eq!(flow.in_flight_bytes, remaining);
        let mut backing = 0;
        while let Some(sent) = flow.in_flight.pop_front() {
            assert!(sent.payload.iter().all(|&byte| byte == 0x51));
            if sent.payload.is_unique() { backing += Vec::from(sent.payload).capacity(); }
        }
        eprintln!("persist_reopen outstanding={remaining} backing={backing}");
        assert!((remaining..=4 * remaining).contains(&backing));
    }

    #[test]
    fn prepaid_application_remainder_can_outlive_the_acked_write() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.peer_window = 32_768;
        let mut credit = flow.memory.governor().try_reserve(32_768).unwrap();
        let (accepted, rest) = flow.queue_send_precharged(Bytes::from(vec![0x4a; 65_536]), &mut credit, true).unwrap();
        assert_eq!((accepted, credit.reserved()), (32_768, 0));
        let rest = rest.unwrap();
        flow.pump(1);
        flow.transmits.clear();
        flow.on_segment(&reply(&flow, SeqNum(32_767), 0), 21).unwrap();
        flow.transmits.clear();
        assert!(flow.send_queue.is_empty());
        let last = Vec::from(flow.in_flight.pop_front().unwrap().payload);
        assert_eq!(last, [0x4a]);
        assert_eq!(last.capacity(), 1);
        drop(flow);
        let rest = Vec::from(rest);
        assert_eq!(rest, vec![0x4a; 32_768]);
        eprintln!("accepted={accepted} outstanding_backing={} caller_capacity={}", last.capacity(), rest.capacity());
        assert_eq!(rest.capacity(), rest.len());
    }

    #[test]
    fn coalesced_send_ends_the_previous_allocation_before_a_partial_ack() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.peer_window = 16_000;
        let first = vec![0x41; 12_000];
        let start = first.as_ptr() as usize;
        let first_range = start..start + first.len();
        flow.queue_send(Bytes::from(first)).unwrap();
        flow.queue_send(Bytes::from(vec![0x42; 65_536])).unwrap();
        flow.pump(1);
        flow.transmits.clear();
        flow.on_segment(&reply(&flow, SeqNum(11_999), 0), 21).unwrap();
        let mut remaining = Vec::new();
        for flight in &flow.in_flight {
            assert!(!first_range.contains(&(flight.payload.as_ptr() as usize)));
            remaining.extend_from_slice(&flight.payload);
        }
        assert_eq!(remaining.len(), 4_001);
        assert_eq!(remaining[0], 0x41);
        assert!(remaining[1..].iter().all(|&b| b == 0x42));
        assert_eq!(flow.send_queue_bytes, 61_536);
        assert!(flow.send_queue.front().unwrap().iter().all(|&b| b == 0x42));
    }

    #[test]
    fn receiver_window_below_cwnd_cannot_train_a_larger_window() {
        let mut f=established_flow(CongestionAlgorithm::Cubic);
        let mss=f.regular_data_payload_limit();
        let window=u16::try_from(2*mss).unwrap();
        f.peer_window=u32::from(window);
        let initial=f.congestion.congestion_window();
        f.queue_send(Bytes::from(vec![0x66; 48*mss])).unwrap();
        f.pump(1);
        for t in 1..=12 {
            f.transmits.clear();
            assert_eq!(f.in_flight_bytes,usize::from(window));
            f.on_segment(&reply(&f,f.snd_nxt,window),20*t).unwrap();
        }
        let after=f.congestion.congestion_window();
        eprintln!("advertised_rwnd={window} initial_cwnd={initial} final_cwnd={after} flight={} queue={}",f.in_flight_bytes,f.send_queue_bytes);
        assert_eq!(after,initial);
        f.on_segment(&reply(&f,f.snd_una,u16::MAX),250).unwrap();
        assert!(f.in_flight_bytes >= initial);
        f.on_segment(&reply(&f,f.snd_una.advance(mss),u16::MAX),270).unwrap();
        assert!(f.congestion.congestion_window() > initial);

    }

    #[test]
    fn established_device_mtu_drop_does_not_multiply_cubic_packet_budget() {
        let mut f = established_flow(CongestionAlgorithm::Cubic);
        f.peer_window = 64_000;
        f.queue_send(Bytes::from(vec![0x69; 64_000])).unwrap();
        f.pump(1);
        let old_mss = f.regular_data_payload_limit();
        f.on_segment(&reply(&f, f.snd_una.advance(old_mss), 64_000), 21).unwrap();
        let before = f.congestion.congestion_window();
        let seq = f.snd_una;
        f.transmits.clear();
        f.reduce_device_mtu(1040, seq, 22);
        let new_mss = f.regular_data_payload_limit();
        let after = f.congestion.congestion_window();
        let repair = f.transmits.first().expect("MTU correction immediately repairs the affected segment");
        assert_eq!(repair.sequence, seq);
        assert!(f.transmits.iter().all(|packet| packet.payload.len() <= new_mss));
        eprintln!("device_mtu=1040 old_mss={old_mss} new_mss={new_mss} before={before} after={after} repair={}",repair.payload.len());
        assert_eq!(after, before * new_mss / old_mss);
        f.clamp_link_mtu(1040);
        assert_eq!(f.congestion.congestion_window(), after);
    }

    #[test]
    fn small_outstanding_tail_after_a_large_write_has_bounded_backing() {
        for remaining in [1, 2_000, 8_000] {
            let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
            let length = 65_536;
            flow.peer_window = u16::MAX.into();
            flow.queue_send(Bytes::from(vec![0x5d; length])).unwrap();
            flow.pump(1);
            flow.transmits.clear();
            // ACK until all bytes are on the wire, retaining only the indicated
            // suffix. Closing the window leaves it on the established flow.
            let mut now = 21;
            let end = SeqNum(u32::try_from(length).unwrap());
            let target = SeqNum(u32::try_from(length - remaining).unwrap());
            loop {
                let ack = if target.is_before(flow.snd_nxt) { target } else { flow.snd_nxt };
                flow.on_segment(&reply(&flow, ack, u16::MAX), now).unwrap();
                flow.transmits.clear();
                if flow.snd_nxt == end && flow.snd_una == target { break; }
                now += 20;
            }
            flow.on_segment(&reply(&flow, target, 0), now + 1).unwrap();
            flow.transmits.clear();
            assert!(flow.send_queue.is_empty());
            assert_eq!(flow.in_flight_bytes, remaining);
            let mut retained_capacity = 0;
            let mut data = Vec::new();
            while let Some(sent) = flow.in_flight.pop_front() {
                data.extend_from_slice(&sent.payload);
                // Earlier siblings are dropped; the final owner of each backing
                // reports its full original capacity through the Bytes-to-Vec conversion.
                if sent.payload.is_unique() {
                    retained_capacity += Vec::from(sent.payload).capacity();
                }
            }
            assert_eq!(data, vec![0x5d; remaining]);
            eprintln!("write={length} unacked={remaining} retained_allocations={retained_capacity}");
            assert!(retained_capacity >= remaining && retained_capacity <= remaining * 4,
                "sparse retained backing {retained_capacity} for {remaining} bytes");
        }
    }

    #[test]
    fn accepted_last_persist_byte_releases_empty_inline_backing() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        let size = 500;
        flow.peer_window = size - 1;
        flow.queue_send(Bytes::from(vec![0x31; size as usize])).unwrap();
        flow.pump(1);
        assert_eq!(flow.transmits.last().unwrap().payload.len(), size as usize - 1);
        flow.transmits.clear();
        flow.on_segment(&reply(&flow, flow.snd_nxt, 0), 21).unwrap();
        assert!(flow.in_flight.is_empty());
        let original = flow.send_queue.front().unwrap().clone();
        let probe_at = flow.persist_deadline.unwrap().get();
        flow.on_timer(probe_at);
        assert_eq!(flow.transmits.last().unwrap().payload.len(), 1);
        flow.transmits.clear();
        flow.on_segment(&reply(&flow, flow.snd_nxt.advance(1), 0), probe_at + 1).unwrap();
        assert_eq!(flow.send_queue_bytes, 0);
        assert!(flow.send_queue.is_empty());
        assert!(original.is_unique(), "the idle flow still owns the drained inline allocation");
    }

    #[test]
    fn responsive_zero_window_keeps_in_flight_bytes_without_firing_rto() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.queue_send(Bytes::from_static(b"abcdef")).expect("queue");
        flow.pump(1);
        let start = flow.snd_una;
        let end = flow.snd_nxt;
        let zero = reply(&flow, start, 0);
        flow.on_segment(&zero, 2).expect("window closes");
        let cwnd = flow.congestion_window();
        let mut now = 2;
        while now < 250_000 {
            now = flow.persist_deadline.expect("next persist").get();
            flow.transmits.clear();
            flow.on_timer(now);
            assert_eq!(flow.transmits.last().expect("probe").payload.as_ref(), b"a");
            assert_eq!(flow.snd_nxt, end);
            assert!(flow.rto_deadline().is_none());
            flow.on_segment(&zero, now + 1).expect("responsive receiver");
        }
        assert_eq!(flow.congestion_window(), cwnd);
        let open = reply(&flow, start.advance(1), 4_096);
        flow.on_segment(&open, now + 2).expect("opened");
        assert!(flow.persist_deadline.is_none());
        assert!(flow.rto_deadline().is_some());
        assert_eq!(flow.in_flight.front().expect("unsent tail").payload.as_ref(), b"bcdef");
        let final_ack = reply(&flow, end, 4_096);
        flow.on_segment(&final_ack, now + 3).expect("tail acknowledged");
        assert!(flow.in_flight.is_empty());
    }

    #[test]
    fn persist_eventually_retires_a_silent_peer_with_or_without_in_flight_data() {
        for in_flight in [false, true] {
            let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
            flow.queue_send(Bytes::from_static(b"pending")).expect("queue");
            if in_flight { flow.pump(0); }
            let window = reply(&flow, flow.snd_una, 0);
            flow.on_segment(&window, 1).expect("last receiver contact");
            while let Some(deadline) = flow.persist_deadline {
                flow.on_timer(deadline.get());
            }
            assert_eq!(flow.state(), TcpState::Closed);
            assert_eq!(flow.next_deadline(), None);
        }
    }

    #[test]
    fn clamped_peer_mss_budgets_each_segments_options_even_without_device_mtu() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        flow.apply_peer_options(&PeerOptions {
            mss: Some(1_360), timestamps: true, sack_permitted: true, ..PeerOptions::default()
        }).expect("negotiate clamped MSS");
        assert_eq!(flow.regular_data_payload_limit(), 1_348);
        flow.scoreboard.insert(SeqRange { left: SeqNum(32), right: SeqNum(64) });
        flow.queue_send(Bytes::from(vec![1; 4_000])).expect("data");
        flow.pump(1);
        assert!(flow.transmits.len() >= 3);
        assert!(flow.transmits.iter().all(|segment| segment.options.len() + segment.payload.len() <= 1_360));
        flow.transmits.clear();
        assert!(flow.retransmit_at(0, 2));
        assert!(flow.transmits.iter().all(|segment| segment.options.len() + segment.payload.len() <= 1_360));
    }

    #[test]
    fn small_negotiated_segments_keep_payload_space_across_controllers() {
        for algorithm in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr, CongestionAlgorithm::LocalNoControl] {
            for (mss, timestamps) in [(1, false), (13, true), (36, true), (500, true)] {
                let mut flow = established_flow(algorithm);
                flow.apply_peer_options(&PeerOptions {
                    mss: Some(mss), timestamps, sack_permitted: true, ..PeerOptions::default()
                }).expect("usable MSS");
                for i in 0..4 {
                    flow.scoreboard.insert(SeqRange { left: SeqNum(2 * i), right: SeqNum(2 * i + 1) });
                }
                flow.queue_send(Bytes::from_static(b"full duplex application data")).expect("queue");
                flow.pump(1);
                assert!(!flow.transmits.is_empty());
                for segment in &flow.transmits {
                    assert!(!segment.payload.is_empty());
                    assert!(segment.payload.len() + segment.options.len() <= usize::from(mss));
                }
                assert!(flow.next_deadline().is_some_and(|deadline| deadline > 1));
            }
            let mut flow = established_flow(algorithm);
            let initial = flow.effective_mss();
            let incompatible = PeerOptions { mss: Some(12), timestamps: true, ..PeerOptions::default() };
            assert_eq!(flow.apply_peer_options(&incompatible), Err(TcpFlowError::InvalidPacket));
            assert_eq!(flow.effective_mss(), initial);
        }
    }

    #[test]
    fn constrained_receive_commits_only_its_charged_prefix_and_defers_fin() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        let governor = flow.memory.governor();
        let held = governor.try_reserve(governor.available() - 2).expect("leave a prefix");
        let mut tail = reply(&flow, flow.snd_nxt, 4_096);
        tail.payload = b"abcdef";
        tail.flags = TcpFlags::ACK.union(TcpFlags::FIN);
        flow.on_segment(&tail, 1).expect("partial receive");
        assert_eq!(flow.state(), TcpState::Established);
        assert_eq!(flow.next_acknowledgment(), SeqNum(2));
        assert_eq!(flow.read(8).as_deref(), Some(&b"ab"[..]));
        drop(held);
        flow.on_segment(&tail, 2).expect("retransmitted remaining bytes");
        assert_eq!(flow.read(8).as_deref(), Some(&b"cdef"[..]));
        assert_eq!(flow.next_acknowledgment(), SeqNum(7));
        assert_eq!(flow.state(), TcpState::CloseWait);
    }

    #[test]
    fn staging_accounts_for_a_reader_copying_a_previous_batch() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        let mut queue = VecDeque::new();
        let mut lease = flow.memory.governor().empty_lease();
        let mut checked_out = flow.memory.governor().empty_lease();
        flow.reserve_growth(4).expect("receive");
        flow.buffer_received_payload(Bytes::from_static(b"abcd"));
        flow.stage_readable_into_with_lease(4, &mut queue, &mut lease, 0).expect("first stage");
        assert!(lease.transfer_to(&mut checked_out, 4));
        flow.reserve_growth(2).expect("another receive");
        flow.buffer_received_payload(Bytes::from_static(b"ef"));
        flow.stage_readable_into_with_lease(2, &mut queue, &mut lease, 4).expect("concurrent stage");
        assert_eq!(flow.unread_receive_bytes(), 6);
        assert_eq!(flow.bytes_read_since_growth, 0);
        assert!(checked_out.transfer_to(&mut lease, 3));
        checked_out.clear();
        flow.update_staged_receive(lease.reserved());
        assert_eq!(flow.unread_receive_bytes(), 5);
        assert_eq!(flow.bytes_read_since_growth, 1);
    }

    #[test]
    fn many_tiny_writes_backpressure_on_metadata_and_resume_on_ack() {
        let mut flow = established_flow(CongestionAlgorithm::LocalNoControl);
        let mut accepted = 0;
        for _ in 0..2_048 {
            let result = flow.queue_send(Bytes::from_static(b"x"));
            if result == Err(TcpFlowError::WouldBlock) { break; }
            result.expect("write");
            flow.pump(0);
            accepted += 1;
        }
        assert!(accepted > 0 && accepted < 2_048);
        while !flow.in_flight.is_empty() {
            let ack = reply(&flow, flow.snd_nxt, 65_535);
            flow.on_segment(&ack, 10).expect("drain and pump");
        }
        assert_eq!(flow.in_flight_bytes + flow.send_queue_bytes, 0);
        assert_eq!(flow.delivered_bytes(), accepted);
        flow.queue_send(Bytes::from_static(b"more")).expect("capacity returned");
    }

    #[test]
    fn tiny_apply_path_mtu_saturates_without_underflow() {
        let mut flow = established_flow(CongestionAlgorithm::Cubic);
        flow.apply_path_mtu(20);
        assert_eq!(flow.effective_mss(), 1);
    }
}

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
