// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::NonZeroU64;
use bytes::{Buf, Bytes};
use super::flow::{
    BUFFER_IDLE_DURATION, BUFFER_IDLE_MS, FIN_WAIT_2_TIMEOUT_MS, INITIAL_PERSIST_BACKOFF_MS,
    ClassicRecovery, MAX_ACK_DUPLICATE_BYTES, PeerOptions, ReceivePayloadSource, ReceivedPayload, ReceivedSegment,
    SMALL_RECEIVE_CHUNK_BYTES, SackDelivery, SackOptions, SentSegment, TcpEvent, TcpFlow, TcpFlowError, TcpTransmit, compact_reduced_tail, low_u32,
};
use super::recovery::INITIAL_RTO_MS;
use super::sack::SeqRange;
use super::seq::SeqNum;
use super::types::TcpState;
use crate::budget::MemoryPressure;
use crate::congestion::bbr::FlightDelivery;
use crate::congestion::{CongestionController, FlowController, RateSample};
use crate::wire::transport::{SackBlock, SackBlocks, TcpFlags, TcpOption, TcpSegment, decode_sack_blocks};

// RFC 7323 §5.5. TS.Recent is no longer a reliable serial reference after 24 days.
use super::PAWS_IDLE_MS;

impl TcpFlow {
    /// # Errors
    /// Returns `InvalidPacket` for failed validation or `Budget` for a hard-cap drop.
    pub fn on_segment(&mut self, segment: &TcpSegment<'_>, now_ms: u64) -> Result<(), TcpFlowError> {
        self.on_segment_with_payload(segment, ReceivePayloadSource::Borrowed, now_ms)
    }

    /// Reuses the optional buffer when its length matches the segment payload.
    /// Otherwise the segment's borrowed payload supplies the data.
    ///
    /// # Errors
    /// Returns `InvalidPacket` for failed validation or `Budget` for a hard-cap drop.
    pub fn on_segment_bytes(&mut self, segment: &TcpSegment<'_>, owned_payload: Option<Bytes>, now_ms: u64) -> Result<(), TcpFlowError> {
        let mut owned = owned_payload.filter(|bytes| bytes.len() == segment.payload.len());
        let source = owned.as_mut().map_or(ReceivePayloadSource::Borrowed, ReceivePayloadSource::Owned);
        self.on_segment_with_payload(segment, source, now_ms)
    }

    pub(crate) fn on_segment_with_payload(&mut self, segment: &TcpSegment<'_>, source: ReceivePayloadSource<'_>, now_ms: u64) -> Result<(), TcpFlowError> {
        // The application may retain the receive tail after the wire connection has ended.
        if self.state == TcpState::Closed {
            if let Some(reply) = TcpTransmit::closed_reply(segment) { self.transmits.push(reply); }
            return Ok(());
        }
        let reset = segment.flags.contains(TcpFlags::RST);
        if self.state == TcpState::TimeWait && reset { return Ok(()); }
        self.clock_ms = now_ms;
        let mut options = parse_peer_options(segment)?;
        // An unpermitted SACK must not credit delivery, release pipe bytes, or
        // undo recovery. The peer's offer governs our outgoing SACKs separately.
        if !self.can_receive_sack() || segment.flags.contains(TcpFlags::SYN) { options.sacks = SackOptions::Absent; }
        if self.timestamps_enabled {
            if let Some(timestamp) = options.timestamp_value {
                if !reset && now_ms.saturating_sub(self.recent_timestamp_at_ms) < PAWS_IDLE_MS
                    && timestamp_is_older(timestamp, self.recent_timestamp)
                {
                    let consumes_sequence = !segment.payload.is_empty()
                        || segment.flags.contains(TcpFlags::FIN) || segment.flags.contains(TcpFlags::SYN);
                    if consumes_sequence
                        && matches!(self.state, TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                            | TcpState::CloseWait | TcpState::Closing | TcpState::LastAck | TcpState::TimeWait)
                    {
                        self.queue_ack(now_ms);
                    }
                    return Err(TcpFlowError::InvalidPacket);
                }
            } else if !reset {
                return Err(TcpFlowError::InvalidPacket);
            }
        }
        if self.state != TcpState::SynSent && !self.sequence_is_valid(segment) {
            // SYN-RECEIVED applies a stricter sequence rule to ACKs. RSTs use
            // their own exact/window validation in every synchronized state.
            if reset {
                self.on_reset(segment, now_ms);
            } else if segment.flags.contains(TcpFlags::SYN)
                || (segment.payload.is_empty() && !segment.flags.contains(TcpFlags::FIN))
            {
                self.queue_challenge_ack(now_ms);
            } else {
                self.queue_ack(now_ms);
            }
            return Err(TcpFlowError::InvalidPacket);
        }
        if reset { self.on_reset(segment, now_ms); return Ok(()); }
        if matches!(self.state, TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            | TcpState::CloseWait | TcpState::Closing | TcpState::LastAck)
            && segment.flags.contains(TcpFlags::SYN)
        {
            self.queue_challenge_ack(now_ms);
            return Err(TcpFlowError::InvalidPacket);
        }
        if !matches!(self.state, TcpState::SynSent | TcpState::SynReceived | TcpState::TimeWait | TcpState::Listen | TcpState::Closed)
            && !segment.flags.contains(TcpFlags::ACK)
        {
            return Err(TcpFlowError::InvalidPacket);
        }
        match self.state {
            TcpState::SynSent => self.on_syn_sent(segment, &options, now_ms)?,
            TcpState::SynReceived => {
                if segment.flags.contains(TcpFlags::ACK) {
                    // Keep the SYN and its retry timer until promotion can commit.
                    if SeqNum(segment.acknowledgment) != self.snd_nxt {
                        if let Some(reset) = TcpTransmit::closed_reply(segment) { self.transmits.push(reset); }
                        return Err(TcpFlowError::InvalidPacket);
                    }
                    self.activate_established_memory()?;
                    self.process_ack(segment, &options, now_ms)?;
                    if self.snd_una == self.snd_nxt {
                        self.state = TcpState::Established;
                        self.handshake_deadline = None;
                        self.queue_event(TcpEvent::Connected);
                        if segment.flags.contains(TcpFlags::SYN) { self.queue_ack(now_ms); }
                    }
                }
            }
            TcpState::TimeWait => {
                self.maybe_refresh_timestamp(segment, &options);
                if !segment.payload.is_empty() || segment.flags.contains(TcpFlags::FIN) { self.queue_ack(now_ms); }
                return Ok(());
            }
            TcpState::Listen | TcpState::Closed => return Err(TcpFlowError::InvalidState),
            _ => if segment.flags.contains(TcpFlags::ACK) { self.process_ack(segment, &options, now_ms)?; },
        }
        if self.state == TcpState::Closed { return Ok(()); } // The last ACK completed the close.
        if segment.payload.is_empty() && !segment.flags.contains(TcpFlags::SYN) && !segment.flags.contains(TcpFlags::FIN)
            && self.state != TcpState::SynSent && SeqNum(segment.sequence) != self.rcv_nxt
            && self.rcv_nxt.distance_to(SeqNum(segment.sequence))
                .is_none_or(|distance| distance as usize >= self.receive_credit_remaining)
        {
            // Both peers can retain a lost tail at a scaled zero-window edge.
            // Their pure ACKs then lead RCV.NXT; throttle reciprocal responses
            // while keeping ordinary data/probe acknowledgments immediate.
            self.queue_challenge_ack(now_ms);
        }
        if !segment.payload.is_empty() || segment.flags.contains(TcpFlags::FIN) {
            if self.state.accepts_payload() {
                self.receive_payload(segment, source, now_ms)?;
            } else if matches!(self.state, TcpState::CloseWait | TcpState::Closing | TcpState::LastAck)
                || (self.state == TcpState::TimeWait && segment.flags.contains(TcpFlags::FIN)
                    && SeqNum(segment.sequence).advance(segment.payload.len()) + 1 == self.rcv_nxt)
            {
                self.queue_ack(now_ms);
            }
        }
        self.pump(now_ms);
        Ok(())
    }

    fn maybe_refresh_timestamp(&mut self, segment: &TcpSegment<'_>, options: &PeerOptions) {
        if self.timestamps_enabled
            && let Some(timestamp) = options.timestamp_value
            && self.segment_can_refresh_timestamp(segment)
        {
            self.recent_timestamp = timestamp;
            self.recent_timestamp_at_ms = self.clock_ms;
        }
    }

    fn sequence_is_valid(&self, segment: &TcpSegment<'_>) -> bool {
        let sequence = SeqNum(segment.sequence);
        if self.state == TcpState::SynReceived && segment.flags.contains(TcpFlags::SYN) {
            // Only the original SYN may be repeated during simultaneous open.
            // A different SYN must not reach ACK processing and promote the flow.
            return sequence + 1 == self.rcv_nxt;
        }
        let length = segment.payload.len()
            + usize::from(segment.flags.contains(TcpFlags::SYN))
            + usize::from(segment.flags.contains(TcpFlags::FIN));
        if length == 0 {
            if self.state == TcpState::SynReceived { return sequence == self.rcv_nxt; }
            if sequence == self.rcv_nxt { return true; }
            let max_window = self.budget.per_flow_max_rx_bytes.max(1);
            if sequence.is_before(self.rcv_nxt) {
                let Some(distance) = sequence.distance_to(self.rcv_nxt) else { return false };
                return usize::try_from(distance).unwrap_or(usize::MAX) <= max_window;
            }
            let Some(distance) = self.rcv_nxt.distance_to(sequence) else { return false };
            // Pure ACKs may legitimately lead rcv_nxt after loss. The upper bound is
            // the maximum receive window, not its pressure-reduced instantaneous value.
            return usize::try_from(distance).unwrap_or(usize::MAX) <= max_window;
        }
        if sequence == self.rcv_nxt { return true; }
        if sequence.is_before(self.rcv_nxt) {
            // Retain nearby duplicates for DSACK, never reinterpret an ambiguous
            // serial distance as a zero-byte prefix.
            return receive_prefix_age(sequence, self.rcv_nxt, self.budget.per_flow_max_rx_bytes.max(length)).is_some();
        }
        let Some(distance) = self.rcv_nxt.distance_to(sequence) else { return false };
        // Forward segments are bounded by the maximum receive window. Actual room
        // and pressure are enforced again when their payload is stored.
        usize::try_from(distance).unwrap_or(usize::MAX) <= self.budget.per_flow_max_rx_bytes
    }

    fn segment_can_refresh_timestamp(&self, segment: &TcpSegment<'_>) -> bool {
        if self.state == TcpState::TimeWait && super::repeats_closing_fin(segment, self.rcv_nxt) { return true; }
        let sequence = SeqNum(segment.sequence);
        if self.last_ack_sent.is_before(sequence) { return false; }
        let length = segment.payload.len()
            + usize::from(segment.flags.contains(TcpFlags::SYN))
            + usize::from(segment.flags.contains(TcpFlags::FIN));
        if length == 0 {
            sequence == self.rcv_nxt
        } else {
            // A fully received duplicate is outside the receive window.
            self.rcv_nxt.is_before(sequence.advance(length))
        }
    }

    fn on_syn_sent(&mut self, segment: &TcpSegment<'_>, options: &PeerOptions, now_ms: u64) -> Result<(), TcpFlowError> {
        if segment.flags.contains(TcpFlags::ACK) && SeqNum(segment.acknowledgment) != self.snd_nxt {
            // A previous incarnation can still be open at the peer after a restart.
            // RFC 9293 section 3.10.7.3 resets its unacceptable ACK and keeps our SYN outstanding.
            if let Some(reply) = TcpTransmit::closed_reply(segment) { self.transmits.push(reply); }
            return Err(TcpFlowError::InvalidPacket);
        }
        if !segment.flags.contains(TcpFlags::SYN) { return Err(TcpFlowError::InvalidPacket); }
        self.apply_peer_options(options)?;
        self.rcv_nxt = SeqNum(segment.sequence) + 1;
        self.snd_wl1 = SeqNum(segment.sequence);
        self.snd_wl2 = self.snd_una;
        self.peer_window = u32::from(segment.window);
        if self.timestamps_enabled {
            self.recent_timestamp = options.timestamp_value.unwrap_or(0);
            self.recent_timestamp_at_ms = now_ms;
        }
        if segment.flags.contains(TcpFlags::ACK) {
            self.process_ack(segment, options, now_ms)?;
            self.state = TcpState::Established;
            self.handshake_deadline = None;
            self.queue_event(TcpEvent::Connected);
            self.queue_ack(now_ms);
        } else {
            self.state = TcpState::SynReceived;
            self.queue_syn(true, now_ms)?;
        }
        Ok(())
    }

    fn on_reset(&mut self, segment: &TcpSegment<'_>, now_ms: u64) {
        let sequence = SeqNum(segment.sequence);
        if self.state == TcpState::SynSent {
            if segment.flags.contains(TcpFlags::ACK) && SeqNum(segment.acknowledgment) == self.snd_nxt { self.abort(); }
            return;
        }
        if sequence == self.rcv_nxt {
            self.abort();
        } else if self.receive_window_prefix(sequence, 1).is_some() {
            // Keep previously promised, unscaled credit after the advertised
            // window shrinks. Its exclusive right edge is still outside RCV.WND.
            self.queue_challenge_ack(now_ms);
        }
    }

    fn process_ack(&mut self, segment: &TcpSegment<'_>, options: &PeerOptions, now_ms: u64) -> Result<(), TcpFlowError> {
        let acknowledgment = SeqNum(segment.acknowledgment);
        if acknowledgment.is_before(self.snd_una) {
            let age = usize::try_from(acknowledgment.distance_to(self.snd_una).unwrap_or(u32::MAX)).unwrap_or(usize::MAX);
            if age > self.budget.per_flow_max_tx_bytes.max(MAX_ACK_DUPLICATE_BYTES) {
                return Err(TcpFlowError::InvalidPacket);
            }
            self.maybe_refresh_timestamp(segment, options);
            return Ok(());
        }
        if self.snd_nxt.is_before(acknowledgment) {
            if self.try_accept_zero_window_probe_ack(segment, options, acknowledgment, now_ms) {
                return Ok(());
            }
            // RFC 9293, synchronized states: advertise the current sequence edges.
            self.queue_challenge_ack(now_ms);
            return Err(TcpFlowError::InvalidPacket);
        }
        self.maybe_refresh_timestamp(segment, options);
        if self.recover_seq.is_some_and(|recover| recover.is_before_or_equal(acknowledgment)) {
            self.recover_seq = None;
            if self.recovery_active { self.rack_tlp.on_recovery_end(); }
            self.recovery_active = false;
        }
        // An ACK may echo zero when the transmitted timestamp clock starts or wraps.
        let echo = options.timestamp_echo.filter(|_| self.timestamps_enabled);
        let window = self.update_peer_window(segment, acknowledgment);
        if acknowledgment == self.snd_una {
            self.handle_non_advancing_ack(segment, options, window, now_ms, echo);
            return Ok(());
        }
        let completed_timed_out_syn = self.state.is_half_open() && self.rto.rto_ms() > INITIAL_RTO_MS;
        self.duplicate_acks = 0; self.snd_una = acknowledgment;
        if self.unordered_flight_through.is_some_and(|end| end.is_before_or_equal(acknowledgment)) {
            self.unordered_flight_through = None;
        }
        self.recovery_inflight_acks = 0;
        self.rack_tlp.note_cumulative_ack(acknowledgment);
        let mut delivery = self.update_scoreboard(segment, &options.sacks, acknowledgment, now_ms, echo);
        let acked_recovery_head = self.recovery_active && self.classic_recovery != ClassicRecovery::Inactive && !self.uses_sack_recovery()
            && self.in_flight.front().is_some_and(|sent| sent.end().is_before_or_equal(acknowledgment));
        let retained_before_ack = self.in_flight_bytes;
        let (newly_unsacked_acked, rtt_candidate) = self.drain_cumulatively_acked(acknowledgment, now_ms, echo, &mut delivery);
        let acknowledged_bytes = retained_before_ack.saturating_sub(self.in_flight_bytes);
        // Advancing past SYN or FIN also ends the previous unacknowledged interval.
        self.retransmission_since_ms = None;
        self.peer_scoreboard.remove_acked(acknowledgment);
        let recovery_progress = acknowledged_bytes > 0 && self.sack_delivery_history.is_some();
        if let Some(credited) = &mut self.sack_delivery_history {
            credited.remove_acked(acknowledgment);
            // Bounded tables may accept different ranges when either fills. Keep
            // credit history until switching to the confirmation table is lossless.
            if credited.ranges() == self.peer_scoreboard.ranges() {
                self.sack_delivery_history = None;
            }
        }
        // An ambiguous ACK advances the sequence and preserves the current RTO.
        if let Some(rtt) = rtt_candidate {
            self.rto.sample(rtt);
            self.rack_tlp.note_rtt_sample();
        }
        // Retain the SYN RTT estimate, then set the initial data timer (RFC 6298 §5.7).
        if completed_timed_out_syn { self.rto.begin_data_after_syn_timeout(); }
        let total_delivered = newly_unsacked_acked.saturating_add(delivery.newly_sacked);
        if total_delivered > 0 {
            self.note_delivery(&delivery, total_delivered, now_ms, rtt_candidate);
        }
        if acknowledged_bytes != 0 {
            // RFC 9438 uses newly cumulatively acknowledged payload for its ACK
            // clock. A SACK can report delivery before the cumulative ACK arrives.
            if let FlowController::Cubic(controller) = &mut self.congestion {
                let sample = RateSample { rtt: self.rto.srtt_ms().unwrap_or(1), ..RateSample::default() };
                controller.on_ack_with_rtt_sample(now_ms, acknowledged_bytes, &sample, rtt_candidate);
            }
            self.congestion.on_cumulative_ack(acknowledgment, self.snd_nxt, rtt_candidate);
        }
        let repaired_tail = self.rack_tlp.take_repaired_tail(acknowledgment);
        let retransmitted = self.continue_partial_repair(now_ms) || self.detect_rack_losses(now_ms)
            || self.continue_classic_repair(acked_recovery_head, now_ms);
        if repaired_tail && !self.recovery_active && !retransmitted {
            self.congestion.on_congestion(now_ms);
        }
        if (total_delivered > 0 || recovery_progress) && self.peer_window != 0 && self.recovery_active && !retransmitted
            && self.congestion.congestion_window() == usize::MAX {
            self.retransmit_first(now_ms, false);
        }
        if self.in_flight.is_empty() {
            self.unordered_flight_through = None;
            self.note_idle_if_send_queue_empty(now_ms);
            if self.recovery_active { self.rack_tlp.on_recovery_end(); }
            self.recovery_active = false;
            self.recover_seq = None;
        }
        if window.grew || total_delivered > 0 || acknowledged_bytes != 0 {
            self.queue_event(TcpEvent::WriteReady);
        }
        // Cumulative progress restarts the RTO. Cap the new probe against that deadline.
        self.retransmit_deadline = self.in_flight.front().map(|_| self.rto.deadline_after(now_ms));
        if !self.recovery_active && self.peer_scoreboard.ranges().is_empty() && !self.in_flight.is_empty() {
            self.schedule_tlp(now_ms);
        } else {
            self.rack_tlp.tlp_deadline = None;
            if self.in_flight.is_empty() { self.rack_tlp.rack_deadline = None; }
        }
        self.finish_advancing_ack(acknowledged_bytes);
        Ok(())
    }

    fn note_delivery(&mut self, delivery: &SackDelivery, bytes: usize, now_ms: u64, rtt: Option<u64>) {
        let meta = delivery.latest_meta.unwrap_or_else(|| self.delivery_rate.snapshot(now_ms));
        let sample = self.delivery_rate.on_ack(meta, now_ms, self.rto.srtt_ms().unwrap_or(1), bytes, None);
        self.congestion.on_bbr_delivery(now_ms, bytes, &sample, rtt, || {
            let sacked = self.peer_scoreboard.bytes_between(self.snd_una, self.snd_nxt);
            FlightDelivery {
                in_flight: self.in_flight_bytes.saturating_sub(sacked),
                delivered: self.delivery_rate.delivered_bytes(),
                prior_delivered: delivery.latest_meta.map(|sent| sent.delivered_bytes),
            }
        });
    }

    #[inline]
    fn handle_non_advancing_ack(&mut self, segment: &TcpSegment<'_>, options: &PeerOptions,
        window: PeerWindowUpdate, now_ms: u64, echo: Option<u32>,
    ) {
        let acknowledgment = self.snd_una;
        debug_assert_eq!(SeqNum(segment.acknowledgment), acknowledgment);
        if window.grew { self.queue_event(TcpEvent::WriteReady); }
        if self.finish_receiver_only_ack(segment, options) { return; }
        let same_window_ack = segment.payload.is_empty()
            && !segment.flags.contains(TcpFlags::SYN)
            && !segment.flags.contains(TcpFlags::FIN)
            && window.same_advertisement;
        if same_window_ack && matches!(options.sacks, SackOptions::Absent) {
            self.rack_tlp.dismiss_duplicate_tail(acknowledgment, None);
        }
        let duplicate = same_window_ack && !self.in_flight.is_empty() && self.peer_window != 0;
        if duplicate { self.duplicate_acks = self.duplicate_acks.saturating_add(1); }
        let delivery = self.update_scoreboard(segment, &options.sacks, acknowledgment, now_ms, echo);
        if delivery.newly_sacked > 0 {
            self.note_delivery(&delivery, delivery.newly_sacked, now_ms, None);
        }
        let rack_guided = self.uses_sack_recovery() && self.congestion.congestion_window() != usize::MAX
            && (self.reordering_seen || !self.peer_scoreboard.ranges().is_empty());
        // Without SACK, duplicate ACKs below recover carry no new loss evidence.
        if duplicate && !rack_guided && (self.uses_sack_recovery() || !self.recovery_active) && self.duplicate_acks == 3 {
            self.retransmit_first(now_ms, false);
        }
        let repaired = (window.grew && self.continue_partial_repair(now_ms)) || self.detect_rack_losses(now_ms);
        if window.grew && !repaired {
            self.continue_classic_repair(false, now_ms);
        }
        if self.recovery_active && duplicate { self.recovery_inflight_acks = self.duplicate_acks; }
        if self.recovery_active || !self.peer_scoreboard.ranges().is_empty() {
            self.rack_tlp.tlp_deadline = None;
        }
    }

    fn try_accept_zero_window_probe_ack(&mut self, segment: &TcpSegment<'_>, options: &PeerOptions,
        acknowledgment: SeqNum, now_ms: u64,
    ) -> bool {
        if !self.zero_window_probe_pending || !self.in_flight.is_empty()
            || self.send_queue.is_empty() || acknowledgment != self.snd_nxt.advance(1)
        {
            return false;
        }
        self.maybe_refresh_timestamp(segment, options);
        if !self.send_queue.advance_accepted_probe() { return false; }
        self.zero_window_probe_pending = false;
        self.send_queue_bytes = self.send_queue_bytes.saturating_sub(1);
        self.snd_nxt = acknowledgment;
        self.snd_una = acknowledgment;
        self.rack_tlp.note_cumulative_ack(acknowledgment);
        self.duplicate_acks = 0;
        let _ = self.update_peer_window(segment, acknowledgment);
        self.delivery_rate.on_ack(
            self.delivery_rate.snapshot(now_ms), now_ms, self.rto.srtt_ms().unwrap_or(1), 1, None,
        );
        self.note_idle_if_send_queue_empty(now_ms);
        self.queue_event(TcpEvent::WriteReady);
        self.persist_backoff_ms = INITIAL_PERSIST_BACKOFF_MS;
        self.persist_since_ms = None;
        let remaining = self.memory.reserved().saturating_sub(1);
        debug_assert_eq!(remaining, self.tracked_memory());
        self.memory.shrink_to(remaining);
        true
    }

    fn note_idle_if_send_queue_empty(&mut self, now_ms: u64) {
        debug_assert!(self.in_flight.is_empty());
        if self.send_queue.is_empty() {
            self.congestion.on_send_idle(now_ms);
            self.schedule_send_storage_reclaim(now_ms);
        }
    }

    fn finish_advancing_ack(&mut self, acknowledged_bytes: usize) {
        match self.state {
            TcpState::FinWait1 if self.fin_sent && self.snd_una == self.snd_nxt => {
                self.state = TcpState::FinWait2;
                self.persist_deadline = None;
                self.persist_since_ms = None;
                self.zero_window_probe_pending = false;
                if self.orphan_close_deadline.is_some() {
                    self.fin_wait_2_deadline = NonZeroU64::new(self.clock_ms.saturating_add(FIN_WAIT_2_TIMEOUT_MS));
                }
            }
            TcpState::Closing if self.fin_sent && self.snd_una == self.snd_nxt => {
                self.enter_time_wait();
                return;
            }
            TcpState::LastAck if self.fin_sent && self.snd_una == self.snd_nxt => {
                self.mark_last_ack_complete();
                self.state = TcpState::Closed;
                self.finish_terminal_storage_and_timers();
                self.queue_event(TcpEvent::Closed);
            }
            _ => {}
        }
        let remaining = self.memory.reserved().saturating_sub(acknowledged_bytes);
        debug_assert_eq!(remaining, self.tracked_memory());
        if acknowledged_bytes != 0 {
            self.memory.shrink_to(remaining);
        }
    }

    fn update_peer_window(&mut self, segment: &TcpSegment<'_>, acknowledgment: SeqNum) -> PeerWindowUpdate {
        let previous_window = self.peer_window;
        let sequence = SeqNum(segment.sequence);
        let newer = self.snd_wl1.is_before(sequence)
            || (sequence == self.snd_wl1 && self.snd_wl2.is_before_or_equal(acknowledgment));
        let shift = if segment.flags.contains(TcpFlags::SYN) { 0 } else { self.peer_window_scale.unwrap_or(0) };
        let next_window = u32::from(segment.window) << shift;
        if newer {
            self.snd_wl1 = sequence;
            self.snd_wl2 = acknowledgment;
            self.peer_window = next_window;
            if next_window == 0 && (self.persist_deadline.is_some() || !self.in_flight.is_empty()) {
                // A valid zero-window reply demonstrates that the receiver is alive.
                self.retransmission_since_ms = Some(self.clock_ms);
            }
        }
        // A reordered advertisement may leave peer_window unchanged while carrying
        // a different window on the wire. Such an ACK is not a duplicate.
        PeerWindowUpdate { same_advertisement: next_window == previous_window, grew: self.peer_window > previous_window }
    }

    fn finish_receiver_only_ack(&mut self, segment: &TcpSegment<'_>, options: &PeerOptions) -> bool {
        if segment.payload.is_empty()
            || !self.in_flight.is_empty()
            || self.recovery_active
            || !self.peer_scoreboard.ranges().is_empty()
            || !matches!(options.sacks, SackOptions::Absent)
        {
            return false;
        }
        // The ordinary RACK check would find no packet to retransmit.
        self.rack_tlp.rack_deadline = None;
        true
    }

    fn drain_cumulatively_acked(&mut self, acknowledgment: SeqNum, now_ms: u64, timestamp_echo: Option<u32>,
        delivery: &mut SackDelivery,
    ) -> (usize, Option<u64>) {
        let mut newly_unsacked_acked = 0_usize;
        let mut acked_payload_bytes = 0_usize;
        let mut rtt_candidate = None;
        let mut acknowledged_retransmission = false;
        let mut shrink_allocation = false;
        while let Some(front) = self.in_flight.front_mut() {
            let end = front.end();
            if end.is_before_or_equal(acknowledgment) {
                let confirmed_bytes = self.peer_scoreboard.bytes_between(front.sequence, end);
                let was_sacked = confirmed_bytes != 0 && confirmed_bytes == front.wire_len();
                let sacked_bytes = self.sack_delivery_history.as_ref().map_or(confirmed_bytes,
                    |history| history.bytes_between(front.sequence, end));
                let done = self.in_flight.pop_front();
                if let Some(done) = done {
                    if done.allocation.is_end() { shrink_allocation = false; }
                    else if done.allocation.needs_shrink() { shrink_allocation = true; }
                    acknowledged_retransmission |= done.retransmissions != 0;
                    acked_payload_bytes = acked_payload_bytes.saturating_add(done.payload.len());
                    if !was_sacked && delivery.note_rack_delivery(&mut self.rack_tlp, &done, now_ms, timestamp_echo) {
                        self.note_rack_reordering();
                    }
                    let newly_unsacked = done.payload.len().saturating_sub(sacked_bytes);
                    newly_unsacked_acked = newly_unsacked_acked.saturating_add(newly_unsacked);
                    if newly_unsacked > 0 { delivery.note_segment(&done); }
                    if !was_sacked && let Some(rtt) = acknowledged_rtt_ms(&done, timestamp_echo, now_ms) {
                        rtt_candidate = Some(rtt);
                    }
                }
            } else if front.sequence.is_before(acknowledgment) && !front.payload.is_empty() {
                let consumed = usize::try_from(front.sequence.distance_to(acknowledgment).unwrap_or(0)).unwrap_or(usize::MAX);
                if consumed < front.payload.len() {
                    // A queued persist peek can precede the first ordinary transmission.
                    // An ACK for just that byte needs a timestamp to identify the send.
                    let probe_only = consumed == 1 && front.first_byte_was_probed();
                    acknowledged_retransmission |= front.retransmissions != 0 || probe_only;
                    acked_payload_bytes = acked_payload_bytes.saturating_add(consumed);
                    let credited = self.sack_delivery_history.as_deref().unwrap_or(&self.peer_scoreboard);
                    let newly_unsacked = consumed.saturating_sub(credited.bytes_between(front.sequence, acknowledgment));
                    newly_unsacked_acked = newly_unsacked_acked.saturating_add(newly_unsacked);
                    if newly_unsacked > 0 && let Some(rtt) = acknowledged_rtt_ms(front, timestamp_echo, now_ms) {
                        rtt_candidate = Some(rtt);
                    }
                    let previous_len = front.payload.len();
                    front.payload.advance(consumed);
                    if !shrink_allocation {
                        shrink_allocation = front.allocation.acknowledge_prefix(&mut front.payload, previous_len, consumed);
                    }
                    front.mark_first_byte_probed(false);
                    front.sequence = acknowledgment;
                    front.probe_packet_len = 0;
                    // A partial ACK trims only the prefix, so the end stays fixed.
                    debug_assert_eq!(front.end(), front.sequence.advance(front.wire_len()));
                    if newly_unsacked > 0 { delivery.note_segment(front); }
                }
                break;
            } else { break; }
        }
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(acked_payload_bytes);
        if shrink_allocation { self.compact_acked_allocation(); }
        // One cumulative ACK can release a retransmitted hole and later original packets.
        // Without an echoed timestamp the arrival that triggered that ACK is ambiguous.
        if acknowledged_retransmission && timestamp_echo.is_none() { rtt_candidate = None; }
        (newly_unsacked_acked, rtt_candidate)
    }

    fn update_scoreboard(&mut self, segment: &TcpSegment<'_>, sacks: &SackOptions, acknowledgment: SeqNum, now_ms: u64,
        timestamp_echo: Option<u32>,
    ) -> SackDelivery {
        let mut delivery = SackDelivery::default();
        if matches!(sacks, SackOptions::Absent) { return delivery; }
        let mut changed_start = self.in_flight.len();
        let mut changed_end = 0;
        let mut apply = |blocks: &[SackBlock]| {
            let dsack = sack_reports_duplicate(blocks, acknowledgment, self.snd_nxt);
            if dsack && let Some(block) = blocks.first() {
                self.sack_permissions |= Self::SACK_FEEDBACK_SEEN;
                self.note_reordering(SeqRange { left: SeqNum(block.left), right: SeqNum(block.right) }, acknowledgment);
            }
            for block in blocks.iter().skip(usize::from(dsack)) {
                let range = SeqRange { left: SeqNum(block.left), right: SeqNum(block.right) };
                if !range.is_valid() || range.right.is_before_or_equal(acknowledgment)
                    || self.snd_nxt.is_before(range.right)
                {
                    continue;
                }
                let left = if range.left.is_before(acknowledgment) { acknowledgment } else { range.left };
                let range = SeqRange { left, ..range };
                let first = self.in_flight.partition_point(|sent| sent.end().is_before_or_equal(range.left));
                let last = self.in_flight.partition_point(|sent| sent.sequence.is_before(range.right));
                let keeps_delivery_history = self.sack_delivery_history.is_some();
                if keeps_delivery_history && let Some(update) = self.peer_scoreboard.prepare_update(range) {
                    // A fresh confirmation after RTO supplies RACK timing even
                    // when these payload bytes were already credited earlier.
                    for (offset, sent) in self.in_flight.range_mut(first..last).enumerate() {
                        if sent.payload.is_empty() { continue; }
                        let left = if sent.sequence.is_before(range.left) { range.left } else { sent.sequence };
                        let right = if range.right.is_before(sent.end()) { range.right } else { sent.end() };
                        let covered = usize::try_from(left.distance_to(right).unwrap_or(0)).unwrap_or(usize::MAX);
                        if covered > update.bytes_already_sacked(left, right) {
                            sent.newly_sacked = true;
                            changed_start = changed_start.min(first + offset);
                            changed_end = changed_end.max(first + offset + 1);
                        }
                    }
                    update.commit();
                }
                let credited = self.sack_delivery_history.as_deref_mut().unwrap_or(&mut self.peer_scoreboard);
                let Some(update) = credited.prepare_update(range) else { continue; };
                for (offset, sent) in self.in_flight.range_mut(first..last).enumerate() {
                    if sent.payload.is_empty() { continue; }
                    let left = if sent.sequence.is_before(range.left) { range.left } else { sent.sequence };
                    let right = if range.right.is_before(sent.end()) { range.right } else { sent.end() };
                    let Some(covered) = left.distance_to(right) else { continue };
                    if covered == 0 { continue; }
                    let already_sacked = update.bytes_already_sacked(left, right);
                    let newly_sacked = usize::try_from(covered).unwrap_or(usize::MAX).saturating_sub(already_sacked);
                    if newly_sacked > 0 {
                        delivery.newly_sacked = delivery.newly_sacked.saturating_add(newly_sacked);
                        delivery.note_segment(sent);
                        if !keeps_delivery_history {
                            sent.newly_sacked = true;
                            changed_start = changed_start.min(first + offset);
                            changed_end = changed_end.max(first + offset + 1);
                        }
                    }
                }
                update.commit();
            }
        };
        match sacks {
            SackOptions::Absent => {}
            SackOptions::Single(blocks) => apply(blocks),
            SackOptions::Multiple => {
                for option in segment.option_iter() {
                    if let TcpOption::Sack(bytes) = option {
                        let mut blocks = SackBlocks::new();
                        if decode_sack_blocks(bytes, &mut blocks) { apply(&blocks); }
                    }
                }
            }
        }
        if changed_end == 0 { return delivery; }
        self.sack_permissions |= Self::SACK_FEEDBACK_SEEN;
        let mut reordered = false;
        for sent in self.in_flight.range_mut(changed_start..changed_end) {
            if !sent.newly_sacked { continue; }
            sent.newly_sacked = false;
            let end = sent.end();
            if self.peer_scoreboard.covers(SeqRange { left: sent.sequence, right: end }) {
                reordered |= delivery.note_rack_delivery(&mut self.rack_tlp, sent, now_ms, timestamp_echo);
            }
        }
        if reordered { self.note_rack_reordering(); }
        delivery
    }

    fn note_rack_reordering(&mut self) { self.reordering_seen = true; }

    fn note_reordering(&mut self, duplicate: SeqRange, acknowledgment: SeqNum) {
        self.reordering_seen = true;
        self.rack_tlp.dismiss_duplicate_tail(acknowledgment, Some(duplicate));
        self.rack_tlp.note_dsack(self.snd_nxt, self.rto.srtt_ms());
        if let FlowController::Cubic(controller) = &mut self.congestion {
            controller.undo_for_duplicate(duplicate, acknowledgment, self.clock_ms);
        }
    }

    fn receive_payload(&mut self, segment: &TcpSegment<'_>, source: ReceivePayloadSource<'_>, now_ms: u64) -> Result<(), TcpFlowError> {
        let receive_gap = now_ms.saturating_sub(self.last_receive_ms);
        let sparse_mobile_receive = self.bytes_read_since_growth != 0
            && receive_gap >= self.budget.delayed_ack_ms
            && segment.payload.len() <= self.effective_mss() / 2
            && self.mobile
            && self.rto.srtt_ms().is_some_and(|rtt| receive_gap > rtt.saturating_mul(2));
        if receive_gap >= BUFFER_IDLE_MS || sparse_mobile_receive {
            self.bytes_read_since_growth = 0;
        }
        self.last_receive_ms = now_ms;
        let mut sequence = SeqNum(segment.sequence);
        if segment.flags.contains(TcpFlags::SYN) { sequence = sequence.advance(1); }
        let mut payload = segment.payload;
        // FIN consumes its own sequence number, even when all preceding data fits.
        let has_fin = segment.flags.contains(TcpFlags::FIN);
        let fin_in_window = has_fin && self.receive_window_prefix(sequence.advance(payload.len()), 1).is_some();
        let mut skipped = 0;
        if sequence.is_before(self.rcv_nxt) {
            let duplicate = receive_prefix_age(sequence, self.rcv_nxt, self.budget.per_flow_max_rx_bytes.max(payload.len().saturating_add(1)))
                .ok_or(TcpFlowError::InvalidPacket)?;
            if !payload.is_empty() {
                self.pending_dsack = Some(SeqRange { left: sequence, right: sequence.advance(duplicate.min(payload.len())) });
            }
            if duplicate >= payload.len() {
                if fin_in_window && sequence.advance(payload.len()) == self.rcv_nxt { self.receive_fin(); }
                self.queue_ack(now_ms);
                return Ok(());
            }
            payload = payload.get(duplicate..).ok_or(TcpFlowError::InvalidPacket)?;
            skipped = duplicate;
            sequence = self.rcv_nxt;
        }
        let filled_receive_gap = sequence == self.rcv_nxt && !self.out_of_order.is_empty();
        let mut received_fin = false;
        let mut clipped = has_fin && !fin_in_window;
        if sequence == self.rcv_nxt {
            let room = self.receive_buffer_room();
            let credit = self.receive_credit_remaining;
            let unpressured_window = self.recv_capacity.saturating_sub(self.unread_receive_bytes());
            let allowed = if credit >= room.min(unpressured_window) {
                credit.min(room)
            } else {
                self.receive_window_bytes().max(credit).min(room)
            };
            if payload.len() > allowed {
                if allowed == 0 {
                    self.queue_ack(now_ms);
                    return Ok(());
                }
                payload = payload.get(..allowed).ok_or(TcpFlowError::InvalidPacket)?;
                clipped = true;
            }
            if !payload.is_empty() {
                let reserved = match self.reserve_in_order_bytes(payload.len()) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.queue_ack(now_ms);
                        return Err(error);
                    }
                };
                if reserved < payload.len() {
                    clipped = true;
                    payload = &payload[..reserved];
                }
                self.buffer_in_order_payload(payload, source, skipped);
                self.full_segments_since_ack = self.full_segments_since_ack.saturating_add(1);
            }
            if fin_in_window && !clipped {
                self.receive_fin();
                received_fin = true;
            }
            if filled_receive_gap && !received_fin { received_fin |= self.drain_out_of_order(); }
        } else if let Some(allowed) = self.receive_window_prefix(sequence, payload.len()) {
            let fin = fin_in_window && allowed == payload.len();
            payload = payload.get(..allowed).ok_or(TcpFlowError::InvalidPacket)?;
            let stored = self.insert_out_of_order(sequence, payload, source, fin);
            self.recent_ooo_sequence = sequence;
            self.full_segments_since_ack = 0;
            self.queue_ack(now_ms);
            return stored;
        } else {
            self.queue_ack(now_ms);
            return Ok(());
        }
        if self.budget.delayed_ack_ms == 0 || clipped || received_fin || self.full_segments_since_ack >= 2
            || !self.out_of_order.is_empty() || filled_receive_gap
        {
            self.full_segments_since_ack = 0;
            self.queue_ack(now_ms);
        } else {
            self.defer_ack(now_ms.saturating_add(self.budget.delayed_ack_ms));
        }
        Ok(())
    }

    fn reserve_in_order_bytes(&mut self, wanted: usize) -> Result<usize, TcpFlowError> {
        let result = self.reserve_receive_bytes(wanted, true);
        if result.is_ok() || self.out_of_order_bytes == 0 { return result; }

        // At the hard limit, an unreadable tail must not prevent the missing
        // prefix from becoming readable. Reuse the tail's existing lease so
        // another shard cannot take the released capacity before this copy.
        while let Some(tail) = self.out_of_order.pop_back() {
            let bytes = tail.payload.len();
            if bytes == 0 { continue; }
            self.out_of_order_bytes -= bytes;
            self.memory.release_ooo(bytes);
            let usable = wanted.min(bytes);
            self.memory.shrink_to(self.tracked_memory().saturating_add(usable));
            self.rebuild_scoreboard();
            return Ok(usable);
        }
        result
    }

    fn receive_window_prefix(&self, sequence: SeqNum, payload_len: usize) -> Option<usize> {
        let distance = usize::try_from(self.rcv_nxt.distance_to(sequence)?).ok()?;
        let advertised = usize::try_from(self.rcv_nxt.distance_to(self.last_advertised_edge).unwrap_or(0)).unwrap_or(usize::MAX);
        let window = advertised.max(self.receive_credit_remaining).min(self.budget.per_flow_max_rx_bytes);
        if distance >= window { return None; }
        Some(payload_len.min(window - distance))
    }

    fn receive_buffer_room(&self) -> usize {
        self.budget.per_flow_max_rx_bytes
            .saturating_sub(self.unread_receive_bytes().saturating_add(self.out_of_order_bytes))
    }

    fn advance_receive_sequence(&mut self, length: usize) {
        self.rcv_nxt = self.rcv_nxt.advance(length);
        self.receive_credit_remaining = self.receive_credit_remaining.saturating_sub(length);
    }

    pub(super) fn buffer_received_payload(&mut self, payload: Bytes) {
        let length = payload.len();
        self.recv_buffer.push_back(payload);
        self.note_buffered_receive(length);
    }

    fn buffer_in_order_payload(&mut self, payload: &[u8], source: ReceivePayloadSource<'_>, skipped: usize) {
        if payload.len() <= SMALL_RECEIVE_CHUNK_BYTES
            && self.recv_buffer.try_append_small(source.payload_slice(payload, skipped))
        {
            self.note_buffered_receive(payload.len());
        } else {
            self.buffer_received_payload(source.into_bytes(payload, skipped));
        }
    }

    fn note_buffered_receive(&mut self, length: usize) {
        let newly_readable = self.recv_buffer_bytes == 0;
        self.recv_buffer_bytes = self.recv_buffer_bytes.saturating_add(length);
        self.advance_receive_sequence(length);
        if !self.read_ready_on_edge || newly_readable {
            self.queue_event(TcpEvent::ReadReady);
        }
    }

    fn insert_out_of_order(&mut self, sequence: SeqNum, payload: &[u8], source: ReceivePayloadSource<'_>, fin: bool) -> Result<(), TcpFlowError> {
        if self.memory.pressure() == MemoryPressure::Critical {
            return Ok(());
        }
        let end = sequence.advance(payload.len() + usize::from(fin));
        if self.out_of_order.back().is_none_or(|tail| tail.end.is_before_or_equal(sequence)) {
            return self.store_out_of_order(self.out_of_order.len(), sequence, payload, source, fin);
        }
        let first = self.out_of_order.partition_point(|segment| segment.end.is_before_or_equal(sequence));
        if self.out_of_order.get(first).is_none_or(|segment| end.is_before_or_equal(segment.sequence)) {
            return self.store_out_of_order(first, sequence, payload, source, fin);
        }

        // A retransmission may have new segment boundaries. Keep the first copy
        // of overlapping bytes and reserve only the gaps, including a trailing FIN.
        let payload = source.payload_slice(payload, 0);
        let mut cursor = sequence;
        let mut first_duplicate = None;
        while cursor.is_before(end) {
            let next = self.out_of_order.partition_point(|segment| segment.end.is_before_or_equal(cursor));
            let following = self.out_of_order.get(next);
            if let Some(existing) = following && existing.sequence.is_before_or_equal(cursor) {
                let right = if existing.end.is_before(end) { existing.end } else { end };
                first_duplicate.get_or_insert(SeqRange { left: cursor, right });
                cursor = right;
                continue;
            }
            let right = following.map_or(end, |segment| if segment.sequence.is_before(end) { segment.sequence } else { end });
            let start = sequence.distance_to(cursor).ok_or(TcpFlowError::InvalidPacket)? as usize;
            let stop = sequence.distance_to(right).ok_or(TcpFlowError::InvalidPacket)? as usize;
            self.store_out_of_order(next, cursor, &payload[start..stop.min(payload.len())],
                ReceivePayloadSource::Borrowed, fin && end == right)?;
            cursor = right;
        }
        self.pending_dsack = first_duplicate;
        Ok(())
    }

    fn store_out_of_order(&mut self, position: usize, sequence: SeqNum, payload: &[u8],
        source: ReceivePayloadSource<'_>, fin: bool,
    ) -> Result<(), TcpFlowError> {
        let room = self.receive_buffer_room();
        let fin = fin && payload.len() <= room;
        let payload = &payload[..room.min(payload.len())];
        if payload.is_empty() && !fin { return Ok(()); }
        let end = sequence.advance(payload.len() + usize::from(fin));
        let queue_len = self.out_of_order.len();
        let follows_tail = position == queue_len;
        let append = position.checked_sub(1).and_then(|index| self.out_of_order.get(index)).is_some_and(|segment| {
            if segment.end != sequence { return false; }
            let length = segment.payload.len();
            segment.sequence.advance(length) == segment.end
                && length.saturating_add(payload.len()) <= self.profile.initial_rx_bytes
        });
        if !append && queue_len >= self.profile.max_ooo_segments_per_flow {
            return Ok(());
        }
        self.reserve_growth(payload.len())?;
        if !self.memory.try_grow_ooo(payload.len(), self.profile.max_ooo_bytes_global) {
            self.sync_memory();
            return Ok(());
        }
        self.out_of_order_bytes = self.out_of_order_bytes.saturating_add(payload.len());
        if append {
            let segment = &mut self.out_of_order[position - 1];
            if !payload.is_empty() {
                segment.payload.append(source.payload_slice(payload, 0));
            }
            segment.end = end;
        } else {
            let payload = source.into_bytes(payload, 0);
            self.out_of_order.insert(position, ReceivedSegment {
                sequence, end, payload: ReceivedPayload::Shared(payload),
            });
        }
        if follows_tail {
            self.scoreboard.append_sorted_range(SeqRange { left: sequence, right: end });
        } else if position == 0 {
            self.scoreboard.prepend_disjoint_range(SeqRange { left: sequence, right: end });
        } else {
            self.rebuild_scoreboard();
        }
        Ok(())
    }

    fn drain_out_of_order(&mut self) -> bool {
        let mut received_fin = false;
        let mut reclaimed = false;
        let mut drained_bytes = 0_usize;
        while let Some(trim) = self.out_of_order.front()
            .and_then(|segment| segment.sequence.distance_to(self.rcv_nxt))
        {
            let Some(segment) = self.out_of_order.pop_front() else { break };
            let length = segment.payload.len();
            let contains_fin = segment.sequence.advance(length) != segment.end;
            let trim = usize::try_from(trim).unwrap_or(usize::MAX);
            self.out_of_order_bytes = self.out_of_order_bytes.saturating_sub(length);
            drained_bytes = drained_bytes.saturating_add(length);
            reclaimed |= trim != 0;
            if trim < length {
                let mut payload = segment.payload.into_bytes();
                if trim != 0 {
                    payload.advance(trim);
                    compact_reduced_tail(&mut payload, length);
                }
                self.buffer_received_payload(payload);
            }
            if contains_fin && trim <= length {
                self.memory.release_ooo(drained_bytes);
                drained_bytes = 0;
                self.receive_fin();
                received_fin = true;
                break;
            }
        }
        self.memory.release_ooo(drained_bytes);
        if reclaimed { self.sync_memory(); }
        if let Some(first) = self.out_of_order.front() {
            if !self.scoreboard.retain_complete_suffix(first.sequence) {
                self.rebuild_scoreboard();
            }
        } else {
            self.scoreboard.clear();
        }
        if self.out_of_order.capacity() >= 32 && self.out_of_order.capacity() > self.out_of_order.len().saturating_mul(2) {
            self.receive_shrink_deadline.get_or_insert(BUFFER_IDLE_DURATION.saturating_add(self.last_receive_ms));
        }
        received_fin
    }

    fn rebuild_scoreboard(&mut self) {
        self.scoreboard.rebuild_from_sorted(self.out_of_order.iter()
            .map(|segment| SeqRange { left: segment.sequence, right: segment.end }));
    }

    fn receive_fin(&mut self) {
        self.advance_receive_sequence(1);
        match self.state {
            TcpState::Established => {
                self.state = TcpState::CloseWait;
                self.clear_out_of_order();
                self.sync_memory();
            }
            TcpState::FinWait1 => {
                if self.fin_sent && self.snd_una == self.snd_nxt {
                    self.enter_time_wait();
                } else {
                    self.state = TcpState::Closing;
                    self.clear_out_of_order();
                    self.sync_memory();
                }
            }
            TcpState::FinWait2 => self.enter_time_wait(),
            _ => return,
        }
        self.queue_event(TcpEvent::PeerClosed);
    }

    fn enter_time_wait(&mut self) {
        self.state = TcpState::TimeWait;
        self.finish_terminal_storage_and_timers();
        self.sync_memory();
        self.queue_event(TcpEvent::Closed);
    }
}
fn sack_reports_duplicate(blocks: &[SackBlock], acknowledgment: SeqNum, sent_end: SeqNum) -> bool {
    let Some(first) = blocks.first() else { return false; };
    let first = SeqRange { left: SeqNum(first.left), right: SeqNum(first.right) };
    if !first.is_valid() { return false; }
    // RFC 2883 section 5 compares the entire block with the ACK in this packet.
    // Both endpoints must have a defined position on the same side of that ACK.
    if first.left.distance_to(acknowledgment).is_some() && first.right.distance_to(acknowledgment).is_some() {
        return true;
    }
    let Some((start, end)) = acknowledgment.distance_to(first.left).zip(acknowledgment.distance_to(first.right)) else {
        return false;
    };
    let Some(sent) = acknowledgment.distance_to(sent_end) else { return false; };
    blocks.get(1).is_some_and(|second| {
        let Some((left, right)) = acknowledgment.distance_to(SeqNum(second.left))
            .zip(acknowledgment.distance_to(SeqNum(second.right))) else { return false; };
        // Offsets share one origin, so containment cannot reverse at half-space.
        // The covering block must also fit in the data actually transmitted.
        left <= start && start < end && end <= right && right <= sent
    })
}

// The peer can identify the transmission even when its receive buffer accepted only a prefix.
fn acknowledged_rtt_ms(segment: &SentSegment, echo: Option<u32>, now_ms: u64) -> Option<u64> {
    let sent_at = match echo {
        Some(value) if value == low_u32(segment.last_sent_ms) => segment.last_sent_ms,
        Some(value) if value == low_u32(segment.first_sent_ms) => segment.first_sent_ms,
        None if segment.retransmissions == 0 => segment.first_sent_ms,
        _ => return None,
    };
    let elapsed = now_ms.saturating_sub(sent_at);
    (elapsed <= 60_000).then_some(elapsed)
}

pub(super) fn parse_peer_options(segment: &TcpSegment<'_>) -> Result<PeerOptions, TcpFlowError> {
    let options = segment.options;
    if options.len() == 12 && options.starts_with(&[1, 1, 8, 10]) {
        let value = u32::from_be_bytes([options[4], options[5], options[6], options[7]]);
        let echo_reply = u32::from_be_bytes([options[8], options[9], options[10], options[11]]);
        return Ok(PeerOptions {
            timestamps: true, timestamp_value: Some(value), timestamp_echo: Some(echo_reply),
            ..PeerOptions::default()
        });
    }
    let mut result = PeerOptions::default();
    let mut iterator = segment.option_iter();
    for option in iterator.by_ref() {
        match option {
            TcpOption::Mss(mss) => result.mss = Some(mss),
            TcpOption::WindowScale(shift) if shift <= 14 => result.window_scale = Some(shift),
            TcpOption::WindowScale(_) => result.window_scale = Some(14),
            TcpOption::Timestamp { value, echo_reply } => {
                result.timestamps = true; result.timestamp_value = Some(value); result.timestamp_echo = Some(echo_reply);
            }
            TcpOption::SackPermitted => result.sack_permitted = true,
            TcpOption::Sack(bytes) => {
                let mut blocks = SackBlocks::new();
                if !decode_sack_blocks(bytes, &mut blocks) { return Err(TcpFlowError::InvalidPacket); }
                result.sacks = if matches!(result.sacks, SackOptions::Absent) { SackOptions::Single(blocks) }
                    else { SackOptions::Multiple };
            }
            TcpOption::End | TcpOption::Nop | TcpOption::Unknown { .. } => {}
        }
    }
    if iterator.is_valid() { Ok(result) } else { Err(TcpFlowError::InvalidPacket) }
}

#[derive(Clone, Copy)]
struct PeerWindowUpdate {
    same_advertisement: bool,
    grew: bool,
}

fn timestamp_is_older(candidate: u32, reference: u32) -> bool {
    #[allow(
        clippy::cast_possible_wrap,
        reason = "RFC 7323 PAWS timestamp comparison intentionally reinterprets wrapping u32 difference as signed i32."
    )]
    let difference = candidate.wrapping_sub(reference) as i32;
    difference < 0
}

fn receive_prefix_age(sequence: SeqNum, expected: SeqNum, limit: usize) -> Option<usize> {
    let age = usize::try_from(sequence.distance_to(expected)?).ok()?;
    (age <= limit).then_some(age)
}

#[cfg(test)]
mod receive_prefix_tests {
    use super::*;

    #[test]
    fn receive_prefix_requires_a_defined_bounded_distance_even_across_wrap() {
        let next = SeqNum(1);
        assert_eq!(receive_prefix_age(SeqNum(u32::MAX), next, 2), Some(2));
        assert_eq!(receive_prefix_age(SeqNum(u32::MAX), next, 1), None);
        assert_eq!(receive_prefix_age(next + (1 << 31), next, usize::MAX), None);
    }
}
