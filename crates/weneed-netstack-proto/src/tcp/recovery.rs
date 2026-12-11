// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};

pub(super) const INITIAL_RTO_MS: u64 = 300;
const MIN_RTO_MS: NonZeroU16 = NonZeroU16::MIN.saturating_add(199);
const RTT_FIXED_POINT_BITS: u32 = 8;
const RTT_FIXED_POINT: u32 = 1 << RTT_FIXED_POINT_BITS;

#[allow(
    clippy::struct_field_names,
    reason = "Field names follow standard RFC 6298 TCP retransmission terminology (SRTT, RTTVAR, RTO)."
)]
#[derive(Clone, Copy, Debug)]
pub struct RtoEstimator {
    srtt_q8: Option<NonZeroU32>,
    rttvar_q8: u32,
    rto_ms: NonZeroU16,
}

impl Default for RtoEstimator {
    fn default() -> Self {
        Self { srtt_q8: None, rttvar_q8: 0, rto_ms: Self::bounded_rto(INITIAL_RTO_MS) }
    }
}

impl RtoEstimator {
    pub(crate) const fn variation_ms(self) -> u64 { (self.rttvar_q8 / RTT_FIXED_POINT) as u64 }

    #[must_use]
    pub const fn rto_ms(&self) -> u64 {
        self.rto_ms.get() as u64
    }

    pub(crate) fn deadline_after(self, now_ms: u64) -> NonZeroU64 {
        NonZeroU64::from(self.rto_ms).saturating_add(now_ms)
    }

    #[must_use]
    pub const fn srtt_ms(&self) -> Option<u64> {
        match self.srtt_q8 {
            Some(srtt) => Some(((srtt.get() + RTT_FIXED_POINT / 2) / RTT_FIXED_POINT) as u64),
            None => None,
        }
    }

    pub fn sample(&mut self, rtt_ms: u64) {
        let rtt = u16::try_from(rtt_ms.clamp(1, 60_000)).unwrap_or(60_000);
        let rtt_q8 = u32::from(rtt) * RTT_FIXED_POINT;
        if let Some(srtt) = self.srtt_q8 {
            let srtt_q8 = srtt.get();
            if srtt_q8 == rtt_q8 && self.rttvar_q8 == 0 {
                self.rto_ms = Self::bounded_rto(u64::from(rtt) + 1);
                return;
            }
            let delta = srtt_q8.abs_diff(rtt_q8);
            self.rttvar_q8 = (3 * self.rttvar_q8 + delta) / 4;
            let smoothed = (7 * srtt_q8 + rtt_q8) / 8;
            self.srtt_q8 = NonZeroU32::new(smoothed);
        } else {
            self.srtt_q8 = NonZeroU32::new(rtt_q8);
            self.rttvar_q8 = rtt_q8 / 2;
        }
        self.recompute();
    }

    pub fn back_off(&mut self) {
        self.rto_ms = Self::bounded_rto(self.rto_ms().saturating_mul(2));
    }

    // RFC 6298 §5.7: allow a full RTT for data following a SYN timeout.
    pub(super) fn begin_data_after_syn_timeout(&mut self) {
        self.rto_ms = self.rto_ms.max(Self::bounded_rto(3_000));
    }

    pub fn reset_backoff(&mut self) {
        if self.rto_ms.get() == 200 { return; }
        self.recompute();
    }

    fn recompute(&mut self) {
        let millis = self.srtt_q8.map_or(INITIAL_RTO_MS, |srtt| {
            let margin = (4 * u64::from(self.rttvar_q8)).max(u64::from(RTT_FIXED_POINT));
            (u64::from(srtt.get()) + margin).div_ceil(u64::from(RTT_FIXED_POINT))
        });
        self.rto_ms = Self::bounded_rto(millis);
    }

    fn bounded_rto(ms: u64) -> NonZeroU16 {
        let ms = u16::try_from(ms.clamp(200, 60_000)).unwrap_or(60_000);
        NonZeroU16::new(ms).unwrap_or(MIN_RTO_MS)
    }
}

use super::seq::SeqNum;
use super::sack::SeqRange;

#[derive(Clone, Copy, Debug)]
struct ProbeEnd {
    sequence: SeqNum,
    retransmitted_tail: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RackTlp {
    pub rack_deadline: Option<u64>,
    pub tlp_deadline: Option<u64>,
    pub rack_xmit_ms: Option<u64>,
    pub rack_end_seq: Option<SeqNum>,
    pub rack_rtt_ms: Option<u64>,
    rack_fack: Option<SeqNum>,
    min_rtt_ms: Option<u64>,
    reorder_window_ms: Option<NonZeroU64>,
    reorder_window_persist: u8,
    dsack_round: Option<SeqNum>,
    probe_end: Option<ProbeEnd>,
    // RFC 8985 section 7.3 requires a measurement since connection start or
    // the last probe. Ending a recovery episode cannot supply that evidence.
    tlp_rtt_ready: bool,
}

impl RackTlp {
    pub(crate) const fn minimum_rtt_ms(&self) -> Option<u64> { self.min_rtt_ms }

    pub fn arm_tlp(&mut self, now_ms: u64, srtt_ms: Option<u64>, single_segment: bool, max_ack_delay_ms: u64, rto_deadline: Option<u64>) {
        let mut pto = srtt_ms.map_or(1_000, |rtt| rtt.max(1).saturating_mul(2));
        if single_segment { pto = pto.saturating_add(max_ack_delay_ms); }
        if let Some(rto) = rto_deadline { pto = pto.min(rto.saturating_sub(now_ms)); }
        self.tlp_deadline = Some(now_ms.saturating_add(pto));
    }

    pub fn note_cumulative_ack(&mut self, acknowledgment: SeqNum) {
        self.finish_ordinary_probe(acknowledgment);
        if self.dsack_round.is_some_and(|end| end.is_before_or_equal(acknowledgment)) {
            self.dsack_round = None;
        }
    }

    fn finish_ordinary_probe(&mut self, ack: SeqNum) {
        if self.probe_end.is_some_and(|probe| !probe.retransmitted_tail && probe.sequence.is_before_or_equal(ack)) {
            self.probe_end = None;
        }
    }

    // RFC 8985 §7.4.2: an ACK exactly at a retransmitted tail is ambiguous.
    // Keep the episode until duplicate delivery is confirmed or newer data is ACKed.
    pub(super) fn dismiss_duplicate_tail(&mut self, ack: SeqNum, dsack: Option<SeqRange>) {
        if self.probe_end.is_some_and(|probe| probe.retransmitted_tail && probe.sequence.is_before_or_equal(ack)
            && dsack.map_or(ack == probe.sequence, |range| range.is_valid()
                && range.left.is_before(probe.sequence) && probe.sequence.is_before_or_equal(range.right)))
        {
            self.probe_end = None;
        }
    }

    pub(super) fn take_repaired_tail(&mut self, ack: SeqNum) -> bool {
        if self.probe_end.is_some_and(|probe| probe.retransmitted_tail && probe.sequence.is_before(ack)) {
            self.probe_end = None;
            return true;
        }
        false
    }

    pub fn note_rtt_sample(&mut self) { self.tlp_rtt_ready = true; }

    pub fn reset_tlp(&mut self) {
        self.tlp_deadline = None;
        self.probe_end = None;
    }

    #[must_use]
    pub fn can_send_tlp(&self) -> bool { self.probe_end.is_none() && self.tlp_rtt_ready }

    pub fn mark_tlp_sent(&mut self, end: SeqNum) {
        self.mark_probe_sent(end, false);
    }

    pub(super) fn mark_probe_sent(&mut self, end: SeqNum, retransmitted_tail: bool) {
        self.probe_end = Some(ProbeEnd { sequence: end, retransmitted_tail });
        self.tlp_rtt_ready = false;
        self.tlp_deadline = None;
    }
}

impl RackTlp {
    pub fn note_acked(&mut self, end: SeqNum, xmit_ms: u64, now_ms: u64, retransmissions: u32) -> bool {
        self.note_acked_with_echo(end, xmit_ms, now_ms, retransmissions, None).0
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "TCP timestamps intentionally wrap modulo 2^32 milliseconds per RFC 7323."
    )]
    pub(crate) fn note_acked_with_echo(&mut self, end: SeqNum, xmit_ms: u64, now_ms: u64,
        retransmissions: u32, timestamp_echo: Option<u32>,
    ) -> (bool, bool) {
        let rtt_sample = now_ms.saturating_sub(xmit_ms);
        if retransmissions == 0 {
            self.min_rtt_ms = Some(self.min_rtt_ms.map_or(rtt_sample, |previous| previous.min(rtt_sample)));
        }
        // An ACK arriving before a retransmission could have completed a round
        // trip can still acknowledge the original send.
        let valid_timing = retransmissions == 0
            || (self.min_rtt_ms.is_some_and(|minimum| rtt_sample >= minimum)
                && timestamp_echo.is_none_or(|echo| !SeqNum(echo).is_before(SeqNum(xmit_ms as u32))));
        let reordered = retransmissions == 0 && self.rack_fack.is_some_and(|fack| end.is_before(fack));
        if self.rack_fack.is_none_or(|fack| fack.is_before(end)) { self.rack_fack = Some(end); }
        let sent_after = self.rack_xmit_ms.is_none_or(|previous| {
            xmit_ms > previous || (xmit_ms == previous && self.rack_end_seq.is_none_or(|previous_end| previous_end.is_before(end)))
        });
        self.finish_ordinary_probe(end);
        if valid_timing {
            // RACK.rtt follows this newly delivered segment even if an earlier
            // ACK already established a later global transmission reference.
            self.rack_rtt_ms = Some(rtt_sample);
            if sent_after {
                self.rack_end_seq = Some(end);
                self.rack_xmit_ms = Some(xmit_ms);
            }
        }
        (reordered, valid_timing)
    }

    #[must_use]
    pub fn reorder_window(srtt_ms: Option<u64>) -> u64 {
        (srtt_ms.unwrap_or(200) / 4).max(2)
    }

    #[must_use]
    pub fn current_reorder_window(&self, srtt_ms: Option<u64>) -> u64 {
        let cap = srtt_ms.unwrap_or(200).max(1);
        let min_rtt = self.min_rtt_ms.unwrap_or(cap).max(1);
        self.current_reorder_window_with_cap(cap, min_rtt)
    }

    fn current_reorder_window_with_cap(&self, cap: u64, min_rtt: u64) -> u64 {
        self.reorder_window_ms.map_or_else(|| Self::reorder_window(Some(min_rtt)), NonZeroU64::get).min(cap)
    }

    /// RFC 8985 §6.2 Step 4: grow the reordering window at most once per DSACK round.
    pub(crate) fn note_dsack(&mut self, next: SeqNum, srtt_ms: Option<u64>) {
        // Only an advancing cumulative ACK can end a round. After a flight drains,
        // repeated DSACKs can carry the same ACK as both the round end and SND.NXT.
        if self.dsack_round.is_none() {
            self.note_reordering(srtt_ms);
            self.dsack_round = Some(next);
        }
    }

    pub fn note_reordering(&mut self, srtt_ms: Option<u64>) {
        let cap = srtt_ms.unwrap_or(200).max(1);
        let min_rtt = self.min_rtt_ms.unwrap_or(cap).max(1);
        let increment = (min_rtt / 4).max(1);
        let current = self.current_reorder_window_with_cap(cap, min_rtt);
        self.reorder_window_ms = NonZeroU64::new(current.saturating_add(increment).min(cap));
        self.reorder_window_persist = 16;
    }

    pub fn on_recovery_end(&mut self) {
        if self.reorder_window_ms.is_none() { return; }
        self.reorder_window_persist = self.reorder_window_persist.saturating_sub(1);
        if self.reorder_window_persist == 0 { self.reorder_window_ms = None; }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_estimator_backoff_reset_keeps_the_last_stable_timer_granularity() {
        let mut rto = crate::tcp::recovery::RtoEstimator::default();
        for _ in 0..96 { rto.sample(400); }
        let stable = rto.rto_ms();
        assert_eq!(stable,401);
        rto.back_off();
        assert_eq!(rto.rto_ms(),802);
        rto.reset_backoff();
        assert_eq!(rto.rto_ms(),stable);
    }


    use super::*;


    #[test]
    fn only_duplicate_evidence_for_the_tail_cancels_its_loss_episode() {
        let mut rack = RackTlp::default();
        let end = SeqNum(2);
        rack.mark_probe_sent(end, true);
        rack.note_cumulative_ack(end);
        rack.note_rtt_sample();
        rack.note_acked(end, 20, 40, 1);
        rack.dismiss_duplicate_tail(end, Some(SeqRange { left: SeqNum(u32::MAX - 10), right: SeqNum(0) }));
        assert!(!rack.can_send_tlp());
        assert!(!rack.take_repaired_tail(end));
        assert!(rack.take_repaired_tail(end.advance(1)));
        assert!(!rack.take_repaired_tail(end.advance(2)));
        assert!(rack.can_send_tlp());

        rack.mark_probe_sent(end, true);
        rack.dismiss_duplicate_tail(end, Some(SeqRange { left: SeqNum(u32::MAX), right: end }));
        assert!(!rack.take_repaired_tail(end.advance(1)));

        rack.mark_probe_sent(end, true);
        rack.reset_tlp();
        assert!(!rack.take_repaired_tail(end.advance(1)));
    }

    #[test]
    fn tail_probe_timeout_saturates_before_the_optional_rto_limit() {
        let mut rack = RackTlp::default();
        rack.arm_tlp(7, Some((1_u64 << 63) + 1), false, 0, None);
        assert_eq!(rack.tlp_deadline, Some(u64::MAX));
        rack.arm_tlp(7, Some(u64::MAX), true, u64::MAX, Some(50));
        assert_eq!(rack.tlp_deadline, Some(50));
        rack.arm_tlp(7, Some(20), true, 10, None);
        assert_eq!(rack.tlp_deadline, Some(57));
    }

    #[test]
    fn resetting_backoff_before_the_first_sample_uses_the_initial_estimate() {
        let mut rto = RtoEstimator::default();
        assert_eq!(rto.rto_ms(), 300);
        rto.back_off();
        assert_eq!(rto.rto_ms(), 600);
        rto.reset_backoff();
        assert_eq!(rto.rto_ms(), INITIAL_RTO_MS);
    }
    #[test]
    fn an_echo_of_the_original_send_cannot_advance_retransmission_timing() {
        let mut rack = RackTlp::default();
        rack.note_acked(SeqNum(1000), 0, 20, 0);
        rack.note_acked_with_echo(SeqNum(2000), 40, 80, 1, Some(20));
        assert_eq!(rack.rack_xmit_ms, Some(0));
        assert_eq!(rack.rack_rtt_ms, Some(20));
        rack.note_acked_with_echo(SeqNum(2000), 40, 80, 1, Some(40));
        assert_eq!(rack.rack_xmit_ms, Some(40));
        assert_eq!(rack.rack_rtt_ms, Some(40));
    }

    #[test]
    fn dsack_grows_reorder_window_at_most_once_per_round_across_wrap() {
        let mut rack = RackTlp::default();
        let _ = rack.note_acked(SeqNum(1_000), 0, 40, 0);
        assert_eq!(rack.current_reorder_window(Some(40)), 10);

        // Multiple DSACKs in the same round only increase the window once (10 -> 20ms).
        rack.note_dsack(SeqNum(20), Some(40));
        assert_eq!(rack.current_reorder_window(Some(40)), 20);
        rack.note_dsack(SeqNum(40), Some(40));
        rack.note_dsack(SeqNum(50), Some(40));
        assert_eq!(rack.current_reorder_window(Some(40)), 20);

        // Cumulative ACK reaching the round end clears the round and permits the next growth.
        rack.note_cumulative_ack(SeqNum(20));
        assert_eq!(rack.dsack_round, None);
        rack.note_dsack(SeqNum(80), Some(40));
        assert_eq!(rack.current_reorder_window(Some(40)), 30);
    }
}
