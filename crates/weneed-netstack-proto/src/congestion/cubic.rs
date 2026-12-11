// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::NonZeroU8;

use super::delivery::RateSample;
use crate::tcp::SeqNum;
use crate::tcp::sack::SeqRange;

pub trait CongestionController: Send {
    fn congestion_window(&self) -> usize;
    fn on_ack(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample);
    fn on_ack_with_rtt_sample(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample, _rtt_sample_ms: Option<u64>) {
        self.on_ack(now_ms, acked_bytes, sample);
    }
    fn on_cumulative_ack(&mut self, _acknowledgment: SeqNum, _next: SeqNum, _rtt_sample_ms: Option<u64>) {}
    fn on_application_limited(&mut self, _limited: bool) {}
    fn on_send_idle(&mut self, _now_ms: u64) {}
    fn on_send_resume(&mut self, _now_ms: u64) {}
    fn on_mss_update(&mut self, _mss: usize) {}
    fn on_congestion(&mut self, now_ms: u64);
    fn on_rto(&mut self, now_ms: u64);
    fn undo_congestion(&mut self, _now_ms: u64) {}
    fn pacing_rate(&self) -> Option<u64>;
    fn bypass_low_latency_pacing(&self) -> bool { false }
    fn diagnostic(&self) -> String { String::new() }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Pacing { pub rate_bytes_per_second: Option<u64> }
impl Pacing {
    #[must_use]
    pub fn next_send_time(&self, previous_send_ms: u64, bytes: usize) -> Option<u64> {
        let rate = self.rate_bytes_per_second?;
        let millis = super::mul_div_u64(bytes as u64, 1_000, rate)?.max(1);
        Some(previous_send_ms.saturating_add(millis))
    }
}

#[derive(Clone, Debug)]
pub struct CubicController {
    mss: usize,
    cwnd: usize,
    ssthresh: usize,
    w_max_segments: f64,
    k_seconds: f64,
    epoch_start_ms: Option<u64>,
    epoch_paused_since_ms: Option<u64>,
    last_data_sent_ms: u64,
    prior: Option<Box<CubicSnapshot>>,
    rto_reduction_pending: bool,
    reno_window_bytes: f64,
    rtt_ms: u64,
    application_limited: bool,
    has_acked: bool,
    startup: HyStart,
}

#[derive(Clone, Copy, Debug)]
struct CubicSnapshot {
    at_ms: u64,
    retransmissions: UndoEvidence,
    cwnd: usize,
    ssthresh: usize,
    w_max_segments: f64,
    reno_window_bytes: f64,
    epoch_start_ms: u64,
    had_epoch: bool,
    flat_curve: bool,
}

// Keep a bounded history in the already allocated loss snapshot. A DSACK
// can arrive after the flight entry has left the retransmission queue.
#[derive(Clone, Copy, Debug, Default)]
struct UndoEvidence {
    ranges: [Option<SeqRange>; 4],
    duplicate_seen: u8,
}

impl UndoEvidence {
    fn record(&mut self, range: SeqRange) -> bool {
        let Some(slot) = self.ranges.iter_mut().find(|slot| slot.is_none()) else { return false };
        *slot = Some(range);
        true
    }

    fn confirms(&mut self, duplicate: SeqRange, acknowledgment: SeqNum) -> bool {
        let mut matched = false;
        let mut complete = true;
        for (i, slot) in self.ranges.iter().enumerate() {
            let Some(range) = slot else { break };
            // A partial duplicate can refer to a single original packet that was
            // retransmitted as one packet; a cumulative ACK must cover its end.
            if (range.left.is_before_or_equal(duplicate.left) && duplicate.right.is_before_or_equal(range.right))
                || (duplicate.left.is_before_or_equal(range.left) && range.right.is_before_or_equal(duplicate.right))
            {
                self.duplicate_seen |= 1 << i;
                matched = true;
            }
            complete &= self.duplicate_seen & (1 << i) != 0 && range.right.is_before_or_equal(acknowledgment);
        }
        matched && complete
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct HyStart {
    round_end: Option<SeqNum>,
    previous_min_rtt: u64,
    current_min_rtt: u64,
    previous_round_sampled: bool,
    samples: u8,
    // The counter starts at one when conservative slow start begins.
    // Preserve fractional byte credit across ACKs in the same CSS episode.
    conservative: Option<(u64, NonZeroU8, u8)>,
}

impl HyStart {
    fn observe_ack(&mut self, acknowledgment: SeqNum, next: SeqNum, rtt_sample_ms: Option<u64>) -> bool {
        let end = *self.round_end.get_or_insert(next);
        if let Some(rtt) = rtt_sample_ms {
            // The sample count tracks whether this round has a minimum.
            let minimum = if self.samples == 0 { rtt } else { self.current_min_rtt.min(rtt) };
            self.current_min_rtt = minimum;
            self.samples = self.samples.saturating_add(1);
            if self.samples >= 8 {
                self.check_for_delay_growth(minimum);
            }
        }
        if !end.is_before_or_equal(acknowledgment) { return false; }
        // A drained flight has no outstanding sequence edge for the next
        // round. Pick its edge when the next flight supplies an ACK.
        self.round_end = (acknowledgment != next).then_some(next);
        self.previous_min_rtt = self.current_min_rtt;
        self.previous_round_sampled = self.samples != 0;
        self.samples = 0;
        if let Some((_, rounds, _)) = &mut self.conservative {
            *rounds = rounds.saturating_add(1);
            return rounds.get() > 5;
        }
        false
    }

    fn check_for_delay_growth(&mut self, minimum: u64) {
        if let Some((baseline, _, _)) = self.conservative {
            if minimum < baseline { self.conservative = None; }
        } else if self.previous_round_sampled {
            let previous = self.previous_min_rtt;
            let threshold = (previous / 8).clamp(4, 16);
            if minimum >= previous.saturating_add(threshold) {
                self.conservative = Some((minimum, NonZeroU8::MIN, 0));
            }
        }
    }

    fn window_growth(&mut self, acked_bytes: usize, mss: usize) -> usize {
        let credited = acked_bytes.min(mss.saturating_mul(8));
        let Some((_, _, remainder)) = &mut self.conservative else { return credited; };
        let fraction = *remainder + u8::try_from(credited % 4).unwrap_or_default();
        *remainder = fraction % 4;
        credited / 4 + usize::from(fraction / 4)
    }
}

#[cfg(test)]
mod hystart_tests {
    use super::*;

    #[test]
    fn a_new_flight_keeps_its_first_rtt_sample_after_the_previous_flight_drains() {
        for last_ack in [SeqNum(500), SeqNum(u32::MAX - 4)] {
            for (first_rtt, expect_css) in [(20, true), (10, false)] {
                let mut startup = HyStart::default();
                startup.observe_ack(last_ack, last_ack, Some(10));

                let end = last_ack.advance(12);
                for offset in 1..=9 {
                    let rtt = if offset == 1 { first_rtt } else { 20 };
                    startup.observe_ack(last_ack.advance(offset), end, Some(rtt));
                    assert_eq!(startup.conservative.is_some(), expect_css && offset >= 8);
                }
            }
        }
    }

    #[test]
    fn a_round_without_rtt_samples_clears_the_previous_minimum() {
        let mut startup = HyStart::default();
        assert!(!startup.observe_ack(SeqNum(1), SeqNum(10), Some(0)));
        assert!(!startup.observe_ack(SeqNum(10), SeqNum(20), Some(0)));
        assert!(!startup.observe_ack(SeqNum(11), SeqNum(20), None));
        assert!(!startup.observe_ack(SeqNum(20), SeqNum(30), None));
        for ack in 21..=28 {
            assert!(!startup.observe_ack(SeqNum(ack), SeqNum(30), Some(20)));
        }
        assert_eq!(startup.window_growth(1_460, 1_460), 1_460);
    }
}

impl CubicController {
    #[must_use]
    pub fn new(mss: usize, initial_cwnd: usize) -> Self {
        let mss = super::wire_mss(mss);
        Self::with_window(mss, initial_cwnd.max(mss * 4))
    }

    pub(crate) fn with_window(mss: usize, cwnd: usize) -> Self {
        Self { mss, cwnd, ssthresh: usize::MAX, w_max_segments: 0.0,
            k_seconds: 0.0, epoch_start_ms: None, epoch_paused_since_ms: None, last_data_sent_ms: 0, prior: None,
            rto_reduction_pending: false, reno_window_bytes: 0.0, rtt_ms: 100, application_limited: false, has_acked: false, startup: HyStart::default() }
    }
    #[must_use]
    pub const fn slow_start_threshold(&self) -> usize { self.ssthresh }
    #[must_use]
    pub const fn congestion_window_bytes(&self) -> usize { self.cwnd }
    #[must_use]
    pub const fn k_seconds(&self) -> f64 {
        self.k_seconds
    }

    pub(crate) fn set_flow_limited(&mut self, limited: bool, now_ms: u64) {
        self.application_limited = limited;
        if limited {
            self.epoch_paused_since_ms.get_or_insert(now_ms);
        } else {
            self.resume_epoch(now_ms);
        }
    }

    fn resume_epoch(&mut self, now_ms: u64) {
        let Some(paused) = self.epoch_paused_since_ms.take() else { return };
        if let Some(epoch) = &mut self.epoch_start_ms {
            *epoch = epoch.saturating_add(now_ms.saturating_sub(paused.max(*epoch)));
        }
        if let Some(prior) = self.prior.as_deref_mut() && prior.had_epoch {
            let elapsed = now_ms.saturating_sub(paused.max(prior.epoch_start_ms));
            prior.epoch_start_ms = prior.epoch_start_ms.saturating_add(elapsed);
        }
    }

    pub(crate) fn set_negotiated_mss(&mut self, mss: usize) {
        if !self.has_acked && self.ssthresh == usize::MAX && self.epoch_start_ms.is_none() {
            self.mss = super::wire_mss(mss);
            self.cwnd = super::initial_window(self.mss);
        } else {
            self.on_mss_update(mss);
        }
    }

    pub(crate) fn note_data_sent(&mut self, now_ms: u64) { self.last_data_sent_ms = now_ms; }

    #[allow(clippy::cast_precision_loss, reason = "The Reno estimate is kept in fractional bytes.")]
    pub(crate) fn restart_after_idle(&mut self, now_ms: u64, rto_ms: u64) {
        // RFC 5681 §4.1: arrivals on a pooled connection do not validate the
        // old send window. Measure from data emission, including retransmissions.
        let initial_window = super::initial_window(self.mss);
        if now_ms.saturating_sub(self.last_data_sent_ms) > rto_ms {
            self.cwnd = self.cwnd.min(initial_window);
            self.reno_window_bytes = self.reno_window_bytes.min(initial_window as f64);
            // A DSACK may still undo a spurious loss after idle. The saved
            // window is subject to the same limit, even if the live cwnd is smaller.
            if let Some(prior) = self.prior.as_deref_mut() {
                prior.cwnd = prior.cwnd.min(initial_window);
                prior.reno_window_bytes = prior.reno_window_bytes.min(initial_window as f64);
            }
        }
    }

    fn set_max_window_segments(&mut self, w_max_segments: f64) {
        self.w_max_segments = w_max_segments;
        self.k_seconds = (w_max_segments * (1.0 - 0.7) / 0.4).cbrt();
    }

    fn remember_window(&mut self, now_ms: u64) {
        let snapshot = CubicSnapshot {
            at_ms: now_ms,
            retransmissions: UndoEvidence::default(),
            cwnd: self.cwnd, ssthresh: self.ssthresh, w_max_segments: self.w_max_segments,
            reno_window_bytes: self.reno_window_bytes, flat_curve: self.k_seconds == 0.0,
            had_epoch: self.epoch_start_ms.is_some(), epoch_start_ms: self.epoch_start_ms.unwrap_or_default(),
        };
        if let Some(prior) = self.prior.as_deref_mut() {
            *prior = snapshot;
        } else {
            self.prior = Some(Box::new(snapshot));
        }
    }

    pub(crate) fn record_loss_retransmission(&mut self, range: Option<SeqRange>) {
        if let Some(prior) = self.prior.as_deref_mut()
            && !range.is_some_and(|range| prior.retransmissions.record(range))
        {
            // Repeated, split, or untracked retransmissions are ambiguous.
            self.prior = None;
        }
    }

    pub(crate) fn undo_for_duplicate(&mut self, duplicate: SeqRange, acknowledgment: SeqNum, now_ms: u64) {
        if self.prior.as_deref_mut().is_some_and(|prior| {
            self.cwnd < prior.cwnd && prior.retransmissions.confirms(duplicate, acknowledgment)
        }) {
            self.undo_congestion(now_ms);
        }
    }

    /// Return K in seconds and the idealized cubic and Reno curves in MSS units.
    /// The live Reno estimate also accounts for the number of bytes each ACK covers.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        reason = "RFC 9438 CUBIC time conversion to seconds uses f64 arithmetic where millisecond precision loss at extreme durations is negligible."
    )]
    pub fn curve_at(&self, elapsed_ms: u64) -> (f64, f64, f64) {
        let k = self.k_seconds();
        let t = elapsed_ms as f64 / 1_000.0;
        let delta = t - k;
        let cubic = 0.4 * delta * delta * delta + self.w_max_segments;
        let initial = if k > 0.0 { self.w_max_segments * 0.7 } else { self.w_max_segments };
        let rtt_seconds = self.rtt_ms.clamp(1, 60_000) as f64 / 1_000.0;
        let friendly = initial + (3.0 * (1.0 - 0.7) / (1.0 + 0.7)) * (t / rtt_seconds);
        (k, cubic, friendly)
    }
}
impl CongestionController for CubicController {
    fn congestion_window(&self) -> usize { self.cwnd }

    fn on_send_idle(&mut self, now_ms: u64) {
        self.epoch_paused_since_ms.get_or_insert(now_ms);
    }

    fn on_send_resume(&mut self, now_ms: u64) {
        if !self.application_limited { self.resume_epoch(now_ms); }
    }

    fn on_ack_with_rtt_sample(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample, rtt_sample_ms: Option<u64>) {
        if let Some(rtt) = rtt_sample_ms {
            self.rtt_ms = rtt.max(1);
        }
        self.on_ack(now_ms, acked_bytes, sample);
    }

    #[allow(clippy::cast_precision_loss, reason = "MSS is wire-bounded and CUBIC stores fractional window estimates as f64.")]
    fn on_mss_update(&mut self, mss: usize) {
        let mss = super::wire_mss(mss);
        if mss == self.mss { return; }
        if mss < self.mss {
            // Preserve the packet window. The usize::MAX slow-start sentinel
            // and the retransmission evidence in sequence bytes are not windows.
            let scale = |value: usize| super::mul_div_usize(value, mss, self.mss).max(1);
            self.cwnd = scale(self.cwnd);
            if self.ssthresh != usize::MAX { self.ssthresh = scale(self.ssthresh); }
            let ratio = mss as f64 / self.mss as f64;
            self.reno_window_bytes *= ratio;
            if let Some(prior) = self.prior.as_deref_mut() {
                prior.cwnd = scale(prior.cwnd);
                if prior.ssthresh != usize::MAX { prior.ssthresh = scale(prior.ssthresh); }
                prior.reno_window_bytes *= ratio;
            }
        } else {
            // Preserve the byte window. Only segment-denominated curve state
            // needs a new unit; an RTO/HyStart flat curve keeps K equal to zero.
            let ratio = self.mss as f64 / mss as f64;
            let peak = self.w_max_segments * ratio;
            if self.k_seconds == 0.0 { self.w_max_segments = peak; }
            else { self.set_max_window_segments(peak); }
            if let Some(prior) = self.prior.as_deref_mut() { prior.w_max_segments *= ratio; }
        }
        self.mss = mss;
    }

    fn on_application_limited(&mut self, limited: bool) { self.application_limited = limited; }

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Target segments are checked finite and positive before converting RFC 9438 f64 window segments back to bytes."
    )]
    fn on_ack(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample) {
        if acked_bytes == 0 { return; }
        self.has_acked = true;
        self.rto_reduction_pending = false;
        if self.application_limited {
            // Standalone controller users can report limitation without a timestamp.
            self.epoch_paused_since_ms.get_or_insert(now_ms);
            return;
        }
        self.resume_epoch(now_ms);
        if self.cwnd < self.ssthresh {
            let growth = if self.ssthresh == usize::MAX {
                self.startup.window_growth(acked_bytes, self.mss)
            } else {
                // A cumulative ACK after a timeout can cover an entire older flight.
                // Ordinary slow start credits at most one current SMSS per ACK.
                acked_bytes.min(self.mss)
            };
            self.cwnd = self.cwnd.saturating_add(growth).min(self.ssthresh);
            return;
        }
        let cwnd = self.cwnd as f64;
        let mss = self.mss as f64;
        if self.epoch_start_ms.is_none() {
            self.reno_window_bytes = cwnd;
        }
        let epoch = *self.epoch_start_ms.get_or_insert(now_ms);
        let elapsed = now_ms.saturating_sub(epoch);
        let prior_window = self.prior.as_ref().map_or(self.w_max_segments * mss, |snapshot| snapshot.cwnd as f64);
        let alpha = if self.reno_window_bytes >= prior_window { 1.0 } else { 3.0 * (1.0 - 0.7) / (1.0 + 0.7) };
        self.reno_window_bytes += alpha * acked_bytes as f64 * mss / cwnd;
        let (_, current_cubic, _) = self.curve_at(elapsed);
        if current_cubic * mss < self.reno_window_bytes {
            self.cwnd = self.cwnd.max(self.reno_window_bytes as usize);
            return;
        }

        // RFC 9438 sections 4.2, 4.4 and 4.5 use the cubic target one
        // smoothed RTT ahead, bounded to at most half a window of growth.
        let rtt = if sample.rtt == 0 { self.rtt_ms } else { sample.rtt };
        let (_, next_cubic, _) = self.curve_at(elapsed.saturating_add(rtt));
        let target = (next_cubic * mss) as usize;
        let gap = target.saturating_sub(self.cwnd).min(self.cwnd / 2);
        if gap != 0 {
            let increment = super::mul_div_usize(gap, self.mss, self.cwnd).max(1);
            self.cwnd = self.cwnd.saturating_add(increment.min(acked_bytes));
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        reason = "RFC 9438 W_max is tracked in f64 MSS segments from bounded congestion window sizes."
    )]
    fn on_cumulative_ack(&mut self, acknowledgment: SeqNum, next: SeqNum, rtt_sample_ms: Option<u64>) {
        if self.ssthresh != usize::MAX { return; }
        if self.startup.observe_ack(acknowledgment, next, rtt_sample_ms) {
            self.ssthresh = self.cwnd;
            self.w_max_segments = self.cwnd as f64 / self.mss as f64;
            self.k_seconds = 0.0;
            self.epoch_start_ms = None;
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        reason = "RFC 9438 W_max is tracked in f64 MSS segments from bounded congestion window sizes."
    )]
    fn on_congestion(&mut self, now_ms: u64) {
        self.remember_window(now_ms);
        self.set_max_window_segments(self.cwnd as f64 / self.mss as f64);
        self.ssthresh = super::mul_div_usize(self.cwnd, 7, 10).max(self.mss.saturating_mul(2));
        self.cwnd = self.ssthresh;
        self.epoch_start_ms = None;
    }

    #[allow(
        clippy::cast_precision_loss,
        reason = "RFC 9438 W_max is tracked in f64 MSS segments from bounded congestion window sizes."
    )]
    fn on_rto(&mut self, now_ms: u64) {
        if self.rto_reduction_pending {
            self.cwnd = self.cwnd.min(self.mss);
            return;
        }
        self.remember_window(now_ms);
        // RFC 9438 §4.8: the first avoidance epoch after slow start begins
        // at ssthresh with K = 0. The loss window itself is one segment.
        self.ssthresh = super::mul_div_usize(self.cwnd, 7, 10).max(2 * self.mss);
        self.w_max_segments = self.ssthresh as f64 / self.mss as f64;
        self.k_seconds = 0.0;
        self.cwnd = self.cwnd.min(self.mss);
        self.rto_reduction_pending = true;
        self.epoch_start_ms = None;
    }

    fn undo_congestion(&mut self, now_ms: u64) {
        let Some(prior) = self.prior.take() else { return };
        if now_ms.saturating_sub(prior.at_ms) > self.rtt_ms.saturating_mul(3).max(200) { return; }
        self.rto_reduction_pending = false;
        self.cwnd = prior.cwnd;
        self.ssthresh = prior.ssthresh;
        self.w_max_segments = prior.w_max_segments;
        if prior.flat_curve {
            self.k_seconds = 0.0;
        } else {
            self.set_max_window_segments(prior.w_max_segments);
        }
        self.reno_window_bytes = prior.reno_window_bytes;
        self.epoch_start_ms = prior.had_epoch.then_some(prior.epoch_start_ms);
    }

    fn pacing_rate(&self) -> Option<u64> { None }
}
#[derive(Clone, Copy, Debug)]
pub struct LocalNoControl;
impl CongestionController for LocalNoControl {
    fn congestion_window(&self) -> usize { usize::MAX }
    fn on_ack(&mut self, _now_ms: u64, _acked_bytes: usize, _sample: &RateSample) {}
    fn on_congestion(&mut self, _now_ms: u64) {}
    fn on_rto(&mut self, _now_ms: u64) {}
    fn pacing_rate(&self) -> Option<u64> { None }
}

#[cfg(test)]
mod cubic_update_tests {
    use super::*;

    #[test]
    fn application_limited_flight_does_not_age_the_cubic_curve() {
        let sample = RateSample { rtt: 20, ..RateSample::default() };
        let mut reference = CubicController::new(1_000, 40_000);
        reference.on_congestion(100);
        reference.on_ack(110, 1_000, &sample);
        let mut shallow = reference.clone();
        // Untimed public notifications can be observed only at the next positive ACK.
        reference.on_ack(120, 1_000, &sample);
        shallow.on_application_limited(true);
        // Regular deliveries for one minute, with continued flight and no budget to grow cwnd.
        for now in (120..60_120).step_by(20) {
            shallow.on_ack(now, 100, &sample);
        }
        shallow.on_application_limited(false);
        shallow.on_ack(60_130, 1_000, &sample);
        eprintln!("shallow_resume={} compressed_active_reference={}",shallow.cwnd,reference.cwnd);
        assert_eq!(shallow.cwnd,reference.cwnd);
    }
    #[test]
    fn path_mss_changes_preserve_packet_and_byte_limits_including_undo() {
        let mut c=CubicController::new(1_000,40_000);
        let sample=RateSample {rtt:20,..RateSample::default()};
        c.on_ack(20,1_000,&sample);
        c.on_congestion(30);
        c.on_ack(50,333,&sample);
        let before=c.cwnd;
        let threshold=c.ssthresh;
        let west=c.reno_window_bytes;
        let peak=c.w_max_segments;
        let k=c.k_seconds;
        c.on_mss_update(400);
        eprintln!("old_mss=1000 new_mss=400 cwnd_before={before} cwnd_after={} threshold={}",c.cwnd,c.ssthresh);
        assert_eq!(c.cwnd,super::super::mul_div_usize(before,400,1000));
        assert_eq!(c.ssthresh,super::super::mul_div_usize(threshold,400,1000));
        assert!((c.reno_window_bytes-west*0.4).abs()<0.001);
        assert!((c.w_max_segments-peak).abs()<0.001 && (c.k_seconds-k).abs()<0.001);
        let reduced=c.cwnd;
        c.on_mss_update(800);
        assert_eq!(c.cwnd,reduced);
        assert!((c.w_max_segments*800.0-peak*400.0).abs()<0.001);
        assert!(c.k_seconds<k && c.k_seconds>0.0);
        let range=SeqRange{left:SeqNum(1),right:SeqNum(1001)};
        c.record_loss_retransmission(Some(range));
        c.undo_for_duplicate(range,range.right,60);
        assert_eq!(c.cwnd,16_400);
        assert_eq!(c.ssthresh,usize::MAX);
        assert!((c.k_seconds-0.0).abs()<0.001);
    }

    #[test]
    fn idle_restart_obeys_the_rto_and_never_restores_an_old_window() {
        for pause in [99, 100, 101] {
            let mut cubic = CubicController::new(1_000, 40_000);
            cubic.note_data_sent(10);
            cubic.on_congestion(100);
            cubic.record_loss_retransmission(Some(SeqRange { left: SeqNum(10), right: SeqNum(20) }));
            cubic.on_send_idle(105);
            cubic.restart_after_idle(10 + pause, 100);
            if pause <= 100 {
                assert_eq!(cubic.cwnd, 28_000);
                cubic.undo_for_duplicate(SeqRange { left: SeqNum(10), right: SeqNum(20) }, SeqNum(20), 110);
                assert_eq!(cubic.cwnd, 40_000);
            } else {
                assert_eq!(cubic.cwnd, 10_000);
                cubic.undo_for_duplicate(SeqRange { left: SeqNum(10), right: SeqNum(20) }, SeqNum(20), 111);
                assert_eq!(cubic.cwnd, 10_000);
                cubic.on_ack(130, 1_000, &RateSample::default());
                assert_eq!(cubic.cwnd, 11_000);
            }
        }
        let mut small = CubicController::new(1_000, 4_000);
        small.restart_after_idle(10_000, 200);
        assert_eq!(small.cwnd, 4_000);
    }

    #[test]
    fn idle_restart_bounds_old_rto_undo_and_preserves_smaller_valid_windows() {
        let range = SeqRange { left: SeqNum(1_000), right: SeqNum(2_000) };
        for previous in [6_000, 10_000, 18_000] {
            let mut cubic = CubicController::new(1_000, previous);
            cubic.note_data_sent(201);
            cubic.on_rto(401);
            cubic.note_data_sent(401);
            cubic.record_loss_retransmission(Some(range));
            assert_eq!(cubic.cwnd, 1_000);
            cubic.on_send_idle(450);
            cubic.restart_after_idle(652, 250);
            assert_eq!(cubic.cwnd, 1_000);
            cubic.undo_for_duplicate(range, SeqNum(2_000), 653);
            assert_eq!(cubic.cwnd, previous.min(10_000));
        }
    }

    #[test]
    fn slow_start_after_timeout_limits_each_ack_to_one_smss() {
        let mss = 1_460;
        let mut cubic = CubicController::new(mss, 10 * mss);
        let sample = RateSample::default();
        cubic.on_ack(1, mss, &sample);
        cubic.on_rto(201);
        assert_eq!(cubic.cwnd, mss);

        cubic.on_ack(202, 10 * mss, &sample);
        assert_eq!(cubic.cwnd, 2 * mss);
        cubic.on_ack(212, 2 * mss, &sample);
        assert_eq!(cubic.cwnd, 3 * mss);
        // A short ACK contributes only the bytes newly delivered.
        cubic.on_ack(222, 9, &sample);
        assert_eq!(cubic.cwnd, 3 * mss + 9);
        cubic.on_ack(223, 0, &sample);
        assert_eq!(cubic.cwnd, 3 * mss + 9);
    }

    #[test]
    fn established_rto_window_tracks_each_smaller_mss_until_an_ack() {
        let mut cubic = CubicController::new(8_960, 32_000);
        cubic.on_ack(10, 2_000, &RateSample::default());
        let before = cubic.cwnd;
        cubic.on_rto(210);
        let threshold = cubic.ssthresh;
        cubic.on_mss_update(1_240);
        assert_eq!(cubic.cwnd, 1_240);
        assert_eq!(cubic.ssthresh, super::super::mul_div_usize(threshold, 1_240, 8_960));
        cubic.on_mss_update(1_200);
        cubic.on_mss_update(1_200);
        assert_eq!(cubic.cwnd, 1_200);

        let mut stalled = cubic.clone();
        let reduced_threshold = stalled.ssthresh;
        stalled.note_data_sent(210);
        stalled.on_send_idle(240);
        stalled.restart_after_idle(720, 200);
        stalled.on_send_resume(720);
        stalled.on_rto(920);
        stalled.on_ack(925, 0, &RateSample::default());
        assert_eq!(stalled.ssthresh, reduced_threshold);
        assert_eq!(stalled.cwnd, 1_200);
        stalled.on_mss_update(1_100);
        assert_eq!(stalled.cwnd, 1_100);
        stalled.on_ack(935, 1_100, &RateSample::default());
        let reopened = stalled.cwnd;
        stalled.on_mss_update(1_000);
        assert_eq!(stalled.cwnd, super::super::mul_div_usize(reopened, 1_000, 1_100));
        assert!(reopened > 1_100);

        let range = SeqRange { left: SeqNum(1), right: SeqNum(1001) };
        cubic.record_loss_retransmission(Some(range));
        cubic.undo_for_duplicate(range, range.right, 230);
        let resized = super::super::mul_div_usize(super::super::mul_div_usize(before, 1_240, 8_960), 1_200, 1_240);
        assert_eq!(cubic.cwnd, resized);
        cubic.on_mss_update(1_100);
        assert_eq!(cubic.cwnd, super::super::mul_div_usize(resized, 1_100, 1_200));
    }

    #[test]
    fn mss_update_mid_slow_start_preserves_packet_window_and_loss_saturates() {
        let mut cubic = CubicController::new(1_460, 14_600);
        let sample = RateSample { delivered: 14_600, interval: 10, rtt: 10, ..RateSample::default() };
        cubic.on_ack(10, 14_600, &sample);
        let grown = cubic.congestion_window();
        assert!(grown > 14_600);
        cubic.on_mss_update(1_200);
        assert_eq!(cubic.mss, 1_200);
        assert_eq!(cubic.congestion_window(), super::super::mul_div_usize(grown, 1_200, 1_460));

        let mut fresh = CubicController::new(1_460, 14_600);
        fresh.on_mss_update(1_200);
        assert_eq!(fresh.congestion_window(), 12_000);

        cubic.cwnd = usize::MAX / 2;
        cubic.on_congestion(20);
        assert!(cubic.cwnd >= 2_400);
    }
}

#[cfg(test)]
mod dsack_evidence_tests {
    use super::*;

    fn range(left: u32, right: u32) -> SeqRange {
        SeqRange { left: SeqNum(left), right: SeqNum(right) }
    }

    #[test]
    fn undo_requires_duplicate_evidence_for_each_retransmission_across_wrap() {
        let mut cubic = CubicController::new(1460, 14_600);
        cubic.on_congestion(200);
        let reduced = cubic.congestion_window();
        let (first, second) = (range(u32::MAX - 19, 2), range(15, 41));
        cubic.record_loss_retransmission(Some(first));
        cubic.record_loss_retransmission(Some(second));
        cubic.undo_for_duplicate(first, SeqNum(41), 201);
        assert_eq!(cubic.congestion_window(), reduced);
        cubic.undo_for_duplicate(first, SeqNum(41), 202);
        assert_eq!(cubic.congestion_window(), reduced);
        cubic.undo_for_duplicate(second, SeqNum(41), 203);
        assert_eq!(cubic.congestion_window(), 14_600);
    }

    #[test]
    fn ambiguous_or_untracked_retries_cannot_revert_a_congestion_response() {
        let mut cubic = CubicController::new(1460, 14_600);
        let target = range(15, 41);
        for overflow in [false, true] {
            cubic.on_congestion(100);
            let reduced = cubic.congestion_window();
            cubic.record_loss_retransmission(Some(target));
            if overflow {
                for left in [60, 80, 100, 120] {
                    cubic.record_loss_retransmission(Some(range(left, left + 10)));
                }
            } else {
                cubic.record_loss_retransmission(None);
            }
            cubic.undo_for_duplicate(target, SeqNum(150), 110);
            assert_eq!(cubic.congestion_window(), reduced);
            assert!(cubic.prior.is_none());
        }
    }
}

#[cfg(test)]
mod hystart_css_tests {
    use super::*;

    fn enter_css(startup: &mut HyStart) {
        startup.observe_ack(SeqNum(0), SeqNum(10), Some(4));
        startup.observe_ack(SeqNum(10), SeqNum(40), Some(4));
        for ack in 11..=18 { startup.observe_ack(SeqNum(ack), SeqNum(40), Some(12)); }
        assert!(startup.conservative.is_some());
    }

    #[test]
    fn css_growth_preserves_split_byte_credits_and_discards_them_on_exit() {
        let mut split = HyStart::default();
        enter_css(&mut split);
        let mut batch = split;
        let mut total = 0;
        for n in [1, 2, 5, 13, 1_445, 1, 2] { total += split.window_growth(n, 1_460); }
        assert_eq!(total, batch.window_growth(1_469, 1_460));
        split.observe_ack(SeqNum(19), SeqNum(40), Some(3));
        assert_eq!(split.window_growth(3, 1_460), 3);
        split.observe_ack(SeqNum(40), SeqNum(80), Some(3));
        for ack in 41..=48 { split.observe_ack(SeqNum(ack), SeqNum(80), Some(12)); }
        assert_eq!(split.window_growth(3, 1_460), 0);
        assert_eq!(split.window_growth(usize::MAX, 1_460), 2_920);
        assert_eq!(split.window_growth(1, 1_460), 1);
    }
}
