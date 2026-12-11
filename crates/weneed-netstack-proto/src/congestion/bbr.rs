// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::NonZeroU64;

use super::delivery::RateSample;
use super::cubic::CongestionController;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BbrState { Startup, Drain, ProbeBw, ProbeRtt }

#[derive(Clone, Copy, Debug)]
pub(crate) struct FlightDelivery {
    pub(crate) in_flight: usize,
    pub(crate) delivered: u64,
    pub(crate) prior_delivered: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum IdleRestart {
    #[default]
    Inactive,
    AwaitingDelivery,
    AwaitingRtt,
}

// Keep the opening loss guard even when a live MTU change precedes the SYN acknowledgment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MtuWindow {
    Normal,
    OpeningLoss,
    Recovering,
    RecoveringOpeningLoss,
}

impl MtuWindow {
    fn recovering(self) -> bool { matches!(self, Self::Recovering | Self::RecoveringOpeningLoss) }
    fn opening_loss(self) -> bool { matches!(self, Self::OpeningLoss | Self::RecoveringOpeningLoss) }
}

#[derive(Clone, Copy, Debug)]
enum ProbeRound {
    Draining,
    WaitingForDelivery,
    Observed,
}

const BANDWIDTH_WINDOW_LEN: usize = 10;
const _: () = assert!(BANDWIDTH_WINDOW_LEN <= u8::MAX as usize);

#[derive(Clone, Debug)]
pub struct BbrController {
    mss: usize,
    state: BbrState,
    cwnd: usize,
    btl_bw: u64,
    bandwidth_window: [u64; BANDWIDTH_WINDOW_LEN],
    window_index: u8,
    round_count: u64,
    probe_round_delivered: u64,
    startup_reference_bw: u64,
    round_stamp_ms: u64,
    round_bandwidth: u64,
    has_round_sample: bool,
    mtu_window: MtuWindow,
    min_rtt_ms: Option<NonZeroU64>,
    min_rtt_stamp_ms: u64,
    startup_full_count: u8,
    cycle_index: u8,
    state_started_ms: u64,
    idle_restart: IdleRestart,
    probe_round: ProbeRound,
}
impl BbrController {
    #[must_use]
    pub fn new(mss: usize, initial_cwnd: usize) -> Self {
        let mss = super::wire_mss(mss);
        Self::with_window(mss, initial_cwnd.max(4 * mss))
    }

    pub(crate) fn with_window(mss: usize, cwnd: usize) -> Self {
        Self {
            mss,
            state: BbrState::Startup,
            cwnd,
            btl_bw: 0,
            bandwidth_window: [0; BANDWIDTH_WINDOW_LEN],
            window_index: 0,
            round_count: 0,
            probe_round_delivered: 0,
            startup_reference_bw: 0,
            round_stamp_ms: 0,
            round_bandwidth: 0,
            has_round_sample: false,
            mtu_window: MtuWindow::Normal,
            min_rtt_ms: None,
            min_rtt_stamp_ms: 0,
            startup_full_count: 0,
            cycle_index: 0,
            state_started_ms: 0,
            idle_restart: IdleRestart::Inactive,
            probe_round: ProbeRound::Draining,
        }
    }
    #[must_use] pub const fn state(&self) -> BbrState { self.state }
    #[must_use] pub const fn btl_bw(&self) -> u64 { self.btl_bw }
    #[must_use] pub const fn round_count(&self) -> u64 { self.round_count }
    #[must_use] pub const fn min_rtt_ms(&self) -> Option<u64> { match self.min_rtt_ms { Some(rtt) => Some(rtt.get()), None => None } }

    pub(crate) fn set_negotiated_mss(&mut self, mss: usize) {
        if self.round_count != 0 || self.state != BbrState::Startup {
            self.on_mss_update(mss);
            return;
        }
        self.mss = super::wire_mss(mss);
        let initial = super::initial_window(self.mss);
        if self.mtu_window.opening_loss() {
            self.cwnd = self.cwnd.min(initial).min(4 * self.mss);
        } else {
            self.cwnd = initial;
            self.mtu_window = MtuWindow::Normal;
        }
    }

    fn estimated_bdp(&self) -> usize {
        let millis = self.min_rtt_ms.map_or(200, NonZeroU64::get).max(1);
        let bytes = super::mul_div_u64(self.btl_bw, millis, 1_000).unwrap_or(0);
        usize::try_from(bytes).unwrap_or(usize::MAX)
    }
    fn refresh_cwnd(&mut self) {
        let bdp = self.estimated_bdp();
        let target = match self.state {
            BbrState::Startup | BbrState::ProbeBw => bdp.saturating_mul(2),
            BbrState::Drain => bdp,
            BbrState::ProbeRtt => 4 * self.mss,
        };
        self.cwnd = target.max(4 * self.mss);
    }
    fn limit_window_after_mtu_change(&mut self, previous: usize, delivered: usize) {
        let ceiling = previous.saturating_add(delivered);
        if self.cwnd > ceiling {
            self.cwnd = ceiling;
        } else if matches!(self.state, BbrState::Startup | BbrState::ProbeBw) {
            // A temporary Drain or ProbeRTT target can be smaller than the
            // bandwidth model used on exit. Keep limiting that change of state.
            self.mtu_window = MtuWindow::Normal;
        }
    }
    fn loss_guard(&mut self) {
        if self.round_count == 0 && self.state == BbrState::Startup {
            self.mtu_window = if self.mtu_window.recovering() { MtuWindow::RecoveringOpeningLoss } else { MtuWindow::OpeningLoss };
        }
        if self.state == BbrState::Startup && self.round_count < 8 { self.startup_full_count = 0; }
        let guard = self.estimated_bdp().saturating_mul(2).max(4 * self.mss);
        self.cwnd = self.cwnd.min(guard);
    }
    fn transition(&mut self, state: BbrState, now_ms: u64) {
        self.state = state;
        self.state_started_ms = now_ms;
        if state == BbrState::ProbeBw { self.cycle_index = 0; }
        if state == BbrState::ProbeRtt { self.probe_round = ProbeRound::Draining; }
        self.refresh_cwnd();
    }

    // A low-cwnd interval is useful only after the old flight drains and an ACK
    // covers data sent during the small flight. SACK-only progress also counts.
    fn observe_probe_round(&mut self, now_ms: u64, rtt_ms: u64, flight: Option<FlightDelivery>) -> bool {
        let Some(flight) = flight else {
            // Standalone controller callers do not supply segment delivery snapshots.
            return now_ms.saturating_sub(self.state_started_ms) >= 200.max(rtt_ms);
        };
        match self.probe_round {
            ProbeRound::Draining if flight.in_flight <= self.cwnd.min(4 * self.mss) => {
                self.state_started_ms = now_ms;
                self.probe_round_delivered = flight.delivered;
                self.probe_round = ProbeRound::WaitingForDelivery;
            }
            ProbeRound::WaitingForDelivery if flight.prior_delivered.is_some_and(|prior| prior >= self.probe_round_delivered) => {
                self.probe_round = ProbeRound::Observed;
            }
            _ => {}
        }
        matches!(self.probe_round, ProbeRound::Observed) && now_ms.saturating_sub(self.state_started_ms) >= 200
    }

    pub(crate) fn on_ack_with_flight(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample, rtt_sample_ms: Option<u64>,
        flight: impl FnOnce() -> Option<FlightDelivery>,
    ) {
        if acked_bytes == 0 { return; }
        let measured = super::mul_div_u64(sample.delivered, 1_000, sample.interval.max(1)).unwrap_or(0);
        let previous_window = self.cwnd;
        let old_bw = self.btl_bw;
        let old_min_rtt = self.min_rtt_ms;
        let old_state = self.state;
        let first_round = self.round_count == 0;
        if !sample.is_app_limited || measured >= self.btl_bw {
            self.round_bandwidth = self.round_bandwidth.max(measured);
            self.has_round_sample = true;
        }
        let round_advanced = first_round
            || now_ms.saturating_sub(self.round_stamp_ms) >= sample.rtt.max(1);
        if round_advanced {
            self.round_count = self.round_count.saturating_add(1);
            self.round_stamp_ms = now_ms;
            if std::mem::take(&mut self.has_round_sample) {
                self.update_bandwidth_window(self.round_bandwidth);
            }
            self.round_bandwidth = 0;
        }
        let raw_rtt = rtt_sample_ms.and_then(|rtt| NonZeroU64::new(rtt.max(1)));
        // Any new delivery resumes gain cycling. Karn-ambiguous delivery can
        // precede the first usable RTT sample for refreshing the minimum.
        if self.idle_restart == IdleRestart::AwaitingDelivery {
            self.idle_restart = IdleRestart::AwaitingRtt;
        }
        let after_idle = raw_rtt.is_some() && std::mem::take(&mut self.idle_restart) != IdleRestart::Inactive;
        // A resumed ACK can differ by one clock tick while confirming the same minimum.
        if let Some(rtt) = raw_rtt
            && self.min_rtt_ms.is_none_or(|old| rtt.get() < old.get() || (after_idle && rtt.get() <= old.get().saturating_add(1)))
        {
            self.min_rtt_ms = Some(self.min_rtt_ms.map_or(rtt, |old| old.min(rtt)));
            self.min_rtt_stamp_ms = now_ms;
        }
        if self.state == BbrState::ProbeBw && now_ms.saturating_sub(self.min_rtt_stamp_ms) >= 10_000
            && let Some(rtt) = raw_rtt
        {
            self.min_rtt_ms = Some(rtt);
            self.min_rtt_stamp_ms = now_ms;
            self.transition(BbrState::ProbeRtt, now_ms);
            if self.mtu_window.recovering() {
                self.limit_window_after_mtu_change(previous_window, acked_bytes);
            }
            self.observe_probe_round(now_ms, sample.rtt, flight());
            return;
        }
        match self.state {
            BbrState::Startup => {
                if round_advanced && self.btl_bw > 0 && !sample.is_app_limited {
                    // Accumulate sub-threshold growth across rounds until the last
                    // full-bandwidth reference has been exceeded by at least 25%.
                    let reference = self.startup_reference_bw;
                    if reference == 0 || self.btl_bw.saturating_sub(reference) >= reference.div_ceil(4) {
                        self.startup_reference_bw = self.btl_bw;
                        self.startup_full_count = 0;
                    } else {
                        self.startup_full_count = self.startup_full_count.saturating_add(1);
                    }
                }
                if self.startup_full_count >= 3 {
                    self.transition(BbrState::Drain, now_ms);
                }
            }
            BbrState::Drain => {
                let drained = flight().map_or_else(
                    || now_ms.saturating_sub(self.state_started_ms) >= self.min_rtt_ms.map_or(200, NonZeroU64::get),
                    |flight| flight.in_flight <= self.estimated_bdp().max(4 * self.mss),
                );
                if drained {
                    self.transition(BbrState::ProbeBw, now_ms);
                }
            }
            BbrState::ProbeBw => {
                if round_advanced {
                    self.cycle_index = (self.cycle_index + 1) % 8;
                }
            }
            BbrState::ProbeRtt => {
                if self.observe_probe_round(now_ms, sample.rtt, flight()) {
                    self.min_rtt_stamp_ms = now_ms;
                    self.transition(BbrState::ProbeBw, now_ms);
                }
            }
        }
        if self.mtu_window.recovering() || first_round || self.state != old_state || self.btl_bw != old_bw || self.min_rtt_ms != old_min_rtt
            || matches!(self.state, BbrState::Drain | BbrState::ProbeRtt)
        {
            self.refresh_cwnd();
            if self.mtu_window.recovering() {
                self.limit_window_after_mtu_change(previous_window, acked_bytes);
            }
        }
    }

    fn update_bandwidth_window(&mut self, round_bandwidth: u64) {
        let index = usize::from(self.window_index);
        let replaced_max = self.bandwidth_window.get(index).copied()
            .is_some_and(|previous| previous == self.btl_bw);
        if let Some(slot) = self.bandwidth_window.get_mut(index) { *slot = round_bandwidth; }
        self.window_index += 1;
        if usize::from(self.window_index) == BANDWIDTH_WINDOW_LEN { self.window_index = 0; }
        if round_bandwidth >= self.btl_bw {
            self.btl_bw = round_bandwidth;
        } else if replaced_max {
            self.btl_bw = self.bandwidth_window.iter().copied().max().unwrap_or(round_bandwidth);
        }
    }
}
impl CongestionController for BbrController {
    fn congestion_window(&self) -> usize { self.cwnd }

    fn on_mss_update(&mut self, mss: usize) {
        let mss = super::wire_mss(mss);
        if mss != self.mss {
            // RFC 4821 section 6: preserve the packet limit on a reduction
            // and the byte limit on an increase. Keep bandwidth and RTT samples.
            if mss < self.mss {
                self.cwnd = super::mul_div_usize(self.cwnd, mss, self.mss).max(1);
                if self.state == BbrState::ProbeRtt { self.probe_round = ProbeRound::Draining; }
            }
            self.mtu_window = if self.round_count == 0 && self.mtu_window.opening_loss() {
                MtuWindow::RecoveringOpeningLoss
            } else {
                MtuWindow::Recovering
            };
        }
        self.mss = mss;
    }

    fn on_ack(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample) {
        self.on_ack_with_rtt_sample(now_ms, acked_bytes, sample, Some(sample.rtt));
    }

    fn on_ack_with_rtt_sample(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample, rtt_sample_ms: Option<u64>) {
        self.on_ack_with_flight(now_ms, acked_bytes, sample, rtt_sample_ms, || None);
    }

    fn on_send_idle(&mut self, _now_ms: u64) {
        self.idle_restart = if self.state == BbrState::ProbeBw { IdleRestart::AwaitingDelivery } else { IdleRestart::Inactive };
    }

    fn on_congestion(&mut self, _now_ms: u64) {
        self.loss_guard();
    }

    fn on_rto(&mut self, _now_ms: u64) {
        self.loss_guard();
    }

    fn diagnostic(&self) -> String {
        format!("state={:?} cwnd={} btl_bw={} min_rtt={:?} round={} cycle={} startup_full={}",
            self.state, self.cwnd, self.btl_bw, self.min_rtt_ms, self.round_count, self.cycle_index, self.startup_full_count)
    }

    fn bypass_low_latency_pacing(&self) -> bool {
        self.min_rtt_ms.is_some_and(|rtt| rtt.get() <= 1)
            && self.pacing_rate().is_some_and(|rate| rate / 1_000 >= u64::try_from(self.cwnd).unwrap_or(u64::MAX))
    }

    fn pacing_rate(&self) -> Option<u64> {
        if self.btl_bw == 0 { return None; }
        let rate = match self.state {
            BbrState::Startup => scale_pacing_rate(self.btl_bw, 289, 100),
            BbrState::Drain => scale_pacing_rate(self.btl_bw, 100, 289),
            BbrState::ProbeBw if self.idle_restart == IdleRestart::AwaitingDelivery => self.btl_bw,
            BbrState::ProbeBw if self.cycle_index == 0 => scale_pacing_rate(self.btl_bw, 5, 4),
            BbrState::ProbeBw if self.cycle_index == 1 => scale_pacing_rate(self.btl_bw, 3, 4),
            BbrState::ProbeBw | BbrState::ProbeRtt => self.btl_bw,
        };
        Some(rate.max(1))
    }
}

fn scale_pacing_rate(rate: u64, numerator: u64, denominator: u64) -> u64 {
    super::mul_div_u64(rate, numerator, denominator).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_mtu_updates_before_first_delivery_preserve_both_window_limits() {
        let mut bbr = BbrController::with_window(8_960, 17_920);
        bbr.on_mss_update(1_460);
        assert_eq!(bbr.congestion_window(), 2_920);
        bbr.on_mss_update(1_460);
        bbr.on_mss_update(8_960);
        assert_eq!(bbr.congestion_window(), 2_920);
        bbr.on_rto(1);
        // An opening loss still caps the first negotiation, including after a live resize.
        bbr.on_mss_update(4_480);
        assert_eq!(bbr.congestion_window(), 1_460);
        bbr.set_negotiated_mss(1_000);
        assert_eq!(bbr.congestion_window(), 1_460);
        let mut fresh = BbrController::with_window(8_960, 17_920);
        fresh.set_negotiated_mss(1_460);
        assert_eq!(fresh.congestion_window(), 14_600);
    }

    #[test]
    fn mtu_changes_preserve_warm_bandwidth_samples_and_limit_each_ack() {
        let mut bbr = BbrController::new(1_000, 10_000);
        let sample = RateSample { delivered: 4_000, interval: 20, rtt: 20, ..RateSample::default() };
        bbr.on_ack(20, 4_000, &sample);
        assert_eq!((bbr.congestion_window(), bbr.btl_bw()), (8_000, 200_000));
        bbr.on_mss_update(500);
        assert_eq!(bbr.congestion_window(), 4_000);
        bbr.on_ack(21, 0, &sample);
        assert_eq!(bbr.congestion_window(), 4_000);
        bbr.on_ack(22, 37, &sample);
        assert_eq!(bbr.congestion_window(), 4_037);
        bbr.on_mss_update(1_000);
        assert_eq!(bbr.congestion_window(), 4_037);
        bbr.on_mss_update(500);
        assert_eq!(bbr.congestion_window(), 2_018);
        bbr.on_ack(23, 1, &sample);
        assert_eq!(bbr.congestion_window(), 2_019);
        bbr.on_ack(24, 6_000, &sample);
        assert_eq!(bbr.congestion_window(), 8_000);
        assert_eq!((bbr.btl_bw(), bbr.min_rtt_ms()), (200_000, Some(20)));
        println!("BBR layout size={} align={}", std::mem::size_of::<BbrController>(), std::mem::align_of::<BbrController>());
    }

    #[test]
    fn probe_rtt_mtu_changes_preserve_both_the_drain_and_exit_limits() {
        let mut bbr = BbrController::new(1_000, 10_000);
        let sample = RateSample { delivered: 4_000, interval: 20, rtt: 20, ..RateSample::default() };
        bbr.on_ack(20, 4_000, &sample);
        bbr.transition(BbrState::ProbeRtt, 100);
        bbr.on_mss_update(2_000);
        assert_eq!(bbr.congestion_window(), 4_000);
        bbr.on_ack_with_flight(110, 100, &sample, None, || Some(FlightDelivery {
            in_flight: 7_000, delivered: 8_000, prior_delivered: Some(4_000),
        }));
        assert!(matches!(bbr.probe_round, ProbeRound::Draining));
        assert_eq!(bbr.congestion_window(), 4_100);
        bbr.on_mss_update(1_000);
        assert_eq!(bbr.congestion_window(), 2_050);
        let ack = |bbr: &mut BbrController, now, seen, sent| {
            bbr.on_ack_with_flight(now, 100, &sample, None, || Some(FlightDelivery {
                in_flight: 2_000, delivered: seen, prior_delivered: Some(sent),
            }));
        };
        ack(&mut bbr, 150, 8_100, 4_000);
        assert!(matches!(bbr.probe_round, ProbeRound::WaitingForDelivery));
        ack(&mut bbr, 170, 8_200, 8_100);
        assert_eq!(bbr.state(), BbrState::ProbeRtt);
        let before_exit = bbr.congestion_window();
        ack(&mut bbr, 350, 8_300, 8_100);
        assert_eq!(bbr.state(), BbrState::ProbeBw);
        assert_eq!(bbr.congestion_window(), before_exit + 100);
        let after_exit = bbr.congestion_window();
        bbr.on_mss_update(500);
        assert_eq!(bbr.congestion_window(), after_exit / 2);
    }

    #[test]
    fn probe_round_requires_delivery_after_drain_even_across_idle_and_recovery() {
        let mut controller = BbrController::new(1_000, 10_000);
        controller.transition(BbrState::ProbeRtt, 10);
        let sample = RateSample { delivered: 1_000, interval: 400, rtt: 400,
            is_app_limited: true, ..RateSample::default() };
        let deliver = |cc: &mut BbrController, now, bytes, seen, sent| {
            cc.on_ack_with_flight(now, 1_000, &sample, None, || Some(FlightDelivery {
                in_flight: bytes, delivered: seen, prior_delivered: sent,
            }));
            cc.state()
        };
        assert_eq!(deliver(&mut controller, 410, 4_001, 9_000, Some(4_000)), BbrState::ProbeRtt);
        assert_eq!(deliver(&mut controller, 420, 4_000, 10_000, Some(6_000)), BbrState::ProbeRtt);
        controller.on_rto(620);
        assert_eq!(deliver(&mut controller, 700, 1_000, 11_000, Some(9_999)), BbrState::ProbeRtt);
        assert_eq!(deliver(&mut controller, 710, 0, 12_000, None), BbrState::ProbeRtt);
        controller.on_send_idle(710);
        controller.on_send_resume(20_000);
        assert_eq!(deliver(&mut controller, 20_400, 0, 13_000, Some(12_000)), BbrState::ProbeBw);
    }

    #[test]
    fn early_round_evidence_survives_older_ack_until_minimum_dwell() {
        let mut controller = BbrController::new(1_000, 10_000);
        controller.transition(BbrState::ProbeRtt, 10);
        let flight = |prior| Some(FlightDelivery { in_flight: 4_000, delivered: 10_000, prior_delivered: Some(prior) });
        assert!(!controller.observe_probe_round(10, 20, flight(9_999)));
        assert!(!controller.observe_probe_round(30, 20, flight(10_000)));
        assert!(!controller.observe_probe_round(209, 20, flight(8_000)));
        assert!(controller.observe_probe_round(210, 20, flight(8_000)));
    }

    #[test]
    fn smaller_mss_restarts_a_low_flight_probe_at_its_new_target() {
        let mut cc = BbrController::new(1_460, 14_600);
        cc.transition(BbrState::ProbeRtt, 500);
        let flight = |pipe, delivered| Some(FlightDelivery {
            in_flight: pipe, delivered, prior_delivered: Some(delivered - 1),
        });
        assert!(!cc.observe_probe_round(500, 40, flight(5_840, 5_000)));
        assert!(!cc.observe_probe_round(550, 40, flight(5_840, 6_000)));
        cc.on_mss_update(1_220);
        assert_eq!(cc.congestion_window(), 4_880);
        assert!(!cc.observe_probe_round(750, 40, flight(5_500, 7_000)));
        assert!(!cc.observe_probe_round(800, 40, flight(4_800, 8_000)));
        assert!(!cc.observe_probe_round(900, 40, flight(4_800, 9_000)));
        assert!(cc.observe_probe_round(1_000, 40, flight(4_800, 10_000)));
    }

    #[test]
    fn first_delivery_refreshes_the_window_without_a_rate_or_rtt_sample() {
        let mut controller = BbrController::new(1_460, 14_600);
        let sample = RateSample { delivered: 1, interval: 1_500, rtt: 1_500, ..RateSample::default() };
        controller.on_ack_with_rtt_sample(1_501, 1, &sample, None);
        assert_eq!(controller.btl_bw(), 0);
        assert_eq!(controller.congestion_window(), 5_840);
    }

    #[test]
    fn probe_bw_restart_ends_on_delivery_and_preserves_the_pending_rtt_refresh() {
        let mut cc = BbrController::new(1_460, 14_600);
        let sample = RateSample { delivered: 40_000, interval: 40, rtt: 40, ..RateSample::default() };
        for now in [0, 40, 80, 120, 160] {
            cc.on_ack(now, 40_000, &sample);
        }
        assert_eq!(cc.state(), BbrState::ProbeBw);
        assert_eq!(cc.pacing_rate(), Some(1_250_000));
        let window = cc.congestion_window();
        cc.on_send_idle(160);
        cc.on_send_resume(20_000);
        cc.on_ack_with_rtt_sample(20_001, 0, &sample, None);
        assert_eq!(cc.pacing_rate(), Some(1_000_000));
        assert_eq!(cc.congestion_window(), window);
        cc.on_ack_with_rtt_sample(20_040, 1_460, &sample, None);
        assert_eq!(cc.pacing_rate(), Some(750_000));
        cc.on_ack_with_rtt_sample(20_041, 1_460, &sample, Some(41));
        assert_eq!(cc.state(), BbrState::ProbeBw);
        assert_eq!(cc.min_rtt_ms(), Some(40));
    }

    #[test]
    fn pacing_gain_saturates_the_result_after_scaling() {
        let mut controller = BbrController::new(1_460, 14_600);
        controller.btl_bw = u64::MAX;
        assert_eq!(controller.pacing_rate(), Some(u64::MAX));
        controller.state = BbrState::Drain;
        assert_eq!(controller.pacing_rate(), Some(6_382_956_426_889_118_205));
        controller.state = BbrState::ProbeBw;
        assert_eq!(controller.pacing_rate(), Some(u64::MAX));
        controller.cycle_index = 1;
        assert_eq!(controller.pacing_rate(), Some(13_835_058_055_282_163_711));
    }

    #[test]
    fn cached_bandwidth_max_matches_full_window_scans() {
        let mut controller = BbrController::new(1_460, 14_600);
        let mut reference = [0_u64; 10];
        let mut index = 0;
        for round in 0..128_u64 {
            let bandwidth = if round % 7 == 0 { 1_000_000 } else { (round * 37 % 31 + 1) * 1_000 };
            controller.update_bandwidth_window(bandwidth);
            reference[index] = bandwidth;
            index = (index + 1) % reference.len();
            assert_eq!(controller.btl_bw, reference.iter().copied().max().unwrap_or(bandwidth));
        }
    }
}

#[cfg(test)]
mod min_rtt_clock {
    use super::*;

    #[test]
    fn an_rtt_timestamp_near_the_last_tick_ages_only_by_elapsed_time() {
        let mut bbr = BbrController::new(1_460, 14_600);
        bbr.transition(BbrState::ProbeBw, u64::MAX - 50);
        bbr.min_rtt_ms = NonZeroU64::new(40);
        bbr.min_rtt_stamp_ms = u64::MAX - 50;
        let sample = RateSample { delivered: 1_460, interval: 40, rtt: 40, ..RateSample::default() };
        bbr.on_ack(u64::MAX, 1_460, &sample);
        assert_eq!(bbr.state(), BbrState::ProbeBw);
    }
}
