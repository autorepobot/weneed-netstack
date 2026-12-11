// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::congestion::{
    BbrController, BbrState, CongestionController, CubicController, DeliveryRateEstimator, Pacing, RateSample,
};

fn quotient(value: u64, factor: u64, divisor: u64) -> u64 {
    u64::try_from(u128::from(value) * u128::from(factor) / u128::from(divisor)).unwrap_or(u64::MAX)
}

#[test]
fn cubic_loss_applies_seven_tenths_at_product_boundaries() {
    let cutoff = usize::MAX / 7;
    let windows = [4, 14_600, cutoff - 1, cutoff, cutoff + 1, usize::MAX / 2, usize::MAX];
    for window in windows {
        let mut cubic = CubicController::new(1, window);
        cubic.on_congestion(0);
        let expected = usize::try_from(window as u128 * 7 / 10).unwrap().max(2);
        assert_eq!(cubic.congestion_window(), expected, "window={window}");
        assert_eq!(cubic.slow_start_threshold(), expected);
        cubic.undo_congestion(1);
        assert_eq!(cubic.congestion_window(), window);
    }
}

#[test]
fn cubic_curve_growth_scales_the_rfc_bounded_gap_without_intermediate_overflow() {
    let mut cubic = CubicController::new(1_460, usize::MAX / 4);
    cubic.on_congestion(0);
    let sample = RateSample::default();
    cubic.on_ack(1, 1, &sample); // Start the epoch without advancing its clock.
    let before = cubic.congestion_window();
    let (_, target, _) = cubic.curve_at(u64::MAX - 1);
    assert!(target > 2.0_f64.powi(64));
    cubic.on_ack(u64::MAX, 1_460, &sample);
    let target_bytes = usize::MAX;
    let expected = ((target_bytes - before).min(before / 2) as u128 * 1_460 / before as u128).clamp(1, 1_460);
    assert_eq!(cubic.congestion_window() - before, usize::try_from(expected).unwrap());
}

#[test]
fn bbr_delivery_rate_saturates_after_division() {
    let cutoff = u64::MAX / 1_000;
    for (delivered, interval) in [(14_600, 40), (cutoff, 1_000), (cutoff + 1, 1), (cutoff + 1, 1_000),
        (u64::MAX, 0), (u64::MAX, 1_000), (u64::MAX, u64::MAX)] {
        let mut bbr = BbrController::new(1_460, 14_600);
        let sample = RateSample { delivered, interval, rtt: 1, ..RateSample::default() };
        bbr.on_ack(1, 1, &sample);
        assert_eq!(bbr.btl_bw(), quotient(delivered, 1_000, interval.max(1)), "{delivered}/{interval}");
    }
}

#[test]
fn bbr_window_uses_bandwidth_times_rtt_before_dividing() {
    for (delivered, rtt) in [(14_600, 40), (u64::MAX / 1_000, 10), (u64::MAX / 1_000, u64::MAX)] {
        let mut bbr = BbrController::new(1_460, 14_600);
        let sample = RateSample { delivered, interval: 1, rtt, ..RateSample::default() };
        bbr.on_ack(1, 1, &sample);
        let bandwidth = quotient(delivered, 1_000, 1);
        let bdp = usize::try_from(quotient(bandwidth, rtt, 1_000)).unwrap_or(usize::MAX);
        assert_eq!(bbr.congestion_window(), bdp.saturating_mul(2).max(4 * 1_460), "{delivered}/{rtt}");
    }
}

#[test]
fn bbr_startup_exits_after_three_flat_full_rounds_even_at_high_rate() {
    for delivered in [1_460, u64::MAX / 1_000] {
        let mut bbr = BbrController::new(1_460, 14_600);
        let sample = RateSample { delivered, interval: 1, rtt: 10, ..RateSample::default() };
        for round in 1..=3 {
            bbr.on_ack(round * 10, 1, &sample);
            assert_eq!(bbr.state(), BbrState::Startup);
        }
        bbr.on_ack(40, 1, &sample);
        assert_eq!(bbr.state(), BbrState::Drain);
    }
}

#[test]
fn bbr_startup_requires_an_exact_quarter_increase_even_when_old_rate_is_odd() {
    for old in [1_001_u64, u64::MAX / 2] {
        let threshold = u64::try_from((u128::from(old) * 5).div_ceil(4)).unwrap();
        for (rate, expected) in [(threshold - 1, BbrState::Drain), (threshold, BbrState::Startup)] {
            let mut bbr = BbrController::new(1_460, 14_600);
            for (round, delivered) in [old, old, old, rate].into_iter().enumerate() {
                let sample = RateSample { delivered, interval: 1_000, rtt: 1, ..RateSample::default() };
                bbr.on_ack(round as u64 + 1, 1, &sample);
            }
            assert_eq!(bbr.state(), expected, "old={old}, rate={rate}");
        }
    }
}

#[test]
fn delivery_estimator_scales_before_narrowing() {
    for (bytes, interval) in [(14_600_usize, 40), (usize::MAX, 1), (usize::MAX, 1_000), (usize::MAX, u64::MAX)] {
        let mut estimator = DeliveryRateEstimator::default();
        let sample = estimator.on_ack(estimator.snapshot(0), interval, 10, bytes, None);
        assert_eq!(sample.pacing_rate, Some(quotient(bytes as u64, 1_000, interval)));
        assert_eq!(estimator.estimated_rate_bytes_per_second(), sample.pacing_rate);
    }
}

#[test]
fn pacing_delay_scales_before_narrowing_and_preserves_deadline_saturation() {
    for (bytes, rate) in [(0_usize, 1), (14_600, 10_000), (usize::MAX, 1), (usize::MAX, 1_000), (usize::MAX, u64::MAX)] {
        let pacing = Pacing { rate_bytes_per_second: Some(rate) };
        let delay = quotient(bytes as u64, 1_000, rate).max(1);
        for previous in [0_u64, 40, u64::MAX - 1] {
            assert_eq!(pacing.next_send_time(previous, bytes), Some(previous.saturating_add(delay)));
        }
    }
    for rate in [None, Some(0)] {
        assert_eq!(Pacing { rate_bytes_per_second: rate }.next_send_time(0, usize::MAX), None);
    }
}

#[test]
fn a_delayed_ack_in_cubic_avoidance_respects_the_next_round_growth_limit() {
    let mut cubic = CubicController::new(1_460, 14_600);
    cubic.on_congestion(0);
    let sample = RateSample { rtt: 40, ..RateSample::default() };
    cubic.on_ack_with_rtt_sample(1, 1_460, &sample, Some(40));
    let before = cubic.congestion_window();
    cubic.on_ack_with_rtt_sample(12_001, 2_920, &sample, Some(40));
    let growth = cubic.congestion_window() - before;
    assert!(growth <= 730, "one ACK grew the window by {growth} bytes");
}

#[test]
fn reno_friendly_credit_follows_new_bytes_across_split_acks() {
    let sample = RateSample { rtt: 100, ..RateSample::default() };
    let mut full = CubicController::new(1_000, 10_000);
    full.on_congestion(0);
    let mut divided = full.clone();
    let mut short = full.clone();
    full.on_ack(1, 1_000, &sample);
    short.on_ack(1, 1, &sample);
    for _ in 0..10 { divided.on_ack(1, 100, &sample); }
    let expected = 7_075;
    assert_eq!(full.congestion_window(), expected);
    assert!(divided.congestion_window().abs_diff(expected) <= 1);
    assert_eq!(short.congestion_window(), 7_000);
}

#[test]
fn a_spurious_loss_restores_fractional_cubic_credit_and_the_epoch() {
    let mut actual = CubicController::new(1_460, 120_000);
    let sample = RateSample { rtt: 40, ..RateSample::default() };
    actual.on_congestion(10);
    actual.on_ack(19, 401, &sample);
    let mut control = actual.clone();
    actual.on_congestion(20);
    actual.undo_congestion(21);
    for time in 22..200 {
        actual.on_ack(time, 113, &sample);
        control.on_ack(time, 113, &sample);
        assert_eq!(actual.congestion_window(), control.congestion_window());
    }
}
