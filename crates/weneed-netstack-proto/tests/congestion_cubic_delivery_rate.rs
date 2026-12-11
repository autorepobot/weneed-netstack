// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::congestion::{CongestionController, CubicController, DeliveryRateEstimator, RateSample};
use weneed_netstack_proto::tcp::SeqNum;
use weneed_netstack_proto::timer::HierarchicalTimerWheel;

#[test]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn cubic_curve_uses_mss_segments_and_rto_restarts_slow_start() {
    let mss = 1460;
    let mut cubic = CubicController::new(mss, 10 * mss);
    cubic.on_congestion(0);
    let (k, at_zero, _) = cubic.curve_at(0);
    assert!((at_zero - 7.0).abs() < 1e-6);
    let (_, at_k, _) = cubic.curve_at((k * 1000.0) as u64);
    assert!((at_k - 10.0).abs() < 1e-6);
    let (_, after_k, friendly) = cubic.curve_at((k * 1000.0) as u64 + 1000);
    assert!(after_k > 10.0);
    assert!(friendly > 7.0);
    let before = cubic.congestion_window();
    cubic.on_rto(100);
    assert_eq!(cubic.congestion_window(), mss);
    assert_eq!(cubic.slow_start_threshold(), (before * 7 / 10).max(2 * mss));
    let (k, avoidance, friendly) = cubic.curve_at(0);
    assert!(k.abs() < f64::EPSILON);
    assert!((avoidance - 4.9).abs() < 1e-9);
    assert!((friendly - avoidance).abs() < 1e-9);
}

#[test]
fn delivery_rate_is_bytes_per_second_not_bits() {
    let mut estimator = DeliveryRateEstimator::default();
    let sample = estimator.on_ack(estimator.snapshot(0), 100, 20, 1_000_000, None);
    assert_eq!(sample.delivered, 1_000_000);
    assert_eq!(sample.interval, 100);
    assert_eq!(sample.pacing_rate, Some(10_000_000));
    assert_eq!(estimator.estimated_rate_bytes_per_second(), Some(10_000_000));
}

#[test]
fn first_delivery_rate_sample_starts_with_the_first_send() {
    let mut estimator = DeliveryRateEstimator::default();
    let sent = estimator.snapshot(60_000);
    let sample = estimator.on_ack(sent, 60_050, 50, 14_600, None);
    assert_eq!(sample.interval, 50);
    assert_eq!(sample.pacing_rate, Some(292_000));
}

fn report_cubic_round(cubic: &mut CubicController, round: u32, rtt_ms: u64) {
    const SEGMENT: u32 = 1_460;
    let start = round * 8 * SEGMENT;
    let end = start + 8 * SEGMENT;
    for step in 1..=8 {
        let acknowledgment = SeqNum(start + step * SEGMENT);
        let next = SeqNum(if step == 8 { end + 8 * SEGMENT } else { end });
        cubic.on_ack(u64::from(round * 100 + step), SEGMENT as usize, &RateSample::default());
        cubic.on_cumulative_ack(acknowledgment, next, Some(rtt_ms));
    }
}

#[test]
fn cubic_slows_startup_and_returns_to_normal_growth_after_a_delay_spike() {
    for (minimum, spike) in [(0, 4), (40, 50)] {
        let mut cubic = CubicController::new(1_460, 14_600);
        report_cubic_round(&mut cubic, 0, minimum);
        report_cubic_round(&mut cubic, 1, spike);
        let before = cubic.congestion_window();
        cubic.on_ack(150, 1_460, &RateSample::default());
        assert_eq!(cubic.congestion_window() - before, 365);

        report_cubic_round(&mut cubic, 2, minimum);
        let before = cubic.congestion_window();
        cubic.on_ack(250, 1_460, &RateSample::default());
        assert_eq!(cubic.congestion_window() - before, 1_460);
    }
}

#[test]
fn cubic_finishes_slow_start_after_persistent_queue_delay() {
    let mut cubic = CubicController::new(1_460, 14_600);
    report_cubic_round(&mut cubic, 0, 40);
    for round in 1..=5 { report_cubic_round(&mut cubic, round, 50); }
    assert_eq!(cubic.slow_start_threshold(), cubic.congestion_window());
    assert_eq!(cubic.k_seconds().to_bits(), 0.0_f64.to_bits());
}

#[test]
fn cubic_does_not_pace_when_startup_observes_queue_delay() {
    let mut cubic = CubicController::new(1_460, 14_600);
    assert_eq!(cubic.pacing_rate(), None);
    cubic.on_ack(40, 1_000, &RateSample { rtt: 40, ..RateSample::default() });
    assert_eq!(cubic.pacing_rate(), None);

    report_cubic_round(&mut cubic, 0, 40);
    report_cubic_round(&mut cubic, 1, 50);
    cubic.on_ack(150, 1_000, &RateSample { rtt: 50, ..RateSample::default() });
    assert_eq!(cubic.pacing_rate(), None);
    cubic.on_ack(151, 1_000, &RateSample { rtt: 40, ..RateSample::default() });
    assert_eq!(cubic.pacing_rate(), None);
}

#[test]
fn timer_empty_fast_forward_and_next_deadline() {
    let mut wheel = HierarchicalTimerWheel::new(0);
    assert_eq!(wheel.advance_to(1_000_000), Vec::new());
    assert_eq!(wheel.now(), 1_000_000);
    let later = wheel.schedule_after(100, "later").expect("later");
    let sooner = wheel.schedule_after(5, "sooner").expect("sooner");
    assert_eq!(wheel.next_deadline(), Some(1_000_005));
    assert_eq!(wheel.advance_to(1_000_005), vec![(sooner, "sooner")]);
    assert_eq!(wheel.next_deadline(), Some(1_000_100));
    assert_eq!(wheel.advance_to(1_000_100), vec![(later, "later")]);
    assert_eq!(wheel.next_deadline(), None);
}


