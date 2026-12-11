// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::congestion::{BbrController, BbrState, CongestionController, CubicController, RateSample};

fn sample(rate: u64, rtt: u64) -> RateSample {
    RateSample { delivered: rate / 25, interval: 40, rtt, is_app_limited: false, pacing_rate: Some(rate) }
}

#[test]
fn bbr_tracks_four_states_and_filters() {
    let mut bbr = BbrController::new(1460, 14_600);
    bbr.on_ack(0, 1000, &sample(1_000_000, 40));
    bbr.on_ack(40, 1000, &sample(1_000_000, 40));
    bbr.on_ack(80, 1000, &sample(1_000_000, 40));
    bbr.on_ack(120, 1000, &sample(1_000_000, 40));
    assert_eq!(bbr.state(), BbrState::Drain);
    bbr.on_ack(159, 1000, &sample(1_000_000, 40));
    assert_eq!(bbr.state(), BbrState::Drain);
    bbr.on_ack(160, 1000, &sample(1_000_000, 40));
    assert_eq!(bbr.state(), BbrState::ProbeBw);
    bbr.on_ack(10_200, 1000, &sample(1_000_000, 40));
    assert_eq!(bbr.state(), BbrState::ProbeRtt);
    bbr.on_ack(10_399, 1000, &sample(1_000_000, 40));
    assert_eq!(bbr.state(), BbrState::ProbeRtt);
    bbr.on_ack(10_400, 1000, &sample(1_000_000, 40));
    assert_eq!(bbr.state(), BbrState::ProbeBw);
    assert_eq!(bbr.min_rtt_ms(), Some(40));
    assert!(bbr.btl_bw() >= 1_000_000);
    assert!(bbr.pacing_rate().is_some());
}

#[test]
fn bbr_uses_a_fresh_idle_rtt_when_the_path_has_not_changed() {
    let mut active = BbrController::new(1_460, 14_600);
    let original = sample(1_000_000, 40);
    for now in [0, 40, 80, 120, 160] { active.on_ack(now, 1_000, &original); }
    assert_eq!(active.state(), BbrState::ProbeBw);

    let mut resumed = active.clone();
    let mut changed_path = active.clone();
    for controller in [&mut resumed, &mut changed_path] {
        controller.on_send_idle(160);
        controller.on_send_resume(11_000);
    }
    resumed.on_ack(11_041, 1_000, &sample(1_000_000, 41));
    assert_eq!(resumed.state(), BbrState::ProbeBw);
    assert_eq!(resumed.min_rtt_ms(), Some(40));

    active.on_ack(11_040, 1_000, &original);
    assert_eq!(active.state(), BbrState::ProbeRtt);
    changed_path.on_ack(11_050, 1_000, &sample(1_000_000, 50));
    assert_eq!(changed_path.state(), BbrState::ProbeRtt);
}

#[test]
fn bbr_loss_does_not_force_premature_startup_exit() {
    let mut bbr = BbrController::new(1_460, 14_600);
    for now in [0, 40, 80, 120] {
        bbr.on_congestion(now);
        bbr.on_ack(now, 1_000, &sample(1_000_000, 40));
        assert_eq!(bbr.state(), BbrState::Startup);
    }
    assert!(bbr.btl_bw() > 0);
}

#[test]
fn bbr_startup_loss_extension_is_bounded() {
    let mut bbr = BbrController::new(1_460, 14_600);
    for now in (0..=600).step_by(40) {
        bbr.on_congestion(now);
        bbr.on_ack(now, 1_000, &sample(1_000_000, 40));
    }
    assert_ne!(bbr.state(), BbrState::Startup);
}

#[test]
fn bbr_only_bypasses_pacing_for_saturated_low_latency_links() {
    let mut local = BbrController::new(1_460, 14_600);
    local.on_ack(0, 1_000_000, &RateSample {
        delivered: 1_000_000, interval: 1, rtt: 1, is_app_limited: false, pacing_rate: Some(1_000_000_000),
    });
    assert_eq!(local.min_rtt_ms(), Some(1));
    assert!(local.bypass_low_latency_pacing());
    let mut wan = BbrController::new(1_460, 14_600);
    wan.on_ack(0, 40_000, &RateSample {
        delivered: 40_000, interval: 40, rtt: 40, is_app_limited: false, pacing_rate: Some(1_000_000),
    });
    assert_eq!(wan.min_rtt_ms(), Some(40));
    assert!(!wan.bypass_low_latency_pacing());
}

#[test]
fn bbr_loss_guard_does_not_cut_window_like_cubic() {
    let mut bbr = BbrController::new(1460, 14_600);
    bbr.on_ack(0, 1000, &sample(1_000_000, 40));
    let mut cubic = CubicController::new(1460, 14_600);
    cubic.on_congestion(0);
    bbr.on_congestion(0);
    assert!(bbr.congestion_window() > cubic.congestion_window());
}


#[test]
fn bbr_pacing_deadlines_are_registered() {
    let mut shard = weneed_netstack_proto::engine::NetstackShard::new(weneed_netstack_proto::engine::ShardConfig {
        algorithm: weneed_netstack_proto::engine::CongestionAlgorithm::Bbr,
        ..weneed_netstack_proto::engine::ShardConfig::default()
    });
    let local = weneed_netstack_proto::tcp::IpEndpoint::new(weneed_netstack_proto::wire::ip::IpAddress::V4([10, 0, 0, 1]), 12345);
    let remote = weneed_netstack_proto::tcp::IpEndpoint::new(weneed_netstack_proto::wire::ip::IpAddress::V4([10, 0, 0, 2]), 443);
    let flow = shard.connect(local, remote, weneed_netstack_proto::fingerprint::TcpFingerprintProfile::default(), 0).expect("connect");
    let mut saw_pacing = false;
    for now in 0..20 {
        if shard.next_timer_deadline().is_some() { saw_pacing = true; }
        shard.advance_time(now);
        if shard.flow_next_deadline(&flow).is_none() { break; }
    }
    assert!(saw_pacing);
}



#[test]
fn startup_tracks_growth_since_the_last_full_bandwidth_reference() {
    let mut bbr = BbrController::new(1_460, 14_600);
    for (round, rate) in [100_000, 110_000, 121_000, 133_100].into_iter().enumerate() {
        bbr.on_ack(round as u64 * 40, 1_000, &sample(rate, 40));
        assert_eq!(bbr.state(), BbrState::Startup, "rate={rate}");
    }
    for now in [160, 200, 240] {
        bbr.on_ack(now, 1_000, &sample(133_100, 40));
    }
    assert_eq!(bbr.state(), BbrState::Drain);
}

#[test]
fn mixed_ack_round_preserves_eligible_bandwidth_samples() {
    let mut bbr = BbrController::new(1_460, 14_600);
    bbr.on_ack(0, 4_000, &sample(100_000, 40));
    let mut tail = sample(80_000, 40);
    tail.is_app_limited = true;
    for round in 1..=10 {
        bbr.on_ack(round * 40 - 1, 2_000, &sample(50_000, 40));
        bbr.on_ack(round * 40, 3_200, &tail);
    }
    // Every round contained a fully utilized 50 kB/s sample. The slower-than-
    // estimate app-limited samples must neither erase nor replace those samples.
    assert_eq!(bbr.btl_bw(), 50_000);
    tail.delivered = 120_000 / 25;
    bbr.on_ack(440, 4_800, &tail);
    assert_eq!(bbr.btl_bw(), 120_000);
}
