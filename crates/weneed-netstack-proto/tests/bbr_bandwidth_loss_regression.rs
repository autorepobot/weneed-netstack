// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;

use bytes::Bytes;
use common::{SimWorld, pattern};
use weneed_netstack_proto::congestion::{BbrController, CongestionController, DeliveryRateEstimator, RateSample};
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::SeqNum;
use weneed_netstack_proto::wire::ip::{IpHeader, write_ip_packet};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment, TcpWrite, write_tcp};

fn rate_sample(rate: u64) -> RateSample {
    RateSample { delivered: rate / 25, interval: 40, rtt: 40, is_app_limited: false, pacing_rate: Some(rate) }
}

#[test]
fn bbr_grows_recovers_and_beats_locked_window_under_two_percent_loss() {
    let mss = 1_460;
    let mut bbr = BbrController::new(mss, 10 * mss);
    let initial = bbr.congestion_window();
    let mut grown = initial;
    for round in 0..100_u64 {
        let now = round * 40;
        let rate = 1_000_000_u64.saturating_add(round.saturating_mul(200_000));
        if round > 0 && round % 50 == 0 { bbr.on_congestion(now); }
        let sample = rate_sample(rate);
        let acked = usize::try_from(sample.delivered).expect("sample fits usize");
        bbr.on_ack(now, acked, &sample);
        if round == 20 { grown = bbr.congestion_window(); }
    }
    assert!(grown > initial, "cwnd must follow measured bandwidth");
    let recovered = bbr.congestion_window();
    assert!(recovered > grown, "cwnd must recover after two loss events");
    assert!(bbr.round_count() >= 100);
    let pacing = bbr.pacing_rate().expect("sampled pacing rate");
    let window_rate = u64::try_from(recovered).unwrap_or(u64::MAX).saturating_mul(1_000) / 40;
    let stable_rate = pacing.min(window_rate);
    let locked_rate = u64::try_from(4 * mss).unwrap_or(u64::MAX).saturating_mul(1_000) / 40;
    assert!(stable_rate > locked_rate.saturating_mul(10), "stable {stable_rate} must exceed locked {locked_rate}");
}

#[test]
fn bbr_bandwidth_filter_decays_after_ten_rounds() {
    let mut bbr = BbrController::new(1_460, 14_600);
    for round in 0..20_u64 {
        let rate = if round < 10 { 20_000_000 } else { 2_000_000 };
        let sample = rate_sample(rate);
        bbr.on_ack(round * 40, usize::try_from(sample.delivered).expect("sample"), &sample);
    }
    assert_eq!(bbr.round_count(), 20);
    assert_eq!(bbr.btl_bw(), 2_000_000);
}

#[test]
fn bbr_does_not_advance_bandwidth_window_multiple_times_in_one_rtt() {
    let mut bbr = BbrController::new(1_460, 14_600);
    let sample = rate_sample(8_000_000);
    let acked = usize::try_from(sample.delivered).expect("sample");
    bbr.on_ack(0, acked, &sample);
    let faster = rate_sample(16_000_000);
    bbr.on_ack(0, usize::try_from(faster.delivered).expect("sample"), &faster);
    bbr.on_ack(20, usize::try_from(faster.delivered).expect("sample"), &faster);
    assert_eq!(bbr.round_count(), 1);
    bbr.on_ack(40, acked, &sample);
    assert_eq!(bbr.round_count(), 2);
    assert_eq!(bbr.btl_bw(), 16_000_000);
}

#[test]
fn bbr_empty_handshake_ack_does_not_pin_min_rtt() {
    let mut bbr = BbrController::new(1_460, 14_600);
    let initial_window = bbr.congestion_window();
    bbr.on_ack(0, 0, &RateSample { delivered: 0, interval: 1, rtt: 1, is_app_limited: false, pacing_rate: None });
    assert_eq!(bbr.min_rtt_ms(), None);
    assert_eq!(bbr.congestion_window(), initial_window);
    let sample = rate_sample(8_000_000);
    bbr.on_ack(40, usize::try_from(sample.delivered).expect("sample"), &sample);
    assert_eq!(bbr.min_rtt_ms(), Some(40));
    assert!(bbr.congestion_window() > 4 * 1_460);
}

#[test]
fn new_application_data_clears_sticky_app_limited_state() {
    let mut estimator = DeliveryRateEstimator::default();
    estimator.mark_app_limited();
    assert!(estimator.snapshot(0).is_app_limited);
    estimator.clear_app_limited();
    assert!(!estimator.snapshot(1).is_app_limited);
}

#[test]
fn partial_ack_does_not_retransmit_same_segment_within_one_rtt() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.a.send(&world.flow_a, Bytes::from(vec![0x5a; 3 * 1_460]), world.now).expect("queue data");
    drain_a(&mut world);
    let now = world.now.saturating_add(1);
    send_ack(&mut world, first, now);
    assert_eq!(count_data_sequence(&world, first), 1, "a window update is not a duplicate ACK");
    for _ in 0..3 { send_ack(&mut world, first, now); }
    assert_eq!(count_data_sequence(&world, first), 2, "original plus first retransmission");
    send_ack(&mut world, first.advance(100), now);
    send_ack(&mut world, first.advance(200), now);
    assert_eq!(count_data_sequence(&world, first), 2, "partial ACKs must not retransmit the hot segment");
}

#[test]
fn segmented_receive_buffer_preserves_order_across_small_reads() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let expected = pattern(3 * 1_460 + 317);
    world.send_a(Bytes::from(expected.clone()));
    world.run_for(20);
    let mut actual = Vec::new();
    while actual.len() < expected.len() {
        let read = world.b.read(&world.flow_b, 137, world.now).expect("buffered chunk");
        actual.extend_from_slice(&read);
    }
    assert_eq!(actual, expected);
    assert_eq!(world.b.read(&world.flow_b, 137, world.now), None);
}

#[test]
fn protocol_window_backpressure_tracks_real_advertised_remaining() {
    let mut world = SimWorld::connect(ShardConfig::default());
    world.send_a(Bytes::from(vec![0x41; 16 * 1024]));
    world.run_for(20);
    while world.b.read_buffered(&world.flow_b, 65_536, world.now).is_some() {}
    assert_eq!(world.b.flow_window_update_pending(&world.flow_b), Some(true));
    world.b.consume(&world.flow_b, world.now);
    assert_eq!(world.b.flow_window_update_pending(&world.flow_b), Some(false));
}

fn drain_a(world: &mut SimWorld) {
    while let Some(raw) = world.a.poll_outbound() { world.wire_ab.push(raw); }
}

fn count_data_sequence(world: &SimWorld, sequence: SeqNum) -> usize {
    world.wire_ab.iter().filter(|raw| {
        let Some(ip) = weneed_netstack_proto::wire::ip::IpPacket::parse(raw) else { return false };
        let Some(tcp) = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false) else { return false };
        tcp.sequence == sequence.0 && !tcp.payload.is_empty()
    }).count()
}

fn send_ack(world: &mut SimWorld, acknowledgment: SeqNum, now: u64) {
    let flow = world.flow_a;
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, u32::try_from(now).expect("time"), 0, &[]).expect("options");
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port,
        sequence: world.a.flow_sequence_numbers(&flow).expect("receiver sequence").1.0,
        acknowledgment: acknowledgment.0, flags: TcpFlags::ACK, window: 65_535,
        urgent_pointer: 0, options: options.as_slice(), payload: &[],
    }).expect("tcp");
    let raw = write_ip_packet(&IpHeader {
        source: flow.remote.address, destination: flow.local.address, protocol: 6,
        hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("ip");
    world.a.handle_packet(&raw, now);
    drain_a(world);
}


#[test]
fn partial_ack_repairs_the_next_lost_segment_without_sack() {
    use common::DevilLinkConfig;
    use weneed_netstack_proto::engine::CongestionAlgorithm;

    let link = DevilLinkConfig { rtt_ms: 20, ..DevilLinkConfig::default() };
    let profile = TcpFingerprintProfile { sack_permitted: false, ..TcpFingerprintProfile::default() };
    let expected = Bytes::from(pattern(8 * 1_448));
    for algorithm in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr, CongestionAlgorithm::LocalNoControl] {
        for dropped in [1, 2, 3] {
            let config = ShardConfig { algorithm, ..ShardConfig::default() };
            let mut world = SimWorld::connect_with_link(config, SeqNum(u32::MAX - 3_000), profile, link, link);
            world.link_ab.drop_next(dropped);
            world.send_a(expected.clone());
            // Three holes can complete in four RTTs with one repair per partial ACK.
            // No additional writes or packets are available to trigger more duplicate ACKs.
            world.run_for(80);
            let mut delivered = Vec::new();
            world.read_b(&mut delivered);
            assert_eq!(delivered.len(), expected.len(), "{algorithm:?}, dropped={dropped}");
            assert_eq!(delivered.as_slice(), expected.as_ref());
        }
    }
}
