// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::{SimWorld, endpoint};
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig};
use weneed_netstack_proto::fingerprint::{FingerprintPreset, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::{SeqNum, TcpState};
use weneed_netstack_proto::wire::ip::{IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpOption, TcpSegment, TcpWrite, write_tcp};

fn parse_tcp(raw: &[u8]) -> (u16, Vec<u8>, u32, u32) {
    let ip = IpPacket::parse(raw).expect("IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
    let options = tcp.option_iter().map(|option| match option {
        TcpOption::End => 0, TcpOption::Nop => 1, TcpOption::Mss(_) => 2,
        TcpOption::WindowScale(_) => 3, TcpOption::SackPermitted => 4,
        TcpOption::Sack(_) => 5, TcpOption::Timestamp { .. } => 8,
        TcpOption::Unknown { kind, .. } => kind,
    }).collect::<Vec<_>>();
    let (tsval, echo) = tcp.option_iter().find_map(|option| match option {
        TcpOption::Timestamp { value, echo_reply } => Some((value, echo_reply)),
        _ => None,
    }).unwrap_or((0, 0));
    (tcp.window, options, tsval, echo)
}

#[test]
fn syn_retransmissions_keep_original_shape_and_complete_handshake() {
    let profile = TcpFingerprintProfile::preset(FingerprintPreset::LinuxModern);
    let mut a = NetstackShard::new(ShardConfig::default());
    let mut b = NetstackShard::new(ShardConfig::default());
    let local_a = endpoint([10, 0, 0, 1], 12345);
    let local_b = endpoint([10, 0, 0, 2], 443);
    b.listen(local_b, profile);
    let flow = a.connect_with_isn(local_a, local_b, profile, SeqNum(100), 0).expect("connect");
    let syn1 = a.poll_outbound().expect("first SYN");
    a.advance_time(1000);
    let syn2 = a.poll_outbound().expect("retransmitted SYN");
    let (window1, options1, _, _) = parse_tcp(&syn1);
    let (window2, options2, tsval2, _) = parse_tcp(&syn2);
    assert_eq!(window1, profile.initial_window);
    assert_eq!(window2, profile.initial_window);
    assert_eq!(options1, options2);

    b.handle_packet(&syn2, 1000);
    let synack1 = b.poll_outbound().expect("first SYN-ACK");
    b.advance_time(2000);
    let synack2 = b.poll_outbound().expect("retransmitted SYN-ACK");
    let (ack_window1, ack_options1, _, _) = parse_tcp(&synack1);
    let (ack_window2, ack_options2, _, echo2) = parse_tcp(&synack2);
    assert_eq!(ack_window1, profile.initial_window);
    assert_eq!(ack_window2, profile.initial_window);
    assert_eq!(ack_options1, ack_options2);
    assert_eq!(echo2, tsval2);
    a.handle_packet(&synack2, 2000);
    let final_ack = a.poll_outbound().expect("final ACK");
    b.handle_packet(&final_ack, 2000);
    assert_eq!(a.flow_state(&flow), Some(TcpState::Established));
    assert_eq!(b.flow_state(&flow.reversed()), Some(TcpState::Established));
}

#[test]
fn mixed_profiles_disable_timestamps_in_both_directions() {
    let mut world = SimWorld::connect_profiles(
        ShardConfig::default(),
        TcpFingerprintProfile::preset(FingerprintPreset::LinuxModern),
        TcpFingerprintProfile::preset(FingerprintPreset::Windows11),
    );
    world.send_a(Bytes::from_static(b"negotiated-no-ts"));
    world.run_for(20);
    for raw in world.wire_ab.iter().skip(1).chain(world.wire_ba.iter()) {
        let ip = IpPacket::parse(raw).expect("IP");
        let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
        assert!(!tcp.option_iter().any(|option| matches!(option, TcpOption::Timestamp { .. })));
    }
}

#[test]
fn truncated_fin_waits_for_remaining_payload() {
    let mut config = ShardConfig::default();
    config.budget.per_flow_max_rx_bytes = config.budget.per_flow_initial_rx_bytes;
    let mut world = SimWorld::connect(config);
    world.send_a(Bytes::from(vec![0x11; 16 * 1024 - 100]));
    world.run_for(10);
    let (_, expected) = world.b.flow_sequence_numbers(&world.flow_b).expect("sequence");
    let original = vec![0x22_u8; 1000];
    send_raw(&mut world, expected, &original, true, 100);
    assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::Established));
    let mut prefix = Vec::new();
    world.read_b(&mut prefix);
    assert_eq!(prefix.len(), 16 * 1024);
    assert_eq!(&prefix[16 * 1024 - 100..], &original[..100]);
    let remaining = original[100..].to_vec();
    send_raw(&mut world, expected.advance(100), &remaining, true, 101);
    let mut suffix = Vec::new();
    world.read_b(&mut suffix);
    assert_eq!(suffix, remaining);
    assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::CloseWait));
    world.b.close(&world.flow_b, world.now).expect("close");
    world.run_for(20);
}

fn send_raw(world: &mut SimWorld, sequence: SeqNum, payload: &[u8], fin: bool, now: u64) {
    let flow = world.flow_b;
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, u32::try_from(now).expect("time"), 0, &[]).expect("options");
    let mut flags = TcpFlags::ACK.union(TcpFlags::PSH);
    if fin { flags = flags.union(TcpFlags::FIN); }
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port,
        sequence: sequence.0, acknowledgment: world.b.flow_sequence_numbers(&flow).expect("current ACK").0.0, flags, window: 1024,
        urgent_pointer: 0, options: options.as_slice(), payload,
    }).expect("tcp");
    let raw = write_ip_packet(&IpHeader {
        source: flow.remote.address, destination: flow.local.address, protocol: 6,
        hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("ip");
    world.b.handle_packet(&raw, now);
    world.pump();
}

#[test]
fn rto_retransmits_only_earliest_unacked_segment() {
    let mut world = SimWorld::connect(ShardConfig::default());
    // Keep recovery probes dropped as well so this scenario reaches the RTO.
    world.link_ab.drop_next(64);
    world.send_a(Bytes::from(vec![0x5a; 3 * 1460]));

    world.run_for(30);
    let before_rto = world.wire_ab.len();
    // TLP/RACK may legitimately fire before the RTO. Advance to the explicit
    // RTO deadline rather than assuming it is the next recovery timer.
    let deadline = world.a.flow_rto_deadline(&world.flow_a).expect("RTO deadline");
    let earliest = world.a.flow_earliest_unacked_sequence(&world.flow_a).expect("earliest unacked");
    world.a.advance_time(deadline);
    while let Some(raw) = world.a.poll_outbound() { world.wire_ab.push(raw); }
    let mut recovery_sequences = Vec::new();
    for raw in world.wire_ab.iter().skip(before_rto) {
        let Some(ip) = IpPacket::parse(raw) else { continue };
        let Some(tcp) = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false) else { continue };
        if !tcp.payload.is_empty() { recovery_sequences.push(tcp.sequence); }
    }
    assert_eq!(recovery_sequences.last(), Some(&earliest.0));
}

#[test]
fn rack_retransmits_missing_prefix_before_rto() {
    let mut world = SimWorld::connect(ShardConfig::default());
    world.link_ab.drop_next(1);
    let first_sequence = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0.0;
    world.send_a(Bytes::from(vec![0x6b; 3 * 1460]));

    world.run_for(100);
    let count = world.wire_ab.iter().filter(|raw| {
        let Some(ip) = IpPacket::parse(raw) else { return false };
        let Some(tcp) = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false) else { return false };
        tcp.sequence == first_sequence && !tcp.payload.is_empty()
    }).count();
    assert!(count >= 2, "missing prefix must be retransmitted before RTO");
}

#[test]
fn timestamp_echo_uses_wrapping_32_bit_delta() {
    let mut world = SimWorld::connect(ShardConfig::default());
    world.now = u64::from(u32::MAX) - 5;
    world.send_a(Bytes::from_static(b"wrap"));
    world.run_for(10);
    assert!(world.a.flow_srtt_ms(&world.flow_a).is_some_and(|srtt| srtt < 1000));
}

#[test]
fn sub_mss_read_does_not_create_window_update_ack() {
    let initial = ShardConfig::default().budget.per_flow_initial_rx_bytes;
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        per_flow_max_rx_bytes: initial,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::desktop_server()
    };
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    world.send_a(Bytes::from(vec![0x33; 100]));
    world.run_for(50);
    let before = world.wire_ba.len();
    let read = world.b.read(&world.flow_b, 10, world.now).expect("read");
    assert_eq!(read.len(), 10);
    world.pump();
    assert_eq!(world.wire_ba.len(), before);
}







