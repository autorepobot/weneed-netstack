// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::{SimWorld, endpoint};
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig};
use weneed_netstack_proto::fingerprint::{FingerprintPreset, TcpFingerprintProfile, extract_syn_fingerprint};
use weneed_netstack_proto::tcp::SeqNum;
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpOption, TcpSegment, TcpWrite, write_tcp};

fn syn_for(preset: FingerprintPreset) -> (TcpFingerprintProfile, Bytes) {
    let profile = TcpFingerprintProfile::preset(preset);
    let mut shard = NetstackShard::new(ShardConfig::default());
    shard.connect_with_isn(endpoint([10, 0, 0, 1], 12345), endpoint([10, 0, 0, 2], 443),
        profile, SeqNum(123), 7).expect("connect");
    let raw = shard.poll_outbound().expect("SYN");
    (profile, raw)
}

#[test]
fn six_profiles_emit_exact_syn_and_ja4t() {
    let cases = [
        (FingerprintPreset::DefaultWeneed, "64240_2-4-8-1-3_1460_7", 64, &[2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 3, 3, 7][..]),
        (FingerprintPreset::Windows11, "64240_2-1-3-1-1-4_1460_8", 128, &[2, 4, 5, 180, 1, 3, 3, 8, 1, 1, 4, 2][..]),
        (FingerprintPreset::LinuxModern, "64240_2-4-8-1-3_1460_7", 64, &[2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 3, 3, 7][..]),
        (FingerprintPreset::MacOs, "65535_2-1-3-1-1-8-4-0_1460_6", 64, &[2, 4, 5, 180, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 4, 2, 0, 0][..]),
        (FingerprintPreset::Ios, "65535_2-1-3-1-1-8-4-0_1440_6", 64, &[2, 4, 5, 160, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 4, 2, 0, 0][..]),
        (FingerprintPreset::Android, "65535_2-4-8-1-3_1400_8", 64, &[2, 4, 5, 120, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 3, 3, 8][..]),
    ];
    for (preset, ja4t, ttl, options) in cases {
        let (profile, raw) = syn_for(preset);
        assert_eq!(profile.to_ja4t_string(), ja4t);
        let packet = IpPacket::parse(&raw).expect("IP");
        assert_eq!(packet.header.hop_limit, ttl);
        assert!(packet.header.dont_fragment);
        let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true).expect("TCP");
        assert!(tcp.flags.contains(TcpFlags::SYN));
        assert_eq!(tcp.window, profile.initial_window);
        assert_eq!(tcp.options, options);
        let normalized = extract_syn_fingerprint(&raw).expect("fingerprint");
        assert_eq!(normalized.initial_ttl, ttl);
        assert_eq!(normalized.mss, Some(profile.mss));
        assert_eq!(normalized.window_scale, profile.window_scale);
        assert_eq!(normalized.timestamps_enabled, profile.timestamps_enabled);
    }
}

#[test]
fn windows_never_acquires_timestamp_after_handshake() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect_with_isn(config, SeqNum(100), TcpFingerprintProfile::preset(FingerprintPreset::Windows11));
    world.send_a(Bytes::from_static(b"timestamp-consistency"));
    world.run_for(20);
    assert!(world.wire_ab.len() >= 3);
    for raw in world.wire_ab.iter().chain(world.wire_ba.iter()) {
        let packet = IpPacket::parse(raw).expect("IP");
        let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true).expect("TCP");
        assert!(!tcp.option_iter().any(|option| matches!(option, TcpOption::Timestamp { .. })));
    }
}

#[test]
fn extraction_strips_isn_id_tsval_and_residual_ttl() {
    let source = IpAddress::V4([203, 0, 113, 1]);
    let destination = IpAddress::V4([203, 0, 113, 2]);
    let build = |sequence, tsval, id, ttl| {
        let profile = TcpFingerprintProfile::preset(FingerprintPreset::LinuxModern);
        let options = profile.encode_syn_options(tsval).expect("options");
        let tcp = write_tcp(source, destination, &TcpWrite {
            source_port: 1234, destination_port: 443, sequence, acknowledgment: 0,
            flags: TcpFlags::SYN, window: profile.initial_window, urgent_pointer: 0,
            options: options.as_slice(), payload: &[],
        }).expect("tcp");
        write_ip_packet(&IpHeader { source, destination, protocol: 6, hop_limit: ttl,
            traffic_class: 0, identification: id, dont_fragment: true, flow_label: 0 }, &tcp).expect("ip")
    };
    let first = extract_syn_fingerprint(&build(1, 100, 1, 50)).expect("first");
    let second = extract_syn_fingerprint(&build(u32::MAX, u32::MAX, 65535, 63)).expect("second");
    assert_eq!(first, second);
    assert_eq!(first.initial_ttl, 64);
}





#[test]
fn custom_tcp_profile_preserves_dscp_and_declines_unsupported_ecn() {
    let profile = TcpFingerprintProfile {
        ecn_enabled: true,
        ipv4_tos: 0xba,
        ..TcpFingerprintProfile::default()
    };
    let mut world = SimWorld::connect_profiles(ShardConfig::default(), profile, profile);
    let flow = world.flow_a;
    world.a.send(&flow, bytes::Bytes::from_static(b"ordinary transfer"), world.now).unwrap();
    world.run_for(100);
    for packets in [&world.wire_ab, &world.wire_ba] {
        assert_ne!(packets.len(), 0);
        for raw in packets {
            let ip = IpPacket::parse(raw).unwrap();
            let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            assert_eq!(ip.header.traffic_class, 0xb8);
            assert_eq!(tcp.flags.0 & (TcpFlags::CWR.0 | TcpFlags::ECE.0), 0);
        }
    }
}

#[test]
fn public_ack_options_respect_what_the_profile_can_offer() {
    use weneed_netstack_proto::fingerprint::profile::{SynOption, SynOptionList};
    use weneed_netstack_proto::wire::transport::SackBlock;
    let block = [SackBlock { left: 10, right: 20 }];
    let windows = TcpFingerprintProfile::preset(FingerprintPreset::Windows11);
    let options = windows.encode_ack_options(true, true, 1, 2, &block).unwrap();
    assert_eq!(options.as_slice()[0], 5, "Windows should encode just the requested SACK");
    let order = SynOptionList::from_slice(&[SynOption::Eol, SynOption::Timestamp, SynOption::SackPermitted]);
    let hidden = TcpFingerprintProfile { syn_option_order: order, ..Default::default() };
    assert!(hidden.encode_ack_options(true, true, 1, 2, &block).unwrap().is_empty());
    let enabled = TcpFingerprintProfile::default();
    assert_eq!(enabled.encode_ack_options(true, true, 1, 2, &block).unwrap().len(), 24);
    assert!(enabled.encode_ack_options(false, false, 1, 2, &block).unwrap().is_empty());
}
