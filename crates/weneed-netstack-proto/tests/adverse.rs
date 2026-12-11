// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::{DevilLinkConfig, SimWorld, pattern};
use weneed_netstack_proto::engine::{CongestionAlgorithm, NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::{SynOption, TcpFingerprintProfile};
use weneed_netstack_proto::fingerprint::profile::SynOptionList;
use weneed_netstack_proto::tcp::{IpEndpoint, SeqNum, TcpState};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, write_ip_packet};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpWrite, write_icmp, write_icmp_ip_packet, write_tcp};

fn adverse_round_trip(rtt_ms: u64, loss_percent: u32) {
    let link = DevilLinkConfig { rtt_ms, loss_percent, reorder_percent: 25, duplicate_percent: 15 };
    let config = ShardConfig::default();
    let mut world = SimWorld::connect_with_link(config, SeqNum(50), TcpFingerprintProfile::default(), link, link);
    world.link_ab.start_burst(8);
    let payload = pattern(96 * 1024 + 31);
    world.send_a(Bytes::from(payload.clone()));
    let start = world.now;
    let mut received = Vec::new();
    while world.now - start < 120_000 && received.len() < payload.len() {
        world.run_for(5);
        world.read_b(&mut received);
    }
    assert_eq!(received, payload, "rtt={rtt_ms} loss={loss_percent}");
    assert!(world.link_ab.dropped + world.link_ba.dropped > 0);
}

#[test]
fn loss_reorder_duplicates_and_burst_40ms() { adverse_round_trip(40, 2); }
#[test]
fn loss_reorder_duplicates_and_burst_120ms() { adverse_round_trip(120, 10); }

#[test]
fn bbr_bulk_write_progresses_after_an_acknowledged_one_byte_write() {
    let config = ShardConfig { algorithm: CongestionAlgorithm::Bbr, ..ShardConfig::default() };
    let link = DevilLinkConfig { rtt_ms: 100, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(config, SeqNum(50), TcpFingerprintProfile::default(), link, link);
    world.send_a(Bytes::from_static(b"x"));
    world.run_for(200);
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received, b"x");

    let bulk = pattern(16 * 1024);
    world.send_a(Bytes::from(bulk.clone()));
    received.clear();
    for _ in 0..20 {
        world.run_for(50);
        world.read_b(&mut received);
        if received.len() == bulk.len() { break; }
    }
    assert_eq!(received.len(), bulk.len(), "queued bulk write stalled on a lossless 100 ms path");
    assert_eq!(received, bulk);
}

#[test]
fn tail_loss_recovers_through_tlp_before_rto() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(50), TcpFingerprintProfile::default(), link, link);
    world.link_ab.drop_next(1);
    let start = world.now;
    world.send_a(Bytes::from(vec![0x5a; 1200]));
    let mut received = Vec::new();
    while world.now - start < 1_000 && received.is_empty() {
        world.run_for(2);
        world.read_b(&mut received);
    }
    assert_eq!(received, vec![0x5a; 1200]);
    assert!(world.now - start < 1_000);
}

#[test]
fn zero_window_probe_and_resume_without_deadlock() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    let payload = pattern(64 * 1024);
    world.send_a(Bytes::from(payload.clone()));
    world.run_for(100);
    assert_eq!(world.a.peer_window(&world.flow_a), Some(0));
    let packets_before = world.wire_ab.len();
    world.run_for(1_100);
    assert!(world.wire_ab.len() > packets_before);
    let mut received = Vec::new();
    for _ in 0..100 {
        world.read_b(&mut received);
        world.run_for(5);
        if received.len() == payload.len() { break; }
    }
    assert_eq!(received.len(), payload.len());
    assert_eq!(received, payload);
    assert!(world.a.peer_window(&world.flow_a).is_some_and(|window| window > 0));
    assert_eq!(world.events_a.iter().filter(|event| matches!(event, ShardEvent::FlowError(_, _))).count(), 0);
}

#[test]
fn packet_too_big_clamps_mss_and_finishes_payload() {
    let mut world = SimWorld::connect(ShardConfig::default());
    world.a.send(&world.flow_a, Bytes::from(pattern(4096)), world.now).expect("send");
    world.pump();
    let original = world.wire_ab.last().expect("data packet").clone();
    let embedded = &original[..28.min(original.len())];
    let source = world.flow_a.remote.address;
    let destination = world.flow_a.local.address;
    let icmp = write_icmp(source, destination, 3, 4, [0, 0, 0x04, 0xb0], embedded).expect("icmp");
    let outer = write_ip_packet(&IpHeader { source, destination, protocol: 1, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0 }, &icmp).expect("outer");
    world.a.handle_packet(&outer, world.now);
    assert_eq!(world.a.effective_mss(&world.flow_a), Some(1160));
    let payload = pattern(64 * 1024);
    world.send_a(Bytes::from(payload.clone()));
    let mut received = Vec::new();
    for _ in 0..100 {
        world.run_for(5);
        world.read_b(&mut received);
        if received.len() == payload.len() { break; }
    }
    assert!(received.ends_with(&payload));
}

#[test]
fn path_mtu_reduction_splits_the_in_flight_segment() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_a;
    let data = pattern(1_460);
    world.a.send(&flow, Bytes::copy_from_slice(&data), world.now).expect("original send");
    let oversized = world.a.poll_outbound().expect("original packet");
    assert!(oversized.len() > 1_200);
    let source = flow.remote.address;
    let destination = flow.local.address;
    let icmp = write_icmp(source, destination, 3, 4, [0, 0, 0x04, 0xb0], &oversized[..28]).expect("PTB");
    let outer = write_ip_packet(&IpHeader { source, destination, protocol: 1, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0 }, &icmp).expect("outer");
    world.a.handle_packet(&outer, world.now);
    assert_eq!(world.a.effective_mss(&flow), Some(1_160));

    let mut immediate = 0;
    while let Some(packet) = world.a.poll_outbound() {
        assert!(packet.len() <= 1_200, "immediate retry length {}", packet.len());
        immediate += 1;
    }
    assert_eq!(immediate, 3, "two PMTU-sized retries plus the correctly segmented original tail");
    world.a.handle_packet(&outer, world.now);
    assert_eq!(world.a.poll_outbound(), None, "the same MTU cannot trigger another immediate retry");

    world.now = world.a.flow_next_deadline(&flow).expect("retry deadline");
    world.a.advance_time(world.now);
    let mut packets = 0;
    while let Some(retry) = world.a.poll_outbound() {
        assert!(retry.len() <= 1_200, "retransmit length {}", retry.len());
        world.b.handle_packet_bytes(retry, world.now);
        packets += 1;
    }
    assert_eq!(packets, 1, "the loss timer sends one current-path segment");
    let mut received = Vec::new();
    world.read_b(&mut received);
    for _ in 0..8 {
        if received.len() == data.len() { break; }
        world.now = world.a.flow_next_deadline(&flow).expect("tail retransmission deadline");
        world.a.advance_time(world.now);
        while let Some(retry) = world.a.poll_outbound() {
            assert!(retry.len() <= 1_200, "tail retransmit length {}", retry.len());
            world.b.handle_packet_bytes(retry, world.now);
        }
        world.read_b(&mut received);
    }
    assert_eq!(received, data);

    world.a.send(&flow, Bytes::copy_from_slice(&data), world.now).expect("send after MTU update");
    let mut first_payload = None;
    while let Some(packet) = world.a.poll_outbound() {
        assert!(packet.len() <= 1_200, "new packet length {}", packet.len());
        let ip = weneed_netstack_proto::wire::IpPacket::parse(&packet).unwrap();
        let tcp = weneed_netstack_proto::wire::TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
        if !tcp.payload.is_empty() {
            assert!(first_payload.replace(tcp.payload.len()).is_none(), "only one new segment before an ACK");
        }
        world.b.handle_packet_bytes(packet, world.now);
    }
    world.read_b(&mut received);
    // One loss-window segment fits before the peer's delayed ACK. The second
    // write must finish within that ACK interval and obey the new MTU throughout.
    assert_eq!(received.len() - data.len(), first_payload.unwrap());
    let next_wire = world.wire_ab.len();
    let ack_wait = ShardConfig::default().budget.delayed_ack_ms;
    world.run_for(ack_wait);
    world.read_b(&mut received);
    assert!(world.wire_ab[next_wire..].iter().all(|frame| frame.len() <= 1_200));
    assert_eq!(&received[data.len()..], data);
}

#[test]
fn rfc5961_challenge_then_exact_reset() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let (_, expected) = world.a.flow_sequence_numbers(&world.flow_a).expect("seq");
    let make_rst = |sequence: SeqNum| {
        let tuple = world.flow_b;
        let profile = TcpFingerprintProfile::default();
        let options = profile.encode_ack_options(true, true, 1000, 0, &[]).expect("rst options");
        let tcp = write_tcp(tuple.local.address, tuple.remote.address, &TcpWrite {
            source_port: tuple.local.port, destination_port: tuple.remote.port,
            sequence: sequence.0, acknowledgment: 0, flags: TcpFlags::RST,
            window: 0, urgent_pointer: 0, options: options.as_slice(), payload: &[],
        }).expect("rst tcp");
        write_ip_packet(&IpHeader { source: tuple.local.address, destination: tuple.remote.address,
            protocol: 6, hop_limit: 64, traffic_class: 0, identification: 0,
            dont_fragment: true, flow_label: 0 }, &tcp).expect("rst ip")
    };
    world.a.handle_packet(&make_rst(expected + 1), world.now);
    assert_eq!(world.a.flow_state(&world.flow_a), Some(TcpState::Established));
    world.a.handle_packet(&make_rst(expected), world.now);
    assert!(world.a.flow_state(&world.flow_a).is_none());
    assert_eq!(world.a.active_flow_count(), 0);
}

fn transfer_with_path_feedback(addresses: [IpAddress; 2], report: u16, limit: u16, first_write: usize) {
    let [source, destination] = addresses;
    let profile = TcpFingerprintProfile::default();
    let mut client = NetstackShard::new(ShardConfig::default());
    let mut server = NetstackShard::new(ShardConfig::default());
    let peer = IpEndpoint::new(destination, 443);
    server.listen(peer, profile);
    let flow = client.connect_with_isn(IpEndpoint::new(source, 12345), peer, profile, SeqNum(u32::MAX - 500), 0).unwrap();
    server.handle_packet_bytes(client.poll_outbound().unwrap(), 1);
    client.handle_packet_bytes(server.poll_outbound().unwrap(), 2);
    server.handle_packet_bytes(client.poll_outbound().unwrap(), 3);
    let original_mss = client.effective_mss(&flow);
    let payload = pattern(first_write + 4_096);
    client.send(&flow, Bytes::copy_from_slice(&payload[..first_write]), 4).unwrap();
    let original = client.poll_outbound().unwrap();
    assert!(client.poll_outbound().is_none());
    let (protocol, kind, code, quote_len, fixed_header) = match source {
        IpAddress::V4(_) => (1, 3, 4, 28, 40),
        IpAddress::V6(_) => (58, 2, 0, 48, 60),
    };
    let feedback = write_icmp_ip_packet(&IpHeader {
        source: destination, destination: source, protocol, hop_limit: 64, traffic_class: 0,
        identification: 0, dont_fragment: true, flow_label: 0,
    }, kind, code, u32::from(report).to_be_bytes(), &original[..quote_len]).unwrap();
    client.handle_packet(&feedback, 5);
    client.handle_packet(&feedback, 6);
    if limit == 1_500 {
        assert_eq!(client.effective_mss(&flow), original_mss);
        assert!(client.poll_outbound().is_none());
        server.handle_packet_bytes(original, 7);
    } else {
        assert_eq!(client.effective_mss(&flow), Some(usize::from(limit - fixed_header)));
        assert!(original.len() > usize::from(limit));
    }
    client.send(&flow, Bytes::copy_from_slice(&payload[first_write..]), 8).unwrap();
    let mut received = Vec::new();
    for now in 9..2_000 {
        client.advance_time(now);
        server.advance_time(now);
        while let Some(frame) = client.poll_outbound() {
            assert!(frame.len() <= usize::from(limit), "{} bytes on {limit}-byte path", frame.len());
            server.handle_packet_bytes(frame, now);
        }
        while let Some(frame) = server.poll_outbound() { client.handle_packet_bytes(frame, now); }
        while let Some(chunk) = server.read(&flow.reversed(), usize::MAX, now) { received.extend_from_slice(&chunk); }
        if received.len() == payload.len() { break; }
    }
    assert_eq!(received, payload);
}

#[test]
fn ipv4_ptb_recovers_a_transfer_below_576_bytes() {
    let addresses = [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])];
    for (reported, expected) in [(296, 296), (68, 68), (1, 68)] {
        transfer_with_path_feedback(addresses, reported, expected, 1_400);
    }
}

#[test]
fn ipv4_zero_mtu_uses_the_quoted_datagram_size() {
    let addresses = [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])];
    transfer_with_path_feedback(addresses, 0, 508, 800);
}

#[test]
fn ipv6_ptb_disregards_subminimum_reports_and_accepts_1280() {
    let addresses = [IpAddress::V6([1; 16]), IpAddress::V6([2; 16])];
    for (reported, expected) in [(1_279, 1_500), (1_280, 1_280)] {
        transfer_with_path_feedback(addresses, reported, expected, 1_400);
    }
}

#[test]
fn ipv4_minimum_path_fits_a_padded_syn_on_retry() {
    let mut order = [SynOption::Nop; 16];
    order[..4].copy_from_slice(&[SynOption::Mss, SynOption::WindowScale, SynOption::Timestamp, SynOption::SackPermitted]);
    let profile = TcpFingerprintProfile { syn_option_order: SynOptionList::from_slice(&order), ..TcpFingerprintProfile::default() };
    let local = common::endpoint([192, 0, 2, 1], 12345);
    let peer = common::endpoint([192, 0, 2, 2], 443);
    let mut sender = NetstackShard::new(ShardConfig::default());
    let mut receiver = NetstackShard::new(ShardConfig::default());
    receiver.listen(peer, TcpFingerprintProfile::default());
    let flow = sender.connect_with_isn(local, peer, profile, SeqNum(100), 0).unwrap();
    let original = sender.poll_outbound().unwrap();
    assert!(original.len() > 68);
    let ptb = write_icmp_ip_packet(&IpHeader {
        source: peer.address, destination: local.address, protocol: 1, hop_limit: 64, traffic_class: 0,
        identification: 0, dont_fragment: true, flow_label: 0,
    }, 3, 4, 68_u32.to_be_bytes(), &original[..28]).unwrap();
    sender.handle_packet(&ptb, 1);
    let retry_at = sender.flow_next_deadline(&flow).unwrap();
    sender.advance_time(retry_at);
    let retry = sender.poll_outbound().expect("SYN retry");
    assert!(retry.len() <= 68, "SYN retry length {}", retry.len());
    let fingerprint = weneed_netstack_proto::fingerprint::extract_syn_fingerprint(&retry).unwrap();
    assert_eq!(fingerprint.mss, Some(28));
    assert!(fingerprint.window_scale.is_some() && fingerprint.timestamps_enabled && fingerprint.sack_permitted);
    receiver.handle_packet_bytes(retry, retry_at);
    sender.handle_packet_bytes(receiver.poll_outbound().unwrap(), retry_at + 1);
    receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), retry_at + 2);
    assert_eq!(receiver.flow_state(&flow.reversed()), Some(TcpState::Established));
    assert_eq!(sender.flow_state(&flow), Some(TcpState::Established));
}











#[test]
fn tail_probe_recovery_distinguishes_a_lost_tail_from_a_delayed_original() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    for sack_permitted in [false, true] {
        for lost in [false, true] {
            let profile = TcpFingerprintProfile { sack_permitted, ..TcpFingerprintProfile::default() };
            let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(u32::MAX - 200), profile, link, link);
            let cwnd = |world: &SimWorld| world.a.flow_congestion_window(&world.flow_a).expect("active flow");
            let initial = cwnd(&world);
            let body = Bytes::from(pattern(800));
            world.a.send(&world.flow_a, body.clone(), world.now).expect("tail");
            let original = world.a.poll_outbound().expect("first emission");
            let before = world.wire_ab.len();
            let rto = world.a.flow_rto_deadline(&world.flow_a).expect("outstanding tail");
            while world.wire_ab.len() == before && world.now < rto {
                world.run_for(1);
            }
            assert_eq!(world.wire_ab.len(), before + 1, "expected a loss probe before RTO");
            assert!(world.now < rto);
            world.run_for(100); // The receiver acknowledges the probe at exactly its end.
            assert_eq!(cwnd(&world), initial);
            if !lost {
                world.b.handle_packet(&original, world.now);
                world.run_for(80); // A true duplicate generates DSACK or a plain duplicate ACK.
            }
            world.send_a(Bytes::from_static(b"next"));
            world.run_for(220);
            let after = cwnd(&world);
            let mut received = Vec::new();
            world.read_b(&mut received);
            assert_eq!(received, [body.as_ref(), b"next"].concat());
            if lost {
                assert!(after < initial, "TLP restored the only lost segment but CUBIC never reacted: {initial} -> {after}");
            } else {
                assert_eq!(after, initial, "duplicate delivery must suppress the TLP loss response");
            }
        }
    }
}
