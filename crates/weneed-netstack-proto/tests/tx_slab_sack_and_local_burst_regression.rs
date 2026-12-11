#![allow(clippy::cast_possible_truncation)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


mod common;

use bytes::{Bytes, BytesMut};
use common::SimWorld;
use std::collections::VecDeque;
use weneed_netstack_proto::budget::{MemoryPressure, NetstackBudgetConfig};
use weneed_netstack_proto::engine::time_wait::{TimeWaitRecord, TimeWaitTable};
use weneed_netstack_proto::engine::{CongestionAlgorithm, NetstackShard, ShardConfig, StagedRead};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, SeqNum};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket};
use weneed_netstack_proto::wire::transport::{
    IcmpMessage, SackBlock, TcpFlags, TcpSegment, TcpWrite, UdpDatagram,
    write_icmp_ip_packet_into_slab, write_ip_tcp_packet_into_slab, write_udp_ip_packet_into_slab, write_tcp,
};

#[test]
fn tx_slab_reuses_capacity_without_mixing_packets() {
    let source = IpAddress::V4([192, 0, 2, 1]);
    let destination = IpAddress::V4([198, 51, 100, 2]);
    let mut slab = BytesMut::new();
    for index in 0..12_u32 {
        let header = IpHeader {
            source, destination, protocol: 6, hop_limit: 64, traffic_class: 0,
            identification: index, dont_fragment: true, flow_label: 0,
        };
        let payload = [index as u8; 32];
        let packet = write_ip_tcp_packet_into_slab(&mut slab, &header, &TcpWrite {
            source_port: 12_345, destination_port: 443,
            sequence: 1_000 + index, acknowledgment: 2_000 + index,
            flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 65_535,
            urgent_pointer: 0, options: &[], payload: &payload,
        }).expect("TCP packet");
        assert!(slab.is_empty());
        let ip = IpPacket::parse(&packet).expect("TCP IP");
        let tcp = TcpSegment::parse(source, destination, ip.payload, true).expect("TCP checksum");
        assert_eq!(tcp.sequence, 1_000 + index);
        assert_eq!(tcp.acknowledgment, 2_000 + index);
        assert_eq!(tcp.payload, payload);
    }
    for index in 0..12_u32 {
        let header = IpHeader {
            source, destination, protocol: 17, hop_limit: 64, traffic_class: 0,
            identification: 100 + index, dont_fragment: true, flow_label: 0,
        };
        let payload = [index as u8; 31];
        let packet = write_udp_ip_packet_into_slab(&mut slab, &header, 10_000 + index as u16, 53, &payload).expect("UDP packet");
        assert!(slab.is_empty());
        let ip = IpPacket::parse(&packet).expect("UDP IP");
        let udp = UdpDatagram::parse(source, destination, ip.payload, true).expect("UDP checksum");
        assert_eq!(udp.source_port, 10_000 + index as u16);
        assert_eq!(udp.payload, payload);
    }
    for index in 0..12_u32 {
        let header = IpHeader {
            source, destination, protocol: 1, hop_limit: 64, traffic_class: 0,
            identification: 200 + index, dont_fragment: true, flow_label: 0,
        };
        let body = [index as u8; 29];
        let packet = write_icmp_ip_packet_into_slab(&mut slab, &header, 3, 4, [0, 0, 4, 176], &body).expect("ICMP packet");
        assert!(slab.is_empty());
        let ip = IpPacket::parse(&packet).expect("ICMP IP");
        let icmp = IcmpMessage::parse(source, destination, ip.payload, true).expect("ICMP checksum");
        assert_eq!(icmp.body, body);
        assert_eq!(icmp.packet_too_big_mtu(), Some(1_200));
    }
    assert!(slab.capacity() > 0);
}


#[test]
fn sack_delivery_accounting_never_double_counts_or_skips_payload() {
    let config = ShardConfig { algorithm: CongestionAlgorithm::Bbr, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.a.send(&world.flow_a, Bytes::from(vec![0x6b; 6 * 1_460]), world.now).expect("queue");
    drain_a(&mut world);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(0));
    let block = |left: usize, right: usize| SackBlock { left: first.advance(left).0, right: first.advance(right).0 };
    send_ack(&mut world, first, &[block(1_460, 3 * 1_460)]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(2 * 1_460));
    assert!(world.a.flow_delivery_rate_bytes_per_second(&world.flow_a).is_some_and(|rate| rate > 0));
    send_ack(&mut world, first, &[block(1_460, 3 * 1_460)]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(2 * 1_460), "duplicate SACK must not add bytes");
    send_ack(&mut world, first.advance(3 * 1_460), &[block(1_460, 3 * 1_460)]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(3 * 1_460), "cumulative ACK adds only the unsacked prefix");
    send_ack(&mut world, first.advance(3 * 1_460), &[block(4 * 1_460, 5 * 1_460)]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(4 * 1_460), "later SACK adds its newly covered segment");
    send_ack(&mut world, first.advance(4 * 1_460), &[]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(5 * 1_460), "gap fill adds only its own segment");
    send_ack(&mut world, first.advance(5 * 1_460), &[]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(5 * 1_460), "already SACKed cumulative coverage is not counted twice");
    send_ack(&mut world, first.advance(6 * 1_460), &[]);
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(6 * 1_460));
}

#[test]
fn local_no_control_bounds_burst_and_recovers_missing_prefix() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config.clone());
    let handshake_packets = world.wire_ab.len();
    world.a.send(&world.flow_a, Bytes::from(vec![0x31; 180 * 1_460]), world.now).expect("queue");
    drain_a(&mut world);
    assert!(world.wire_ab.len() <= handshake_packets + 90, "local 128 KiB burst must fit the 128-packet batch with headroom");

    let mut world = SimWorld::connect(config);
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.link_ab.drop_next(1);
    let expected = vec![0x6b; 3 * 1_460];
    world.send_a(Bytes::copy_from_slice(&expected));
    world.run_for(500);
    assert!(data_sequence_count(&world, first.0) >= 2);
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received, expected);
}

fn data_sequence_count(world: &SimWorld, sequence: u32) -> usize {
    world.wire_ab.iter().filter(|raw| {
        IpPacket::parse(raw).and_then(|ip| TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false))
            .is_some_and(|tcp| tcp.sequence == sequence && !tcp.payload.is_empty())
    }).count()
}

fn drain_a(world: &mut SimWorld) {
    while let Some(raw) = world.a.poll_outbound() { world.wire_ab.push(raw); }
}

fn send_ack(world: &mut SimWorld, acknowledgment: SeqNum, blocks: &[SackBlock]) {
    let flow = world.flow_a;
    let now = world.now.saturating_add(1);
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, u32::try_from(now).expect("time"), 0, blocks).expect("options");
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port,
        sequence: world.a.flow_sequence_numbers(&flow).expect("receiver").1.0,
        acknowledgment: acknowledgment.0, flags: TcpFlags::ACK, window: 65_535,
        urgent_pointer: 0, options: options.as_slice(), payload: &[],
    }).expect("tcp");
    let raw = weneed_netstack_proto::wire::ip::write_ip_packet(&weneed_netstack_proto::wire::ip::IpHeader {
        source: flow.remote.address, destination: flow.local.address, protocol: 6,
        hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("ip");
    world.a.handle_packet(&raw, now);
    drain_a(world);
}


#[test]
fn tx_slab_preserves_every_previous_packet_after_reuse() {
    let source = IpAddress::V4([192, 0, 2, 1]);
    let destination = IpAddress::V4([198, 51, 100, 2]);
    let mut slab = BytesMut::new();
    let mut packets = Vec::new();
    for index in 0..40_u32 {
        let header = IpHeader {
            source, destination, protocol: 6, hop_limit: 64, traffic_class: 0,
            identification: index, dont_fragment: true, flow_label: 0,
        };
        let payload = [index as u8; 64];
        let packet = write_ip_tcp_packet_into_slab(&mut slab, &header, &TcpWrite {
            source_port: 12_345, destination_port: 443,
            sequence: 1_000 + index, acknowledgment: 2_000 + index,
            flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 65_535,
            urgent_pointer: 0, options: &[], payload: &payload,
        }).expect("TCP packet");
        packets.push((index, packet));
    }
    for (index, packet) in packets {
        let ip = IpPacket::parse(&packet).expect("TCP IP");
        let tcp = TcpSegment::parse(source, destination, ip.payload, true).expect("TCP checksum");
        assert_eq!(tcp.sequence, 1_000 + index);
        assert_eq!(tcp.acknowledgment, 2_000 + index);
        assert_eq!(tcp.payload, [index as u8; 64]);
    }
}

#[test]
fn public_drain_matches_incremental_read_accounting() {
    let config = ShardConfig::default();
    let mut incremental = SimWorld::connect(config.clone());
    let mut batched = SimWorld::connect(config);
    let payload = Bytes::from((0..16 * 128).map(|index| u8::try_from(index % 251).expect("pattern")).collect::<Vec<_>>());
    incremental.send_a(payload.clone());
    batched.send_a(payload.clone());

    let mut expected = Vec::new();
    while let Some(bytes) = incremental.b.read_buffered(&incremental.flow_b, 128, incremental.now) {
        expected.extend_from_slice(&bytes);
    }
    let mut output = VecDeque::new();
    assert_eq!(batched.b.drain_readable_into(&batched.flow_b, payload.len(), &mut output, batched.now), payload.len());
    let actual: Vec<_> = output.into_iter().flat_map(|bytes| bytes.to_vec()).collect();
    assert_eq!(actual, expected);
    assert_eq!(batched.b.flow_receive_capacity(&batched.flow_b), incremental.b.flow_receive_capacity(&incremental.flow_b));
    assert_eq!(batched.b.governor().used(), incremental.b.governor().used());

    batched.b.consume(&batched.flow_b, batched.now);
    incremental.b.consume(&incremental.flow_b, incremental.now);
    assert_eq!(batched.b.governor().used(), incremental.b.governor().used());
}

#[test]
fn public_drain_grows_the_window_after_earlier_chunks_release_pressure() {
    let config = ShardConfig {
        budget: NetstackBudgetConfig {
            max_total_memory_bytes: 64 * 1024,
            per_flow_initial_rx_bytes: 4 * 1024,
            per_flow_max_rx_bytes: 16 * 1024,
            ..NetstackBudgetConfig::mobile()
        },
        algorithm: CongestionAlgorithm::LocalNoControl,
        ..ShardConfig::default()
    };
    let mut world = SimWorld::connect(config);
    let payload = Bytes::from(vec![0x5a; 4 * 1024]);
    world.send_a(payload.clone());
    assert_eq!(world.b.flow_receive_capacity(&world.flow_b), Some(4 * 1024));
    assert_eq!(world.b.flow_readable_bytes(&world.flow_b), Some(payload.len()));
    let governor = world.b.governor().clone();
    let elevated = governor.limit() - governor.limit() / 4;
    let _held = governor.try_reserve(elevated + 1 - governor.used()).expect("start read under pressure");
    assert_eq!(governor.pressure(), MemoryPressure::Elevated);

    let mut output = VecDeque::new();
    assert_eq!(world.b.drain_readable_into(&world.flow_b, payload.len(), &mut output, world.now), payload.len());
    assert!(output.len() > 1);
    assert_eq!(output.iter().flat_map(|chunk| chunk.iter().copied()).collect::<Vec<_>>(), payload);
    assert_eq!(governor.pressure(), MemoryPressure::Normal);
    assert_eq!(world.b.flow_receive_capacity(&world.flow_b), Some(8 * 1024));
}

#[test]
fn public_stage_status_and_time_wait_preserve_original_fields() {
    let flow = FlowTuple::new(common::endpoint([192, 0, 2, 1], 12_000), common::endpoint([198, 51, 100, 2], 443));
    let mut shard = NetstackShard::new(ShardConfig::default());
    let mut output = VecDeque::new();
    let mut lease = shard.governor().empty_lease();
    let StagedRead { bytes, drained, window_update_pending } = shard
        .stage_readable_with_status(&flow, 0, &mut output, &mut lease, 1, false)
        .expect("query a missing flow");
    assert_eq!((bytes, drained, window_update_pending), (0, true, false));

    let mut waiting = TimeWaitTable::new(1);
    waiting.insert(flow, TimeWaitRecord {
        next_sequence: SeqNum(1), next_acknowledgment: SeqNum(2), expires_at_ms: 200, inserted_at_ms: 17,
    });
    assert_eq!(waiting.get(&flow).expect("retained record").inserted_at_ms, 17);
}
