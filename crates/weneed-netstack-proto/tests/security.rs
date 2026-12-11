#![allow(clippy::field_reassign_with_default)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::{SimWorld, endpoint};
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::sack::{SackScoreboard, SeqRange};
use weneed_netstack_proto::tcp::{FlowTuple, SeqNum};
use weneed_netstack_proto::wire::ip::{IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{SackBlock, SackBlocks, TcpFlags, TcpOption, TcpSegment, TcpWrite, decode_sack_blocks, write_tcp};

fn syn_packet(source_port: u16) -> Vec<u8> {
    let source = endpoint([10, 0, 0, 1], source_port);
    let destination = endpoint([10, 0, 0, 2], 443);
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_syn_options(1).expect("options");
    let tcp = write_tcp(source.address, destination.address, &TcpWrite {
        source_port, destination_port: 443, sequence: source_port.into(), acknowledgment: 0,
        flags: TcpFlags::SYN, window: profile.initial_window, urgent_pointer: 0,
        options: options.as_slice(), payload: &[],
    }).expect("tcp");
    write_ip_packet(&IpHeader { source: source.address, destination: destination.address,
        protocol: 6, hop_limit: 64, traffic_class: 0, identification: source_port.into(),
        dont_fragment: true, flow_label: 0 }, &tcp).expect("ip")
}

#[test]
fn syn_flood_stops_at_half_open_and_global_budget_limits() {
    let mut config = ShardConfig::default();
    config.budget = NetstackBudgetConfig::mobile();
    config.budget.max_half_open_syn = 4;
    let mut shard = NetstackShard::new(config);
    shard.listen(endpoint([10, 0, 0, 2], 443), TcpFingerprintProfile::default());
    for port in 20_000..20_008 { shard.handle_packet(&syn_packet(port), 0); }
    let metrics = shard.metrics_snapshot();
    assert_eq!(metrics.active_flows, 4);
    assert_eq!(metrics.half_open_flows, 4);
    assert_eq!(metrics.connections_rejected, 4);
    assert!(metrics.memory_used <= 20 * 1024 * 1024);
}

#[test]
fn sack_scoreboard_coalesces_and_caps_fragmentation() {
    let mut board = SackScoreboard::new(4);
    for index in 0..100 {
        let left = 10_000 + index * 16;
        board.insert(SeqRange { left: SeqNum(left), right: SeqNum(left + 8) });
    }
    assert!(board.ranges().len() <= 4);
    assert!(!board.contains(SeqNum(10_108)), "a missing gap cannot become selectively acknowledged");
    board.insert(SeqRange { left: SeqNum(10_000), right: SeqNum(10_016) });
    assert!(board.contains(SeqNum(10_008)));
}

#[test]
fn out_of_order_flood_is_bounded_and_existing_flow_survives() {
    let mut config = ShardConfig::default();
    config.budget = NetstackBudgetConfig::mobile();
    config.budget.max_total_memory_bytes = 64 * 1024;
    config.budget.per_flow_initial_rx_bytes = 32 * 1024;
    config.budget.per_flow_initial_tx_bytes = 8 * 1024;
    config.budget.max_ooo_segments_per_flow = 64;
    let mut world = SimWorld::connect(config);
    world.b.send(&world.flow_b, Bytes::from(vec![0x11; 512]), world.now).expect("initial");
    world.run_for(10);
    let (_, expected) = world.a.flow_sequence_numbers(&world.flow_a).expect("seq");
    for index in 0..100 {
        let sequence = expected.advance(1024 + index * 128);
        world.a.handle_packet(&data_packet(world.flow_b, sequence, &[0x22; 128], index as u64 + 100), world.now);
    }
    let metrics = world.a.metrics_snapshot();
    assert_eq!(metrics.active_flows, 1);
    assert!(metrics.memory_peak <= 64 * 1024);
    assert!(metrics.memory_peak >= 8 * 1024, "out-of-order data must have real bounded usage without the old full-flow reservation");
    let mut initial = Vec::new();
    world.read_a(&mut initial);
    assert_eq!(initial, vec![0x11; 512]);
    world.run_for(200);
    world.b.send(&world.flow_b, Bytes::from(vec![0x33; 512]), world.now).expect("surviving send");
    world.run_for(20);
    let mut resumed = Vec::new();
    world.read_a(&mut resumed);
    assert_eq!(resumed, vec![0x33; 512]);
    assert!(world.a.metrics_snapshot().memory_used <= 64 * 1024);
    world.a.release(&world.flow_a);
    assert_eq!(world.a.governor().ooo_used(), 0);
}

fn data_packet(tuple: FlowTuple, sequence: SeqNum, payload: &[u8], timestamp: u64) -> Vec<u8> {
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, u32::try_from(timestamp).expect("timestamp"), 0, &[]).expect("options");
    let tcp = write_tcp(tuple.local.address, tuple.remote.address, &TcpWrite {
        source_port: tuple.local.port, destination_port: tuple.remote.port,
        sequence: sequence.0, acknowledgment: 1, flags: TcpFlags::ACK.union(TcpFlags::PSH),
        window: 1024, urgent_pointer: 0, options: options.as_slice(), payload,
    }).expect("tcp");
    write_ip_packet(&IpHeader { source: tuple.local.address, destination: tuple.remote.address,
        protocol: 6, hop_limit: 64, traffic_class: 0, identification: 0,
        dont_fragment: true, flow_label: 0 }, &tcp).expect("ip")
}

#[test]
fn truncated_and_mutated_packets_are_safe_drops() {
    let mut shard = NetstackShard::new(ShardConfig::default());
    let raw = syn_packet(25000);
    for length in 0..raw.len() { shard.handle_packet(&raw[..length], 0); }
    for index in 0..raw.len() {
        let mut changed = raw.clone();
        changed[index] ^= 0xff;
        shard.handle_packet(&changed, 0);
    }
    assert!(shard.metrics_snapshot().malformed_dropped > 0);
}




#[test]
fn received_sack_is_local_not_a_reflection_of_peer_blocks() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let (next_sequence, expected) = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence");
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, 1000, 0, &[SackBlock { left: 9000, right: 9016 }]).expect("options");
    let payload = [0x44_u8; 64];
    let sequence = expected.advance(64);
    let tcp = write_tcp(world.flow_b.local.address, world.flow_b.remote.address, &TcpWrite {
        source_port: world.flow_b.local.port, destination_port: world.flow_b.remote.port,
        sequence: sequence.0, acknowledgment: next_sequence.0,
        flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 1024,
        urgent_pointer: 0, options: options.as_slice(), payload: &payload,
    }).expect("tcp");
    let raw = write_ip_packet(&IpHeader {
        source: world.flow_b.local.address, destination: world.flow_b.remote.address,
        protocol: 6, hop_limit: 64, traffic_class: 0, identification: 0,
        dont_fragment: true, flow_label: 0,
    }, &tcp).expect("ip");
    world.a.handle_packet(&raw, world.now);
    let response = world.a.poll_outbound().expect("SACK response");
    let ip = IpPacket::parse(&response).expect("response IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("response TCP");
    let mut found = false;
    for option in tcp.option_iter() {
        if let TcpOption::Sack(bytes) = option {
            let mut blocks = SackBlocks::new();
            assert!(decode_sack_blocks(bytes, &mut blocks));
            assert!(blocks.iter().any(|block| block.left == sequence.0 && block.right == sequence.0 + 64));
            assert!(!blocks.iter().any(|block| block.left == 9000 && block.right == 9016));
            found = true;
        }
    }
    assert!(found, "receiver must advertise its own out-of-order range");
}

#[test]
fn global_ooo_byte_cap_is_independent_of_total_memory() {
    let mut config = ShardConfig::default();
    config.budget.max_ooo_bytes_global = 1024;
    let mut world = SimWorld::connect(config);
    let (_, expected) = world.a.flow_sequence_numbers(&world.flow_a).expect("seq");
    for index in 0..32 {
        let sequence = expected.advance(1024 + index * 128);
        world.a.handle_packet(&data_packet(world.flow_b, sequence, &[0x22; 128], index as u64 + 100), world.now);
    }
    assert!(world.a.governor().ooo_used() <= 1024);
    world.a.release(&world.flow_a);
    assert_eq!(world.a.governor().ooo_used(), 0);
}



