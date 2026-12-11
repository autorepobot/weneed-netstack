// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::{SimWorld, endpoint, pattern};
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlowError, TcpState};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpWrite, write_tcp};

#[test]
fn active_passive_transfer_and_half_close() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    assert!(world.events_a.iter().any(|event| matches!(event, ShardEvent::Connected(_))));
    assert!(world.events_b.iter().any(|event| matches!(event, ShardEvent::Connected(_))));
    let payload = pattern(256 * 1024);
    world.send_a(Bytes::from(payload.clone()));
    let mut received = Vec::new();
    for _ in 0..200 {
        world.run_for(2);
        world.read_b(&mut received);
        if received.len() == payload.len() { break; }
    }
    assert_eq!(received, payload);
    world.a.close(&world.flow_a, world.now).expect("close active");
    world.run_for(10);
    world.read_b(&mut received);
    world.b.send(&world.flow_b, Bytes::from_static(b"read-side-still-open"), world.now).expect("half-close write");
    world.run_for(10);
    let mut response = Vec::new();
    world.read_a(&mut response);
    assert_eq!(response, b"read-side-still-open");
    world.b.close(&world.flow_b, world.now).expect("close passive");
    world.run_for(20);
    assert!(world.events_a.iter().any(|event| matches!(event, ShardEvent::PeerClosed(_))));
}

#[test]
fn shared_budget_pins_the_queued_prefix_and_returns_the_remaining_bytes() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    let governor = world.a.governor().clone();
    let held = governor.try_reserve(governor.available() - 512).expect("leave 512 bytes");
    let payload = Bytes::from(pattern(2_048));
    let tuple = world.flow_a;
    let now = world.now;

    assert_eq!(world.a.send_or_return(&tuple, payload.clone(), now), Err((TcpFlowError::Budget, payload.clone())));
    assert_eq!(governor.available(), 512);
    let (written, remaining) = world.a.send_up_to_budget(&tuple, payload.clone(), now).expect("queue prefix");
    let remaining = remaining.expect("write tail");
    assert_eq!(written, 512);
    assert_eq!(remaining, payload.slice(written..));
    assert_eq!(governor.available(), 0);
    assert_eq!(world.a.send_up_to_budget(&tuple, remaining.clone(), now), Err((TcpFlowError::Budget, remaining.clone())));

    drop(held);
    world.a.send_or_return(&tuple, remaining, now).expect("queue tail");
    world.run_for(20);
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received.as_slice(), payload.as_ref());
}

#[test]
fn checksum_verification_precedes_delivery_on_an_existing_flow() {
    for verify_checksums in [true, false] {
        let config = ShardConfig { local_no_control: true, verify_checksums, ..ShardConfig::default() };
        let mut world = SimWorld::connect(config);
        let dropped_before = world.b.metrics_snapshot().malformed_dropped;
        world.a.send(&world.flow_a, Bytes::from_static(b"q"), world.now).expect("send payload");
        let mut packet = world.a.poll_outbound().expect("TCP data packet").to_vec();
        *packet.last_mut().expect("data byte") ^= 1;
        world.b.handle_packet(&packet, world.now);
        let received = world.b.read(&world.flow_b, 1, world.now);

        assert_eq!(world.b.metrics_snapshot().malformed_dropped - dropped_before, u64::from(verify_checksums));
        assert_eq!(received.as_deref(), if verify_checksums { None } else { Some(b"p".as_slice()) });
    }
}

#[test]
fn small_receive_bursts_keep_byte_order_across_large_segments_and_partial_reads() {
    let config = ShardConfig {
        budget: NetstackBudgetConfig::mobile(), local_no_control: true, ..ShardConfig::default()
    };
    let mut world = SimWorld::connect(config);
    let used_before = world.b.governor().used();
    let counts = [64; 12].into_iter().chain([1_280]).chain([63; 18]);
    let mut expected = Vec::new();
    for (index, size) in counts.enumerate() {
        let chunk = vec![u8::try_from(index).expect("packet index"); size];
        expected.extend_from_slice(&chunk);
        world.send_a(Bytes::from(chunk));
    }

    assert_eq!(world.b.governor().used() - used_before, expected.len());
    let mut received = Vec::new();
    while let Some(bytes) = world.b.read(&world.flow_b, 37, world.now) {
        received.extend_from_slice(&bytes);
    }
    assert_eq!(received, expected);
    assert_eq!(world.b.governor().used(), used_before);
}

#[test]
fn reverse_connect_and_simultaneous_close() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    world.a.close(&world.flow_a, world.now).expect("close a");
    world.b.close(&world.flow_b, world.now).expect("close b");
    world.run_for(30);
    assert!(world.a.active_flow_count() <= 1);
    assert!(world.b.active_flow_count() <= 1);

    let local_a = endpoint([10, 0, 0, 1], 443);
    let local_b = endpoint([10, 0, 0, 2], 23456);
    world.a.listen(local_a, TcpFingerprintProfile::default());
    let reverse = world.b.connect(local_b, local_a, TcpFingerprintProfile::default(), world.now).expect("reverse connect");
    world.run_for(20);
    assert_eq!(world.b.flow_state(&reverse), Some(TcpState::Established));
}

#[test]
fn unlisten_releases_only_its_pending_handshakes() {
    let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
    let mut client = NetstackShard::new(config.clone());
    let mut server = NetstackShard::new(config);
    let profile = TcpFingerprintProfile::default();
    let first = endpoint([10, 0, 0, 2], 443);
    let second = endpoint([10, 0, 0, 2], 8443);
    let local = endpoint([10, 0, 0, 1], 12_400);
    let third = IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes()), 443);
    let local_v6 = IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()), 12_400);
    assert!(server.listen(first, profile));
    assert!(server.listen(second, profile));
    assert!(server.listen(third, profile));
    client.connect(local, first, profile, 0).expect("first SYN");
    let retained = client.connect(local, second, profile, 0).expect("second SYN").reversed();
    let retained_v6 = client.connect(local_v6, third, profile, 0).expect("IPv6 SYN").reversed();
    while let Some(packet) = client.poll_outbound() { server.handle_packet_bytes(packet, 0); }
    assert_eq!(server.active_flow_count(), 3);
    assert_eq!(server.metrics_snapshot().half_open_flows, 3);
    let charged = server.governor().used();

    assert!(server.unlisten(first));
    assert_eq!(server.active_flow_count(), 2, "closed listener held a pending handshake");
    assert_eq!(server.metrics_snapshot().half_open_flows, 2);
    assert_eq!(server.flow_state(&retained), Some(TcpState::SynReceived));
    assert_eq!(server.flow_state(&retained_v6), Some(TcpState::SynReceived));
    assert!(server.governor().used() < charged);
    assert!(server.unlisten(third));
    assert_eq!(server.metrics_snapshot().half_open_flows, 1);
    assert_eq!(server.flow_state(&retained), Some(TcpState::SynReceived));
    assert!(server.unlisten(second));
    assert_eq!(server.active_flow_count(), 0);
    assert_eq!(server.metrics_snapshot().half_open_flows, 0);
    assert_eq!(server.governor().used(), 0);
    assert_eq!(server.next_timer_deadline(), None);
}

#[test]
fn a_lost_final_ack_can_be_recovered_during_time_wait() {
    for leave_unread in [false, true] {
        let client = TcpFingerprintProfile { ipv4_ttl: 43, ipv4_tos: 0x20, ..TcpFingerprintProfile::default() };
        let mut world = SimWorld::connect_profiles(ShardConfig::default(), client, TcpFingerprintProfile::default());
        world.a.close(&world.flow_a, world.now).expect("close active");
        world.pump();
        assert_eq!(world.a.flow_state(&world.flow_a), Some(TcpState::FinWait2));
        assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::CloseWait));
        if leave_unread {
            world.b.send(&world.flow_b, Bytes::from_static(b"last payload"), world.now).expect("send");
            world.run_for(50);
        }

        world.b.close(&world.flow_b, world.now).expect("close passive");
        let fin = world.b.poll_outbound().expect("passive FIN");
        world.a.handle_packet_bytes(fin, world.now);
        assert_eq!(world.a.time_wait_count(), usize::from(!leave_unread));
        assert!(world.a.poll_outbound().is_some(), "drop the final ACK");
        assert_eq!(world.a.poll_outbound(), None);
        assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::LastAck));

        world.run_for(1_000);
        assert_eq!(world.b.flow_state(&world.flow_b), None, "unread={leave_unread}");
        let retry_ack = world.wire_ab.last().expect("repeated final acknowledgment");
        let header = IpPacket::parse(retry_ack).expect("reply IP header").header;
        assert_eq!(header.hop_limit, client.ipv4_ttl);
        assert_eq!(header.traffic_class, client.ipv4_tos);
        if leave_unread {
            assert_eq!(world.a.read(&world.flow_a, 64, world.now), Some(Bytes::from_static(b"last payload")));
        }
    }
}

#[test]
fn sequence_wrap_transfers_mib_without_corruption() {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut world = SimWorld::connect_with_isn(config, SeqNum(u32::MAX - 4096), TcpFingerprintProfile::default());
    let payload = pattern(3 * 1024 * 1024 + 137);
    let mut sent = 0;
    let mut received = Vec::new();
    for _ in 0..2_000 {
        if sent < payload.len() {
            let end = (sent + 32 * 1024).min(payload.len());
            if world.a.send(&world.flow_a, Bytes::from(payload[sent..end].to_vec()), world.now).is_ok() {
                sent = end;
            }
        }
        world.run_for(1);
        world.read_b(&mut received);
        if received.len() == payload.len() { break; }
    }
    assert_eq!(sent, payload.len());
    assert_eq!(received.len(), payload.len());
    assert_eq!(received, payload);
    let (next, _) = world.a.flow_sequence_numbers(&world.flow_a).expect("flow");
    assert_eq!(next.0, (u32::MAX - 4096).wrapping_add(1 + u32::try_from(payload.len()).expect("test payload")));
}






#[test]
fn syn_received_rejects_an_ack_with_the_wrong_sequence() {
    let local = endpoint([10, 0, 0, 2], 443);
    let remote = endpoint([10, 0, 0, 1], 12_000);
    let tuple = FlowTuple::new(local, remote);
    let mut shard = NetstackShard::new(ShardConfig::default());
    shard.listen(local, TcpFingerprintProfile::default());
    let syn = write_tcp(remote.address, local.address, &TcpWrite {
        source_port: remote.port, destination_port: local.port, sequence: 100, acknowledgment: 0,
        flags: TcpFlags::SYN, window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("SYN");
    let frame = write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, &syn).expect("SYN frame");
    shard.handle_packet(&frame, 0);
    assert_eq!(shard.flow_state(&tuple), Some(TcpState::SynReceived));
    let expected_ack = shard.flow_sequence_numbers(&tuple).expect("sequence").0.0;
    let invalid_ack = write_tcp(remote.address, local.address, &TcpWrite {
        source_port: remote.port, destination_port: local.port, sequence: 999_999, acknowledgment: expected_ack,
        flags: TcpFlags::ACK, window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("invalid ACK");
    let frame = write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 2, dont_fragment: true, flow_label: 0,
    }, &invalid_ack).expect("invalid ACK frame");
    shard.handle_packet(&frame, 1);
    assert_eq!(shard.flow_state(&tuple), Some(TcpState::SynReceived));
}

#[test]
fn established_rejects_out_of_window_acks_but_accepts_the_current_one() {
    let profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };
    let mut world = SimWorld::connect_with_isn(ShardConfig { local_no_control: true, ..ShardConfig::default() }, SeqNum(1000), profile);
    world.a.send(&world.flow_a, Bytes::from_static(&[0x5a; 100]), 1).expect("queue data");
    let earliest = world.a.flow_earliest_unacked_sequence(&world.flow_a).expect("in-flight");
    let (send_next, receive_next) = world.a.flow_sequence_numbers(&world.flow_a).expect("established sequence numbers");
    // The passive ISN is randomized. A forward distance of 2^30 exceeds the
    // maximum scaled TCP window and stays below the serial half-space.
    let outside = receive_next.advance(1 << 30);
    let invalid_ack = write_tcp(world.flow_a.remote.address, world.flow_a.local.address, &TcpWrite {
        source_port: world.flow_a.remote.port, destination_port: world.flow_a.local.port,
        sequence: outside.0, acknowledgment: send_next.0, flags: TcpFlags::ACK,
        window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("out-of-window ACK");
    let frame = write_ip_packet(&IpHeader {
        source: world.flow_a.remote.address, destination: world.flow_a.local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, &invalid_ack).expect("out-of-window ACK frame");
    world.a.handle_packet(&frame, 2);
    assert_eq!(world.a.flow_earliest_unacked_sequence(&world.flow_a), Some(earliest));
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(0));

    let valid_ack = write_tcp(world.flow_a.remote.address, world.flow_a.local.address, &TcpWrite {
        source_port: world.flow_a.remote.port, destination_port: world.flow_a.local.port,
        sequence: receive_next.0,
        acknowledgment: send_next.0, flags: TcpFlags::ACK,
        window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("valid ACK");
    let frame = write_ip_packet(&IpHeader {
        source: world.flow_a.remote.address, destination: world.flow_a.local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 2, dont_fragment: true, flow_label: 0,
    }, &valid_ack).expect("valid ACK frame");
    world.a.handle_packet(&frame, 3);
    assert_eq!(world.a.flow_earliest_unacked_sequence(&world.flow_a), None, "{:?}", world.a.flow_diagnostics());
    assert_eq!(world.a.flow_delivered_bytes(&world.flow_a), Some(100));
}


#[test]
fn established_accepts_a_delayed_duplicate_ack() {
    let local = endpoint([10, 0, 0, 1], 12_000);
    let remote = endpoint([10, 0, 0, 2], 443);
    let tuple = FlowTuple::new(local, remote);
    let mut shard = NetstackShard::new(ShardConfig::default());
    shard.connect_with_isn(local, remote, TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() }, SeqNum(10), 0).expect("connect");
    let syn_ack = write_tcp(remote.address, local.address, &TcpWrite {
        source_port: remote.port, destination_port: local.port, sequence: 100, acknowledgment: 11,
        flags: TcpFlags::SYN.union(TcpFlags::ACK), window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("SYN-ACK");
    let frame = write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, &syn_ack).expect("SYN-ACK frame");
    shard.handle_packet(&frame, 0);
    shard.send(&tuple, Bytes::from_static(&[0x5a; 100]), 1).expect("queue data");
    let expected_ack = shard.flow_sequence_numbers(&tuple).expect("next sequence").0.0;
    let duplicate_ack = write_tcp(remote.address, local.address, &TcpWrite {
        source_port: remote.port, destination_port: local.port, sequence: 100, acknowledgment: expected_ack,
        flags: TcpFlags::ACK, window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("delayed duplicate ACK");
    let frame = write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 2, dont_fragment: true, flow_label: 0,
    }, &duplicate_ack).expect("delayed duplicate ACK frame");
    shard.handle_packet(&frame, 2);
    assert_eq!(shard.flow_earliest_unacked_sequence(&tuple), None);
    assert_eq!(shard.flow_delivered_bytes(&tuple), Some(100));
}

#[test]
fn established_accepts_a_forward_ack_within_the_window() {
    let local = endpoint([10, 0, 0, 1], 12_000);
    let remote = endpoint([10, 0, 0, 2], 443);
    let tuple = FlowTuple::new(local, remote);
    let mut shard = NetstackShard::new(ShardConfig::default());
    shard.connect_with_isn(local, remote, TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() }, SeqNum(10), 0).expect("connect");
    let syn_ack = write_tcp(remote.address, local.address, &TcpWrite {
        source_port: remote.port, destination_port: local.port, sequence: 100, acknowledgment: 11,
        flags: TcpFlags::SYN.union(TcpFlags::ACK), window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("SYN-ACK");
    let frame = write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, &syn_ack).expect("SYN-ACK frame");
    shard.handle_packet(&frame, 0);
    shard.send(&tuple, Bytes::from_static(&[0x5a; 100]), 1).expect("queue data");
    let expected_ack = shard.flow_sequence_numbers(&tuple).expect("next sequence").0.0;
    let forward_ack = write_tcp(remote.address, local.address, &TcpWrite {
        source_port: remote.port, destination_port: local.port,
        sequence: shard.flow_sequence_numbers(&tuple).expect("receive next").1.advance(1).0,
        acknowledgment: expected_ack, flags: TcpFlags::ACK,
        window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("forward ACK");
    let _fill = shard.governor().try_reserve(shard.governor().available()).expect("fill memory to simulate pressure");
    let frame = write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 2, dont_fragment: true, flow_label: 0,
    }, &forward_ack).expect("forward ACK frame");
    shard.handle_packet(&frame, 2);
    assert_eq!(shard.flow_earliest_unacked_sequence(&tuple), None);
    assert_eq!(shard.flow_delivered_bytes(&tuple), Some(100));
}


#[test]
fn stale_reset_and_closed_events_cannot_release_a_new_incarnation() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let old_generation = world.b.flow_generation(&world.flow_b).expect("old generation");
    let (_, receive_next) = world.b.flow_sequence_numbers(&world.flow_b).expect("sequence numbers");
    let now = world.now;
    let encode = |sequence: u32, flags: TcpFlags, options: &[u8]| {
        let tcp = write_tcp(world.flow_b.remote.address, world.flow_b.local.address, &TcpWrite {
            source_port: world.flow_b.remote.port, destination_port: world.flow_b.local.port,
            sequence, acknowledgment: 0, flags, window: 1024, urgent_pointer: 0, options, payload: &[],
        }).expect("segment");
        write_ip_packet(&IpHeader {
            source: world.flow_b.remote.address, destination: world.flow_b.local.address, protocol: 6,
            hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
        }, &tcp).expect("frame")
    };
    let options = TcpFingerprintProfile::default().encode_ack_options(true, true, u32::try_from(now).expect("time"), 0, &[]).expect("options");
    world.b.begin_receive_batch();
    world.b.handle_packet(&encode(receive_next.0, TcpFlags::RST, options.as_slice()), now);
    world.b.handle_packet(&encode(777_777, TcpFlags::SYN, &[2, 4, 5, 0xb4]), now);
    world.b.finish_receive_batch();
    let new_generation = world.b.flow_generation(&world.flow_b).expect("new generation");
    assert_ne!(old_generation, new_generation);
    assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::SynReceived));

    let events: Vec<_> = std::iter::from_fn(|| world.b.poll_event()).collect();
    assert!(events.iter().any(|event| matches!(event, ShardEvent::Reset(id) if id.generation == old_generation)));
    assert!(events.iter().any(|event| matches!(event, ShardEvent::Closed(id) if id.generation == old_generation)));
    assert!(!world.b.release_after_reset_generation(&world.flow_b, old_generation));
    assert!(!world.b.release_generation(&world.flow_b, old_generation));
    world.b.release(&world.flow_b);
    assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::SynReceived));
    assert_eq!(world.b.flow_generation(&world.flow_b), Some(new_generation));
}


#[test]
fn passive_promotion_recovers_after_brief_budget_pressure_without_application_data() {
    let mut client = NetstackShard::new(ShardConfig::default());
    let mut server = NetstackShard::new(ShardConfig::default());
    let local = endpoint([10, 0, 0, 1], 12_345);
    let remote = endpoint([10, 0, 0, 2], 443);
    let profile = TcpFingerprintProfile::default();
    server.listen(remote, profile);
    let outbound = client.connect(local, remote, profile, 0).expect("connect");
    let inbound = outbound.reversed();
    server.handle_packet(&client.poll_outbound().expect("SYN"), 1);
    client.handle_packet(&server.poll_outbound().expect("SYN ACK"), 2);
    let governor = server.governor().clone();
    let held = governor.try_reserve(governor.available()).expect("temporary pressure");
    server.handle_packet(&client.poll_outbound().expect("final ACK"), 3);
    assert_eq!(server.flow_state(&inbound), Some(TcpState::SynReceived));
    assert!(server.flow_earliest_unacked_sequence(&inbound).is_some());
    drop(held);
    let retry = server.flow_rto_deadline(&inbound).expect("retry retained");
    server.advance_time(retry);
    client.handle_packet(&server.poll_outbound().expect("retried SYN ACK"), retry + 1);
    server.handle_packet(&client.poll_outbound().expect("new final ACK"), retry + 2);
    assert_eq!(server.flow_state(&inbound), Some(TcpState::Established));
}

#[test]
fn idle_flow_admission_leaves_room_for_data_in_both_directions() {
    let mut budget = NetstackBudgetConfig::mobile();
    let base = budget.per_flow_initial_rx_bytes + budget.per_flow_initial_tx_bytes;
    budget.max_total_memory_bytes = 2 * base;
    let config = ShardConfig { budget, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    let extra = endpoint([10, 0, 0, 1], 20_000);
    let result = world.a.connect(extra, world.flow_a.remote, TcpFingerprintProfile::default(), world.now);
    assert_eq!(result, Err(TcpFlowError::Budget));
    let request = Bytes::from_static(b"still writable");
    world.send_a(request.clone());
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received.as_slice(), request.as_ref());
    world.b.send(&world.flow_b, Bytes::from_static(b"reply"), world.now).expect("response");
    world.run_for(50);
    received.clear();
    world.read_a(&mut received);
    assert_eq!(received, b"reply");
}

#[test]
fn immediate_reconnect_after_remote_active_close_preserves_sequence_progress() {
    let profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };
    let mut w = SimWorld::connect_with_isn(ShardConfig::default(), SeqNum(u32::MAX - 8000), profile);
    let payload = pattern(12_000);
    w.send_a(Bytes::from(payload.clone()));
    w.run_for(100);
    let mut read = Vec::new();
    w.read_b(&mut read);
    assert_eq!(read, payload);
    w.b.shutdown_write(&w.flow_b, w.now).unwrap();
    w.run_for(20);
    let floor = w.a.flow_sequence_numbers(&w.flow_a).unwrap().0.advance(1);
    w.a.shutdown_write(&w.flow_a, w.now).unwrap();
    w.run_for(20);
    assert_eq!(w.b.time_wait_count(), 1);
    assert_eq!(w.a.flow_state(&w.flow_a), None);
    let (local, remote) = (w.flow_a.local, w.flow_a.remote);
    assert_eq!(w.a.connect_with_isn(local, remote, profile, floor, w.now), Err(TcpFlowError::InvalidState));
    assert_eq!(w.a.connect(local, remote, profile, w.now), Ok(w.flow_a));
    w.run_for(20);
    assert_eq!(w.a.flow_state(&w.flow_a), Some(TcpState::Established));
    assert_eq!(w.b.flow_state(&w.flow_b), Some(TcpState::Established));
}

#[test]
fn removing_a_wildcard_cancels_its_handshake_even_with_a_transparent_fallback() {
    let mut client = NetstackShard::new(ShardConfig::default());
    let mut server = NetstackShard::new(ShardConfig::default());
    let profile = TcpFingerprintProfile::default();
    let destination = endpoint([192, 0, 2, 2], 443);
    let wildcard = endpoint([0; 4], 443);
    let local = endpoint([192, 0, 2, 1], 44_002);
    assert!(server.listen_transparent(profile));
    assert!(server.listen(wildcard, profile));
    let flow = client.connect(local, destination, profile, 0).unwrap().reversed();
    server.handle_packet_bytes(client.poll_outbound().unwrap(), 1);
    assert_eq!(server.flow_state(&flow), Some(TcpState::SynReceived));
    let first_generation = server.flow_generation(&flow).unwrap();
    assert!(server.unlisten(wildcard));
    assert_eq!(server.flow_state(&flow), None);
    assert!(server.poll_outbound().is_none());
    assert_eq!(server.governor().used(), 0);
    let replacement = std::sync::Arc::new(42_u8);
    assert!(server.listen_with_owner(wildcard, profile, Some(replacement.clone())));
    client.advance_time(client.next_timer_deadline().unwrap());
    server.handle_packet_bytes(client.poll_outbound().unwrap(), 1_000);
    let next_generation = server.flow_generation(&flow).unwrap();
    assert_ne!(next_generation, first_generation);
    assert!(server.unlisten_transparent());
    assert_eq!(server.flow_generation(&flow), Some(next_generation));
    client.handle_packet_bytes(server.poll_outbound().unwrap(), 1_001);
    server.handle_packet_bytes(client.poll_outbound().unwrap(), 1_002);
    assert!(server.take_passive_listener_owner(&flow, first_generation).is_none());
    let owner = server.take_passive_listener_owner(&flow, next_generation).unwrap().downcast::<u8>().unwrap();
    assert!(std::sync::Arc::ptr_eq(&owner, &replacement));
}

#[test]
fn active_restart_reconnects_the_same_tuple_to_a_surviving_listener() {
    use weneed_netstack_proto::fingerprint::FingerprintPreset;
    for preset in [FingerprintPreset::Windows11, FingerprintPreset::LinuxModern] {
        let config = ShardConfig::default();
        let profile = TcpFingerprintProfile::preset(preset);
        let mut world = SimWorld::connect_with_isn(config.clone(), SeqNum(u32::MAX - 1_024), profile);
        assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::Established));
        world.send_a(Bytes::from_static(b"first connection"));
        let mut old = Vec::new();
        world.read_b(&mut old);
        assert_eq!(old, b"first connection");
        world.run_for(100);
        // Restart only the client. The server still has the original connection.
        world.a = NetstackShard::new(config);
        let retry = world.a.connect_with_isn(world.flow_a.local, world.flow_a.remote, profile, SeqNum(5_000_000), world.now).unwrap();
        assert_eq!(retry, world.flow_a);
        world.run_for(11_000);
        assert_eq!(world.a.flow_state(&world.flow_a), Some(TcpState::Established), "{preset:?}");
        assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::Established));
        world.send_a(Bytes::from_static(b"second connection"));
        let mut new = Vec::new();
        world.read_b(&mut new);
        assert_eq!(new, b"second connection");
    }
}

#[test]
fn first_rack_loss_burst_uses_the_reduced_cubic_window() {
    use weneed_netstack_proto::wire::transport::TcpSegment;
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_a;
    let initial_window = world.a.flow_congestion_window(&flow).unwrap();
    let application = Bytes::from(pattern(initial_window));
    world.a.send(&flow, application.clone(), world.now).unwrap();
    let mut flight: Vec<Bytes> = std::iter::from_fn(|| world.a.poll_outbound()).collect();
    assert!(flight.len() >= 8);
    // A burst loss leaves only the last original segment at the receiver.
    let survivor = flight.pop().unwrap();
    world.b.handle_packet(&survivor, world.now + 1);
    let sack = world.b.poll_outbound().unwrap();
    world.now += 2;
    world.a.handle_packet(&sack, world.now);
    let mut retries = Vec::new();
    while world.now < 100 {
        world.now += 1;
        world.a.advance_time(world.now);
        retries.extend(std::iter::from_fn(|| world.a.poll_outbound()));
        if !retries.is_empty() { break; }
    }
    let reduced_window = world.a.flow_congestion_window(&flow).unwrap();
    assert!(reduced_window < initial_window);
    let resent: usize = retries.iter().map(|frame| {
        let ip = IpPacket::parse(frame).unwrap();
        TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap().payload.len()
    }).sum();
    assert!(resent > 0 && resent <= reduced_window, "first recovery burst {resent}, cwnd {reduced_window}");
    for frame in retries { world.b.handle_packet(&frame, world.now); }
    world.run_for(2_000);
    let mut read = Vec::new();
    world.read_b(&mut read);
    assert_eq!(read, application);
}
