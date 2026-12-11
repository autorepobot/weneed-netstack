// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;

use bytes::Bytes;
use common::{SimWorld, endpoint};
use std::sync::{Arc, Weak};
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, TcpState};
use weneed_netstack_proto::wire::ip::IpPacket;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn device_slice(packet: &[u8]) -> (Bytes, Weak<[u8]>) {
    let start = 128;
    let end = start + packet.len();
    let mut slab = vec![0; 4096];
    slab[start..end].copy_from_slice(packet);
    let owner: Arc<[u8]> = slab.into();
    let backing = Arc::downgrade(&owner);
    (Bytes::from_owner(owner).slice(start..end), backing)
}

#[test]
fn desktop_tcp_releases_custom_write_and_device_backing_before_read() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let body = b"desktop stream payload";
    let (write, write_backing) = device_slice(body);
    world.a.send(&world.flow_a, write, world.now).unwrap();
    assert!(write_backing.upgrade().is_none());

    let packet = world.a.poll_outbound().expect("TCP data");
    let (frame, device_backing) = device_slice(&packet);
    world.b.handle_packet_bytes(frame, world.now);
    assert!(device_backing.upgrade().is_none());
    let received = world.b.read(&world.flow_b, body.len(), world.now).expect("read TCP data");
    assert_eq!(received.as_ref(), body);
}

#[test]
fn notified_mtu_preserves_outstanding_data_until_normal_recovery() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let body = Bytes::from(common::pattern(1_360));
    world.link_ab.drop_next(1);
    world.send_a(body.clone());
    assert!(world.wire_ab.last().is_some_and(|frame| frame.len() > 1_280));
    let first = world.a.flow_earliest_unacked_sequence(&world.flow_a).unwrap();
    let deadline = world.a.flow_rto_deadline(&world.flow_a).unwrap();
    world.wire_ab.clear();

    assert!(world.a.set_tcp_link_mtu(1_280));
    assert_eq!(world.a.pending_outbound_packets(), 0);
    assert_eq!(world.a.flow_earliest_unacked_sequence(&world.flow_a), Some(first));
    assert_eq!(world.a.flow_rto_deadline(&world.flow_a), Some(deadline));
    world.run_until(deadline + 100);
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received.as_slice(), body.as_ref());
    assert!(world.wire_ab.iter().all(|frame| frame.len() <= 1_280));
}

#[test]
fn udp_and_icmp_events_release_the_device_frame_before_poll() {
    let mut source = NetstackShard::new(ShardConfig::default());
    let mut sink = NetstackShard::new(ShardConfig::default());
    let flow = FlowTuple::new(endpoint([192, 0, 2, 1], 5000), endpoint([192, 0, 2, 2], 53));
    let udp_body = b"datagram";
    let icmp_body = b"echo reply";
    assert!(source.send_udp(flow, udp_body));
    assert!(source.send_icmp(flow.local.address, flow.remote.address, 0, 0, [1, 2, 3, 4], icmp_body));

    let mut receive = |payload_len| {
        let packet = source.poll_outbound().expect("outbound IPv4 packet");
        let (frame, device_backing) = device_slice(&packet);
        assert!(device_backing.upgrade().is_some());

        sink.handle_packet_bytes(frame, 1);
        assert!(device_backing.upgrade().is_none());
        assert_eq!(sink.governor().used(), std::mem::size_of::<ShardEvent>() + payload_len);
        let event = sink.poll_event().expect("received datagram");
        assert_eq!(sink.governor().used(), 0);
        event
    };

    let ShardEvent::Udp { payload, .. } = receive(udp_body.len()) else { panic!("expected UDP event") };
    assert_eq!(payload.as_ref(), udp_body);
    let ShardEvent::Icmp { body, rest_of_header, .. } = receive(icmp_body.len()) else { panic!("expected ICMP event") };
    assert_eq!(body.as_ref(), icmp_body);
    assert_eq!(rest_of_header, [1, 2, 3, 4]);
}

#[test]
fn continuously_blocked_device_releases_detached_streams_waiting_for_a_fin_ack() {
    const CLOSE_TIMEOUT_MS: u64 = 180_000;
    for peer_closed in [false, true] {
        let mut world = SimWorld::connect(ShardConfig { local_no_control: true, ..ShardConfig::default() });
        if peer_closed {
            world.b.shutdown_write(&world.flow_b, world.now).unwrap();
            world.pump();
        }
        let flow = world.flow_a;
        let closing = if peer_closed { TcpState::LastAck } else { TcpState::FinWait1 };
        world.a.shutdown_write(&flow, world.now).unwrap();
        world.a.set_device_output_blocked(true);
        let detached_at = world.now + CLOSE_TIMEOUT_MS + 1;
        world.a.advance_time(detached_at);
        assert_eq!(world.a.flow_state(&flow), Some(closing), "the application still owns the reader");
        world.a.mark_orphaned(&flow, detached_at);

        let recovered_at = detached_at + CLOSE_TIMEOUT_MS - 1;
        world.a.advance_time(recovered_at);
        assert_eq!(world.a.flow_state(&flow), Some(closing));
        world.a.set_device_output_blocked(false);
        let _accepted_fin = world.a.poll_outbound().expect("device accepts the pending FIN");
        world.a.set_device_output_blocked(true);

        let expires = recovered_at + CLOSE_TIMEOUT_MS;
        world.a.advance_time(expires - 1);
        assert_eq!(world.a.flow_state(&flow), Some(closing), "the new stall has its own deadline");
        assert!(world.a.governor().used() > 0);
        world.a.advance_time(expires);
        assert_eq!(world.a.flow_state(&flow), None, "detached flow retires without a device wakeup");
        assert_eq!(world.a.governor().used(), 0);
    }
}

#[test]
fn relinquishing_a_gracefully_closed_stream_keeps_last_ack_and_time_wait() {
    for with_unread_data in [false, true] {
        let mut world = SimWorld::connect(ShardConfig { local_no_control: true, ..ShardConfig::default() });
        let (a, b) = (world.flow_a, world.flow_b);
        let generation = world.a.flow_generation(&a).unwrap();
        world.a.shutdown_write(&a, world.now).unwrap();
        world.pump();
        assert_eq!(world.b.flow_state(&b), Some(TcpState::CloseWait));
        world.a.set_device_output_blocked(true);
        if with_unread_data {
            world.b.send(&b, Bytes::from_static(b"response"), world.now).unwrap();
        }
        world.b.shutdown_write(&b, world.now).unwrap();
        while let Some(packet) = world.b.poll_outbound() { world.a.handle_packet_bytes(packet, world.now); }
        assert!(world.a.release_generation(&a, generation));
        assert_eq!(world.a.time_wait_count(), 1);
        world.a.set_device_output_blocked(false);
        let final_ack = world.a.poll_outbound().expect("final ACK survives app detach");
        let ip = IpPacket::parse(&final_ack).unwrap();
        let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
        assert_eq!(tcp.flags, TcpFlags::ACK);
        world.b.handle_packet_bytes(final_ack, world.now);
        assert_eq!(world.b.flow_state(&b), None);
    }
}

#[test]
fn undrained_empty_udp_events_remain_bounded_and_polling_returns_credit() {
    let event_bytes = std::mem::size_of::<ShardEvent>();
    let budget = NetstackBudgetConfig { max_total_memory_bytes: 2 * event_bytes, ..NetstackBudgetConfig::mobile() };
    let mut sink = NetstackShard::new(ShardConfig { budget, ..ShardConfig::default() });
    let mut source = NetstackShard::new(ShardConfig::default());
    let flow = FlowTuple::new(endpoint([192, 0, 2, 1], 5000), endpoint([192, 0, 2, 2], 53));
    assert!(source.send_udp(flow, &[]));
    let packet = source.poll_outbound().unwrap();
    for _ in 0..3 { sink.handle_packet(&packet, 1); }
    assert_eq!(sink.metrics_snapshot().resource_dropped, 1);
    assert_eq!(sink.governor().used(), 2 * event_bytes);
    assert!(sink.poll_event_if(|event| matches!(event, ShardEvent::Icmp { .. })).is_none());
    assert_eq!(sink.governor().used(), 2 * event_bytes);
    assert!(matches!(sink.poll_event_if(|_| true), Some(ShardEvent::Udp { .. })));
    assert_eq!(sink.governor().used(), event_bytes);
    sink.handle_packet(&packet, 2);
    while sink.poll_event().is_some() {}
    assert_eq!(sink.governor().used(), 0);
}

#[test]
fn direct_udp_and_icmp_hold_bounded_output_credit_until_dequeue() {
    let overhead = NetstackShard::DATAGRAM_SEND_OVERHEAD;
    let body = b"hello";
    let limit = 2 * overhead + body.len();
    let flow = FlowTuple::new(endpoint([192, 0, 2, 1], 5000), endpoint([192, 0, 2, 2], 53));
    for blocked in [false, true] {
        let budget = NetstackBudgetConfig { max_total_memory_bytes: limit, ..NetstackBudgetConfig::mobile() };
        let mut shard = NetstackShard::new(ShardConfig { budget, ..ShardConfig::default() });
        let governor = shard.governor().clone();
        shard.set_device_output_blocked(blocked);
        assert!(shard.send_udp(flow, &[]));
        assert!(shard.send_icmp(flow.local.address, flow.remote.address, 8, 0, [0; 4], body));
        assert_eq!(governor.used(), limit);
        assert!(!shard.send_udp(flow, &[]));
        assert!(!shard.send_icmp(flow.local.address, flow.remote.address, 8, 0, [0; 4], &[]));
        assert_eq!(shard.pending_outbound_packets(), 2);
        assert_eq!(shard.metrics_snapshot().resource_dropped, 2);

        let (udp, sequence) = shard.poll_outbound_with_sequence().unwrap();
        assert_eq!(sequence, 1);
        assert_eq!(IpPacket::parse(&udp).unwrap().header.protocol, 17);
        assert_eq!(governor.used(), overhead + body.len());
        assert!(shard.send_udp(flow, &[]), "dequeue immediately readmits another empty packet");
        let icmp = shard.poll_outbound().unwrap();
        let packet = IpPacket::parse(&icmp).unwrap();
        assert_eq!(packet.header.protocol, 1);
        assert_eq!(&packet.payload[8..], body);
        assert_eq!(governor.used(), overhead);
        drop(shard);
        assert_eq!(governor.used(), 0);
    }
}

#[test]
fn datagram_driver_uses_the_original_credit_through_device_acceptance() {
    use weneed_netstack_proto::budget::MemoryGovernor;

    let payload = b"abc";
    let limit = NetstackShard::DATAGRAM_SEND_OVERHEAD + payload.len();
    let budget = NetstackBudgetConfig { max_total_memory_bytes: limit, ..NetstackBudgetConfig::mobile() };
    let mut shard = NetstackShard::new(ShardConfig { budget, ..ShardConfig::default() });
    let governor = shard.governor().clone();
    let other = MemoryGovernor::new(limit);
    let flow = FlowTuple::new(endpoint([192, 0, 2, 1], 5000), endpoint([192, 0, 2, 2], 53));
    assert!(!shard.send_udp_precharged(flow, payload, other.try_charge(limit).unwrap()));
    assert!(!shard.send_udp_precharged(flow, payload, governor.try_charge(limit - 1).unwrap()));
    assert_eq!(shard.pending_outbound_packets(), 0);
    assert_eq!(other.used(), 0);
    assert_eq!(governor.used(), 0);
    let charge = governor.try_charge(limit).unwrap();
    assert!(shard.send_icmp_precharged(flow.local.address, flow.remote.address, 8, 0, [0; 4], payload, charge));
    let (packet, _, memory) = shard.poll_outbound_for_device().unwrap();
    assert_eq!(IpPacket::parse(&packet).unwrap().header.protocol, 1);
    let memory = memory.expect("driver receives the existing charge");
    assert_eq!(memory.reserved(), limit);
    drop(shard);
    assert_eq!(governor.used(), limit);
    drop(memory);
    assert_eq!(governor.used(), 0);
    assert_eq!(governor.high_watermark(), limit);
}

#[test]
fn stale_generation_teardown_preserves_the_new_peers_final_control() {
    for graceful in [false, true] {
        let mut world = SimWorld::connect(ShardConfig::default());
        let (a, b) = (world.flow_a, world.flow_b);
        let old = world.a.flow_generation(&a).unwrap();
        world.a.abort(&a, world.now);
        world.pump();
        assert_eq!(world.b.flow_state(&b), None);

        world.a.connect(a.local, a.remote, TcpFingerprintProfile::default(), world.now).unwrap();
        world.pump();
        let new = world.a.flow_generation(&a).unwrap();
        assert_ne!(new, old);
        assert_eq!(world.b.flow_state(&b), Some(TcpState::Established));
        let flags = if graceful {
            world.a.shutdown_write(&a, world.now).unwrap();
            world.pump();
            world.b.shutdown_write(&b, world.now).unwrap();
            while let Some(fin) = world.b.poll_outbound() {
                world.a.handle_packet_bytes(fin, world.now);
            }
            assert_eq!(world.b.flow_state(&b), Some(TcpState::LastAck));
            TcpFlags::ACK
        } else {
            world.a.abort(&a, world.now);
            TcpFlags::RST.union(TcpFlags::ACK)
        };
        assert_eq!(world.a.flow_generation(&a), None);
        assert_eq!(world.a.pending_outbound_packets(), 1);
        let stale_release = world.a.release_generation(&a, old);
        let stale_reset = world.a.release_after_reset_generation(&a, old);
        let stale_abort = world.a.abort_generation(&a, old, world.now);
        let packet = world.a.poll_outbound().expect("new connection's final control survives delayed teardown");
        let ip = IpPacket::parse(&packet).unwrap();
        assert_eq!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap().flags, flags);
        world.b.handle_packet_bytes(packet, world.now);
        assert_eq!(world.b.flow_state(&b), None);
        assert!(!(stale_release || stale_reset || stale_abort));
        if graceful {
            assert!(world.a.release_generation(&a, new));
        } else {
            assert!(world.a.release_after_reset_generation(&a, new));
        }
    }
}

#[test]
fn a_peer_reset_retires_queued_data_before_the_adapter_processes_events() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let (a, b) = (world.flow_a, world.flow_b);
    let generation = world.a.flow_generation(&a).unwrap();
    world.a.send(&a, Bytes::from_static(b"queued"), world.now).unwrap();
    assert_eq!(world.a.pending_outbound_packets(), 1);
    world.b.abort(&b, world.now);
    let reset = world.b.poll_outbound().unwrap();
    world.a.handle_packet_bytes(reset, world.now);
    assert_eq!(world.a.flow_state(&a), None);
    assert_eq!(world.a.pending_outbound_packets(), 0);
    assert!(world.a.release_after_reset_generation(&a, generation));
    assert_eq!(world.a.governor().used(), 0);
}

fn exchange_without_polling_events(world: &mut SimWorld) {
    while world.a.pending_outbound_packets() + world.b.pending_outbound_packets() > 0 {
        while let Some(packet) = world.a.poll_outbound() { world.b.handle_packet_bytes(packet, world.now); }
        while let Some(packet) = world.b.poll_outbound() { world.a.handle_packet_bytes(packet, world.now); }
    }
}

fn reuse_before_polling_reset() -> (SimWorld, u64, u64) {
    let mut world = SimWorld::connect(ShardConfig::default());
    let (a, b) = (world.flow_a, world.flow_b);
    let old = world.a.flow_generation(&a).unwrap();
    world.b.abort(&b, world.now);
    exchange_without_polling_events(&mut world);
    world.a.connect(a.local, a.remote, TcpFingerprintProfile::default(), world.now).unwrap();
    exchange_without_polling_events(&mut world);
    let current = world.a.flow_generation(&a).unwrap();
    assert_ne!(old, current);
    (world, old, current)
}

fn handle_next_reset(shard: &mut NetstackShard, flow: FlowTuple, generation: u64) {
    let event = std::iter::from_fn(|| shard.poll_event())
        .find(|event| matches!(event, ShardEvent::Reset(_))).expect("queued reset");
    assert!(matches!(event, ShardEvent::Reset(id) if id.flow == flow && id.generation == generation));
    shard.release_after_reset(&flow);
}

#[test]
fn handling_an_old_reset_keeps_the_replacement_connection_writable() {
    let (mut world, old, current) = reuse_before_polling_reset();
    let (a, b) = (world.flow_a, world.flow_b);
    handle_next_reset(&mut world.a, a, old);
    assert_eq!(world.a.flow_generation(&a), Some(current));
    world.a.send(&a, Bytes::from_static(b"next"), world.now).unwrap();
    exchange_without_polling_events(&mut world);
    assert_eq!(world.b.read(&b, 4, world.now).as_deref(), Some(b"next".as_slice()));
}

#[test]
fn an_unambiguous_reset_releases_unread_state_before_notifications_are_polled() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let (a, b) = (world.flow_a, world.flow_b);
    world.b.send(&b, Bytes::from_static(b"tail"), world.now).unwrap();
    exchange_without_polling_events(&mut world);
    world.b.abort(&b, world.now);
    exchange_without_polling_events(&mut world);
    assert_eq!(world.a.flow_readable_bytes(&a), Some(4));
    world.a.release_after_reset(&a);
    assert_eq!(world.a.flow_generation(&a), None);
    assert_eq!(world.a.governor().used(), 0);
}

#[test]
fn a_reset_polled_before_reuse_cannot_discard_the_next_resets_unread_state() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let (a, b) = (world.flow_a, world.flow_b);
    world.b.abort(&b, world.now);
    world.pump();
    let old = world.events_a.iter().find_map(|event| match event {
        ShardEvent::Reset(id) => Some(id.generation),
        _ => None,
    }).expect("saved notification");
    world.a.connect(a.local, a.remote, TcpFingerprintProfile::default(), world.now).unwrap();
    exchange_without_polling_events(&mut world);
    let current = world.a.flow_generation(&a).unwrap();
    world.b.send(&b, Bytes::from_static(b"tail"), world.now).unwrap();
    exchange_without_polling_events(&mut world);
    world.b.abort(&b, world.now);
    exchange_without_polling_events(&mut world);
    world.a.release_after_reset(&a);
    assert!(!world.a.release_after_reset_generation(&a, old));
    assert_eq!(world.a.flow_readable_bytes(&a), Some(4));
    handle_next_reset(&mut world.a, a, current);
    assert_eq!(world.a.flow_generation(&a), None);
}

#[test]
fn handling_an_old_reset_preserves_the_closed_replacements_unread_tail() {
    for reset in [false, true] {
        let (mut world, old, current) = reuse_before_polling_reset();
        let (a, b) = (world.flow_a, world.flow_b);
        world.b.send(&b, Bytes::from_static(b"tail"), world.now).unwrap();
        exchange_without_polling_events(&mut world);
        if reset {
            world.b.abort(&b, world.now);
        } else {
            world.b.shutdown_write(&b, world.now).unwrap();
            exchange_without_polling_events(&mut world);
            world.a.shutdown_write(&a, world.now).unwrap();
        }
        exchange_without_polling_events(&mut world);
        assert_eq!(world.a.flow_state(&a), Some(TcpState::Closed));
        handle_next_reset(&mut world.a, a, old);
        assert!(!world.a.release_after_reset_generation(&a, old));
        assert_eq!(world.a.flow_generation(&a), Some(current));
        assert_eq!(world.a.flow_readable_bytes(&a), Some(4));
        if reset {
            handle_next_reset(&mut world.a, a, current);
        } else {
            assert_eq!(world.a.read(&a, 4, world.now).as_deref(), Some(b"tail".as_slice()));
        }
        assert_eq!(world.a.flow_generation(&a), None);
    }
}

#[test]
fn releasing_unread_close_uses_the_later_of_flow_and_wheel_time() {
    for local_closes_first in [false, true] {
        for wheel_ahead in [false, true] {
            let mut world = SimWorld::connect(ShardConfig { time_wait_ms: 100, ..ShardConfig::default() });
            let (a, b) = (world.flow_a, world.flow_b);
            let generation = world.a.flow_generation(&a).unwrap();
            world.now = 400;
            world.b.send(&b, Bytes::from_static(b"tail"), world.now).unwrap();
            if local_closes_first {
                world.a.shutdown_write(&a, world.now).unwrap();
                exchange_without_polling_events(&mut world);
                world.b.shutdown_write(&b, world.now).unwrap();
            } else {
                world.b.shutdown_write(&b, world.now).unwrap();
                exchange_without_polling_events(&mut world);
                world.a.shutdown_write(&a, world.now).unwrap();
            }
            exchange_without_polling_events(&mut world);
            assert_eq!(world.a.flow_readable_bytes(&a), Some(4));
            let release_time = if wheel_ahead { 450 } else { 400 };
            if wheel_ahead { world.a.advance_time(release_time); }
            assert!(world.a.release_generation(&a, generation));
            let expires = release_time + 100;
            assert_eq!(world.a.next_timer_deadline(), Some(expires));
            world.a.advance_time(expires - 1);
            assert_eq!(world.a.next_timer_deadline(), Some(expires));
            world.a.advance_time(expires);
            assert_eq!(world.a.next_timer_deadline(), None);
        }
    }
}

#[test]
fn a_peer_reset_stops_transmission_while_unread_data_remains_available() {
    for blocked in [false, true] {
        let mut world = SimWorld::connect(ShardConfig::default());
        let (a, b) = (world.flow_a, world.flow_b);
        world.a.set_device_output_blocked(blocked);
        world.a.send(&a, Bytes::from(vec![0x41; 1024]), world.now).unwrap();
        assert!(world.a.pending_outbound_packets() > 0);
        world.b.send(&b, Bytes::from_static(b"unread"), world.now).unwrap();
        while let Some(packet) = world.b.poll_outbound() { world.a.handle_packet_bytes(packet, world.now); }
        assert_eq!(world.a.flow_readable_bytes(&a), Some(6));
        world.a.advance_time(world.now + 100);
        world.b.abort(&b, world.now + 101);
        let reset = world.b.poll_outbound().unwrap();
        world.a.handle_packet_bytes(reset.clone(), world.now + 101);
        world.a.handle_packet_bytes(reset, world.now + 102);
        assert_eq!(world.a.flow_state(&a), Some(TcpState::Closed));
        let terminal: Vec<_> = std::iter::from_fn(|| world.a.poll_event()).filter(|event|
            matches!(event, ShardEvent::Reset(_) | ShardEvent::Closed(_))).collect();
        assert!(matches!(terminal.as_slice(), [ShardEvent::Reset(first), ShardEvent::Closed(second)]
            if first == second && first.flow == a));
        world.a.set_device_output_blocked(false);
        assert!(world.a.poll_outbound().is_none(), "closed flow still has queued wire output");
        assert_eq!(world.a.read(&a, 32, world.now + 102).as_deref(), Some(b"unread".as_slice()));
        assert!(world.a.poll_outbound().is_none());
        assert!(world.a.send_udp(a, b"next"));
        let packet = world.a.poll_outbound().unwrap();
        let ip = IpPacket::parse(&packet).unwrap();
        assert_eq!(ip.header.protocol, 17);
        assert!(ip.payload.ends_with(b"next"));
        assert!(world.a.poll_outbound().is_none());
    }
}

#[test]
fn retained_last_ack_keeps_its_unread_bytes_and_sequence_floor_after_late_input() {
    let mut world = SimWorld::connect(ShardConfig { time_wait_ms: 10, ..ShardConfig::default() });
    let (a, b) = (world.flow_a, world.flow_b);
    world.send_a(Bytes::from_static(b"tail"));
    world.a.shutdown_write(&a, world.now).unwrap();
    world.pump();
    world.b.shutdown_write(&b, world.now).unwrap();
    let fin = world.b.poll_outbound().unwrap();
    world.a.handle_packet(&fin, world.now);
    world.b.handle_packet_bytes(world.a.poll_outbound().unwrap(), world.now);
    assert_eq!(world.b.flow_state(&b), Some(TcpState::Closed));
    let floor = world.b.flow_sequence_numbers(&b).unwrap().0;
    while world.b.poll_event().is_some() {}

    // After TIME-WAIT expires, the peer answers a delayed duplicate FIN from its closed endpoint.
    let now = world.now + 11;
    world.a.advance_time(now);
    assert_eq!(world.a.time_wait_count(), 0);
    world.a.handle_packet(&fin, now);
    let reset = world.a.poll_outbound().unwrap();
    let ip = IpPacket::parse(&reset).unwrap();
    assert_eq!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap().flags, TcpFlags::RST);
    world.b.handle_packet_bytes(reset, now);
    assert!(world.b.poll_event().is_none());
    assert!(world.b.poll_outbound().is_none());

    // The reader still owns the tuple. A fresh SYN remains retryable until the application drains it.
    world.a.connect(a.local, a.remote, TcpFingerprintProfile::default(), now).unwrap();
    let syn = world.a.poll_outbound().unwrap();
    world.b.handle_packet(&syn, now);
    assert!(world.b.poll_outbound().is_none());
    assert_eq!(world.b.read(&b, 16, now).as_deref(), Some(b"tail".as_slice()));
    assert_eq!(world.b.flow_state(&b), None);
    assert!(world.b.connect_with_isn(b.local, b.remote, TcpFingerprintProfile::default(), floor, now).is_err());
    world.b.handle_packet(&syn, now + 1);
    assert_eq!(world.b.flow_state(&b), Some(TcpState::SynReceived));
    world.now = now + 1;
    world.pump();
    assert_eq!(world.b.flow_state(&b), Some(TcpState::Established));
}

#[test]
fn aborting_a_replacement_preserves_the_previous_connections_final_ack() {
    for deferred in [false, true] {
        let mut world = SimWorld::connect(ShardConfig::default());
        let (a, b) = (world.flow_a, world.flow_b);
        world.a.shutdown_write(&a, world.now).unwrap();
        world.pump();
        world.a.set_device_output_blocked(deferred);
        world.b.shutdown_write(&b, world.now).unwrap();
        while let Some(fin) = world.b.poll_outbound() { world.a.handle_packet_bytes(fin, world.now); }
        assert_eq!(world.b.flow_state(&b), Some(TcpState::LastAck));

        world.a.connect(a.local, a.remote, TcpFingerprintProfile::default(), world.now + 1).unwrap();
        world.a.abort(&a, world.now + 2);
        world.a.set_device_output_blocked(false);
        let ack = world.a.poll_outbound().expect("the earlier final ACK is still queued");
        let ip = IpPacket::parse(&ack).unwrap();
        assert_eq!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap().flags,
            TcpFlags::ACK, "the earlier close must finish before the later reset");
        world.b.handle_packet_bytes(ack, world.now + 3);
        assert_eq!(world.b.flow_state(&b), None);
        let reset = world.a.poll_outbound().expect("replacement abort still emits its reset");
        let ip = IpPacket::parse(&reset).unwrap();
        assert!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true)
            .unwrap().flags.contains(TcpFlags::RST));
        assert!(world.a.poll_outbound().is_none());
    }
}

#[test]
fn direct_icmp_output_observes_known_link_mtu_and_refunds_rejected_sends() {
    use weneed_netstack_proto::wire::{IcmpMessage, IpAddress};
    let pairs = [
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]), 8, 28),
        (IpAddress::V6([0x20; 16]), IpAddress::V6([0x21; 16]), 128, 48),
    ];
    for (source, destination, ty, headers) in pairs {
        let mut shard = NetstackShard::new(ShardConfig::default());
        assert!(shard.set_tcp_link_mtu(1280));
        for precharged in [false, true] {
            for length in [1280 - headers, 1281 - headers] {
                let body = vec![0x5a; length];
                let queued = if precharged {
                    let charge = shard.governor().try_charge(length + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
                    shard.send_icmp_precharged(source, destination, ty, 0, [0, 1, 0, 3], &body, charge)
                } else {
                    shard.send_icmp(source, destination, ty, 0, [0, 1, 0, 3], &body)
                };
                assert_eq!(queued, length + headers <= 1280);
                if queued {
                    let packet = shard.poll_outbound().unwrap();
                    assert_eq!(packet.len(), 1280);
                    let ip = IpPacket::parse(&packet).unwrap();
                    assert_eq!(IcmpMessage::parse(source, destination, ip.payload, true).unwrap().body, body);
                }
                assert_eq!(shard.pending_outbound_packets(), 0);
                assert_eq!(shard.governor().used(), 0);
            }
        }
    }
}

#[test]
fn retained_metrics_follow_live_state_through_passive_open_fin_and_expiry() {
    use weneed_netstack_proto::engine::{ShardMetrics, ShardMetricsSnapshot};

    fn gauges(snapshot: ShardMetricsSnapshot) -> [usize; 5] {
        [snapshot.active_flows, snapshot.half_open_flows, snapshot.time_wait_flows,
            snapshot.memory_used, snapshot.memory_peak]
    }
    fn observe(shard: &NetstackShard, monitor: &ShardMetrics) -> ([usize; 5], [usize; 5]) {
        (gauges(shard.metrics_snapshot()), gauges(monitor.snapshot()))
    }
    fn drain(from: &mut NetstackShard, to: &mut NetstackShard, now: u64) {
        while let Some(packet) = from.poll_outbound() { to.handle_packet_bytes(packet, now); }
    }

    let config = ShardConfig { time_wait_ms: 1000, ..ShardConfig::default() };
    let mut client = NetstackShard::new(config.clone());
    let mut server = NetstackShard::new(config);
    let peer = endpoint([192, 0, 2, 2], 443);
    let profile = TcpFingerprintProfile::default();
    let monitor = server.metrics();
    let client_monitor = client.metrics();
    let mut observations = vec![observe(&server, &monitor)];

    assert!(server.listen(peer, profile));
    let flow = client.connect(endpoint([192, 0, 2, 1], 40000), peer, profile, 1).unwrap();
    drain(&mut client, &mut server, 2);
    observations.push(observe(&server, &monitor));
    assert_eq!(observations.last().unwrap().0[..3], [1, 1, 0]);
    drain(&mut server, &mut client, 3);
    drain(&mut client, &mut server, 4);
    observations.push(observe(&server, &monitor));
    assert_eq!(observations.last().unwrap().0[..3], [1, 0, 0]);
    let shared = server.governor().clone();
    let lease = shared.try_charge(321).unwrap();
    observations.push(observe(&server, &monitor));
    assert!(observations.last().unwrap().0[3] >= 321);
    drop(lease);

    server.shutdown_write(&flow.reversed(), 5).unwrap();
    drain(&mut server, &mut client, 6);
    drain(&mut client, &mut server, 7);
    client.shutdown_write(&flow, 8).unwrap();
    drain(&mut client, &mut server, 9);
    drain(&mut server, &mut client, 10);
    observations.push(observe(&server, &monitor));
    assert_eq!(observations.last().unwrap().0[..3], [0, 0, 1]);
    server.advance_time(1010);
    observations.push(observe(&server, &monitor));
    assert_eq!(observations.last().unwrap().0[..3], [0, 0, 0]);
    assert!(observations.last().unwrap().0[4] > 0);
    observations.push(observe(&client, &client_monitor));

    client.connect(endpoint([192, 0, 2, 1], 40001), peer, profile, 1011).unwrap();
    let expected_peak = client.metrics_snapshot().memory_peak;
    drop(client);
    observations.push(([0, 0, 0, 0, expected_peak], gauges(client_monitor.snapshot())));
    for (direct, exported) in observations {
        assert_eq!(exported, direct, "retained observer and direct snapshot must report the same gauges at rest");
    }
}

#[test]
fn late_metrics_observer_separates_shard_counts_from_shared_pool_memory() {
    use weneed_netstack_proto::budget::MemoryGovernor;
    use weneed_netstack_proto::engine::ShardMetrics;

    let detached = ShardMetrics::default().snapshot();
    assert_eq!((detached.active_flows, detached.memory_used, detached.memory_peak), (0, 0, 0));
    let pool = MemoryGovernor::new(256 * 1024);
    let external = pool.try_charge(321).unwrap();
    let mut client = NetstackShard::with_governor(ShardConfig::default(), pool.clone());
    let mut server = NetstackShard::with_governor(ShardConfig::default(), pool.clone());
    let source = endpoint([192, 0, 2, 1], 40010);
    let service = endpoint([192, 0, 2, 2], 443);
    let profile = TcpFingerprintProfile::default();
    assert!(server.listen(service, profile));
    client.connect(source, service, profile, 0).unwrap();
    server.handle_packet_bytes(client.poll_outbound().unwrap(), 1);

    // Both observers attach after state already exists. A monitoring thread
    // can keep them while the worker cancels a passive open and drops its shard.
    let client_metrics = client.metrics();
    let server_metrics = server.metrics();
    let observed = std::thread::scope(|scope| {
        scope.spawn(|| (client_metrics.snapshot(), server_metrics.snapshot())).join().unwrap()
    });
    assert_eq!((observed.0.active_flows, observed.0.half_open_flows), (1, 0));
    assert_eq!((observed.1.active_flows, observed.1.half_open_flows), (1, 1));
    assert_eq!((observed.0.memory_used, observed.1.memory_used), (pool.used(), pool.used()));
    assert!(server.unlisten(service));
    assert_eq!((server_metrics.snapshot().active_flows, server_metrics.snapshot().half_open_flows), (0, 0));
    drop(server);
    assert_eq!(client_metrics.snapshot().active_flows, 1);
    assert_eq!(server_metrics.snapshot().memory_used, pool.used());
    drop(client);
    assert_eq!(client_metrics.snapshot().active_flows, 0);
    assert_eq!(client_metrics.snapshot().memory_used, 321);
    drop(external);
    assert_eq!(server_metrics.snapshot().memory_used, 0);
    assert_eq!(client_metrics.snapshot().memory_peak, pool.high_watermark());
    assert!(client_metrics.snapshot().memory_peak > 321);
}

#[test]
fn blocked_output_preserves_unsent_data_and_fin_at_the_frame_limit() {
    let mut config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    config.budget.per_flow_initial_rx_bytes = 2 * 1024 * 1024;
    let mut world = SimWorld::connect(config);
    // The post-handshake window announcement uses the negotiated window scale.
    world.b.send(&world.flow_b, Bytes::from_static(b"ready"), world.now).unwrap();
    world.run_for(50);
    world.read_a(&mut Vec::new());

    world.a.note_device_output_state(true, world.now);
    let first = world.a.flow_sequence_numbers(&world.flow_a).unwrap().0;
    let chunk = Bytes::from(common::pattern(1_448));
    for _ in 0..1_024 { world.a.send(&world.flow_a, chunk.clone(), world.now).unwrap(); }
    world.a.shutdown_write(&world.flow_a, world.now).unwrap();
    assert_eq!(world.a.pending_outbound_packets(), 512);
    assert_eq!(world.a.metrics_snapshot().resource_dropped, 0);
    assert_eq!(world.a.flow_sequence_numbers(&world.flow_a).unwrap().0, first.advance(512 * chunk.len()));

    world.a.note_device_output_state(false, world.now);
    world.run_for(100);
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received.len(), 1_024 * chunk.len());
    assert!(received.chunks(chunk.len()).all(|bytes| bytes == chunk.as_ref()));
    assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::CloseWait));
}

#[test]
fn full_device_resumes_data_or_fin_without_an_outstanding_peer_ack() {
    for body in [b"held payload".as_slice(), b""] {
        let mut world = SimWorld::connect(ShardConfig { local_no_control: true, ..ShardConfig::default() });
        let first = world.a.flow_sequence_numbers(&world.flow_a).unwrap().0;
        world.a.note_device_output_state(true, world.now);
        // A different protocol owns every output slot, so this TCP has no sent byte to ACK.
        for _ in 0..512 { assert!(world.a.send_udp(world.flow_a, b"other")); }
        if !body.is_empty() {
            world.a.send(&world.flow_a, Bytes::copy_from_slice(body), world.now).unwrap();
        }
        world.a.shutdown_write(&world.flow_a, world.now).unwrap();
        assert_eq!(world.a.pending_outbound_packets(), 512);
        assert_eq!(world.a.metrics_snapshot().resource_dropped, 0);
        assert_eq!(world.a.flow_sequence_numbers(&world.flow_a).unwrap().0, first);
        let mut due = world.a.next_timer_deadline().unwrap();
        assert_eq!(due, world.now + 1);
        for _ in 0..4 {
            world.a.advance_time(due);
            let next = world.a.next_timer_deadline().unwrap();
            assert_eq!(next, due + 250);
            due = next;
        }
        // Give the device room just after a failed retry to exercise the longest delay.
        world.now = due - 249;
        world.a.note_device_output_state(false, world.now);
        for _ in 0..512 {
            let queued = world.a.poll_outbound().unwrap();
            assert_eq!(IpPacket::parse(&queued).unwrap().header.protocol, 17);
        }
        assert!(world.a.poll_outbound().is_none());
        world.run_until(due);
        let mut received = Vec::new();
        world.read_b(&mut received);
        assert_eq!(received, body);
        assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::CloseWait));
    }
}

#[test]
fn simultaneous_close_acknowledges_a_retried_fin_that_also_completes_the_close() {
    for unread in [false, true] {
        for lose_peer_ack in [false, true] {
            let mut world = SimWorld::connect(ShardConfig { local_no_control: true, ..ShardConfig::default() });
            if unread {
                world.b.send(&world.flow_b, Bytes::from_static(b"last payload"), world.now).unwrap();
                world.run_for(100);
            }
            world.a.shutdown_write(&world.flow_a, world.now).unwrap();
            world.b.shutdown_write(&world.flow_b, world.now).unwrap();
            let a_fin = world.a.poll_outbound().unwrap();
            let b_fin = world.b.poll_outbound().unwrap();
            world.a.handle_packet(&b_fin, world.now + 1);
            world.b.handle_packet(&a_fin, world.now + 1);
            assert_eq!(world.a.flow_state(&world.flow_a), Some(TcpState::Closing));
            assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::Closing));

            // A's first acknowledgment is lost. B may finish A's close with an ACK
            // in its own retransmitted FIN, or with the standalone ACK.
            assert!(world.a.poll_outbound().is_some());
            let b_ack = world.b.poll_outbound().unwrap();
            let now = world.now + 400;
            let closing_packet = if lose_peer_ack {
                world.b.advance_time(now);
                world.b.poll_outbound().expect("B retransmits its FIN")
            } else {
                b_ack
            };
            let ip = IpPacket::parse(&closing_packet).unwrap();
            let incoming = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            assert_eq!(incoming.flags.contains(TcpFlags::FIN), lose_peer_ack);
            world.a.handle_packet(&closing_packet, now + 1);
            if lose_peer_ack {
                let last_ack = world.a.poll_outbound().expect("acknowledge the repeated FIN");
                let ip = IpPacket::parse(&last_ack).unwrap();
                let reply = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
                assert_eq!(reply.flags, TcpFlags::ACK);
                assert_eq!(reply.acknowledgment, incoming.sequence.wrapping_add(1));
                world.b.handle_packet(&last_ack, now + 2);
                assert_eq!(world.b.time_wait_count(), 1);
            }
            assert!(world.a.poll_outbound().is_none());
            if unread {
                assert_eq!(world.a.flow_state(&world.flow_a), Some(TcpState::TimeWait));
                assert_eq!(world.a.read(&world.flow_a, 64, now + 3).unwrap(), b"last payload"[..]);
            }
            assert_eq!(world.a.time_wait_count(), 1);
        }
    }
}

#[test]
fn custom_flow_limits_bound_initial_admission_and_receive_capacity() {
    use weneed_netstack_proto::tcp::SeqNum;
    for (receive, send) in [(128, 128), (64, 256), (256, 0)] {
        let make = |explicit: bool| {
            let mut budget = NetstackBudgetConfig { max_total_memory_bytes: 4096,
                per_flow_max_rx_bytes: receive, per_flow_max_tx_bytes: send, ..NetstackBudgetConfig::mobile() };
            if explicit { budget.per_flow_initial_rx_bytes = receive; budget.per_flow_initial_tx_bytes = send; }
            let mut shard = NetstackShard::new(ShardConfig { budget, ..Default::default() });
            let flow = shard.connect_with_isn(endpoint([10, 0, 0, 1], 12400), endpoint([10, 0, 0, 2], 443),
                TcpFingerprintProfile::default(), SeqNum(123), 7)?;
            Ok::<_, weneed_netstack_proto::tcp::TcpFlowError>((shard.flow_receive_capacity(&flow), shard.poll_outbound().is_some()))
        };
        assert_eq!(make(true).unwrap(), (Some(receive), true));
        assert_eq!(make(false).unwrap(), (Some(receive), true));
    }
}

#[test]
fn active_open_counts_each_refusal_due_to_memory() {
    use weneed_netstack_proto::{budget::MemoryGovernor, tcp::TcpFlowError};

    let limit = 1024 * 1024;
    let governor = MemoryGovernor::new(limit);
    let mut shard = NetstackShard::with_governor(ShardConfig::default(), governor.clone());
    let observer = shard.metrics();
    let local = endpoint([192, 0, 2, 1], 5000);
    let peer = endpoint([192, 0, 2, 2], 443);
    let profile = TcpFingerprintProfile::default();
    let mut held = governor.try_reserve(limit - 1).unwrap();
    assert_eq!(shard.connect(local, peer, profile, 0), Err(TcpFlowError::Budget));
    assert_eq!(shard.pending_outbound_packets(), 0);
    assert_eq!(shard.active_flow_count(), 0);
    assert_eq!(governor.used(), limit - 1);
    assert_eq!(observer.snapshot().connections_rejected, 1);
    held.resize(limit).unwrap();
    assert_eq!(shard.connect(local, peer, profile, 1), Err(TcpFlowError::Budget));
    assert_eq!(shard.metrics_snapshot().connections_rejected, 2);
    drop(held);
    let tuple = shard.connect(local, peer, profile, 2).unwrap();
    assert_eq!(shard.flow_state(&tuple), Some(TcpState::SynSent));
    assert_eq!(shard.connect(local, peer, profile, 3), Err(TcpFlowError::InvalidState));
    assert_eq!(observer.snapshot().connections_rejected, 2);
}

#[test]
fn passive_open_counts_each_refusal_due_to_memory() {
    use weneed_netstack_proto::budget::MemoryGovernor;

    let limit = 1024 * 1024;
    let governor = MemoryGovernor::new(limit);
    let mut listener = NetstackShard::with_governor(ShardConfig::default(), governor.clone());
    let observer = listener.metrics();
    let local = endpoint([192, 0, 2, 1], 5000);
    let peer = endpoint([192, 0, 2, 2], 443);
    let profile = TcpFingerprintProfile::default();
    listener.listen(peer, profile);
    let mut client = NetstackShard::new(ShardConfig::default());
    client.connect(local, peer, profile, 0).unwrap();
    let syn = client.poll_outbound().unwrap();

    let mut held = governor.try_reserve(limit - 1).unwrap();
    listener.handle_packet(&syn, 0);
    assert_eq!(listener.active_flow_count(), 0);
    assert_eq!(listener.pending_outbound_packets(), 0);
    assert_eq!(observer.snapshot().resource_dropped, 1);
    assert_eq!(governor.used(), limit - 1);
    assert_eq!(observer.snapshot().connections_rejected, 1);
    held.resize(limit).unwrap();
    listener.handle_packet(&syn, 1);
    assert_eq!(listener.metrics_snapshot().connections_rejected, 2);
    drop(held);
    listener.handle_packet(&syn, 2);
    assert_eq!(observer.snapshot().half_open_flows, 1);
    assert!(listener.poll_outbound().is_some());
    assert_eq!(observer.snapshot().connections_rejected, 2);
}
