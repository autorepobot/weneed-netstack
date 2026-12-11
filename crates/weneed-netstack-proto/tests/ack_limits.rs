// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::SimWorld;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::wire::ip::IpPacket;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn check_delay(requested: u64, expected: u64) {
    let mut config = ShardConfig::default();
    config.budget.delayed_ack_ms = requested;
    let mut world = SimWorld::connect(config);
    let now = world.now;
    let first = world.a.flow_sequence_numbers(&world.flow_a).unwrap().0;
    world.a.send(&world.flow_a, Bytes::from_static(b"A"), now).unwrap();
    let data = world.a.poll_outbound().unwrap();
    world.b.advance_time(now);
    world.b.handle_packet(&data, now);
    // Advance only the receiver so sender-side probing cannot mask a late ACK.
    if expected != 0 {
        world.b.advance_time(now + expected - 1);
        assert!(world.b.poll_outbound().is_none(), "early ACK at {requested}");
        world.b.advance_time(now + expected);
    }
    let raw = world.b.poll_outbound().unwrap_or_else(|| panic!("no ACK at {expected} ms for configured {requested} ms"));
    let ip = IpPacket::parse(&raw).unwrap();
    let ack = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
    assert!(ack.flags.contains(TcpFlags::ACK));
    assert_eq!(ack.acknowledgment, first.advance(1).0);
    assert!(world.b.poll_outbound().is_none());
    assert_eq!(world.b.read(&world.flow_b, 8, now + expected).unwrap().as_ref(), b"A");
}

#[test]
fn disabled_delay_acknowledges_the_first_byte_in_the_receive_call() { check_delay(0, 0); }

#[test]
fn configured_delay_obeys_the_sub_half_second_limit() {
    for (requested, expected) in [(1, 1), (40, 40), (499, 499), (500, 499), (650, 499), (u64::MAX, 499)] {
        check_delay(requested, expected);
    }
}
