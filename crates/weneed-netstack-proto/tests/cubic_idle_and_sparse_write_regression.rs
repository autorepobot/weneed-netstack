// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;

use bytes::Bytes;
use common::{DevilLinkConfig, SimWorld, endpoint};
use weneed_netstack_proto::congestion::{CongestionController, CubicController};
use weneed_netstack_proto::engine::{CongestionAlgorithm, NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{SeqNum, TcpFlowError, TcpState, recovery::RackTlp};
use weneed_netstack_proto::timer::HierarchicalTimerWheel;
use weneed_netstack_proto::wire::ip::{IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{SackBlock, SackBlocks, TcpFlags, TcpSegment, TcpWrite, decode_sack_blocks, write_tcp};

#[test]
fn sparse_cubic_writes_do_not_inflate_the_next_bulk_flight() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_a;
    let initial = world.a.flow_congestion_window(&flow).expect("initial window");
    let short = Bytes::from_static(&[0x31; 1_000]);
    for _ in 0..12 {
        world.now += 100;
        let start = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
        world.a.send(&flow, short.clone(), world.now).expect("short write");
        drain_a(&mut world);
        world.now += 39;
        send_ack(&mut world, start.advance(short.len()), &[]);
    }
    assert_eq!(world.a.flow_congestion_window(&flow), Some(initial));

    world.now += 100;
    let start = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
    world.a.send(&flow, Bytes::from(vec![0x32; 3 * initial]), world.now).expect("bulk write");
    let end = world.a.flow_sequence_numbers(&flow).expect("first bulk flight").0;
    assert_eq!(end, start.advance(initial));
    drain_a(&mut world);
    world.now += 39;
    send_ack(&mut world, end, &[]);
    assert!(world.a.flow_congestion_window(&flow).is_some_and(|window| window > initial));
}

#[test]
fn long_idle_cubic_limits_the_first_resumed_flight_before_any_new_ack() {
    fn first_resumed_bytes(idle_ms: u64) -> (usize, usize) {
        let mut config = ShardConfig::default();
        config.budget.per_flow_initial_rx_bytes = 128 * 1024;
        let mut world = SimWorld::connect(config);
        let initial = world.a.flow_congestion_window(&world.flow_a).unwrap();
        let body = Bytes::from(common::pattern(240_000));
        world.send_a(body.clone());
        let mut received = Vec::new();
        for _ in 0..500 {
            world.run_for(1);
            world.read_b(&mut received);
            if received.len() == body.len() { break; }
        }
        assert_eq!(received.as_slice(), body.as_ref());
        world.run_for(50);
        assert!(world.a.flow_rto_deadline(&world.flow_a).is_none());
        assert!(world.a.flow_congestion_window(&world.flow_a).unwrap() > 2 * initial);
        world.run_for(idle_ms);
        // A small request arrives first on the same pooled connection.
        world.b.send(&world.flow_b, Bytes::from_static(b"next"), world.now).unwrap();
        world.run_for(10);
        let mut request = Vec::new();
        world.read_a(&mut request);
        assert_eq!(request, b"next");
        let before = world.a.flow_sequence_numbers(&world.flow_a).unwrap().0;
        world.a.send(&world.flow_a, body.clone(), world.now).unwrap();
        let after = world.a.flow_sequence_numbers(&world.flow_a).unwrap().0;
        let first_flight = before.distance_to(after).unwrap() as usize;
        let mut second = Vec::new();
        for _ in 0..500 {
            world.run_for(1);
            world.read_b(&mut second);
            if second.len() == body.len() { break; }
        }
        assert_eq!(second.as_slice(), body.as_ref());
        (first_flight, initial)
    }
    let (short, initial) = first_resumed_bytes(1);
    let (long, _) = first_resumed_bytes(5_000);
    println!("CUBIC restart first flight: short={short} long={long} initial={initial}");
    assert!(short > 2 * initial, "a brief pause preserves the validated send window");
    assert!(long <= initial, "resumed {long} bytes before any new ACK, initial {initial}, short {short}");
}

#[test]
fn an_idle_pooled_flow_does_not_accelerate_cubic_window_growth() {
    fn resumed_window(idle_ms: u64) -> (usize, usize) {
        let mut world = SimWorld::connect(ShardConfig { algorithm: CongestionAlgorithm::Cubic, ..ShardConfig::default() });
        let flow = world.flow_a;
        let first = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
        let data = Bytes::from_static(&[0x31; 1_000]);
        world.now += 100;
        world.a.send(&flow, data.clone(), world.now).expect("first write");
        drain_a(&mut world);

        // Enter congestion avoidance through the fast-retransmit path.
        world.now += 20;
        for _ in 0..4 { send_ack(&mut world, first, &[]); }
        assert_eq!(world.a.flow_is_recovering(&flow), Some(true));
        world.now += 40;
        let end = first.advance(data.len());
        send_ack(&mut world, end, &[]);
        let before = world.a.flow_congestion_window(&flow).expect("initial window");

        world.now += 1 + idle_ms;
        world.a.advance_time(world.now);
        let final_ack = end.advance(data.len());
        world.a.send(&flow, data, world.now).expect("pooled write");
        drain_a(&mut world);
        world.now += 40;
        send_ack(&mut world, final_ack, &[]);
        (before, world.a.flow_congestion_window(&flow).expect("window after reactivation"))
    }

    assert_eq!(resumed_window(60_000), resumed_window(0));
}

#[test]
fn bbr_measures_path_minimum_from_actual_data_ack_round_trips() {
    let mut world = SimWorld::connect(ShardConfig { algorithm: CongestionAlgorithm::Bbr, ..ShardConfig::default() });
    let flow = world.flow_a;
    let data = Bytes::from_static(&[0x31; 1_000]);
    for round_trip in [60, 25] {
        world.now += 100;
        let sent = u32::try_from(world.now).expect("time");
        let first = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
        let end = first.advance(data.len());
        world.a.send(&flow, data.clone(), world.now).expect("write");
        assert_eq!(world.a.flow_sequence_numbers(&flow).expect("next sequence").0, end);
        drain_a(&mut world);
        world.now += round_trip - 1;
        send_ack_with_echo(&mut world, end, &[], sent);
        let diagnostics = world.a.flow_diagnostics();
        assert!(diagnostics[0].contains(&format!("min_rtt=Some({round_trip})")), "{}", diagnostics[0]);
    }
}

#[test]
fn delivery_rate_restarts_with_the_next_flight_after_idle() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_a;
    for (idle_ms, length) in [(100, 100), (60_000, 1_000)] {
        world.now += idle_ms;
        world.a.advance_time(world.now);
        let first = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
        let end = first.advance(length);
        world.a.send(&flow, Bytes::from(vec![0x21; length]), world.now).expect("write after idle");
        drain_a(&mut world);
        world.now += 39;
        send_ack(&mut world, end, &[]);
        assert_eq!(world.a.flow_delivery_rate_bytes_per_second(&flow), Some(u64::try_from(length * 25).expect("rate")));
    }
}

#[test]
fn sparse_application_writes_keep_bbr_in_startup() {
    let mut world = SimWorld::connect(ShardConfig { algorithm: CongestionAlgorithm::Bbr, ..ShardConfig::default() });
    let flow = world.flow_a;
    let data = Bytes::from_static(&[0x22; 1_000]);
    for _ in 0..8 {
        world.now += 1_000;
        world.a.advance_time(world.now);
        let start = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
        world.a.send(&flow, data.clone(), world.now).expect("short app write");
        assert_eq!(world.a.flow_sequence_numbers(&flow).expect("next sequence").0, start.advance(data.len()));
        drain_a(&mut world);
        world.now += 39;
        send_ack(&mut world, start.advance(data.len()), &[]);
    }
    assert_eq!(world.a.flow_delivered_bytes(&flow), Some(8_000));
    let diagnostics = world.a.flow_diagnostics();
    assert!(diagnostics[0].contains("cc=state=Startup"), "{}", diagnostics[0]);
}

#[test]
fn a_receive_batch_keeps_only_the_final_delayed_ack_deadline() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let next_sequence = world.b.flow_sequence_numbers(&flow).expect("TCP sequence").1;
    let now = world.now + 100;
    let stamp = u32::try_from(now).expect("timestamp");
    world.b.advance_time(now - 1);
    let initial_timer = world.b.next_timer_deadline();
    while world.b.poll_outbound().is_some() {}

    world.b.begin_receive_batch();
    put_received_segment(&mut world, next_sequence, stamp, b"one", now);
    assert!(world.b.flow_next_deadline(&flow).is_some());
    assert_eq!(world.b.next_timer_deadline(), initial_timer);
    put_received_segment(&mut world, next_sequence.advance(3), stamp, b"two", now);
    world.b.finish_receive_batch();
    assert_eq!(world.b.next_timer_deadline(), initial_timer);
    world.b.poll_outbound().expect("second segment sends an immediate ACK");

    world.b.begin_receive_batch();
    put_received_segment(&mut world, next_sequence.advance(6), stamp, b"three", now);
    let pending = world.b.flow_next_deadline(&flow).expect("new delayed ACK");
    assert_eq!(world.b.next_timer_deadline(), initial_timer);
    world.b.finish_receive_batch();
    assert_eq!(world.b.next_timer_deadline(), Some(pending));
    world.b.advance_time(pending);
    world.b.poll_outbound().expect("delayed ACK fires");
}

#[test]
fn a_stalled_device_keeps_the_latest_cumulative_ack() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    world.b.set_device_output_blocked(true);
    for index in 0..8 {
        put_received_segment(&mut world, first.advance(index * 4), 100, b"data", 101);
    }
    assert_eq!(world.b.pending_outbound_packets(), 0);
    world.b.set_device_output_blocked(false);
    let raw = world.b.poll_outbound().expect("latest ACK");
    let ip = IpPacket::parse(&raw).expect("IP");
    let ack = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
    assert_eq!(ack.flags, TcpFlags::ACK);
    assert_eq!(ack.acknowledgment, first.advance(32).0);
    assert!(world.b.poll_outbound().is_none());
}

#[test]
fn read_ready_coalesces_adjacent_notifications_and_rearms_after_poll() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let sequence = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    put_received_segment(&mut world, sequence, 100, b"head", 101);
    put_received_segment(&mut world, sequence.advance(8), 101, b"tail", 102);
    put_received_segment(&mut world, sequence.advance(4), 102, b"body", 103);
    let ready: Vec<_> = std::iter::from_fn(|| world.b.poll_event())
        .filter(|event| matches!(event, ShardEvent::ReadReady(id) if *id == flow))
        .collect();
    assert_eq!(ready.len(), 1);
    assert_eq!(world.b.flow_readable_bytes(&flow), Some(12));

    put_received_segment(&mut world, sequence.advance(12), 103, b"more", 104);
    assert!(std::iter::from_fn(|| world.b.poll_event()).any(|event| matches!(event, ShardEvent::ReadReady(id) if id == flow)));
    let mut data = Vec::new();
    while let Some(bytes) = world.b.read_buffered(&flow, 16, 104) { data.extend_from_slice(&bytes); }
    assert_eq!(data, b"headbodytailmore");
}

#[test]
fn reordered_timestamps_allow_the_missing_receive_prefix() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    put_received_segment(&mut world, first.advance(4), 200, b"tail", 205);
    assert!(world.b.poll_outbound().is_some(), "an out-of-order segment needs a SACK");
    assert_eq!(world.b.poll_outbound(), None, "emit one ACK for the out-of-order segment");
    put_received_segment(&mut world, first, 100, b"head", 206);
    let mut output = Vec::new();
    while let Some(chunk) = world.b.read_buffered(&flow, 8, 206) {
        output.extend_from_slice(&chunk);
    }
    assert_eq!(output, b"headtail");

    put_received_segment(&mut world, first.advance(8), 90, b"old", 207);
    assert_eq!(world.b.read_buffered(&flow, 8, 207), None);
}

#[test]
fn filling_a_gap_delivers_overlapping_out_of_order_data_once() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    let initial_usage = world.b.governor().used();
    put_received_segment(&mut world, first.advance(4), 100, b"tail", 100);
    assert_eq!(world.b.governor().ooo_used(), 4);
    put_received_segment(&mut world, first, 100, b"headt", 101);
    let mut output = Vec::new();
    while let Some(chunk) = world.b.read_buffered(&flow, 8, 101) {
        output.extend_from_slice(&chunk);
    }
    assert_eq!(output, b"headtail");
    assert_eq!(world.b.governor().ooo_used(), 0);
    assert_eq!(world.b.governor().used(), initial_usage);
}

#[test]
fn mobile_send_space_includes_data_still_in_flight() {
    let mss = 1_460;
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        per_flow_max_tx_bytes: 6 * mss,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::mobile()
    };
    let mut world = SimWorld::connect(ShardConfig { budget, local_no_control: true, ..ShardConfig::default() });
    let flow = world.flow_a;
    let first = world.a.flow_sequence_numbers(&flow).expect("send sequence").0;
    world.a.send(&flow, Bytes::from(vec![0x41; 4 * mss]), world.now).expect("first flight");
    assert_eq!(world.a.flow_sequence_numbers(&flow).expect("next send").0, first.advance(4 * mss));
    assert_eq!(
        world.a.send(&flow, Bytes::from(vec![0x42; 3 * mss]), world.now),
        Err(TcpFlowError::WouldBlock),
    );
    world.a.send(&flow, Bytes::from(vec![0x43; 2 * mss]), world.now).expect("send space");
}

#[test]
fn cumulatively_acking_the_sacked_tail_wakes_a_waiting_writer() {
    let mss = 1_460;
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        per_flow_max_tx_bytes: 3 * mss,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::mobile()
    };
    let mut world = SimWorld::connect(ShardConfig { budget, local_no_control: true, ..ShardConfig::default() });
    let flow = world.flow_a;
    let first = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
    let flight = Bytes::from(vec![0x58; 3 * mss]);
    world.a.send(&flow, flight.clone(), world.now).expect("first flight");
    drain_a(&mut world);

    let tail = first.advance(mss);
    let end = first.advance(3 * mss);
    send_ack(&mut world, first, &[SackBlock { left: tail.0, right: end.0 }]);
    send_ack(&mut world, tail, &[]);
    assert_eq!(world.a.send(&flow, flight.clone(), world.now), Err(TcpFlowError::WouldBlock));
    while world.a.poll_event().is_some() {}

    send_ack(&mut world, end, &[]);
    assert!(std::iter::from_fn(|| world.a.poll_event()).any(|event| matches!(event, ShardEvent::WriteReady(id) if id == flow)));
    world.a.send(&flow, flight, world.now).expect("space after the final ACK");
}

#[test]
fn an_old_duplicate_cannot_raise_the_receive_timestamp_floor() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("receive sequence").1;
    put_received_segment(&mut world, first, 100, b"head", 200);
    put_received_segment(&mut world, first.advance(4), 101, b"body", 201);
    put_received_segment(&mut world, first, 300, b"head", 202);
    put_received_segment(&mut world, first.advance(8), 200, b"tail", 203);
    let mut received = Vec::new();
    while let Some(chunk) = world.b.read_buffered(&flow, 12, 204) {
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, b"headbodytail");

    while world.b.poll_outbound().is_some() {}
    put_received_segment(&mut world, first.advance(12), 50, b"old", 205);
    assert_eq!(world.b.read_buffered(&flow, 8, 205), None);
    assert!(world.b.poll_outbound().is_some(), "a rejected timestamp needs an ACK");
}

#[test]
fn accepts_data_in_flight_under_the_syn_window() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("receive sequence").1;
    let mss = 1_460;
    let expected = common::pattern(9 * mss);
    put_received_segment(&mut world, first.advance(8 * mss), 108, &expected[8 * mss..], 200);
    assert_eq!(world.b.governor().ooo_used(), mss);
    for (index, payload) in expected.chunks_exact(mss).take(8).enumerate() {
        put_received_segment(&mut world, first.advance(index * mss), 100 + u32::try_from(index).expect("index"), payload, 201);
    }
    let mut read = Vec::new();
    while let Some(bytes) = world.b.read_buffered(&flow, expected.len(), 202) {
        read.extend_from_slice(&bytes);
    }
    assert_eq!(read, expected);
    assert_eq!(world.b.governor().ooo_used(), 0);
}

#[test]
fn syn_ack_advertises_an_unscaled_peer_window() {
    let profile = TcpFingerprintProfile {
        initial_window: 4_096,
        window_scale: Some(7),
        ..TcpFingerprintProfile::default()
    };
    let mut world = SimWorld::connect_profiles(ShardConfig::default(), profile, profile);
    let flow = world.flow_a;
    assert_eq!(world.a.peer_window(&flow), Some(4_096));

    let acknowledgment = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
    send_ack(&mut world, acknowledgment, &[]);
    assert_eq!(world.a.peer_window(&flow), Some(65_535 << 7));
}

#[test]
fn a_subscale_read_leaves_the_wire_window_closed() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        per_flow_initial_rx_bytes: 128,
        per_flow_max_rx_bytes: 128,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::mobile()
    };
    let profile = TcpFingerprintProfile {
        initial_window: 128,
        window_scale: Some(7),
        ..TcpFingerprintProfile::default()
    };
    let config = ShardConfig { budget, ..ShardConfig::default() };
    let mut world = SimWorld::connect_profiles(config, profile, profile);
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("receive sequence").1;
    put_received_segment(&mut world, first, 100, &[0x39; 128], 100);
    world.b.advance_time(140);
    let closed = world.b.poll_outbound().expect("ACK with a full buffer");
    let ip = IpPacket::parse(&closed).expect("IP");
    assert_eq!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP").window, 0);

    assert_eq!(world.b.read(&flow, 1, 141).expect("one read").len(), 1);
    assert_eq!(world.b.poll_outbound(), None, "the wire window is still zero");
    assert_eq!(world.b.read(&flow, 127, 142).expect("remaining data").len(), 127);
    let reopened = world.b.poll_outbound().expect("nonzero window update");
    let ip = IpPacket::parse(&reopened).expect("IP");
    assert_eq!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP").window, 1);
}

#[test]
fn window_updates_coalesce_while_credit_is_available() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("receive sequence").1;
    let now = world.now;
    let timestamp = u32::try_from(now).expect("timestamp");
    put_received_segment(&mut world, first, timestamp, &[0x39; 1_460], now);
    put_received_segment(&mut world, first.advance(1_460), timestamp + 1, &[0x39; 1_460], now + 1);
    let offered = world.b.poll_outbound().expect("receive ACK");
    let ip = IpPacket::parse(&offered).expect("IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
    assert!(usize::from(tcp.window) << 7 >= 8 * 1024);
    for _ in 0..2 {
        assert_eq!(world.b.read(&flow, 1_460, now + 2).expect("read one segment").len(), 1_460);
    }
    assert_eq!(world.b.poll_outbound(), None);
    world.b.advance_time(now + 3);
    assert!(world.b.poll_outbound().is_some(), "flush the coalesced window update");
}

#[test]
fn an_out_of_order_segment_keeps_the_advertised_window_edge() {
    let profile = TcpFingerprintProfile { window_scale: Some(0), ..TcpFingerprintProfile::default() };
    let mut world = SimWorld::connect_profiles(ShardConfig::default(), profile, profile);
    let first = world.b.flow_sequence_numbers(&world.flow_b).expect("sequence").1;
    let rx_window = world.b.flow_receive_capacity(&world.flow_b).expect("receive capacity");
    put_received_segment(&mut world, first.advance(1_460), 21, &[0x42; 1_460], 100);
    assert_eq!(world.b.governor().ooo_used(), 1_460);
    let ack = world.b.poll_outbound().expect("SACK");
    let ip = IpPacket::parse(&ack).expect("ACK IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false).expect("ACK TCP");
    assert_eq!(tcp.acknowledgment, first.0);
    assert_eq!(usize::from(tcp.window), rx_window);
}

#[test]
fn out_of_order_payload_respects_the_per_flow_receive_cap() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        per_flow_initial_rx_bytes: 2_048,
        per_flow_max_rx_bytes: 2_048,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::mobile()
    };
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    let first = world.b.flow_sequence_numbers(&world.flow_b).expect("sequence").1;
    put_received_segment(&mut world, first.advance(1), 21, &[0x42; 1_460], 100);
    assert_eq!(world.b.governor().ooo_used(), 1_460);
    put_received_segment(&mut world, first.advance(1_461), 22, &[0x43; 1_460], 101);
    assert!(world.b.governor().ooo_used() <= budget.per_flow_max_rx_bytes);
}

#[test]
fn in_flight_data_keeps_its_advertised_credit_when_pressure_rises() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
    let profile = TcpFingerprintProfile {
        initial_window: 4_096,
        window_scale: Some(0),
        ..TcpFingerprintProfile::default()
    };
    let config = ShardConfig { budget, ..ShardConfig::default() };
    let mut world = SimWorld::connect_profiles(config, profile, profile);
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    let payload = [0x47; 1_024];
    for index in 0_u32..8 {
        put_received_segment(&mut world, first.advance(index as usize * 1_024), 100 + index, &payload, 100 + u64::from(index));
    }
    let mut consumed = 0;
    while let Some(data) = world.b.read_buffered(&flow, 8_192, 109) { consumed += data.len(); }
    assert_eq!(consumed, 8_192);
    while world.b.poll_outbound().is_some() {}
    world.b.consume(&flow, 110);
    let ack = world.b.poll_outbound().expect("a normal receive window");
    let ip = IpPacket::parse(&ack).expect("IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
    let offered = usize::from(tcp.window);
    assert!(offered >= 16_384);

    let used = world.b.governor().used();
    let pressure = budget.max_total_memory_bytes * 4 / 5 - used;
    let _pressure = world.b.governor().try_reserve(pressure).expect("shared memory pressure");
    let ahead = SeqNum(tcp.acknowledgment).advance(offered - payload.len());
    put_received_segment(&mut world, ahead, 111, &payload, 111);
    assert_eq!(world.b.governor().ooo_used(), payload.len());
}

#[test]
fn a_full_shared_pool_registers_the_receive_window_for_reopening() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
    let config = ShardConfig { budget, ..ShardConfig::default() };
    let mut world = SimWorld::connect(config);
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    let payload = [0x44; 1_024];
    let held = budget.max_total_memory_bytes - world.b.governor().used() - payload.len();
    let pressure = world.b.governor().try_reserve(held).expect("unrelated reservation");
    put_received_segment(&mut world, first, 100, &payload, 100);
    world.b.advance_time(140);
    let closed = world.b.poll_outbound().expect("zero window");
    let ip = IpPacket::parse(&closed).expect("IP");
    assert_eq!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP").window, 0);
    assert!(world.b.has_memory_blocked_windows());

    drop(pressure);
    world.b.reopen_memory_blocked_windows(141);
    let opened = world.b.poll_outbound().expect("reopened receive window");
    let ip = IpPacket::parse(&opened).expect("IP");
    assert!(TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP").window > 0);
    assert!(!world.b.has_memory_blocked_windows());
}

#[test]
fn adjacent_out_of_order_payload_shares_one_buffer_slot() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        max_ooo_segments_per_flow: 1,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::mobile()
    };
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    put_received_segment(&mut world, first.advance(4), 100, b"abcd", 100);
    put_received_segment(&mut world, first.advance(8), 101, b"efgh", 101);
    assert_eq!(world.b.governor().ooo_used(), 8);
    put_received_segment(&mut world, first, 99, b"head", 102);
    let mut output = Vec::new();
    while let Some(chunk) = world.b.read_buffered(&flow, 12, 102) {
        output.extend_from_slice(&chunk);
    }
    assert_eq!(output, b"headabcdefgh");
    assert_eq!(world.b.governor().ooo_used(), 0);
}

#[test]
fn duplicate_ack_with_an_old_timestamp_preserves_the_measured_rtt() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let acknowledgment = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    let measured = world.a.flow_srtt_ms(&world.flow_a).expect("handshake RTT");
    world.now = 20_000;
    send_ack_with_echo(&mut world, acknowledgment, &[], 1);
    assert_eq!(world.a.flow_srtt_ms(&world.flow_a), Some(measured));
}

#[test]
fn a_gap_filling_ack_samples_the_retransmission_over_the_sacked_tail() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    let flow = world.flow_a;
    let first = world.a.flow_sequence_numbers(&flow).expect("sequence").0;
    let measured = world.a.flow_srtt_ms(&flow).expect("handshake RTT");
    let sent = world.now;
    world.a.send(&flow, Bytes::from(vec![0x51; 3 * 1_460]), sent).expect("send flight");
    drain_a(&mut world);

    world.now = sent + 39;
    let end = first.advance(3 * 1_460);
    send_ack(&mut world, first, &[SackBlock { left: first.advance(1_460).0, right: end.0 }]);
    let retransmitted = sent + 300;
    world.a.advance_time(retransmitted);
    drain_a(&mut world);
    assert_eq!(data_sequence_count(&world, first.0), 2);

    world.now = retransmitted + 39;
    send_ack_with_echo(&mut world, end, &[], u32::try_from(retransmitted).expect("timestamp"));
    assert_eq!(world.a.flow_srtt_ms(&flow), Some((7 * measured + 40 + 4) / 8));
}

#[test]
fn rack_ignores_a_retransmission_ack_shorter_than_the_established_minimum_rtt() {
    let mut rack = RackTlp::default();
    rack.note_acked(SeqNum(1000), 0, 20, 0);
    assert_eq!(rack.rack_rtt_ms, Some(20));
    assert_eq!(rack.current_reorder_window(Some(20)), 5);

    rack.note_acked(SeqNum(2000), 21, 22, 1);
    assert_eq!(rack.rack_xmit_ms, Some(0));
    assert_eq!(rack.rack_end_seq, Some(SeqNum(1000)));
    assert_eq!(rack.rack_rtt_ms, Some(20));
    assert_eq!(rack.current_reorder_window(Some(20)), 5);

    rack.note_acked(SeqNum(3000), 23, 43, 1);
    assert_eq!(rack.rack_xmit_ms, Some(23));
    assert_eq!(rack.rack_end_seq, Some(SeqNum(3000)));
}

#[test]
fn dsack_is_first_block_and_detected_for_undo() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    world.send_a(Bytes::from(vec![0x5a; 100]));
    world.run_for(20);
    let raw = world.wire_ab.iter().rev().find(|raw| {
        IpPacket::parse(raw).and_then(|ip| TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false)).is_some_and(|tcp| !tcp.payload.is_empty())
    }).expect("data").clone();
    let ip = IpPacket::parse(&raw).expect("IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false).expect("TCP");
    let sequence = tcp.sequence;
    let payload_len = u32::try_from(tcp.payload.len()).expect("payload length");
    while world.b.poll_outbound().is_some() {}
    world.b.handle_packet(&raw, world.now);
    let response = world.b.poll_outbound().expect("DSACK response");
    let ip = IpPacket::parse(&response).expect("response IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false).expect("response TCP");
    let mut saw_dsack = false;
    for option in tcp.option_iter() {
        if let weneed_netstack_proto::wire::transport::TcpOption::Sack(bytes) = option {
            let mut blocks = SackBlocks::new();
            assert!(decode_sack_blocks(bytes, &mut blocks));
            assert_eq!(blocks[0], SackBlock { left: sequence, right: sequence + payload_len });
            saw_dsack = true;
        }
    }
    assert!(saw_dsack);

    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.a.send(&world.flow_a, Bytes::from(vec![0x6b; 3 * 1_460]), world.now).expect("queue");
    drain_a(&mut world);
    let before = world.a.flow_congestion_window(&world.flow_a).expect("cwnd");
    let base_window = world.a.flow_reorder_window(&world.flow_a).expect("reorder window");
    send_ack(&mut world, first, &[]);
    for _ in 0..3 { send_ack(&mut world, first, &[]); }
    assert!(world.a.flow_congestion_window(&world.flow_a).expect("reduced") < before);
    send_ack(&mut world, first.advance(1_460), &[SackBlock { left: first.0, right: first.0 + 100 }]);
    assert!(world.a.flow_congestion_window(&world.flow_a).expect("undo") >= before);
    let expanded = world.a.flow_reorder_window(&world.flow_a).expect("expanded");
    assert!(expanded > base_window, "reorder window must expand: base={base_window} expanded={expanded}");
}

#[test]
fn cubic_undo_and_rack_window_are_stateful() {
    let mut cubic = CubicController::new(1_460, 14_600);
    let before = cubic.congestion_window();
    let threshold = cubic.slow_start_threshold();
    let k_before = cubic.k_seconds();
    cubic.on_congestion(0);
    assert!(cubic.congestion_window() < before);
    cubic.undo_congestion(0);
    assert_eq!(cubic.congestion_window(), before);
    assert_eq!(cubic.slow_start_threshold(), threshold);
    assert_eq!(cubic.k_seconds().to_bits(), k_before.to_bits());
    let mut rack = RackTlp::default();
    let initial = rack.current_reorder_window(Some(40));
    rack.note_reordering(Some(40));
    let expanded = rack.current_reorder_window(Some(40));
    assert!(expanded > initial);
    for _ in 0..10 { rack.note_reordering(Some(40)); }
    assert_eq!(rack.current_reorder_window(Some(40)), 40);
    let mut fack = RackTlp::default();
    assert!(!fack.note_acked(SeqNum(300), 30, 70, 0));
    assert!(fack.note_acked(SeqNum(200), 20, 71, 0));
    assert!(!fack.note_acked(SeqNum(250), 25, 72, 1));
    let mut persistent = RackTlp::default();
    let initial = persistent.current_reorder_window(Some(40));
    persistent.note_reordering(Some(40));
    assert!(persistent.current_reorder_window(Some(40)) > initial);
    for _ in 0..16 { persistent.on_recovery_end(); }
    assert_eq!(persistent.current_reorder_window(Some(40)), initial);
}

#[test]
fn sacked_pipe_bytes_allow_new_data_without_crossing_peer_window() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    let seg = 1_448;
    world.a.send(&world.flow_a, Bytes::from(vec![0x31; 10 * seg]), world.now).expect("first flight");
    drain_a(&mut world);
    world.a.send(&world.flow_a, Bytes::from(vec![0x32; 4 * seg]), world.now).expect("queued followup");
    drain_a(&mut world);
    let before = world.a.flow_sequence_numbers(&world.flow_a).expect("next").0;
    let initial_window = world.a.flow_congestion_window(&world.flow_a).expect("cwnd");
    send_ack(&mut world, first, &[SackBlock { left: first.advance(8 * seg).0, right: first.advance(10 * seg).0 }]);
    let after = world.a.flow_sequence_numbers(&world.flow_a).expect("advanced").0;
    // A SACK frees pipe credit; its two segments do not advance CUBIC's ACK clock.
    assert_eq!(after, before.advance(2 * seg));
    assert_eq!(world.a.flow_congestion_window(&world.flow_a), Some(initial_window));
    send_ack(&mut world, first.advance(10 * seg), &[]);
    assert!(world.a.flow_congestion_window(&world.flow_a).expect("grown cwnd") > initial_window);
    assert_eq!(world.a.flow_sequence_numbers(&world.flow_a).expect("all queued bytes sent").0, first.advance(14 * seg));
}

#[test]
fn window_remaining_uses_forward_distance_not_reverse() {
    let initial = ShardConfig::default().budget.per_flow_initial_rx_bytes;
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig {
        per_flow_max_rx_bytes: initial,
        ..weneed_netstack_proto::budget::NetstackBudgetConfig::desktop_server()
    };
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    world.send_a(Bytes::from(vec![0x41; 16 * 1024]));
    world.run_for(20);
    while world.b.read_buffered(&world.flow_b, 65_536, world.now).is_some() {}
    world.b.consume(&world.flow_b, world.now);
    world.send_a(Bytes::from(vec![0x42; 4 * 1024]));
    world.run_for(20);
    while world.b.read_buffered(&world.flow_b, 65_536, world.now).is_some() {}
    assert_eq!(world.b.flow_window_update_pending(&world.flow_b), Some(false));
}

#[test]
fn acknowledging_a_fin_leaves_no_delayed_ack_timer() {
    let mut world = SimWorld::connect(ShardConfig::default());
    world.a.close(&world.flow_a, world.now).expect("send FIN");
    world.pump();
    assert_eq!(world.b.flow_state(&world.flow_b), Some(TcpState::CloseWait));
    assert_eq!(world.b.next_timer_deadline(), None);
}

#[test]
fn a_reply_with_the_current_ack_consumes_the_delayed_ack() {
    let mut world = SimWorld::connect(ShardConfig::default());
    world.send_a(Bytes::from_static(b"request"));
    let flow = world.flow_b;
    let pending = world.b.flow_next_deadline(&flow).expect("pending request ACK");
    assert_eq!(pending, world.now + 40);

    world.b.send(&flow, Bytes::from_static(b"reply"), world.now + 1).expect("send reply");
    let reply = world.b.poll_outbound().expect("reply packet");
    let ip = IpPacket::parse(&reply).expect("IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP");
    assert_eq!(tcp.payload, b"reply");
    assert_eq!(tcp.acknowledgment, world.b.flow_sequence_numbers(&flow).expect("sequence").1.0);

    world.b.advance_time(pending);
    assert_eq!(world.b.poll_outbound(), None);
}

#[test]
fn idle_connection_has_no_timer_at_initial_receive_capacity() {
    let world = SimWorld::connect(ShardConfig::default());
    assert_eq!(world.a.next_timer_deadline(), None, "{:?}", world.a.flow_diagnostics());
    assert_eq!(world.b.next_timer_deadline(), None, "{:?}", world.b.flow_diagnostics());
}

#[test]
fn half_open_connection_expires_without_receive_shrink_timer() {
    let mut shard = NetstackShard::new(ShardConfig::default());
    let flow = shard.connect(
        endpoint([10, 0, 0, 1], 12345), endpoint([10, 0, 0, 2], 443),
        TcpFingerprintProfile::default(), 0,
    ).expect("connect");
    shard.advance_time(9_999);
    assert!(shard.flow_state(&flow).is_some());
    shard.advance_time(10_000);
    assert_eq!(shard.flow_state(&flow), None);
}

#[test]
fn sparse_reads_keep_the_initial_receive_window() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    world.send_a(Bytes::from_static(b"hi"));
    world.run_for(50);
    let mut received = Vec::new();
    world.read_b(&mut received);
    assert_eq!(received, b"hi");
    assert_eq!(world.b.flow_receive_capacity(&world.flow_b), Some(budget.per_flow_initial_rx_bytes));
    assert_eq!(world.b.next_timer_deadline(), None);
}

#[test]
fn widely_spaced_small_reads_do_not_train_a_large_mobile_receive_window() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig { budget, ..ShardConfig::default() },
        SeqNum(1_000), TcpFingerprintProfile::default(), link, link);
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    let data = [0x4b; 512];
    let started = world.now;
    for index in 0..12 {
        let now = started + 120 * (u64::try_from(index).expect("sample") + 1);
        world.b.advance_time(now);
        let timestamp = u32::try_from(now).expect("timestamp");
        put_received_segment(&mut world, first.advance(index * data.len()), timestamp, &data, now);
        assert_eq!(world.b.read(&flow, data.len(), now).as_deref(), Some(data.as_slice()));
    }
    assert_eq!(world.b.flow_receive_capacity(&flow), Some(budget.per_flow_initial_rx_bytes));
}

#[test]
fn a_brief_shared_memory_pressure_spike_preserves_an_active_receive_capacity() {
    let budget = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
    let mut world = SimWorld::connect(ShardConfig { budget, ..ShardConfig::default() });
    let flow = world.flow_b;
    let first = world.b.flow_sequence_numbers(&flow).expect("sequence").1;
    let data = [0x45; 1_024];
    for index in 0..16 {
        let timestamp = 100 + u32::try_from(index).expect("time");
        let now = u64::from(timestamp);
        put_received_segment(&mut world, first.advance(index * data.len()), timestamp, &data, now);
        assert_eq!(world.b.read(&flow, data.len(), now).as_deref(), Some(data.as_slice()));
    }
    let grown = world.b.flow_receive_capacity(&flow).expect("warmed capacity");
    assert!(grown > budget.per_flow_initial_rx_bytes);
    let used = world.b.governor().used();
    let held = budget.max_total_memory_bytes * 92 / 100 - used;
    let _pressure = world.b.governor().try_reserve(held).expect("unrelated receive usage");
    for now in 200..204 {
        world.b.consume(&flow, now);
    }
    assert_eq!(world.b.flow_receive_capacity(&flow), Some(grown));
}

#[test]
fn idle_receive_capacity_shrinks_back_to_initial() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let initial = world.b.flow_receive_capacity(&world.flow_b).expect("initial");
    world.send_a(Bytes::from(vec![0x51; 16 * 1024]));
    world.run_for(20);
    while world.b.read_buffered(&world.flow_b, 65_536, world.now).is_some() {}
    world.b.consume(&world.flow_b, world.now);
    world.pump();
    while world.b.read_buffered(&world.flow_b, 65_536, world.now).is_some() {}
    world.b.consume(&world.flow_b, world.now);
    world.pump();
    let grown = world.b.flow_receive_capacity(&world.flow_b).expect("grown");
    assert!(grown > initial);
    world.run_for(4_900);
    world.send_a(Bytes::from_static(b"keep the active window"));
    world.run_for(200);
    assert_eq!(world.b.read(&world.flow_b, 65_536, world.now).as_deref(), Some(b"keep the active window".as_slice()));
    world.pump();
    assert_eq!(world.b.flow_receive_capacity(&world.flow_b), Some(grown));
    world.run_for(40_000);
    assert_eq!(world.b.flow_receive_capacity(&world.flow_b), Some(initial));
    assert_eq!(world.b.next_timer_deadline(), None);
}

#[test]
fn bytes_input_preserves_payload_allocation() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let flow = world.flow_b;
    let payload = b"borrowed";
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, 20, 0, &[]).expect("options");
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port,
        sequence: world.b.flow_sequence_numbers(&flow).expect("sequence").1.0,
        acknowledgment: world.b.flow_sequence_numbers(&flow).expect("current ACK").0.0, flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 1024,
        urgent_pointer: 0, options: options.as_slice(), payload,
    }).expect("tcp");
    let raw = Bytes::from(write_ip_packet(&IpHeader {
        source: flow.remote.address, destination: flow.local.address, protocol: 6,
        hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("ip"));
    let expected = raw.as_ptr().wrapping_add(raw.len() - payload.len());
    world.b.handle_packet_bytes(raw, 20);
    let read = world.b.read(&flow, 100, 20).expect("read");
    assert_eq!(read.as_ptr(), expected);
    assert_eq!(read.as_ref(), payload);
}

#[test]
fn timer_bitmap_tracks_cancel_and_expiration() {
    let mut wheel = HierarchicalTimerWheel::new(0);
    let first = wheel.schedule_after(10, "first").expect("first");
    let second = wheel.schedule_after(20, "second").expect("second");
    assert_eq!(wheel.next_deadline(), Some(10));
    assert_eq!(wheel.cancel(first), Some("first"));
    assert_eq!(wheel.next_deadline(), Some(20));
    assert_eq!(wheel.advance_to(20), vec![(second, "second")]);
    assert_eq!(wheel.next_deadline(), None);
}

#[test]
fn timer_jump_expires_cross_level_deadlines() {
    let mut wheel = HierarchicalTimerWheel::new(0);
    let mut expected = vec![(100, "a"), (200, "b"), (400, "c"), (1_000, "d"), (3_000, "e")];
    for (deadline, value) in &expected { wheel.schedule_at(*deadline, *value).expect("schedule"); }
    assert_eq!(wheel.next_deadline(), Some(100));
    let mut actual = wheel.advance_to(5_000).into_iter().map(|(_, value)| value).collect::<Vec<_>>();
    actual.sort_unstable();
    expected.sort_unstable_by_key(|(deadline, _)| *deadline);
    let expected_values = expected.into_iter().map(|(_, value)| value).collect::<Vec<_>>();
    assert_eq!(actual, expected_values);
    assert_eq!(wheel.next_deadline(), None);
}

#[test]
fn duplicate_acks_inflate_recovery_send_window() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.a.send(&world.flow_a, Bytes::from(vec![0x31; 10 * 1_460]), world.now).expect("first flight");
    drain_a(&mut world);
    world.a.send(&world.flow_a, Bytes::from(vec![0x32; 4 * 1_460]), world.now).expect("queued followup");
    drain_a(&mut world);
    let before = world.a.flow_sequence_numbers(&world.flow_a).expect("next").0;
    // Apply the fixture's advertised window before sending duplicate ACKs.
    send_ack(&mut world, first, &[]);
    for _ in 0..6 { send_ack(&mut world, first, &[]); }
    let after = world.a.flow_sequence_numbers(&world.flow_a).expect("advanced").0;
    assert_eq!(after, before.advance(3 * 1_448));
    assert!(after.is_before_or_equal(first.advance(14 * 1_460)));
}

#[test]
fn gap_fill_is_acknowledged_immediately() {
    let mut world = SimWorld::connect(ShardConfig::default());
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.a.send(&world.flow_a, Bytes::from(vec![0x6b; 3 * 1_460]), world.now).expect("queue");
    drain_a(&mut world);
    let packet_at = |offset: usize| {
        let sequence = first.advance(offset).0;
        world.wire_ab.iter().find(|raw| {
            IpPacket::parse(raw).and_then(|ip| TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false))
                .is_some_and(|tcp| tcp.sequence == sequence && !tcp.payload.is_empty())
        }).expect("data packet").clone()
    };
    let second = packet_at(1_448);
    let third = packet_at(2 * 1_448);
    world.b.handle_packet(&second, world.now);
    world.b.handle_packet(&third, world.now);
    while world.b.poll_outbound().is_some() {}
    let prefix = packet_at(0);
    world.b.handle_packet(&prefix, world.now);
    let response = world.b.poll_outbound().expect("gap fill must be ACKed immediately");
    let ip = IpPacket::parse(&response).expect("IP");
    let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false).expect("TCP");
    assert_eq!(tcp.acknowledgment, first.advance(3 * 1_448).0);
}

#[test]
fn rack_timer_respects_rtt_and_reorder_window() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.send_a(Bytes::from(vec![0x6b; 3 * 1_460]));
    send_ack(&mut world, first, &[SackBlock { left: first.advance(2 * 1_460).0, right: first.advance(3 * 1_460).0 }]);
    world.run_for(2);
    assert_eq!(data_sequence_count(&world, first.0), 1, "RACK must not blindly retransmit before its RFC 8985 deadline");
    world.run_for(100);
    assert!(data_sequence_count(&world, first.0) >= 2, "RACK must eventually recover the missing prefix");
}

#[test]
fn rack_retransmits_a_segment_with_only_its_prefix_sacked() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    world.link_ab.drop_next(64);
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.send_a(Bytes::from(vec![0x6b; 3 * 1_460]));
    world.run_for(40);
    send_ack(&mut world, first, &[
        SackBlock { left: first.advance(2 * 1_460).0, right: first.advance(3 * 1_460).0 },
        SackBlock { left: first.0, right: first.advance(730).0 },
    ]);
    world.run_for(80);
    assert!(data_sequence_count(&world, first.0) >= 2);
}

#[test]
fn tlp_single_segment_waits_for_delayed_ack() {
    let link = DevilLinkConfig { rtt_ms: 40, ..DevilLinkConfig::default() };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    world.link_ab.drop_next(64);
    let first = world.a.flow_sequence_numbers(&world.flow_a).expect("sequence").0;
    world.send_a(Bytes::from(vec![0x5a; 1_200]));
    let srtt = world.a.flow_srtt_ms(&world.flow_a).expect("SRTT");
    let rto = world.a.flow_rto_deadline(&world.flow_a).expect("RTO deadline");
    let pto = (2 * srtt + 40).min(rto.saturating_sub(world.now));
    world.run_for(pto.saturating_sub(1));
    assert_eq!(data_sequence_count(&world, first.0), 1, "TLP fired before the delayed-ACK allowance");
    world.run_for(1);
    assert_eq!(data_sequence_count(&world, first.0), 2, "TLP did not probe at its deadline");
}

#[test]
fn cubic_high_reorder_completes_without_recovery_stall() {
    let link = DevilLinkConfig { rtt_ms: 40, loss_percent: 2, reorder_percent: 25, duplicate_percent: 0 };
    let mut world = SimWorld::connect_with_link(ShardConfig::default(), SeqNum(1000), TcpFingerprintProfile::default(), link, link);
    let expected = common::pattern(512 * 1024);
    let start = world.now;
    world.send_a(Bytes::from(expected.clone()));
    let mut actual = Vec::new();
    while actual.len() < expected.len() && world.now.saturating_sub(start) < 60_000 {
        world.run_for(50);
        world.read_b(&mut actual);
    }
    assert_eq!(actual, expected);
    assert!(world.now.saturating_sub(start) < 30_000, "CUBIC recovery stalled for {} ms", world.now.saturating_sub(start));
}

fn data_sequence_count(world: &SimWorld, sequence: u32) -> usize {
    world.wire_ab.iter().filter(|raw| {
        let Some(ip) = IpPacket::parse(raw) else { return false };
        let Some(tcp) = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, false) else { return false };
        tcp.sequence == sequence && !tcp.payload.is_empty()
    }).count()
}

fn drain_a(world: &mut SimWorld) {
    while let Some(raw) = world.a.poll_outbound() { world.wire_ab.push(raw); }
}

fn put_received_segment(world: &mut SimWorld, sequence: SeqNum, timestamp: u32, payload: &[u8], now: u64) {
    let flow = world.flow_b;
    let acknowledgment = world.b.flow_sequence_numbers(&flow).expect("sequence").0;
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, timestamp, 0, &[]).expect("options");
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port,
        sequence: sequence.0, acknowledgment: acknowledgment.0,
        flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 1024,
        urgent_pointer: 0, options: options.as_slice(), payload,
    }).expect("tcp");
    let raw = write_ip_packet(&IpHeader {
        source: flow.remote.address, destination: flow.local.address, protocol: 6,
        hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("ip");
    world.b.handle_packet(&raw, now);
}

fn send_ack(world: &mut SimWorld, acknowledgment: SeqNum, blocks: &[SackBlock]) {
    send_ack_with_echo(world, acknowledgment, blocks, 0);
}

fn send_ack_with_echo(world: &mut SimWorld, acknowledgment: SeqNum, blocks: &[SackBlock], echo: u32) {
    let flow = world.flow_a;
    let now = world.now.saturating_add(1);
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_ack_options(true, true, u32::try_from(now).expect("time"), echo, blocks).expect("options");
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port,
        sequence: world.a.flow_sequence_numbers(&flow).expect("receiver").1.0,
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




