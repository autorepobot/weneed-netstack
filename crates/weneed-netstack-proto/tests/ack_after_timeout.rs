#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use bytes::Bytes;
use weneed_netstack_proto::fingerprint::{FingerprintPreset, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::SeqNum;
use weneed_netstack_proto::wire::{IpAddress, IpPacket, TcpSegment};
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig, ShardEvent};

fn endpoint(ipv6: bool, host: u8, port: u16) -> IpEndpoint {
    let address = if ipv6 {
        let mut octets = [0; 16];
        octets[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        octets[15] = host;
        IpAddress::V6(octets)
    } else {
        IpAddress::V4([198, 51, 100, host])
    };
    IpEndpoint::new(address, port)
}

fn pass_packets(sender: &mut NetstackShard, receiver: &mut NetstackShard, now: u64) {
    while let Some(packet) = sender.poll_outbound() {
        receiver.handle_packet_bytes(packet, now);
    }
}

fn tcp(frame: &[u8]) -> TcpSegment<'_> {
    let ip = IpPacket::parse(frame).unwrap();
    TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap()
}

fn read_available(receiver: &mut NetstackShard, flow: &FlowTuple, now: u64, body: &mut Vec<u8>) {
    while let Some(chunk) = receiver.read(flow, 900, now) {
        body.extend_from_slice(&chunk);
    }
}

fn delayed_flight(ipv6: bool, preset: FingerprintPreset) {
    let mut sender = NetstackShard::new(ShardConfig::default());
    let mut receiver = NetstackShard::new(ShardConfig::default());
    let profile = TcpFingerprintProfile::preset(preset);
    let peer = endpoint(ipv6, 2, 443);
    assert!(receiver.listen(peer, profile));
    let flow = sender.connect_with_isn(endpoint(ipv6, 1, 48003), peer, profile, SeqNum(u32::MAX - 2031), 1).unwrap();
    pass_packets(&mut sender, &mut receiver, 11);
    pass_packets(&mut receiver, &mut sender, 21);
    pass_packets(&mut sender, &mut receiver, 31);

    let payload = Bytes::from((0..96_000_u32).map(|i| u8::try_from(i * 17 % 251).unwrap()).collect::<Vec<_>>());
    sender.send(&flow, payload.clone(), 32).unwrap();
    let mss = usize::from(sender.send_segment_size_hint(&flow).unwrap());
    let mut original_flight = 0;
    while let Some(packet) = sender.poll_outbound() {
        original_flight += tcp(&packet).payload.len();
        receiver.handle_packet_bytes(packet, 42);
    }
    assert!(original_flight >= 4 * mss);
    let mut body = Vec::new();
    read_available(&mut receiver, &flow.reversed(), 45, &mut body);
    let sent_through = sender.flow_sequence_numbers(&flow).unwrap().0;
    receiver.advance_time(97);
    let cumulative_ack = std::iter::from_fn(|| receiver.poll_outbound()).filter(|packet| {
        let segment = tcp(packet);
        segment.destination_port == flow.local.port
            && SeqNum(segment.acknowledgment) == sent_through
            && segment.payload.is_empty()
    }).last().expect("receiver acknowledged the original flight");

    // Delay reverse traffic through the RTO. The sender sees only an authentic
    // cumulative ACK for the old flight, with no feedback from retransmissions.
    let mut timeout = None;
    for _ in 0..5 {
        let next = sender.flow_next_deadline(&flow).unwrap();
        sender.advance_time(next);
        while sender.poll_outbound().is_some() {}
        if sender.flow_congestion_window(&flow) == Some(mss) {
            timeout = Some(next);
            break;
        }
    }
    let at = timeout.expect("sender reached its one-segment loss window");
    assert!(at > 97);
    sender.handle_packet_bytes(cumulative_ack, at + 1);
    let cwnd = sender.flow_congestion_window(&flow).unwrap();
    let burst: Vec<_> = std::iter::from_fn(|| sender.poll_outbound()).collect();
    let sent: usize = burst.iter().map(|packet| tcp(packet).payload.len()).sum();
    assert!(cwnd <= 2 * mss && sent <= 2 * mss, "mss={mss}, cwnd={cwnd}, sent={sent}");
    for packet in burst {
        receiver.handle_packet_bytes(packet, at + 2);
    }

    sender.shutdown_write(&flow, at + 3).unwrap();
    let mut closed = false;
    for now in at + 4..at + 4000 {
        receiver.advance_time(now);
        sender.advance_time(now);
        pass_packets(&mut receiver, &mut sender, now);
        pass_packets(&mut sender, &mut receiver, now);
        read_available(&mut receiver, &flow.reversed(), now, &mut body);
        while let Some(event) = receiver.poll_event() {
            closed |= matches!(event, ShardEvent::PeerClosed(_));
        }
        if closed { break; }
    }
    assert!(closed);
    assert_eq!(body.as_slice(), payload.as_ref());
}

#[test]
fn ipv4_without_timestamps() { delayed_flight(false, FingerprintPreset::Windows11); }

#[test]
fn ipv6_without_timestamps() { delayed_flight(true, FingerprintPreset::Windows11); }

#[test]
fn ipv4_with_timestamps() { delayed_flight(false, FingerprintPreset::Android); }

#[test]
fn ipv6_with_timestamps() { delayed_flight(true, FingerprintPreset::Android); }

#[test]
fn a_zero_timestamp_echo_disambiguates_the_original_or_retried_syn() {
    use weneed_netstack_proto::wire::transport::TcpOption;

    // First SYN at zero, or retry at the 32-bit clock rollover. In both cases
    // the peer really saw a segment with TSval zero and echoes it in its SYN-ACK.
    let rollover = u64::from(u32::MAX) + 1;
    let mut samples = Vec::new();
    for (start, deliver_original) in [(0, true), (rollover - 300, false)] {
        let local = endpoint(false, 1, 49152);
        let remote = endpoint(false, 2, 443);
        let profile = TcpFingerprintProfile::preset(FingerprintPreset::LinuxModern);
        let mut sender = NetstackShard::new(ShardConfig::default());
        let mut receiver = NetstackShard::new(ShardConfig::default());
        assert!(receiver.listen(remote, profile));
        let flow = sender.connect_with_isn(local, remote, profile, SeqNum(100), start).unwrap();
        let original = sender.poll_outbound().unwrap();
        sender.advance_time(start + 300);
        let retry = sender.poll_outbound().expect("timed-out SYN");
        let (packet, sent_at) = if deliver_original { (original, start) } else { (retry, start + 300) };
        assert!(tcp(&packet).option_iter().any(|option| matches!(option, TcpOption::Timestamp { value: 0, .. })));
        receiver.handle_packet_bytes(packet, sent_at + 10);
        let response = receiver.poll_outbound().unwrap();
        assert!(tcp(&response).option_iter().any(|option| matches!(option, TcpOption::Timestamp { echo_reply: 0, .. })));
        let now = start + 340;
        sender.handle_packet_bytes(response, now);
        assert_eq!(sender.flow_state(&flow), Some(weneed_netstack_proto::TcpState::Established));
        samples.push((sender.flow_srtt_ms(&flow), now - sent_at));
    }
    assert_eq!(samples, [(Some(340), 340), (Some(40), 40)]);
}

#[test]
fn a_delivered_prefix_samples_only_an_identifiable_transmission() {
    let mut samples = Vec::new();
    for timestamps in [true, false] {
        for retransmit in [false, true] {
            samples.push((timestamps, retransmit, measured_prefix_rtt(timestamps, retransmit)));
        }
    }
    // A 120 ms measurement updates the handshake's 20 ms SRTT to 33 ms.
    // Without timestamps a positive ACK after a retry remains Karn-ambiguous.
    assert_eq!(samples, [(true, false, 33), (true, true, 33), (false, false, 33), (false, true, 20)]);
}

fn measured_prefix_rtt(timestamps: bool, retransmit: bool) -> u64 {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut sender = NetstackShard::new(config.clone());
    let mut receiver = NetstackShard::new(config);
    let local = endpoint(false, 1, 49_152);
    let remote = endpoint(false, 2, 443);
    let preset = if timestamps { FingerprintPreset::LinuxModern } else { FingerprintPreset::Windows11 };
    let profile = TcpFingerprintProfile::preset(preset);
    assert!(receiver.listen(remote, profile));
    let flow = sender.connect_with_isn(local, remote, profile, SeqNum(u32::MAX - 2), 10).unwrap();
    pass_packets(&mut sender, &mut receiver, 20);
    pass_packets(&mut receiver, &mut sender, 30);
    pass_packets(&mut sender, &mut receiver, 40);
    let initial_rtt = sender.flow_srtt_ms(&flow);
    assert_eq!(initial_rtt, Some(20));
    let receive_base = receiver.governor().used();
    let lease = receiver.governor().try_reserve(receiver.governor().available() - 4).unwrap();
    sender.send(&flow, Bytes::from_static(b"abcdefgh"), 100).unwrap();
    let original = sender.poll_outbound().unwrap();
    let (data, sent_at) = if retransmit {
        drop(original);
        sender.advance_time(320);
        (sender.poll_outbound().expect("RTO retransmission"), 320)
    } else { (original, 100) };
    assert_eq!(tcp(&data).payload, b"abcdefgh");
    receiver.handle_packet_bytes(data, sent_at + 60);
    let report = receiver.poll_outbound().unwrap();
    assert_eq!(tcp(&report).acknowledgment, 2);
    let echo = tcp(&report).option_iter().find_map(|option| match option {
        weneed_netstack_proto::wire::transport::TcpOption::Timestamp { echo_reply, .. } => Some(u64::from(echo_reply)),
        _ => None,
    });
    assert_eq!(echo, timestamps.then_some(sent_at));
    let ack_time = sent_at + 120;
    sender.handle_packet_bytes(report, ack_time);
    let partial_rtt = sender.flow_srtt_ms(&flow);
    drop(lease);
    assert_eq!(receiver.read(&flow.reversed(), 4, ack_time + 1).unwrap().as_ref(), b"abcd");
    receiver.reopen_memory_blocked_windows(ack_time + 2);
    pass_packets(&mut receiver, &mut sender, ack_time + 3);
    assert_eq!(finish_prefix_delivery(&mut sender, &mut receiver, &flow, ack_time + 4), b"efgh");
    assert!(receiver.governor().used() <= receive_base);
    partial_rtt.unwrap()
}

#[test]
fn a_delayed_one_byte_persist_ack_remains_ambiguous_without_timestamps() {
    // The first ACK can acknowledge either copy. Once the peeked byte is
    // retired, a later ACK for new bytes in the same transmission can be timed.
    assert_eq!(persist_ack_samples(b"n", false), (20, 20));
    assert_eq!(persist_ack_samples(b"next", false), (20, 43));
    assert_eq!(persist_ack_samples(b"next", true), (20, 43));
}

fn persist_ack_samples(data: &'static [u8], clip_followup: bool) -> (u64, u64) {
    let mut config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    config.budget.per_flow_initial_rx_bytes = 128;
    config.budget.per_flow_max_rx_bytes = 128;
    config.budget.delayed_ack_ms = 0;
    let mut sender = NetstackShard::new(config.clone());
    let mut receiver = NetstackShard::new(config);
    let local = endpoint(false, 1, 49_152);
    let remote = endpoint(false, 2, 443);
    let profile = TcpFingerprintProfile { window_scale: Some(0), ..TcpFingerprintProfile::preset(FingerprintPreset::Windows11) };
    assert!(receiver.listen(remote, profile));
    let flow = sender.connect_with_isn(local, remote, profile, SeqNum(100), 10).unwrap();
    pass_packets(&mut sender, &mut receiver, 20);
    pass_packets(&mut receiver, &mut sender, 30);
    pass_packets(&mut sender, &mut receiver, 40);
    sender.send(&flow, Bytes::from(vec![b'x'; 128]), 50).unwrap();
    pass_packets(&mut sender, &mut receiver, 60);
    pass_packets(&mut receiver, &mut sender, 70);
    assert_eq!(sender.peer_window(&flow), Some(0));
    sender.send(&flow, Bytes::from_static(data), 80).unwrap();
    sender.advance_time(1_080);
    let peek = sender.poll_outbound().expect("persist peek");
    assert_eq!(tcp(&peek).payload, b"n");

    assert_eq!(receiver.read(&flow.reversed(), 128, 1_090).unwrap().len(), 128);
    pass_packets(&mut receiver, &mut sender, 1_100);
    let ordinary = sender.poll_outbound().expect("window reopened");
    assert_eq!(tcp(&ordinary).payload, data);
    receiver.handle_packet_bytes(peek, 1_110);
    let one_byte_ack = receiver.poll_outbound().unwrap();
    assert_eq!(tcp(&one_byte_ack).acknowledgment, tcp(&ordinary).sequence.wrapping_add(1));
    assert_eq!(sender.flow_srtt_ms(&flow), Some(20));
    sender.handle_packet_bytes(one_byte_ack, 1_200);
    let first_rtt = sender.flow_srtt_ms(&flow).unwrap();

    let remaining_room = clip_followup.then(|| receiver.governor().try_reserve(receiver.governor().available() - 1).unwrap());
    let ordinary_seq = tcp(&ordinary).sequence;
    receiver.handle_packet_bytes(ordinary, 1_210);
    let ack = receiver.poll_outbound().unwrap();
    let confirmed = if clip_followup { 2 } else { u32::try_from(data.len()).unwrap() };
    assert_eq!(tcp(&ack).acknowledgment, ordinary_seq.wrapping_add(confirmed));
    sender.handle_packet_bytes(ack, 1_300);
    let followup_rtt = sender.flow_srtt_ms(&flow).unwrap();
    drop(remaining_room);
    if clip_followup {
        receiver.reopen_memory_blocked_windows(1_310);
        pass_packets(&mut receiver, &mut sender, 1_320);
    }
    assert_eq!(finish_prefix_delivery(&mut sender, &mut receiver, &flow, 1_330), data);
    (first_rtt, followup_rtt)
}

fn finish_prefix_delivery(sender: &mut NetstackShard, receiver: &mut NetstackShard, flow: &FlowTuple, close_at: u64) -> Vec<u8> {
    sender.shutdown_write(flow, close_at).unwrap();
    let peer = flow.reversed();
    let mut body = Vec::new();
    for now in close_at + 1..close_at + 4_000 {
        sender.advance_time(now);
        receiver.advance_time(now);
        pass_packets(sender, receiver, now);
        pass_packets(receiver, sender, now);
        read_available(receiver, &peer, now, &mut body);
        if receiver.flow_state(&peer) == Some(weneed_netstack_proto::TcpState::CloseWait) { break; }
    }
    assert_eq!(receiver.flow_state(&peer), Some(weneed_netstack_proto::TcpState::CloseWait));
    body
}

#[derive(Clone, Copy)]
enum ProbeDelivery { First, Retry, AfterWindowUpdate }

#[test]
fn a_queued_persist_byte_starts_its_delivery_interval_when_first_sent() {
    // Prior idle time is outside the transmission interval. A repeated peek
    // is the same outstanding byte and retains its original delivery epoch.
    let rates = [
        measure_queued_probe(false, ProbeDelivery::First),
        measure_queued_probe(true, ProbeDelivery::First),
        measure_queued_probe(false, ProbeDelivery::Retry),
    ];
    assert_eq!(rates, [(20, 80), (20, 80), (0, 80)]); // one byte / 50 ms, 50 ms, or 2050 ms
}

#[test]
fn a_window_update_overtaking_a_persist_ack_keeps_the_original_delivery_interval() {
    let rates = [false, true].map(|warm| measure_queued_probe(warm, ProbeDelivery::AfterWindowUpdate));
    assert_eq!(rates, [(20, 80), (20, 80)]);
}

fn measure_queued_probe(warm: bool, path: ProbeDelivery) -> (u64, u64) {
    let mut config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    config.budget.delayed_ack_ms = 0;
    let mut receiver = NetstackShard::new(config.clone());
    let mut sender = NetstackShard::new(config);
    let from = endpoint(false, 1, 49_153);
    let to = endpoint(false, 2, 443);
    let profile = TcpFingerprintProfile::preset(FingerprintPreset::Windows11);
    let start = if warm { u64::from(u32::MAX) - 800 } else { 0 };
    assert!(sender.listen(to, profile));
    let receive_flow = receiver.connect_with_isn(from, to, profile, SeqNum(40), start + 10).unwrap();
    let flow = receive_flow.reversed();
    pass_packets(&mut receiver, &mut sender, start + 20);
    let hold_receive_window = |receiver: &NetstackShard, spare: usize| {
        receiver.governor().try_reserve(receiver.governor().available() - spare).unwrap()
    };
    // In the cold case the first receive-window advertisement after the SYN is
    // zero. In the warm case the first data ACK closes it after accepting one byte.
    let mut held = (!warm).then(|| hold_receive_window(&receiver, 0));
    pass_packets(&mut sender, &mut receiver, start + 30);
    pass_packets(&mut receiver, &mut sender, start + 40);
    if warm {
        held = Some(hold_receive_window(&receiver, 1));
        sender.send(&flow, Bytes::from_static(b"a"), start + 50).unwrap();
        pass_packets(&mut sender, &mut receiver, start + 100);
        pass_packets(&mut receiver, &mut sender, start + 150);
        assert_eq!(sender.flow_delivery_rate_bytes_per_second(&flow), Some(10));
    } else {
        assert_eq!(sender.flow_delivery_rate_bytes_per_second(&flow), None);
    }
    assert_eq!(sender.peer_window(&flow), Some(0));
    let edge = sender.flow_sequence_numbers(&flow).unwrap().0;
    sender.send(&flow, Bytes::from_static(b"X"), start + 200).unwrap();
    assert!(sender.poll_outbound().is_none());
    let first = start + 1_200;
    sender.advance_time(first);
    let original = sender.poll_outbound().unwrap();
    assert_eq!(tcp(&original).payload, b"X");
    let (probe, sent_at) = if matches!(path, ProbeDelivery::Retry) {
        drop(original);
        sender.advance_time(first + 2_000);
        (sender.poll_outbound().unwrap(), first + 2_000)
    } else { (original, first) };
    assert_eq!((tcp(&probe).sequence, tcp(&probe).payload), (edge.0, &b"X"[..]));
    drop(held);
    let repeated = if matches!(path, ProbeDelivery::AfterWindowUpdate) {
        receiver.reopen_memory_blocked_windows(sent_at + 10);
        pass_packets(&mut receiver, &mut sender, sent_at + 30);
        let packet = sender.poll_outbound().expect("ordinary send after reopening");
        assert_eq!((tcp(&packet).sequence, tcp(&packet).payload), (edge.0, &b"X"[..]));
        Some(packet)
    } else { None };
    receiver.handle_packet_bytes(probe, sent_at + 40);
    let acknowledgment = std::iter::from_fn(|| receiver.poll_outbound()).find(|packet|
        tcp(packet).acknowledgment == edge.advance(1).0).unwrap();
    sender.handle_packet_bytes(acknowledgment, sent_at + 50);
    assert_eq!(sender.flow_delivered_bytes(&flow), Some(u64::from(warm) + 1));
    let rate = sender.flow_delivery_rate_bytes_per_second(&flow).unwrap();
    if let Some(copy) = repeated { receiver.handle_packet_bytes(copy, sent_at + 51); }
    let mut body = Vec::new();
    read_available(&mut receiver, &receive_flow, sent_at + 55, &mut body);
    assert_eq!(body, if warm { &b"aX"[..] } else { &b"X"[..] });
    sender.send(&flow, Bytes::from_static(b"yz"), sent_at + 60).unwrap();
    pass_packets(&mut sender, &mut receiver, sent_at + 70);
    pass_packets(&mut receiver, &mut sender, sent_at + 85);
    assert_eq!(sender.flow_delivered_bytes(&flow), Some(u64::from(warm) + 3));
    // A separate, ordinary 25 ms flight resumes timing from its own send.
    let resumed_rate = sender.flow_delivery_rate_bytes_per_second(&flow).unwrap();
    assert_eq!(finish_prefix_delivery(&mut sender, &mut receiver, &flow, sent_at + 90), b"yz");
    (rate, resumed_rate)
}
