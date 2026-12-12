// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deep TCP correctness regressions driven through the Sans-IO shard.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use bytes::Bytes;
use common::{endpoint, SimWorld};
use weneed_netstack_proto::congestion::cubic::{CongestionController, CubicController};
use weneed_netstack_proto::congestion::delivery::RateSample;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::tcp::recovery::RtoEstimator;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpState};
use weneed_netstack_proto::wire::ip::{write_ip_packet, IpAddress, IpHeader, IpPacket};
use weneed_netstack_proto::wire::transport::{write_tcp, TcpFlags, TcpOption, TcpSegment, TcpWrite};

const ACK: TcpFlags = TcpFlags::ACK;
const SYN: TcpFlags = TcpFlags::SYN;
const RST: TcpFlags = TcpFlags::RST;
const PSH: TcpFlags = TcpFlags::PSH;

fn seg(src: IpEndpoint, dst: IpEndpoint, seq: u32, ack: u32, flags: TcpFlags, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let tcp = write_tcp(src.address, dst.address, &TcpWrite {
        source_port: src.port, destination_port: dst.port, sequence: seq, acknowledgment: ack,
        flags, window: 1024, urgent_pointer: 0, options, payload,
    }).unwrap();
    write_ip_packet(&IpHeader {
        source: src.address, destination: dst.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).unwrap()
}

#[derive(Debug)]
#[allow(dead_code)]
struct Out { flags: u16, seq: u32, ack: u32, len: usize, ip_len: usize, opts: Vec<u8> }

fn parse(raw: &[u8]) -> Option<Out> {
    let ip = IpPacket::parse(raw)?;
    let t = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true)?;
    let opts = t.option_iter().map(|o| match o {
        TcpOption::End => 0, TcpOption::Nop => 1, TcpOption::Mss(_) => 2, TcpOption::WindowScale(_) => 3,
        TcpOption::SackPermitted => 4, TcpOption::Sack(_) => 5, TcpOption::Timestamp { .. } => 8,
        TcpOption::Unknown { kind, .. } => kind,
    }).collect();
    Some(Out { flags: t.flags.0, seq: t.sequence, ack: t.acknowledgment, len: t.payload.len(), ip_len: raw.len(), opts })
}

fn drain(s: &mut NetstackShard) -> Vec<Out> {
    let mut v = Vec::new();
    while let Some(p) = s.poll_outbound() {
        if let Some(o) = parse(&p) { v.push(o); }
    }
    v
}

fn ts(now: u64) -> Vec<u8> {
    TcpFingerprintProfile::default().encode_ack_options(true, true, now as u32, 0, &[]).unwrap().as_slice().to_vec()
}

// RFC 9293 3.10.7.4: unacceptable zero-length segment (keepalive seq=RCV.NXT-1) is ACKed.
#[test]
fn keepalive_probe_receives_ack() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.run_for(500);
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    let raw = seg(w.flow_b.remote, w.flow_b.local, rcv.0.wrapping_sub(1), snd.0, ACK, &ts(now), &[]);
    w.b.handle_packet(&raw, now);
    let immediate = drain(&mut w.b);
    w.b.advance_time(now + 600);
    let later = drain(&mut w.b);
    println!("keepalive immediate={immediate:?} after600ms={later:?} state={:?}", w.b.flow_state(&w.flow_b));
    assert!(!immediate.is_empty() || !later.is_empty(), "keepalive must receive an ACK");
}

// Segment without ACK bit or with SEG.ACK far behind SND.UNA (RFC 5961 5.2) is dropped.
#[test]
fn data_without_ack_or_with_bogus_ack_is_rejected() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    let raw = seg(w.flow_b.remote, w.flow_b.local, rcv.0, 0, PSH, &ts(now), b"abc");
    w.b.handle_packet(&raw, now);
    let no_ack = w.b.flow_readable_bytes(&w.flow_b).unwrap();
    let raw = seg(w.flow_b.remote, w.flow_b.local, rcv.0 + 3, snd.0.wrapping_sub(1 << 30), ACK.union(PSH), &ts(now), b"xyz");
    w.b.handle_packet(&raw, now);
    let bogus = w.b.flow_readable_bytes(&w.flow_b).unwrap();
    println!("readable_after_no_ack_segment={no_ack} readable_after_bogus_ack_segment={bogus}");
    assert_eq!(no_ack, 0);
    assert_eq!(bogus, 0);
}

fn syn_ack_opts(mss: u16, tsval: u32) -> Vec<u8> {
    let mut o = vec![2, 4];
    o.extend_from_slice(&mss.to_be_bytes());
    o.extend_from_slice(&[1, 1, 8, 10]);
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&0_u32.to_be_bytes());
    o
}

// RFC 9293 3.10.7.3: unacceptable SYN-ACK in SYN-SENT changes no state.
#[test]
fn spoofed_bad_synack_does_not_poison_syn_sent() {
    let run = |spoof: bool| {
        let profile = TcpFingerprintProfile::default();
        let (la, lb) = (endpoint([10, 0, 0, 1], 12345), endpoint([10, 0, 0, 2], 443));
        let mut a = NetstackShard::new(ShardConfig::default());
        let mut b = NetstackShard::new(ShardConfig::default());
        b.listen(lb, profile);
        let flow = a.connect_with_isn(la, lb, profile, SeqNum(1000), 0).unwrap();
        let syn = a.poll_outbound().unwrap();
        if spoof {
            let bad = seg(lb, la, 5555, 9999, SYN.union(ACK), &syn_ack_opts(536, 0x7000_0000), &[]);
            a.handle_packet(&bad, 1);
            let _ = drain(&mut a);
        }
        b.handle_packet(&syn, 1);
        let synack = b.poll_outbound().unwrap();
        a.handle_packet(&synack, 2);
        if let Some(f) = a.poll_outbound() { b.handle_packet(&f, 2); }
        (a.flow_state(&flow), a.effective_mss(&flow))
    };
    let control = run(false);
    let spoofed = run(true);
    println!("syn_sent control={control:?} after_spoof={spoofed:?}");
    assert_eq!(control.0, Some(TcpState::Established));
    assert_eq!(spoofed.0, Some(TcpState::Established));
    assert_eq!(spoofed.1, control.1);
}

// Simultaneous open completes with SYN-ACK using <SEQ=ISS>.
#[test]
fn simultaneous_open_completes_established() {
    let p = TcpFingerprintProfile::default();
    let (ea, eb) = (endpoint([10, 0, 0, 1], 5000), endpoint([10, 0, 0, 2], 6000));
    let mut a = NetstackShard::new(ShardConfig::default());
    let mut b = NetstackShard::new(ShardConfig::default());
    let fa = a.connect_with_isn(ea, eb, p, SeqNum(100), 0).unwrap();
    let fb = b.connect_with_isn(eb, ea, p, SeqNum(9000), 0).unwrap();
    let sa = a.poll_outbound().unwrap();
    let sb = b.poll_outbound().unwrap();
    a.handle_packet(&sb, 1);
    b.handle_packet(&sa, 1);
    let mut log = Vec::new();
    for now in 2..3000_u64 {
        a.advance_time(now);
        b.advance_time(now);
        while let Some(x) = a.poll_outbound() { if log.len() < 6 { log.push(("a", parse(&x))); } b.handle_packet(&x, now); }
        while let Some(x) = b.poll_outbound() { if log.len() < 6 { log.push(("b", parse(&x))); } a.handle_packet(&x, now); }
    }
    println!("simultaneous_open states a={:?} b={:?} first_packets={log:?}", a.flow_state(&fa), b.flow_state(&fb));
    assert_eq!(a.flow_state(&fa), Some(TcpState::Established));
    assert_eq!(b.flow_state(&fb), Some(TcpState::Established));
}

// Payload carried in SYN-ACK is delivered intact without dropping the first byte.
#[test]
fn synack_payload_is_delivered_intact() {
    let p = TcpFingerprintProfile::default();
    let (la, lb) = (endpoint([10, 0, 0, 1], 12345), endpoint([10, 0, 0, 2], 443));
    let mut a = NetstackShard::new(ShardConfig::default());
    let flow = a.connect_with_isn(la, lb, p, SeqNum(1000), 0).unwrap();
    let _ = a.poll_outbound();
    let synack = seg(lb, la, 7000, 1001, SYN.union(ACK), &[2, 4, 5, 0xb4], b"HELLO");
    a.handle_packet(&synack, 5);
    let data = a.read(&flow, 100, 6).map_or_default(|b| b.to_vec());
    let (_, rcv) = a.flow_sequence_numbers(&flow).unwrap();
    println!("synack_payload state={:?} read={:?} rcv_nxt={} (SYN seq 7000)", a.flow_state(&flow), String::from_utf8_lossy(&data), rcv.0);
    assert_eq!(data, b"HELLO");
}

// Data after FIN is ignored in CLOSE-WAIT.
#[test]
fn data_after_fin_is_ignored_in_close_wait() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.a.close(&w.flow_a, w.now).unwrap();
    w.run_for(50);
    let state = w.b.flow_state(&w.flow_b);
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    let raw = seg(w.flow_b.remote, w.flow_b.local, rcv.0, snd.0, ACK.union(PSH), &ts(now), b"X");
    w.b.handle_packet(&raw, now);
    let readable = w.b.flow_readable_bytes(&w.flow_b).unwrap();
    println!("close_wait state={state:?} readable_after_post_fin_byte={readable}");
    assert_eq!(state, Some(TcpState::CloseWait));
    assert_eq!(readable, 0);
}

// RFC 5961 4: SYN in ESTABLISHED is answered with a challenge ACK.
#[test]
fn syn_in_established_gets_a_challenge_ack_only_with_a_valid_timestamp() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let now = w.now;
    let options = TcpFingerprintProfile::default().encode_ack_options(true, true, now as u32, 0, &[]).unwrap();
    let raw = seg(w.flow_b.remote, w.flow_b.local, 0x1234_5678, 0, SYN, options.as_slice(), &[]);
    w.b.handle_packet(&raw, now);
    assert!(!drain(&mut w.b).is_empty(), "a valid SYN must receive a challenge ACK");
    let without_timestamp = seg(w.flow_b.remote, w.flow_b.local, 0x1234_5678, 0, SYN, &[2, 4, 5, 0xb4], &[]);
    w.b.handle_packet(&without_timestamp, now);
    assert!(drain(&mut w.b).is_empty(), "a non-RST segment without negotiated timestamps is dropped");
}

// RFC 7323 5.3: in-window RST without TSopt is accepted.
#[test]
fn in_window_rst_without_timestamp_is_accepted() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let (_, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    w.b.handle_packet(&seg(w.flow_b.remote, w.flow_b.local, rcv.0, 0, RST, &[], &[]), now);
    let mut ev = Vec::new();
    while let Some(e) = w.b.poll_event() { ev.push(e); }
    println!("rst_without_ts state={:?} events={ev:?}", w.b.flow_state(&w.flow_b));
    assert_eq!(w.b.flow_state(&w.flow_b), None);
    assert!(ev.iter().any(|e| matches!(e, ShardEvent::Reset(_))));
    // control: same RST with TS is honoured
    let mut w2 = SimWorld::connect(ShardConfig::default());
    let (_, rcv2) = w2.b.flow_sequence_numbers(&w2.flow_b).unwrap();
    let now2 = w2.now;
    w2.b.handle_packet(&seg(w2.flow_b.remote, w2.flow_b.local, rcv2.0, 0, RST, &ts(now2), &[]), now2);
    let mut ev2 = Vec::new();
    while let Some(e) = w2.b.poll_event() { ev2.push(e); }
    println!("rst_with_ts control events={ev2:?}");
    assert!(ev2.iter().any(|e| matches!(e, ShardEvent::Reset(_))));
}

// RFC 6691: data length is reduced by TCP option bytes (1460-12=1448, IP 1500).
#[test]
fn payload_length_accounts_for_tcp_option_overhead() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.send_a(Bytes::from(vec![7_u8; 16 * 1024]));
    w.run_for(200);
    let mut max_payload = 0;
    let mut max_ip = 0;
    let mut opts = Vec::new();
    for raw in &w.wire_ab {
        if let Some(o) = parse(raw)
            && o.len > max_payload { max_payload = o.len; max_ip = o.ip_len; opts.clone_from(&o.opts); }
    }
    println!("option_overhead max_payload={max_payload} ip_total={max_ip} options={opts:?} mss={:?}", w.a.effective_mss(&w.flow_a));
    assert!(max_ip <= 1500);
}

// SYN|RST is never answered and never opens a flow.
#[test]
fn syn_rst_is_ignored_and_never_opens_flow() {
    let (c, s) = (endpoint([10, 0, 0, 9], 4444), endpoint([10, 0, 0, 2], 80));
    let mut closed = NetstackShard::new(ShardConfig::default());
    closed.handle_packet(&seg(c, s, 1, 0, SYN.union(RST), &[], &[]), 1);
    let reply_closed = drain(&mut closed);
    let mut open = NetstackShard::new(ShardConfig::default());
    open.listen(s, TcpFingerprintProfile::default());
    open.handle_packet(&seg(c, s, 1, 0, SYN.union(RST), &[2, 4, 5, 0xb4], &[]), 1);
    let reply_open = drain(&mut open);
    let tuple = weneed_netstack_proto::tcp::FlowTuple { local: s, remote: c };
    println!("syn_rst closed_port_reply={reply_closed:?} listener_reply={reply_open:?} listener_flow={:?}", open.flow_state(&tuple));
    assert!(reply_closed.is_empty());
    assert!(reply_open.is_empty());
    assert_eq!(open.flow_state(&tuple), None);
}

// RFC 7323 2.3: window scale > 14 is clamped to 14 instead of rejecting SYN.
#[test]
fn window_scale_above_14_is_clamped_on_syn() {
    let (c, s) = (endpoint([10, 0, 0, 9], 4444), endpoint([10, 0, 0, 2], 80));
    let mut sh = NetstackShard::new(ShardConfig::default());
    sh.listen(s, TcpFingerprintProfile::default());
    sh.handle_packet(&seg(c, s, 1, 0, SYN, &[2, 4, 5, 0xb4, 1, 3, 3, 15], &[]), 1);
    let r15 = drain(&mut sh);
    sh.handle_packet(&seg(endpoint([10, 0, 0, 9], 4445), s, 1, 0, SYN, &[2, 4, 5, 0xb4, 1, 3, 3, 14], &[]), 1);
    let r14 = drain(&mut sh);
    println!("window_scale reply_ws15={r15:?} reply_ws14_control={r14:?}");
    assert!(!r15.is_empty() && !r14.is_empty());
}

// SYN-ACK echoes only options offered in the incoming SYN.
#[test]
fn synack_echoes_only_options_offered_by_syn() {
    let (c, s) = (endpoint([10, 0, 0, 9], 4444), endpoint([10, 0, 0, 2], 80));
    let mut sh = NetstackShard::new(ShardConfig::default());
    sh.listen(s, TcpFingerprintProfile::default());
    sh.handle_packet(&seg(c, s, 1, 0, SYN, &[], &[]), 1);
    let r = drain(&mut sh);
    println!("synack_for_optionless_syn={r:?}");
    assert!(!r.first().unwrap().opts.iter().any(|k| matches!(k, 3 | 4 | 8)));
}

// Profile with window_scale None still connects without emitting a WS option.
#[test]
fn profile_without_window_scale_connects_cleanly() {
    let mut sh = NetstackShard::new(ShardConfig::default());
    let profile = TcpFingerprintProfile { window_scale: None, ..TcpFingerprintProfile::default() };
    let r = sh.connect(endpoint([10, 0, 0, 1], 1), endpoint([10, 0, 0, 2], 2), profile, 0);
    println!("no_ws connect_result={r:?}");
    assert!(r.is_ok());
}

// RFC 6191: SYN with lower ISN to a TIME-WAIT tuple does not open a new flow.
#[test]
fn syn_with_lower_isn_respects_time_wait() {
    let mut w = SimWorld::connect(ShardConfig::default());
    // b (server) closes first -> b goes to TIME-WAIT.
    w.b.close(&w.flow_b, w.now).unwrap();
    w.run_for(50);
    w.a.close(&w.flow_a, w.now).unwrap();
    w.run_for(50);
    let tw = w.b.time_wait_count();
    let now = w.now;
    w.b.handle_packet(&seg(w.flow_b.remote, w.flow_b.local, 1, 0, SYN, &[2, 4, 5, 0xb4], &[]), now);
    let reply = drain(&mut w.b);
    println!("time_wait_before={tw} new_state={:?} time_wait_after={} reply={reply:?}", w.b.flow_state(&w.flow_b), w.b.time_wait_count());
    assert_eq!(tw, 1);
    assert_eq!(w.b.flow_state(&w.flow_b), None);
    assert_eq!(w.b.time_wait_count(), 1);
    assert!(reply.is_empty());
}

// Half-open SYN flood observes bounded per-flow memory reservation.
#[test]
fn half_open_syn_flood_reports_bounded_memory_usage() {
    let s = endpoint([10, 0, 0, 2], 80);
    let mut sh = NetstackShard::new(ShardConfig::default());
    sh.listen(s, TcpFingerprintProfile::default());
    let before = sh.governor().used();
    for i in 0..1000_u16 {
        sh.handle_packet(&seg(endpoint([10, 1, (i >> 8) as u8, i as u8], 1000 + i), s, 1, 0, SYN, &[2, 4, 5, 0xb4], &[]), 1);
    }
    let _ = drain(&mut sh);
    println!("half_open used_before={before} used_after_1000_syn={} limit={} pressure={:?} half_open={}",
        sh.governor().used(), sh.governor().limit(), sh.governor().pressure(), sh.metrics_snapshot().half_open_flows);
}


#[test]
fn half_open_reservation_is_small_and_bounded() {
    let s = endpoint([10, 0, 0, 2], 80);
    let mut sh = NetstackShard::new(ShardConfig::default());
    sh.listen(s, TcpFingerprintProfile::default());
    for i in 0..1000_u16 {
        sh.handle_packet(&seg(endpoint([10, 1, (i >> 8) as u8, i as u8], 1000 + i), s, 1, 0, SYN, &[2, 4, 5, 0xb4], &[]), 1);
    }
    let _ = drain(&mut sh);
    assert!(sh.governor().used() <= 2_000_000, "half-open reservation={} must not reserve full streams", sh.governor().used());
}

#[test]
fn segment_wholly_beyond_the_right_window_edge_is_not_stored() {
    let config = ShardConfig::default();
    let mut w = SimWorld::connect(config.clone());
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    let options = config.default_profile.encode_ack_options(true, true, now as u32, 0, &[]).unwrap();
    let outside = seg(w.flow_b.remote, w.flow_b.local, rcv.0 + u32::from(config.default_profile.initial_window), snd.0,
        ACK.union(PSH), options.as_slice(), b"edge");
    w.b.handle_packet(&outside, now);
    let filler = seg(w.flow_b.remote, w.flow_b.local, rcv.0, snd.0,
        ACK.union(PSH), options.as_slice(), &vec![b'x'; usize::from(config.default_profile.initial_window)]);
    w.b.handle_packet(&filler, now);
    assert_eq!(w.b.flow_readable_bytes(&w.flow_b), Some(usize::from(config.default_profile.initial_window)));
}

#[test]
fn out_of_order_segments_in_upper_half_of_advertised_window_are_accepted() {
    let mut config = ShardConfig::default();
    config.budget.per_flow_max_rx_bytes = usize::from(config.default_profile.initial_window);
    let mut w = SimWorld::connect(config.clone());
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    let options = config.default_profile.encode_ack_options(true, true, now as u32, 0, &[]).unwrap();
    let window = usize::from(config.default_profile.initial_window);
    let missing_gap = 1_000_usize;
    let first_ooo = (window / 2) + 4_000;
    let upper_ooo = 8_000_usize;
    let s1 = seg(w.flow_b.remote, w.flow_b.local, rcv.0 + missing_gap as u32, snd.0,
        ACK.union(PSH), options.as_slice(), &vec![b'a'; first_ooo]);
    let s2 = seg(w.flow_b.remote, w.flow_b.local, rcv.0 + (missing_gap + first_ooo) as u32, snd.0,
        ACK.union(PSH), options.as_slice(), &vec![b'b'; upper_ooo]);
    let outside = seg(w.flow_b.remote, w.flow_b.local, rcv.0 + window as u32, snd.0,
        ACK.union(PSH), options.as_slice(), b"drop");
    w.b.handle_packet(&s1, now);
    w.b.handle_packet(&s2, now);
    w.b.handle_packet(&outside, now);
    let gap = seg(w.flow_b.remote, w.flow_b.local, rcv.0, snd.0,
        ACK.union(PSH), options.as_slice(), &vec![b'0'; missing_gap]);
    w.b.handle_packet(&gap, now);
    assert_eq!(w.b.flow_readable_bytes(&w.flow_b), Some(missing_gap + first_ooo + upper_ooo));
}

#[test]
fn vanished_peer_retransmission_gives_up() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let flow = w.flow_a;
    let mut now = w.now;
    w.a.send(&flow, Bytes::from(vec![1_u8; 4000]), now).unwrap();
    for _ in 0..128 {
        let Some(deadline) = w.a.next_timer_deadline() else { break };
        now = deadline.max(now + 1);
        w.a.advance_time(now);
        if now > 30 * 60 * 1000 || w.a.flow_state(&flow) == Some(TcpState::Closed) { break; }
    }
    assert_eq!(w.a.flow_state(&flow), None);
    assert!(now <= 30 * 60 * 1000);
}

#[test]
fn orphaned_fin_wait_2_times_out() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.a.close(&w.flow_a, w.now).unwrap();
    w.run_for(500);
    assert_eq!(w.a.flow_state(&w.flow_a), Some(TcpState::FinWait2));
    w.a.mark_orphaned(&w.flow_a, w.now);
    let deadline = w.a.next_timer_deadline().expect("orphan FIN-WAIT-2 deadline");
    w.a.advance_time(deadline);
    assert_eq!(w.a.flow_state(&w.flow_a), None);
}

#[test]
fn missing_mss_option_uses_the_ipv4_minimum() {
    let mut a = NetstackShard::new(ShardConfig::default());
    let la = IpEndpoint::new(weneed_netstack_proto::wire::ip::IpAddress::V4([10, 0, 0, 1]), 1000);
    let lb = IpEndpoint::new(weneed_netstack_proto::wire::ip::IpAddress::V4([10, 0, 0, 2]), 80);
    let flow = a.connect_with_isn(la, lb, TcpFingerprintProfile::default(), SeqNum(10), 0).unwrap();
    let _ = a.poll_outbound();
    let tcp = write_tcp(lb.address, la.address, &TcpWrite {
        source_port: 80, destination_port: 1000, sequence: 500, acknowledgment: 11,
        flags: SYN.union(ACK), window: 1024, urgent_pointer: 0, options: &[], payload: &[],
    }).unwrap();
    let raw = write_ip_packet(&IpHeader {
        source: lb.address, destination: la.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).unwrap();
    a.handle_packet(&raw, 1);
    assert_eq!(a.flow_state(&flow), Some(TcpState::Established));
    assert_eq!(a.effective_mss(&flow), Some(536));
}



#[test]
fn fresh_shards_do_not_repeat_initial_sequences_or_random_ipv4_ids() {
    let mut sequences = Vec::new();
    let mut identifiers = Vec::new();
    for _ in 0..2 {
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.connect(endpoint([10, 0, 0, 1], 40_000), endpoint([10, 0, 0, 2], 443), TcpFingerprintProfile::default(), 0).unwrap();
        let packet = shard.poll_outbound().unwrap();
        identifiers.push(u16::from_be_bytes([packet[4], packet[5]]));
        sequences.push(parse(&packet).unwrap().seq);
    }
    assert_ne!(sequences[0], sequences[1]);
    assert_ne!(identifiers[0], identifiers[1]);
}


#[derive(Debug)]
struct RecoveryOut {
    sequence: u32,
    payload_len: usize,
    timestamp: u32,
}

fn recovery_data(shard: &mut NetstackShard) -> Vec<RecoveryOut> {
    let mut output = Vec::new();
    while let Some(packet) = shard.poll_outbound() {
        let ip = IpPacket::parse(&packet).unwrap();
        let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
        let timestamp = tcp.option_iter().find_map(|option| {
            if let TcpOption::Timestamp { value, .. } = option { Some(value) } else { None }
        }).unwrap_or(0);
        output.push(RecoveryOut { sequence: tcp.sequence, payload_len: tcp.payload.len(), timestamp });
    }
    output
}

fn inject_recovery_ack(shard: &mut NetstackShard, flow: FlowTuple, sequence: u32, acknowledgment: u32,
    timestamp: u32, echo: u32, now: u64,
) {
    let options = TcpFingerprintProfile::default().encode_ack_options(true, true, timestamp, echo, &[]).unwrap();
    let tcp = write_tcp(flow.remote.address, flow.local.address, &TcpWrite {
        source_port: flow.remote.port, destination_port: flow.local.port, sequence, acknowledgment,
        flags: TcpFlags::ACK, window: 65_535, urgent_pointer: 0, options: options.as_slice(), payload: &[],
    }).unwrap();
    let raw = write_ip_packet(&IpHeader {
        source: flow.remote.address, destination: flow.local.address, protocol: 6,
        hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).unwrap();
    shard.handle_packet(&raw, now);
}

#[test]
fn rack_retransmissions_respect_the_congestion_window() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let flow = w.flow_a;
    let peer_sequence = w.a.flow_sequence_numbers(&flow).unwrap().1 .0;
    let now = w.now;
    w.a.send(&flow, Bytes::from(vec![2_u8; 40 * 1460]), now).unwrap();
    let originals: Vec<_> = recovery_data(&mut w.a).into_iter().filter(|out| out.payload_len > 0)
        .map(|out| (out.sequence, out.payload_len)).collect();
    let deadline = w.a.flow_rto_deadline(&flow).unwrap();
    w.a.advance_time(deadline);
    let rto_output = recovery_data(&mut w.a);
    let first = originals[0];
    let echo = rto_output.iter().filter(|out| out.sequence == first.0 && out.payload_len > 0)
        .map(|out| out.timestamp).next_back().unwrap_or(0);
    let ack_now = deadline + 30;
    inject_recovery_ack(&mut w.a, flow, peer_sequence, first.0.wrapping_add(first.1 as u32),
        ack_now as u32, echo, ack_now);
    w.a.advance_time(ack_now);
    let burst = recovery_data(&mut w.a);
    let old_retransmissions = burst.iter().filter(|out| out.payload_len > 0
        && originals.iter().any(|original| original.0 == out.sequence)).count();
    assert!(old_retransmissions <= 3, "retransmissions must be bounded by cwnd and lost bytes, got {old_retransmissions}");
}

#[test]
fn repeated_rto_does_not_collapse_ssthresh_twice() {
    let mss = 1460;
    let mut cubic = CubicController::new(mss, 100 * mss);
    cubic.on_rto(0);
    let first = cubic.slow_start_threshold();
    cubic.on_rto(1);
    assert_eq!(first, 102_200);
    assert_eq!(cubic.slow_start_threshold(), first);
}

#[test]
fn cubic_reno_friendly_uses_rtt_not_k() {
    let mut cubic = CubicController::new(1460, 100 * 1460);
    cubic.on_congestion(0);
    let (_, _, friendly) = cubic.curve_at(1000);
    let expected = 100.0 * 0.7 + (3.0 * 0.3 / 1.7) * 10.0;
    assert!((friendly - expected).abs() < 0.000_001, "friendly={friendly} expected={expected}");
}

#[test]
fn application_limited_ack_does_not_grow_cwnd() {
    let mut cubic = CubicController::new(1460, 14_600);
    let initial = cubic.congestion_window();
    cubic.on_application_limited(true);
    cubic.on_ack(0, 1460, &RateSample::default());
    assert_eq!(cubic.congestion_window(), initial);
    cubic.on_application_limited(false);
    cubic.on_ack(1, 1460, &RateSample::default());
    assert!(cubic.congestion_window() > initial);
}

#[test]
fn stale_dsack_does_not_undo_an_old_congestion_response() {
    let mut cubic = CubicController::new(1460, 14_600);
    cubic.on_congestion(0);
    let reduced = cubic.congestion_window();
    cubic.undo_congestion(1000);
    assert_eq!(cubic.congestion_window(), reduced);
    let mut recent = CubicController::new(1460, 14_600);
    recent.on_congestion(0);
    recent.undo_congestion(50);
    assert!(recent.congestion_window() > reduced);
    let mut delayed_reordered = CubicController::new(1460, 14_600);
    delayed_reordered.on_ack_with_rtt_sample(10, 1460, &RateSample::default(), Some(50));
    delayed_reordered.on_congestion(10);
    let delayed_reduced = delayed_reordered.congestion_window();
    delayed_reordered.undo_congestion(120);
    assert!(delayed_reordered.congestion_window() > delayed_reduced);
}

#[test]
fn srtt_converges_without_integer_truncation() {
    let mut estimator = RtoEstimator::default();
    estimator.sample(10);
    for _ in 0..100 { estimator.sample(17); }
    assert!(estimator.srtt_ms().unwrap() >= 16, "srtt={:?}", estimator.srtt_ms());
}

#[test]
fn rto_is_restarted_from_ack_arrival() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let flow = w.flow_a;
    let peer_sequence = w.a.flow_sequence_numbers(&flow).unwrap().1 .0;
    let now = w.now;
    w.a.send(&flow, Bytes::from(vec![3_u8; 4000]), now).unwrap();
    let first = recovery_data(&mut w.a);
    let segment = first.iter().find(|out| out.payload_len > 0).unwrap();
    let sequence = segment.sequence;
    let length = segment.payload_len;
    let deadline = w.a.flow_rto_deadline(&flow).unwrap();
    w.a.advance_time(deadline);
    let rto_output = recovery_data(&mut w.a);
    let echo = rto_output.iter().filter(|out| out.sequence == sequence && out.payload_len > 0)
        .map(|out| out.timestamp).next_back().unwrap_or(0);
    let ack_now = deadline + 30;
    inject_recovery_ack(&mut w.a, flow, peer_sequence, sequence.wrapping_add(length as u32),
        ack_now as u32, echo, ack_now);
    w.a.advance_time(ack_now);
    let diagnostics = w.a.flow_diagnostics();
    let rto = diagnostics[0].split(" rto=").nth(1).and_then(|tail| tail.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok()).expect("current RTO");
    assert_eq!(w.a.flow_rto_deadline(&flow), Some(ack_now + rto));
}



#[test]
fn closed_flow_does_not_emit_a_delayed_ack() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let flow = w.flow_b;
    let (_, rcv) = w.b.flow_sequence_numbers(&flow).unwrap();
    let now = w.now;
    let options = TcpFingerprintProfile::default().encode_ack_options(true, true, now as u32, 0, &[]).unwrap();
    w.b.handle_packet(&seg(flow.remote, flow.local, rcv.0, 0, ACK.union(PSH), options.as_slice(), b"hi"), now);
    let _ = recovery_data(&mut w.b);
    w.b.handle_packet(&seg(flow.remote, flow.local, rcv.0 + 2, 0, RST, options.as_slice(), &[]), now);
    let _ = recovery_data(&mut w.b);
    w.b.advance_time(now + 100);
    assert!(recovery_data(&mut w.b).is_empty());
}

#[test]
fn graceful_close_queues_only_one_peer_closed_per_side() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.a.close(&w.flow_a, w.now).unwrap();
    w.run_for(50);
    w.b.close(&w.flow_b, w.now).unwrap();
    w.run_for(50);
    let count_a = std::iter::from_fn(|| w.a.poll_event()).filter(|event| matches!(event, ShardEvent::PeerClosed(_))).count();
    let count_b = std::iter::from_fn(|| w.b.poll_event()).filter(|event| matches!(event, ShardEvent::PeerClosed(_))).count();
    assert!(count_a <= 1 && count_b <= 1, "duplicate PeerClosed events: a={count_a} b={count_b}");
}

#[test]
fn time_wait_is_restarted_by_retransmitted_fin_and_long_deadlines_are_scheduled() {
    let config = ShardConfig { time_wait_ms: 20_000_000, ..ShardConfig::default() };
    let mut w = SimWorld::connect(config);
    w.b.close(&w.flow_b, w.now).unwrap();
    w.run_for(50);
    w.a.close(&w.flow_a, w.now).unwrap();
    w.run_for(50);
    assert_eq!(w.b.time_wait_count(), 1);
    let now = w.now;
    let fin = w.wire_ab.iter().find(|packet| parse(packet).is_some_and(|tcp| tcp.flags & TcpFlags::FIN.0 != 0)).unwrap();
    w.b.handle_packet(fin, now);
    assert_eq!(w.b.next_timer_deadline(), Some(now + 20_000_000));
    w.b.advance_time(now + 20_000_000);
    assert_eq!(w.b.time_wait_count(), 0);
}

#[test]
fn two_out_of_window_resets_are_rate_limited_to_one_challenge_ack() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let (_, rcv) = w.b.flow_sequence_numbers(&w.flow_b).unwrap();
    let now = w.now;
    let options = TcpFingerprintProfile::default().encode_ack_options(true, true, now as u32, 0, &[]).unwrap();
    for _ in 0..2 {
        w.b.handle_packet(&seg(w.flow_b.remote, w.flow_b.local, rcv.0 + 1000, 0, RST, options.as_slice(), &[]), now);
    }
    let replies = recovery_data(&mut w.b);
    assert_eq!(replies.len(), 1);
}

#[test]
fn multicast_source_cannot_trigger_a_tcp_reset() {
    let source = IpEndpoint::new(IpAddress::V4([224, 0, 0, 1]), 4444);
    let destination = endpoint([10, 0, 0, 2], 80);
    let mut shard = NetstackShard::new(ShardConfig::default());
    shard.handle_packet(&seg(source, destination, 1, 0, SYN, &[], &[]), 1);
    assert!(drain(&mut shard).is_empty());
}




fn seg_with_window(
    src: IpEndpoint, dst: IpEndpoint, seq: u32, ack: u32, flags: TcpFlags, window: u16, options: &[u8],
) -> Vec<u8> {
    let tcp = write_tcp(src.address, dst.address, &TcpWrite {
        source_port: src.port, destination_port: dst.port, sequence: seq, acknowledgment: ack,
        flags, window, urgent_pointer: 0, options, payload: &[],
    }).unwrap();
    write_ip_packet(&IpHeader {
        source: src.address, destination: dst.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).unwrap()
}

#[test]
fn stale_window_update_cannot_move_the_peer_window_forward() {
    let mut w = SimWorld::connect(ShardConfig::default());
    let flow = w.flow_b;
    let (_, rcv) = w.b.flow_sequence_numbers(&flow).unwrap();
    w.b.send(&flow, Bytes::from(vec![0x41; 100]), w.now).unwrap();
    let acknowledgment = w.b.flow_sequence_numbers(&flow).unwrap().0.0 - 100;
    let now = w.now;
    let options = TcpFingerprintProfile::default().encode_ack_options(true, true, now as u32, 0, &[]).unwrap();
    let valid = seg_with_window(flow.remote, flow.local, rcv.0, acknowledgment, ACK, 1024, options.as_slice());
    let stale = seg_with_window(flow.remote, flow.local, rcv.0.wrapping_sub(1), acknowledgment, ACK, 4096, options.as_slice());
    w.b.handle_packet(&valid, now);
    let updated = w.b.peer_window(&flow).unwrap();
    w.b.handle_packet(&stale, now);
    assert_eq!(w.b.peer_window(&flow), Some(updated));
    // Pure window update at the same (SEG.SEQ, SEG.ACK) while data is still in flight must open peer_window.
    let larger = seg_with_window(flow.remote, flow.local, rcv.0, acknowledgment, ACK, 2048, options.as_slice());
    w.b.handle_packet(&larger, now + 1);
    assert!(w.b.peer_window(&flow).unwrap() > updated);
}

#[test]
fn peer_window_scales_even_when_peer_isn_is_behind_local_isn() {
    let server = endpoint([10, 0, 0, 2], 443);
    let mut shard = NetstackShard::new(ShardConfig::default());
    shard.listen(server, TcpFingerprintProfile::default());
    // Test peer ISNs across all 4 quadrants of the u32 ring so at least half are
    // modularly behind the server's SipHash ISN.
    for (idx, peer_isn) in [0x0000_1000_u32, 0x4000_1000, 0x8000_1000, 0xc000_1000].into_iter().enumerate() {
        let src = endpoint([10, 0, 0, 1], 40000 + idx as u16);
        let syn_opts = [2, 4, 5, 0xb4, 3, 3, 8, 1];
        shard.handle_packet(&seg_with_window(src, server, peer_isn, 0, SYN, 65_535, &syn_opts), 10);
        let syn_ack = drain(&mut shard).into_iter().find(|p| p.flags & TcpFlags::SYN.0 != 0).unwrap();
        let flow = FlowTuple { local: server, remote: src };
        shard.handle_packet(
            &seg_with_window(src, server, peer_isn.wrapping_add(1), syn_ack.seq.wrapping_add(1), ACK, 1024, &[]),
            20,
        );
        assert_eq!(shard.peer_window(&flow), Some(1024 << 8));
    }
}

#[test]
fn initial_flight_with_timestamps_does_not_emit_a_runt_segment() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.a.send(&w.flow_a, Bytes::from(vec![0x5a; 16 * 1024]), w.now).unwrap();
    let flight: Vec<Out> = drain(&mut w.a).into_iter().filter(|p| p.len > 0).collect();
    assert_eq!(flight.len(), 10);
    assert!(flight.iter().all(|p| p.len == 1448 && p.ip_len == 1500));
}


#[test]
fn a_delayed_fin_from_a_previous_connection_keeps_the_current_time_wait_deadline() {
    let config = ShardConfig { time_wait_ms: 60_000, ..ShardConfig::default() };
    let close = |mut world: SimWorld| {
        world.b.close(&world.flow_b, world.now).unwrap();
        world.run_for(20);
        world.a.close(&world.flow_a, world.now).unwrap();
        world.run_for(20);
        world
    };
    let previous = close(SimWorld::connect_with_isn(config.clone(), SeqNum(100), TcpFingerprintProfile::default()));
    let mut current = close(SimWorld::connect(config));
    let deadline = current.b.next_timer_deadline().unwrap();
    let old_fin = previous.wire_ab.iter().find(|frame| parse(frame).is_some_and(|tcp| tcp.flags & TcpFlags::FIN.0 != 0)).unwrap();
    current.b.handle_packet(old_fin, deadline - 10);
    assert_eq!(current.b.next_timer_deadline(), Some(deadline));
    current.b.advance_time(deadline);
    assert_eq!(current.b.time_wait_count(), 0);
}

#[test]
fn time_wait_fin_at_expiry_is_independent_of_rx_and_timer_poll_order() {
    const LIFETIME: u64 = 300;
    for offset in [0, 1, 2] {
        for timer_first in [false, true] {
            let mut w = SimWorld::connect(ShardConfig { time_wait_ms: LIFETIME, ..ShardConfig::default() });
            w.b.close(&w.flow_b, w.now).unwrap();
            w.run_for(50);
            w.a.close(&w.flow_a, w.now).unwrap();
            w.run_for(50);
            let deadline = w.b.next_timer_deadline().unwrap();
            let now = deadline - 1 + offset;
            let fin = w.wire_ab.iter().find(|p| parse(p).is_some_and(|tcp| tcp.flags & TcpFlags::FIN.0 != 0)).unwrap();
            let metrics = w.b.metrics();
            if timer_first { w.b.advance_time(now); }
            w.b.handle_packet(fin, now);
            w.b.advance_time(now);
            let reply = w.b.poll_outbound().unwrap();
            let flags = parse(&reply).unwrap().flags;
            if offset == 0 {
                assert_eq!(flags, TcpFlags::ACK.0);
                assert_eq!(w.b.next_timer_deadline(), Some(now + LIFETIME));
                assert_eq!(metrics.snapshot().time_wait_flows, 1);
            } else {
                assert_ne!(flags & TcpFlags::RST.0, 0, "deadline={deadline} now={now} timer_first={timer_first}");
                assert_eq!(w.b.next_timer_deadline(), None);
                assert_eq!(metrics.snapshot().time_wait_flows, 0);
            }
        }
    }
}
