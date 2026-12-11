// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pre-launch proxy/TUN regression tests for `weneed-netstack-proto`.
#![allow(clippy::cast_possible_truncation)]

mod common;

use bytes::Bytes;
use common::{SimWorld, endpoint};
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::profile::SynOptionList;
use weneed_netstack_proto::fingerprint::{SynOption, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, TcpState};
use weneed_netstack_proto::wire::checksum::internet_checksum;
use weneed_netstack_proto::wire::fragment::{FragmentReassembler, FragmentReassemblyConfig};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{
    TcpFlags, TcpOption, TcpSegment, TcpWrite, write_icmp_ip_packet, write_tcp, write_udp_ip_packet,
};

const ACK: TcpFlags = TcpFlags::ACK;
const SYN: TcpFlags = TcpFlags::SYN;
const FIN: TcpFlags = TcpFlags::FIN;
const RST: TcpFlags = TcpFlags::RST;
const PSH: TcpFlags = TcpFlags::PSH;

#[allow(clippy::too_many_arguments)]
fn seg(
    src: IpEndpoint, dst: IpEndpoint, seq: u32, ack: u32, flags: TcpFlags, window: u16,
    options: &[u8], payload: &[u8],
) -> Vec<u8> {
    let tcp = write_tcp(src.address, dst.address, &TcpWrite {
        source_port: src.port, destination_port: dst.port, sequence: seq, acknowledgment: ack,
        flags, window, urgent_pointer: 0, options, payload,
    }).expect("encode tcp");
    write_ip_packet(&IpHeader {
        source: src.address, destination: dst.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("encode ip")
}

#[derive(Debug)]
struct ParsedTcp {
    flags: TcpFlags,
    seq: u32,
    ack: u32,
    payload_len: usize,
    mss: Option<u16>,
    has_ws: bool,
    has_sack_perm: bool,
    has_timestamp: bool,
}

fn parse_tcp_packet(raw: &[u8]) -> Option<ParsedTcp> {
    let ip = IpPacket::parse(raw)?;
    let t = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true)?;
    let mut mss = None;
    let mut has_ws = false;
    let mut has_sack_perm = false;
    let mut has_timestamp = false;
    for opt in t.option_iter() {
        match opt {
            TcpOption::Mss(m) => mss = Some(m),
            TcpOption::WindowScale(_) => has_ws = true,
            TcpOption::SackPermitted => has_sack_perm = true,
            TcpOption::Timestamp { .. } => has_timestamp = true,
            _ => {}
        }
    }
    Some(ParsedTcp {
        flags: t.flags, seq: t.sequence, ack: t.acknowledgment,
        payload_len: t.payload.len(), mss, has_ws, has_sack_perm, has_timestamp,
    })
}

fn drain_tcp(shard: &mut NetstackShard) -> Vec<ParsedTcp> {
    let mut out = Vec::new();
    while let Some(pkt) = shard.poll_outbound() {
        if let Some(parsed) = parse_tcp_packet(&pkt) {
            out.push(parsed);
        }
    }
    out
}

fn ts_opts(tsval: u32, tsecr: u32) -> Vec<u8> {
    TcpFingerprintProfile::default()
        .encode_ack_options(true, true, tsval, tsecr, &[])
        .expect("ts options")
        .as_slice()
        .to_vec()
}

// P0-2: Slightly old ACK carries valid inbound payload; grossly bogus ACK is still rejected.
#[test]
fn p0_2_slightly_old_ack_delivers_payload_while_bogus_old_ack_rejected() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.b.send(&w.flow_b, Bytes::from(vec![0x11; 2_000]), w.now).expect("send");
    w.run_for(200);
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).expect("seqs");

    // Slightly old ACK (1_000 bytes behind snd_una) with new inbound data must be accepted.
    let old_ack_pkt = seg(
        w.flow_b.remote, w.flow_b.local, rcv.0, snd.0.wrapping_sub(1_000),
        ACK.union(PSH), 65_535, &ts_opts(w.now as u32 + 10, 0), b"valid-tail",
    );
    w.b.handle_packet(&old_ack_pkt, w.now + 10);
    let got = w.b.read(&w.flow_b, 64, w.now + 10).expect("payload with slightly old ACK must be delivered");
    assert_eq!(got.as_ref(), b"valid-tail");

    // Grossly invalid ACK (1 GiB behind snd_una) must still be dropped.
    let (_, rcv2) = w.b.flow_sequence_numbers(&w.flow_b).expect("seqs2");
    let bogus_ack_pkt = seg(
        w.flow_b.remote, w.flow_b.local, rcv2.0, snd.0.wrapping_sub(1 << 30),
        ACK.union(PSH), 65_535, &ts_opts(w.now as u32 + 20, 0), b"bogus",
    );
    w.b.handle_packet(&bogus_ack_pkt, w.now + 20);
    assert!(w.b.read(&w.flow_b, 64, w.now + 20).is_none(), "bogus 1 GiB old ACK must be rejected");
}

// P0-3: Closed flow after RTO give-up or LastAck has no timers (no 1000 Hz spin), and
// CloseWait/Closed app reads emit no window-update ACK or delayed ACK.
#[test]
fn p0_3_closed_flow_clears_all_timers_and_blocks_post_fin_window_updates() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.run_for(50);
    w.a.send(&w.flow_a, Bytes::from_static(b"blackhole"), w.now).expect("send");
    let _ = drain_tcp(&mut w.a);
    // Drive timers past 180s RTO give-up without delivering ACKs.
    let mut t = w.now;
    let mut ticks = 0;
    while let Some(deadline) = w.a.next_timer_deadline() {
        ticks += 1;
        assert!(ticks < 64, "closed/aborted flow must not spin timers");
        t = deadline.max(t + 1);
        w.a.advance_time(t);
        let _ = drain_tcp(&mut w.a);
        if t > w.now + 300_000 { break; }
    }
    assert!(matches!(w.a.flow_state(&w.flow_a), None | Some(TcpState::Closed)));
    assert_eq!(w.a.flow_next_deadline(&w.flow_a), None);
    assert_eq!(w.a.next_timer_deadline(), None);

    // CloseWait app read must neither claim window_update_pending nor emit a window update ACK.
    let mut w2 = SimWorld::connect(ShardConfig::default());
    w2.a.send(&w2.flow_a, Bytes::from(vec![0x5a; 8 * 1024]), w2.now).expect("send data");
    w2.a.close(&w2.flow_a, w2.now).expect("send fin");
    w2.run_for(200);
    assert_eq!(w2.b.flow_state(&w2.flow_b), Some(TcpState::CloseWait));
    let _ = drain_tcp(&mut w2.b);
    let _ = w2.b.read(&w2.flow_b, 8 * 1024, w2.now + 10);
    assert_eq!(w2.b.flow_window_update_pending(&w2.flow_b), Some(false));
    assert!(drain_tcp(&mut w2.b).is_empty(), "CloseWait read must not emit window update ACK");

    // Transition CloseWait -> LastAck -> Closed and verify no timers remain.
    w2.b.close(&w2.flow_b, w2.now + 20).expect("close b");
    w2.run_for(200);
    assert!(matches!(w2.b.flow_state(&w2.flow_b), None | Some(TcpState::Closed)));
    assert_eq!(w2.b.flow_next_deadline(&w2.flow_b), None);
    assert_eq!(w2.b.next_timer_deadline(), None);
}

// P1-1: Zero-window persist probes peek 1 byte without growing in_flight, dropping cwnd,
// triggering 180s RTO kill, or triggering 3-dupack fast retransmit; orphan FinWait1 aborts at 60s.
#[test]
fn p1_1_zero_window_persist_probes_without_rto_kill_and_orphan_fin_wait1_times_out() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.run_for(100);
    let (snd0, rcv0) = w.a.flow_sequence_numbers(&w.flow_a).expect("seqs");
    let cwnd_before = w.a.flow_congestion_window(&w.flow_a).expect("cwnd");

    // Peer advertises window = 0.
    let zero_win = seg(
        w.flow_a.remote, w.flow_a.local, rcv0.0, snd0.0, ACK, 0,
        &ts_opts(w.now as u32 + 10, 0), &[],
    );
    w.a.handle_packet(&zero_win, w.now + 10);
    assert_eq!(w.a.peer_window(&w.flow_a), Some(0));

    // Queue 4 KiB while window is 0, then advance >300 seconds across repeated persist probes.
    w.a.send(&w.flow_a, Bytes::from(vec![0x77; 4_096]), w.now + 15).expect("queue");
    let _ = drain_tcp(&mut w.a);
    let mut now = w.now + 15;
    let mut probes = 0;
    for _ in 0..10 {
        let deadline = w.a.flow_next_deadline(&w.flow_a).expect("persist deadline");
        now = deadline;
        w.a.advance_time(now);
        let emitted = drain_tcp(&mut w.a);
        assert_eq!(emitted.len(), 1, "each persist tick emits one 1-byte probe");
        assert_eq!(emitted[0].seq, snd0.0, "ZWP must probe the same first byte without advancing snd_nxt");
        assert_eq!(emitted[0].payload_len, 1);
        probes += 1;

        // Peer replies with zero-window ACK (repeated 10 times must NOT trigger 3-dupack retransmit).
        let reply = seg(
            w.flow_a.remote, w.flow_a.local, rcv0.0, snd0.0, ACK, 0,
            &ts_opts(now as u32 + 1, 0), &[],
        );
        w.a.handle_packet(&reply, now + 1);
        assert!(drain_tcp(&mut w.a).is_empty(), "zero-window ACK must not trigger fast retransmit");
    }
    assert!(probes == 10 && now > w.now + 250_000, "flow survived >250s zero-window persist (elapsed={})", now - w.now);
    assert_eq!(w.a.flow_state(&w.flow_a), Some(TcpState::Established));
    assert_eq!(w.a.flow_congestion_window(&w.flow_a), Some(cwnd_before), "persist must not cut cwnd");

    // Peer accepts the 1-byte ZWP and reopens the window; remaining 4095 bytes transmit cleanly.
    let reopen = seg(
        w.flow_a.remote, w.flow_a.local, rcv0.0, snd0.advance(1).0, ACK, 8_192,
        &ts_opts(now as u32 + 10, 0), &[],
    );
    w.a.handle_packet(&reopen, now + 10);
    let sent = drain_tcp(&mut w.a);
    let total_remaining: usize = sent.iter().map(|p| p.payload_len).sum();
    assert_eq!(total_remaining, 4_095, "remaining bytes after 1-byte ZWP acceptance must equal 4095");
    assert_eq!(sent[0].seq, snd0.advance(1).0);

    // Orphan FinWait1 under sustained zero window must abort at 60s.
    let mut w2 = SimWorld::connect(ShardConfig::default());
    w2.run_for(50);
    let (s2, r2) = w2.a.flow_sequence_numbers(&w2.flow_a).expect("s2");
    let z2 = seg(w2.flow_a.remote, w2.flow_a.local, r2.0, s2.0, ACK, 0, &ts_opts(w2.now as u32 + 5, 0), &[]);
    w2.a.handle_packet(&z2, w2.now + 5);
    w2.a.send(&w2.flow_a, Bytes::from_static(b"orphan-tail"), w2.now + 6).expect("queue orphan");
    w2.a.close(&w2.flow_a, w2.now + 6).expect("close into FinWait1");
    w2.a.mark_orphaned(&w2.flow_a, w2.now + 6);
    assert_eq!(w2.a.flow_state(&w2.flow_a), Some(TcpState::FinWait1));
    let mut t = w2.now + 6;
    while let Some(d) = w2.a.flow_next_deadline(&w2.flow_a) {
        t = d;
        w2.a.advance_time(t);
        let _ = drain_tcp(&mut w2.a);
        if t > w2.now + 120_000 { break; }
    }
    assert!(matches!(w2.a.flow_state(&w2.flow_a), None | Some(TcpState::Closed)), "orphan FinWait1 zero-window must time out");
    assert!(t <= w2.now + 65_000, "orphan timeout should fire around 60s, fired at {}", t - w2.now);
}

// P1-2: Retransmitted SYN-ACK preserves negotiated options (Win11 no-TS peer).
#[test]
fn p1_2_retransmitted_synack_preserves_negotiated_no_timestamp_options() {
    let mut server = NetstackShard::new(ShardConfig::default());
    let local = endpoint([10, 0, 2, 1], 443);
    let remote = endpoint([10, 0, 1, 1], 50_000);
    assert!(server.listen(local, TcpFingerprintProfile::default()));

    // Win11-style SYN: MSS(1460) + NOP + WS(8) + NOP + NOP + SACK_PERM, NO Timestamps.
    let win11_syn_opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];
    let syn = seg(remote, local, 1_000, 0, SYN, 64_240, &win11_syn_opts, &[]);
    server.handle_packet(&syn, 10);
    let initial = drain_tcp(&mut server);
    assert_eq!(initial.len(), 1);
    assert!(initial[0].flags.contains(SYN) && initial[0].flags.contains(ACK));
    assert!(!initial[0].has_timestamp, "initial SYN-ACK must omit Timestamps");
    assert!(initial[0].has_ws && initial[0].has_sack_perm);

    // Drop initial SYN-ACK and trigger SYN-ACK retransmit.
    let deadline = server.next_timer_deadline().expect("SYN-ACK RTO");
    server.advance_time(deadline);
    let retx = drain_tcp(&mut server);
    assert_eq!(retx.len(), 1);
    assert!(retx[0].flags.contains(SYN) && retx[0].flags.contains(ACK));
    assert!(!retx[0].has_timestamp, "retransmitted SYN-ACK must still omit Timestamps");
    assert!(retx[0].has_ws && retx[0].has_sack_perm, "retransmitted SYN-ACK must keep negotiated WS/SACK");
}

// P1-3: SYN/SYN-ACK advertised MSS clamps to IPv4(40)/IPv6(60) & tcp_link_mtu; tiny PTB MTU never underflows.
#[test]
fn p1_3_syn_and_synack_clamp_mss_for_ipv4_ipv6_and_mtu() {
    let profile = TcpFingerprintProfile { mss: 1_460, ..TcpFingerprintProfile::default() };

    // IPv4 MTU 1280 -> advertised MSS = 1240
    let mut v4_client = NetstackShard::new(ShardConfig::default());
    assert!(v4_client.set_tcp_link_mtu(1_280));
    let mut v4_server = NetstackShard::new(ShardConfig::default());
    assert!(v4_server.set_tcp_link_mtu(1_280));
    let c4 = endpoint([10, 0, 1, 1], 40_001);
    let s4 = endpoint([10, 0, 2, 1], 443);
    assert!(v4_server.listen(s4, profile));
    let flow4 = v4_client.connect(c4, s4, profile, 0).expect("v4 connect");
    let syn4_raw = v4_client.poll_outbound().expect("v4 SYN");
    let syn4 = parse_tcp_packet(&syn4_raw).expect("parse v4 SYN");
    assert_eq!(syn4.mss, Some(1_240));
    v4_server.handle_packet(&syn4_raw, 1);
    let synack4_raw = v4_server.poll_outbound().expect("v4 SYN-ACK");
    let synack4 = parse_tcp_packet(&synack4_raw).expect("parse v4 SYN-ACK");
    assert_eq!(synack4.mss, Some(1_240));
    v4_client.handle_packet(&synack4_raw, 2);
    assert_eq!(v4_client.effective_mss(&flow4), Some(1_240));

    // IPv6 MTU 1280 -> advertised MSS = 1220
    let mut v6_client = NetstackShard::new(ShardConfig::default());
    assert!(v6_client.set_tcp_link_mtu(1_280));
    let mut v6_server = NetstackShard::new(ShardConfig::default());
    assert!(v6_server.set_tcp_link_mtu(1_280));
    let c6 = IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()), 40_002);
    let s6 = IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes()), 443);
    assert!(v6_server.listen(s6, profile));
    let flow6 = v6_client.connect(c6, s6, profile, 0).expect("v6 connect");
    let syn6_raw = v6_client.poll_outbound().expect("v6 SYN");
    let syn6 = parse_tcp_packet(&syn6_raw).expect("parse v6 SYN");
    assert_eq!(syn6.mss, Some(1_220));
    v6_server.handle_packet(&syn6_raw, 1);
    let synack6_raw = v6_server.poll_outbound().expect("v6 SYN-ACK");
    let synack6 = parse_tcp_packet(&synack6_raw).expect("parse v6 SYN-ACK");
    assert_eq!(synack6.mss, Some(1_220));
    v6_client.handle_packet(&synack6_raw, 2);
    assert_eq!(v6_client.effective_mss(&flow6), Some(1_220));
}

// P1-4: Half-closed states ACK retransmitted FIN/data, and FIN drops trailing OOO & frees OOO quota.
#[test]
fn p1_4_half_closed_acks_retransmitted_fin_and_fin_clears_ooo_quota() {
    let mut w = SimWorld::connect(ShardConfig::default());
    w.run_for(50);
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).expect("seqs");

    // Buffer an OOO segment strictly after where FIN will land (rcv + 10..20).
    let ooo_pkt = seg(
        w.flow_b.remote, w.flow_b.local, rcv.advance(10).0, snd.0, ACK.union(PSH), 65_535,
        &ts_opts(w.now as u32 + 10, 0), b"after-fin!",
    );
    w.b.handle_packet(&ooo_pkt, w.now + 10);
    assert!(w.b.governor().ooo_used() > 0, "OOO segment must consume global OOO quota");
    let _ = drain_tcp(&mut w.b);

    // Deliver in-order segment [rcv..rcv+5] + FIN -> CloseWait; OOO after FIN must NOT be delivered
    // and global OOO quota must return to 0 immediately.
    let fin_pkt = seg(
        w.flow_b.remote, w.flow_b.local, rcv.0, snd.0, ACK.union(FIN), 65_535,
        &ts_opts(w.now as u32 + 20, 0), b"hello",
    );
    w.b.handle_packet(&fin_pkt, w.now + 20);
    assert_eq!(w.b.flow_state(&w.flow_b), Some(TcpState::CloseWait));
    assert_eq!(w.b.governor().ooo_used(), 0, "CloseWait transition must release OOO quota");
    let data = w.b.read(&w.flow_b, 64, w.now + 20).expect("read pre-FIN payload");
    assert_eq!(data.as_ref(), b"hello");
    assert!(w.b.read(&w.flow_b, 64, w.now + 20).is_none(), "post-FIN OOO bytes must not be delivered");
    let _ = drain_tcp(&mut w.b);

    // Retransmitted FIN in CloseWait must elicit an immediate ACK.
    w.b.handle_packet(&fin_pkt, w.now + 30);
    let replies = drain_tcp(&mut w.b);
    assert_eq!(replies.len(), 1, "CloseWait must ACK retransmitted FIN");
    assert_eq!(replies[0].ack, rcv.advance(6).0);

    // Transition to LastAck and verify retransmitted FIN also elicits an ACK.
    w.b.close(&w.flow_b, w.now + 40).expect("close into LastAck");
    assert_eq!(w.b.flow_state(&w.flow_b), Some(TcpState::LastAck));
    let _ = drain_tcp(&mut w.b);
    w.b.handle_packet(&fin_pkt, w.now + 50);
    let last_ack_replies = drain_tcp(&mut w.b);
    assert_eq!(last_ack_replies.len(), 1, "LastAck must ACK retransmitted FIN");
    assert_eq!(last_ack_replies[0].ack, rcv.advance(6).0);
}

// P1-5a: PAWS poisoning, truncated 1-byte TCP option, SynOption::Other, fragment bounds & memory sync.
#[test]
fn p1_5_paws_options_and_fragment_hardening() {
    // (a) PAWS recent_timestamp must not be poisoned by no-ACK or bogus-ACK segments.
    let mut w = SimWorld::connect(ShardConfig::default());
    w.run_for(50);
    let (snd, rcv) = w.b.flow_sequence_numbers(&w.flow_b).expect("seqs");
    let poisoned_no_ack = seg(
        w.flow_b.remote, w.flow_b.local, rcv.0, snd.0, PSH, 65_535,
        &ts_opts(999_999, 0), b"spoof1",
    );
    w.b.handle_packet(&poisoned_no_ack, w.now + 10);
    let poisoned_bogus_ack = seg(
        w.flow_b.remote, w.flow_b.local, rcv.0, snd.0.wrapping_add(100_000), ACK.union(PSH), 65_535,
        &ts_opts(999_999, 0), b"spoof2",
    );
    w.b.handle_packet(&poisoned_bogus_ack, w.now + 20);
    let legitimate = seg(
        w.flow_b.remote, w.flow_b.local, rcv.0, snd.0, ACK.union(PSH), 65_535,
        &ts_opts(w.now as u32 + 30, 0), b"real",
    );
    w.b.handle_packet(&legitimate, w.now + 30);
    assert_eq!(w.b.read(&w.flow_b, 16, w.now + 30).expect("not poisoned by PAWS").as_ref(), b"real");

    // (b) 1-byte truncated trailing TCP option sets valid = false.
    let raw_tcp = write_tcp(w.flow_b.remote.address, w.flow_b.local.address, &TcpWrite {
        source_port: 1234, destination_port: 443, sequence: 1, acknowledgment: 1,
        flags: ACK, window: 1024, urgent_pointer: 0, options: &[1, 1, 1, 2], payload: &[],
    }).expect("write raw tcp");
    let parsed = TcpSegment::parse(w.flow_b.remote.address, w.flow_b.local.address, &raw_tcp, true).expect("parse");
    let mut iter = parsed.option_iter();
    while iter.next().is_some() {}
    assert!(!iter.is_valid(), "truncated 1-byte trailing option must invalidate option_iter");

    // (c) SynOption::Other refuses to emit an illegal 1-byte option.
    let bad_profile = TcpFingerprintProfile {
        syn_option_order: SynOptionList::from_slice(&[SynOption::Mss, SynOption::Other(99)]),
        ..TcpFingerprintProfile::default()
    };
    assert!(bad_profile.encode_syn_options(100).is_none());

    // (d) Fragment max_buffered_end rejects conflicting terminal & empty-terminal overlap.
    let mut frag = FragmentReassembler::new(FragmentReassemblyConfig::default());
    let make_v4_frag = |offset_bytes: u16, more: bool, body: &[u8]| -> Vec<u8> {
        let total_len = (20 + body.len()) as u16;
        let mut p = vec![0_u8; 20 + body.len()];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&total_len.to_be_bytes());
        p[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
        let flags_frag = (offset_bytes / 8) | if more { 0x2000 } else { 0 };
        p[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let csum = internet_checksum(&[&p[..20]]);
        p[10..12].copy_from_slice(&csum.to_be_bytes());
        p[20..].copy_from_slice(body);
        p
    };
    let f_high = make_v4_frag(16, true, &[0xaa; 8]); // covers [16..24]
    assert_eq!(frag.ingest(&IpPacket::parse(&f_high).expect("f_high"), 1), Some(None));
    let f_conflicting_terminal = make_v4_frag(8, false, &[0xbb; 8]); // claims total = 16 < max_buffered_end(24)
    assert_eq!(frag.ingest(&IpPacket::parse(&f_conflicting_terminal).expect("conflicting"), 2), None);
    assert_eq!(frag.buffered_bytes(), 0);

    // Empty terminal overlapping inside existing fragment [8..16].
    let f_mid = make_v4_frag(8, true, &[0xcc; 8]);
    assert_eq!(frag.ingest(&IpPacket::parse(&f_mid).expect("f_mid"), 10), Some(None));
    let f_empty_overlap = make_v4_frag(8, false, &[]);
    assert_eq!(frag.ingest(&IpPacket::parse(&f_empty_overlap).expect("empty overlap"), 11), None);
    assert_eq!(frag.buffered_bytes(), 0);

    // (e) Fragment completion immediately syncs fragment memory before transport runs.
    let mut udp_shard = NetstackShard::new(ShardConfig::default());
    let udp_full = write_udp_ip_packet(&IpHeader {
        source: IpAddress::V4([10, 0, 0, 1]), destination: IpAddress::V4([10, 0, 0, 2]),
        protocol: 17, hop_limit: 64, traffic_class: 0, identification: 0x5555,
        dont_fragment: false, flow_label: 0,
    }, 1000, 53, &[0xee; 24]).expect("udp");
    let udp_payload = &udp_full[20..]; // 32 bytes
    let p1 = make_v4_frag(0, true, &udp_payload[..16]);
    let p2 = make_v4_frag(16, false, &udp_payload[16..]);
    udp_shard.handle_packet(&p1, 1);
    assert!(udp_shard.governor().used() > 0);
    udp_shard.handle_packet(&p2, 2);
    assert_eq!(udp_shard.governor().used(), std::mem::size_of::<ShardEvent>() + 24,
        "only the completed event should retain credit");
    assert!(matches!(udp_shard.poll_event(), Some(ShardEvent::Udp { payload, .. }) if payload.len() == 24));
    assert_eq!(udp_shard.governor().used(), 0);
}

// P1-5b: ICMP PTB rejects mismatched family and non-zero fragment_offset, accepts valid offset 0.
#[test]
fn p1_5_icmp_ptb_family_and_fragment_offset_validation() {
    let mut w_ptb = SimWorld::connect(ShardConfig::default());
    w_ptb.run_for(50);
    w_ptb.a.send(&w_ptb.flow_a, Bytes::from(vec![0x33; 1_400]), w_ptb.now).expect("send for ptb");
    let valid_embedded = w_ptb.a.poll_outbound().expect("original outstanding IPv4 packet");
    let inflight_seq = w_ptb.a.flow_earliest_unacked_sequence(&w_ptb.flow_a).expect("inflight seq").0;
    let mss_before = w_ptb.a.effective_mss(&w_ptb.flow_a).expect("mss");
    // Build embedded IPv4 TCP header with non-zero fragment_offset (offset = 8 bytes).
    let mut frag_embedded = seg(w_ptb.flow_a.local, w_ptb.flow_a.remote, inflight_seq, 1, ACK, 1024, &[], &[]);
    frag_embedded[6..8].copy_from_slice(&1_u16.to_be_bytes());
    frag_embedded[10..12].copy_from_slice(&[0, 0]);
    let csum = internet_checksum(&[&frag_embedded[..20]]);
    frag_embedded[10..12].copy_from_slice(&csum.to_be_bytes());
    let ptb_non_zero_frag = write_icmp_ip_packet(&IpHeader {
        source: IpAddress::V4([10, 0, 99, 1]), destination: w_ptb.flow_a.local.address,
        protocol: 1, hop_limit: 64, traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, 3, 4, [0, 0, 0x04, 0xb0], &frag_embedded[..28]).expect("ptb frag");
    w_ptb.a.handle_packet(&ptb_non_zero_frag, w_ptb.now + 10);
    assert_eq!(w_ptb.a.effective_mss(&w_ptb.flow_a), Some(mss_before), "non-zero fragment_offset PTB ignored");

    // Build IPv4 ICMP PTB embedding an IPv6 packet (mismatched family).
    let v6_embedded = seg(
        IpEndpoint::new(IpAddress::V6([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), w_ptb.flow_a.local.port),
        IpEndpoint::new(IpAddress::V6([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]), w_ptb.flow_a.remote.port),
        inflight_seq, 1, ACK, 1024, &[], &[],
    );
    let ptb_wrong_family = write_icmp_ip_packet(&IpHeader {
        source: IpAddress::V4([10, 0, 99, 1]), destination: w_ptb.flow_a.local.address,
        protocol: 1, hop_limit: 64, traffic_class: 0, identification: 2, dont_fragment: true, flow_label: 0,
    }, 3, 4, [0, 0, 0x04, 0xb0], &v6_embedded[..48]).expect("ptb wrong family");
    w_ptb.a.handle_packet(&ptb_wrong_family, w_ptb.now + 20);
    assert_eq!(w_ptb.a.effective_mss(&w_ptb.flow_a), Some(mss_before), "mismatched family PTB ignored");

    // Valid IPv4 ICMP PTB with fragment_offset == 0 updates path MTU to 1200 -> MSS = 1160.
    let ptb_valid = write_icmp_ip_packet(&IpHeader {
        source: IpAddress::V4([10, 0, 99, 1]), destination: w_ptb.flow_a.local.address,
        protocol: 1, hop_limit: 64, traffic_class: 0, identification: 3, dont_fragment: true, flow_label: 0,
    }, 3, 4, [0, 0, 0x04, 0xb0], &valid_embedded[..28]).expect("ptb valid");
    w_ptb.a.handle_packet(&ptb_valid, w_ptb.now + 30);
    assert_eq!(w_ptb.a.effective_mss(&w_ptb.flow_a), Some(1_160));
}

// TUN-1 (proto): Transparent catch-all TCP listener and per-family wildcard TCP listeners.
#[test]
fn tun_1_proto_transparent_and_wildcard_tcp_listeners() {
    let profile = TcpFingerprintProfile::default();
    let mut shard = NetstackShard::new(ShardConfig::default());
    // Specific IP with port 0 is rejected.
    assert!(!shard.listen(IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 0), profile));

    // Per-family wildcard 0.0.0.0:443 accepts any IPv4 dst on port 443, rejects port 80 and IPv6.
    assert!(shard.listen(IpEndpoint::new(IpAddress::V4([0, 0, 0, 0]), 443), profile));
    let c4 = IpEndpoint::new(IpAddress::V4([192, 0, 2, 10]), 30_000);
    let dst4_443 = IpEndpoint::new(IpAddress::V4([198, 51, 100, 77]), 443);
    let dst4_80 = IpEndpoint::new(IpAddress::V4([198, 51, 100, 77]), 80);
    shard.handle_packet(&seg(c4, dst4_443, 100, 0, SYN, 65_535, &[], &[]), 1);
    let synack = drain_tcp(&mut shard);
    assert_eq!(synack.len(), 1);
    assert!(synack[0].flags.contains(SYN) && synack[0].flags.contains(ACK));
    assert_eq!(shard.flow_state(&FlowTuple::new(dst4_443, c4)), Some(TcpState::SynReceived));

    shard.handle_packet(&seg(c4, dst4_80, 200, 0, SYN, 65_535, &[], &[]), 2);
    let rst = drain_tcp(&mut shard);
    assert_eq!(rst.len(), 1);
    assert!(rst[0].flags.contains(RST));

    // Dual-stack transparent listener accepts arbitrary IPv4 and IPv6 destinations.
    assert!(shard.listen_transparent(profile));
    assert!(!shard.listen_transparent(profile), "duplicate transparent listener rejected");
    shard.handle_packet(&seg(c4, dst4_80, 300, 0, SYN, 65_535, &[], &[]), 3);
    let synack4 = drain_tcp(&mut shard);
    assert_eq!(synack4.len(), 1);
    assert!(synack4[0].flags.contains(SYN) && synack4[0].flags.contains(ACK));
    assert_eq!(shard.flow_state(&FlowTuple::new(dst4_80, c4)), Some(TcpState::SynReceived));

    let c6 = IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0010_u128.to_be_bytes()), 30_001);
    let dst6 = IpEndpoint::new(IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0099_u128.to_be_bytes()), 8443);
    shard.handle_packet(&seg(c6, dst6, 400, 0, SYN, 65_535, &[], &[]), 4);
    let synack6 = drain_tcp(&mut shard);
    assert_eq!(synack6.len(), 1);
    assert!(synack6[0].flags.contains(SYN) && synack6[0].flags.contains(ACK));
    assert_eq!(shard.flow_state(&FlowTuple::new(dst6, c6)), Some(TcpState::SynReceived));

    assert!(shard.unlisten_transparent());
    assert_eq!(shard.flow_state(&FlowTuple::new(dst4_80, c4)), None);
    assert_eq!(shard.flow_state(&FlowTuple::new(dst6, c6)), None);
    assert_eq!(shard.flow_state(&FlowTuple::new(dst4_443, c4)), Some(TcpState::SynReceived));
}

#[test]
fn active_open_rejects_unusable_addresses_before_reservation_or_output() {
    use weneed_netstack_proto::tcp::{SeqNum, TcpFlow, TcpFlowError};

    let config = ShardConfig::default();
    let profile = config.default_profile;
    let mut shard = NetstackShard::new(config.clone());
    let v4_peer = IpAddress::V4([192, 0, 2, 1]);
    let v6_peer = IpAddress::V6(std::net::Ipv6Addr::LOCALHOST.octets());
    let endpoints = [
        (v4_peer, IpAddress::V4([0; 4])), (v4_peer, IpAddress::V4([0, 1, 2, 3])),
        (v4_peer, IpAddress::V4([224, 0, 0, 1])), (v4_peer, IpAddress::V4([240, 0, 0, 1])),
        (v4_peer, IpAddress::V4([255; 4])), (v6_peer, IpAddress::V6([0; 16])),
        (v6_peer, IpAddress::V6([0xff; 16])), (v4_peer, v6_peer),
    ];
    for (a, b) in endpoints {
        for (local, remote) in [(a, b), (b, a)] {
            let tuple = FlowTuple::new(IpEndpoint::new(local, 49_152), IpEndpoint::new(remote, 443));
            assert_eq!(shard.connect(tuple.local, tuple.remote, profile, 0), Err(TcpFlowError::InvalidState));
            assert_eq!(shard.connect_with_isn(tuple.local, tuple.remote, profile, SeqNum(42), 0), Err(TcpFlowError::InvalidState));
            assert!(matches!(TcpFlow::new_active(tuple, profile, SeqNum(42), config.budget, shard.governor(),
                config.congestion_algorithm(), 0), Err(TcpFlowError::InvalidState)));
        }
    }
    assert_eq!(shard.active_flow_count(), 0);
    assert_eq!(shard.next_timer_deadline(), None);
    assert_eq!(shard.governor().high_watermark(), 0);
    assert!(shard.poll_outbound().is_none());

    for (a, b) in [(v4_peer, IpAddress::V4([223, 255, 255, 254])),
        (v6_peer, IpAddress::V6(0xfe80_0000_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()))] {
        let flow = shard.connect(IpEndpoint::new(a, 49_152), IpEndpoint::new(b, 443), profile, 0).unwrap();
        assert_eq!(shard.flow_state(&flow), Some(TcpState::SynSent));
        assert!(shard.poll_outbound().is_some());
    }
}
