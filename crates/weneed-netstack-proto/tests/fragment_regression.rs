// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wire-layer probes (L3 parse, reassembly, ICMP family, TCP options).
#![allow(clippy::option_option)]
#![allow(clippy::unwrap_used)]

use weneed_netstack_proto::wire::fragment::{FragmentReassembler, FragmentReassemblyConfig};
use weneed_netstack_proto::wire::ip::{write_ipv4_fragment, write_ipv6_fragment, IpPacket};

const S6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const D6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn v6(r: &mut FragmentReassembler, off: usize, more: bool, len: usize, now: u64) -> Option<Option<Vec<u8>>> {
    let raw = write_ipv6_fragment(S6, D6, 7, 17, off, more, &vec![0xab; len]).unwrap();
    let p = IpPacket::parse(&raw).unwrap();
    r.ingest(&p, now)
}

fn v4(r: &mut FragmentReassembler, id: u16, off: usize, more: bool, len: usize, now: u64) -> Option<Option<Vec<u8>>> {
    let raw = write_ipv4_fragment([10, 0, 0, 1], [10, 0, 0, 2], id, 17, off, more, &vec![0xcd; len]).unwrap();
    let p = IpPacket::parse(&raw).unwrap();
    r.ingest(&p, now)
}

// Empty non-final fragments are dropped as malformed instead of bypassing the byte cap.
#[test]
fn zero_length_non_final_fragments_are_dropped() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig { max_total_bytes: 8, max_entries: 1, ..Default::default() });
    let mut accepted = 0usize;
    for off in (0..65_536).step_by(8) {
        if matches!(v4(&mut r, 1, off, true, 0, 1), Some(None)) {
            accepted += 1;
        }
    }
    println!("accepted_empty_fragments={accepted} buffered_bytes={} stats={:?}", r.buffered_bytes(), r.stats());
    assert_eq!(accepted, 0);
    assert_eq!(r.buffered_bytes(), 0);
    assert_eq!(r.stats().malformed_dropped, 8192);
}

// RFC 5722: overlapping fragment C on [8,16) drops the whole datagram even after an empty fragment.
#[test]
fn empty_fragment_does_not_mask_real_overlap() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert!(matches!(v6(&mut r, 0, true, 16, 0), Some(None)));
    let b = v6(&mut r, 8, true, 0, 0);
    let c = v6(&mut r, 8, true, 16, 0);
    println!("overlap B={:?} C={:?} stats={:?}", b.as_ref().map(Option::is_some), c.as_ref().map(Option::is_some), r.stats());
    assert!(c.is_none(), "overlapping C must drop the datagram");
    assert_eq!(r.stats().overlap_dropped, 1);
    // control: same overlap without the empty fragment is detected
    let mut ctl = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert!(matches!(v6(&mut ctl, 0, true, 16, 0), Some(None)));
    assert!(v6(&mut ctl, 8, true, 16, 0).is_none());
    assert_eq!(ctl.stats().overlap_dropped, 1);
}

// Conflicting smaller final length drops the datagram as malformed.
#[test]
fn conflicting_last_fragment_is_rejected() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert!(matches!(v4(&mut r, 3, 0, true, 8, 0), Some(None)));
    assert!(matches!(v4(&mut r, 3, 24, false, 8, 0), Some(None)));
    let c = v4(&mut r, 3, 8, false, 8, 0);
    let d = v4(&mut r, 3, 16, true, 8, 0);
    println!("conflicting_terminal C={:?} D={:?} stats={:?}", c.as_ref().map(Option::is_some), d.as_ref().map(Option::is_some), r.stats());
    assert!(c.is_none(), "conflicting terminal must be rejected");
    assert!(r.stats().malformed_dropped >= 1);
}

// IPv4 reassembled payload exceeding 65535 - 20 is rejected.
#[test]
fn ipv4_reassembly_above_total_length_limit_is_rejected() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert!(matches!(v4(&mut r, 9, 0, true, 65_512, 0), Some(None)));
    let done = v4(&mut r, 9, 65_512, false, 23, 0);
    let len = done.flatten().map(|v| v.len());
    println!("reassembled_payload_len={len:?} (+20 header => {:?})", len.map(|l| l + 20));
    assert_eq!(len, None);
    assert!(r.stats().malformed_dropped >= 1);
}

// Exact duplicate fragment is tolerated without discarding the datagram.
#[test]
fn exact_duplicate_fragment_does_not_discard_datagram() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert!(matches!(v4(&mut r, 5, 0, true, 8, 0), Some(None)));
    let dup = v4(&mut r, 5, 0, true, 8, 0);
    let last = v4(&mut r, 5, 8, false, 8, 0);
    println!("duplicate dup={:?} last={:?}", dup.as_ref().map(Option::is_some), last.as_ref().map(Option::is_some));
    assert!(matches!(dup, Some(None)));
    assert!(matches!(last, Some(Some(_))));
}

// IPv4 reassembly timeout is refreshed by subsequent fragments.
#[test]
fn reassembly_timeout_refreshed_by_trickle() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig { timeout_ms: 100, ..Default::default() });
    assert!(matches!(v4(&mut r, 6, 0, true, 8, 0), Some(None)));
    for (i, t) in [90_u64, 180, 270, 360].into_iter().enumerate() {
        r.expire(t);
        let _ = v4(&mut r, 6, 16 + 8 * i, true, 8, t);
    }
    r.expire(400);
    println!("trickle timeouts={} buffered={}", r.stats().timeouts, r.buffered_bytes());
    assert_eq!(r.stats().timeouts, 0);
}

// IPv6 Destination Options extension header before UDP is walked.
#[test]
fn ipv6_destination_options_header_before_udp_is_walked() {
    let mut raw = vec![0x60, 0, 0, 0, 0, 16, 60, 64];
    raw.extend_from_slice(&S6);
    raw.extend_from_slice(&D6);
    raw.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]); // DestOpts, PadN
    raw.extend_from_slice(&[0x30, 0x39, 0x00, 0x35, 0, 8, 0, 0]); // UDP
    let p = IpPacket::parse(&raw).unwrap();
    println!("ipv6_dest_opts protocol={} payload_len={}", p.header.protocol, p.payload.len());
    assert_eq!(p.header.protocol, 17);
}


#[test]
fn ipv6_reassembly_expires_from_the_first_arriving_fragment() {
    let mut r = FragmentReassembler::new(FragmentReassemblyConfig { timeout_ms: 100, ..Default::default() });
    assert!(matches!(v6(&mut r, 0, true, 8, 0), Some(None)));
    assert!(matches!(v6(&mut r, 8, true, 8, 50), Some(None)));
    assert!(matches!(v6(&mut r, 16, true, 8, 90), Some(None)));
    r.expire(101);
    assert_eq!(r.stats().timeouts, 1);
    assert_eq!(r.buffered_bytes(), 0);
}


#[test]
fn ipv6_destination_options_after_fragment_reach_udp() {
    use weneed_netstack_proto::{NetstackShard, ShardConfig, ShardEvent};
    use weneed_netstack_proto::wire::{IpAddress, transport::write_udp};

    let mut sink = NetstackShard::new(ShardConfig::default());
    let body = b"UDP follows the final destination options";
    let udp = write_udp(IpAddress::V6(S6), IpAddress::V6(D6), 5001, 6001, body).unwrap();
    let fragmentable = [[17, 0, 1, 4, 0, 0, 0, 0].as_slice(), &udp].concat();
    for atomic in [false, true] {
        if atomic {
            let frame = write_ipv6_fragment(S6, D6, 2, 60, 0, false, &fragmentable).unwrap();
            sink.handle_packet(&frame, 3);
        } else {
            let (first, last) = fragmentable.split_at(32);
            for (offset, more, part) in [(32, false, last), (0, true, first)] {
                let frame = write_ipv6_fragment(S6, D6, 1, 60, offset, more, part).unwrap();
                sink.handle_packet(&frame, 2);
            }
        }
        let Some(ShardEvent::Udp { flow, payload }) = sink.poll_event() else { panic!("expected UDP delivery"); };
        assert_eq!((flow.remote.port, flow.local.port), (5001, 6001));
        assert_eq!(payload.as_ref(), body);
        assert!(sink.poll_event().is_none());
    }
}

#[test]
fn same_ipv4_id_is_independent_across_protocols() {
    let mut reassembly = FragmentReassembler::new(FragmentReassemblyConfig::default());
    for (proto, body) in [(1, 0x11), (17, 0x77)] {
        let first = write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], 43, proto, 0, true, &[body; 8]).unwrap();
        assert_eq!(reassembly.ingest(&IpPacket::parse(&first).unwrap(), 1), Some(None));
    }
    for (proto, body) in [(17, 0x77), (1, 0x11)] {
        let last = write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], 43, proto, 8, false, &[body; 8]).unwrap();
        let output = reassembly.ingest(&IpPacket::parse(&last).unwrap(), 2);
        assert_eq!(output, Some(Some(vec![body; 16])));
    }
}

#[test]
fn shard_enforces_first_fragment_header_overhead_for_ipv4_and_ipv6() {
    use weneed_netstack_proto::wire::{IpAddress, checksum::checksum_bytes, transport::write_udp};
    use weneed_netstack_proto::{NetstackShard, ShardConfig, ShardEvent};

    let v4_src = [192, 0, 2, 10];
    let v4_dst = [192, 0, 2, 20];
    let v4_frag = |id: u16, ihl: usize, offset: usize, more: bool, payload: &[u8]| {
        let total = u16::try_from(ihl + payload.len()).unwrap();
        let mut frame = vec![0_u8; ihl + payload.len()];
        frame[0] = 0x40 | u8::try_from(ihl / 4).unwrap();
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        frame[4..6].copy_from_slice(&id.to_be_bytes());
        let flags_off = (if more { 0x2000_u16 } else { 0 }) | u16::try_from(offset / 8).unwrap();
        frame[6..8].copy_from_slice(&flags_off.to_be_bytes());
        frame[8] = 64;
        frame[9] = 17;
        frame[12..16].copy_from_slice(&v4_src);
        frame[16..20].copy_from_slice(&v4_dst);
        let sum = checksum_bytes(&frame[..ihl]);
        frame[10..12].copy_from_slice(&sum.to_be_bytes());
        frame[ihl..].copy_from_slice(payload);
        frame
    };

    let v6_frag = |id: u32, pre_ext: usize, offset: usize, more: bool, payload: &[u8]| {
        let payload_len = u16::try_from(pre_ext + 8 + payload.len()).unwrap();
        let mut frame = vec![0_u8; 40 + pre_ext + 8 + payload.len()];
        frame[0] = 0x60;
        frame[4..6].copy_from_slice(&payload_len.to_be_bytes());
        frame[6] = if pre_ext == 0 { 44 } else { 0 };
        frame[7] = 64;
        frame[8..24].copy_from_slice(&S6);
        frame[24..40].copy_from_slice(&D6);
        if pre_ext != 0 {
            frame[40] = 44;
            frame[41] = u8::try_from((pre_ext / 8) - 1).unwrap();
        }
        let frag = 40 + pre_ext;
        frame[frag] = 17;
        let off_flags = u16::try_from(offset).unwrap() | u16::from(more);
        frame[frag + 2..frag + 4].copy_from_slice(&off_flags.to_be_bytes());
        frame[frag + 4..frag + 8].copy_from_slice(&id.to_be_bytes());
        frame[frag + 8..].copy_from_slice(payload);
        frame
    };

    let v4_udp_ok = write_udp(IpAddress::V4(v4_src), IpAddress::V4(v4_dst), 4001, 5001, &vec![0x5a; 65_503]).unwrap();
    let v4_udp_over = write_udp(IpAddress::V4(v4_src), IpAddress::V4(v4_dst), 4001, 5001, &vec![0x5a; 65_504]).unwrap();
    let v6_udp_ok = write_udp(IpAddress::V6(S6), IpAddress::V6(D6), 4002, 5002, &vec![0x7c; 65_519]).unwrap();
    let v6_udp_over = write_udp(IpAddress::V6(S6), IpAddress::V6(D6), 4002, 5002, &vec![0x7c; 65_520]).unwrap();

    for reverse in [false, true] {
        let mut shard = NetstackShard::new(ShardConfig::default());

        // IPv4 IHL=24: 65,511 B passes, 65,512 B drops.
        let (ipv4_exact_head, ipv4_exact_tail) = v4_udp_ok.split_at(65_504);
        let f1 = v4_frag(100, 24, 0, true, ipv4_exact_head);
        let f2 = v4_frag(100, 20, 65_504, false, ipv4_exact_tail);
        for frame in if reverse { [&f2, &f1] } else { [&f1, &f2] } {
            shard.handle_packet(frame, 1);
        }
        let Some(ShardEvent::Udp { flow, payload }) = shard.poll_event() else {
            panic!("expected exact-bound IPv4 UDP delivery");
        };
        assert_eq!((flow.remote.port, flow.local.port, payload.len()), (4001, 5001, 65_503));
        assert_eq!(shard.metrics_snapshot().memory_used, 0);

        let before = shard.metrics_snapshot().malformed_dropped;
        let (ipv4_over_head, ipv4_over_tail) = v4_udp_over.split_at(65_504);
        let f3 = v4_frag(101, 24, 0, true, ipv4_over_head);
        let f4 = v4_frag(101, 20, 65_504, false, ipv4_over_tail);
        for frame in if reverse { [&f4, &f3] } else { [&f3, &f4] } {
            shard.handle_packet(frame, 2);
        }
        assert!(shard.poll_event().is_none());
        assert_eq!(shard.metrics_snapshot().malformed_dropped, before + 1);
        assert_eq!(shard.metrics_snapshot().memory_used, 0);

        // IPv6 8 B pre-fragment extension: 65,527 B passes, 65,528 B drops.
        let (ipv6_exact_head, ipv6_exact_tail) = v6_udp_ok.split_at(65_512);
        let g1 = v6_frag(200, 8, 0, true, ipv6_exact_head);
        let g2 = v6_frag(200, 0, 65_512, false, ipv6_exact_tail);
        for frame in if reverse { [&g2, &g1] } else { [&g1, &g2] } {
            shard.handle_packet(frame, 3);
        }
        let Some(ShardEvent::Udp { flow, payload }) = shard.poll_event() else {
            panic!("expected exact-bound IPv6 UDP delivery");
        };
        assert_eq!((flow.remote.port, flow.local.port, payload.len()), (4002, 5002, 65_519));
        assert_eq!(shard.metrics_snapshot().memory_used, 0);

        let before = shard.metrics_snapshot().malformed_dropped;
        let (ipv6_over_head, ipv6_over_tail) = v6_udp_over.split_at(65_512);
        let g3 = v6_frag(201, 8, 0, true, ipv6_over_head);
        let g4 = v6_frag(201, 0, 65_512, false, ipv6_over_tail);
        for frame in if reverse { [&g4, &g3] } else { [&g3, &g4] } {
            shard.handle_packet(frame, 4);
        }
        assert!(shard.poll_event().is_none());
        assert_eq!(shard.metrics_snapshot().malformed_dropped, before + 1);
        assert_eq!(shard.metrics_snapshot().memory_used, 0);
    }
}
