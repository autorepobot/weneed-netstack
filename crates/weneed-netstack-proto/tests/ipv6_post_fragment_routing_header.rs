// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Routing headers retain their endpoint semantics after an IPv6 Fragment header.
//! RFC 8200 sections 4.1 and 4.4 apply to receiver order independently of the
//! recommended sender layout. Unknown Routing Types with Segments Left = 0
//! continue to the next header; incomplete first-fragment chains cannot reserve credit.

use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::wire::fragment::SharedFragmentReassembler;
use weneed_netstack_proto::wire::ip::{write_ip_packet, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment, TcpWrite, write_icmp, write_tcp, write_udp};
use weneed_netstack_proto::wire::{FragmentReassembler, FragmentReassemblyConfig, IcmpUnreachableKind,
    IpAddress, IpHeader, IpPacket, build_icmp_unreachable_reply};
use weneed_netstack_proto::{IpEndpoint, NetstackShard, ShardConfig, ShardEvent};

const SOURCE: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DESTINATION: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const BODY: &[u8] = b"routing receiver content with two separate fragments";

fn transport(protocol: u8, tcp_options: &[u8]) -> Vec<u8> {
    let (source, destination) = (IpAddress::V6(SOURCE), IpAddress::V6(DESTINATION));
    match protocol {
        6 => write_tcp(source, destination, &TcpWrite {
            source_port: 1234, destination_port: 5678, sequence: 12345, acknowledgment: 0,
            flags: TcpFlags::SYN, window: 4096, urgent_pointer: 0,
            options: tcp_options, payload: BODY,
        }).unwrap(),
        17 => write_udp(source, destination, 1234, 5678, BODY).unwrap(),
        58 => write_icmp(source, destination, 128, 0, [1, 2, 3, 4], BODY).unwrap(),
        _ => unreachable!(),
    }
}

fn chain_bytes(kinds: &[u8], protocol: u8, tcp_options: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    for (i, &kind) in kinds.iter().enumerate() {
        let next = kinds.get(i + 1).copied().unwrap_or(protocol);
        let bytes = if kind == 43 { [next, 0, 253, 0, 0, 0, 0, 0] }
            else { [next, 0, 1, 4, 0, 0, 0, 0] };
        content.extend_from_slice(&bytes);
    }
    content.extend_from_slice(&transport(protocol, tcp_options));
    content
}

fn frame(protocol: u8, offset: usize, more: bool, content: &[u8]) -> Vec<u8> {
    write_ipv6_fragment(SOURCE, DESTINATION, 0xa14d, protocol, offset, more, content).unwrap()
}

fn envelopes(next: u8, content: &[u8], cut: usize, form: usize) -> Vec<Vec<u8>> {
    match form {
        0 => vec![write_ip_packet(&IpHeader {
            source: IpAddress::V6(SOURCE), destination: IpAddress::V6(DESTINATION),
            protocol: next, hop_limit: 64, traffic_class: 0, identification: 0,
            dont_fragment: false, flow_label: 0,
        }, content).unwrap()],
        1 => vec![frame(next, 0, false, content)],
        _ => {
            let mut frames = vec![frame(next, 0, true, &content[..cut]),
                frame(next, cut, false, &content[cut..])];
            if form == 3 || form == 5 { frames.reverse(); }
            frames
        }
    }
}

fn delivers(protocol: u8, next: u8, content: &[u8], cut: usize, form: usize) -> bool {
    let mut shard = NetstackShard::new(ShardConfig::default());
    if protocol == 6 {
        assert!(shard.listen(IpEndpoint::new(IpAddress::V6(DESTINATION), 5678), TcpFingerprintProfile::default()));
    }
    let governor = MemoryGovernor::new(4096);
    let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
        &NetstackBudgetConfig::mobile(), &governor);
    for raw in envelopes(next, content, cut, form) {
        if form >= 4 {
            if let Some(packet) = IpPacket::parse(&raw)
                && let Some((header, payload)) = shard.reassemble_shared_for_dispatch(&bucket, &packet, raw.len(), 0).0 {
                shard.handle_reassembled_transport(&header, payload, 0);
            }
        } else { shard.handle_packet(&raw, 0); }
    }
    let _ = bucket.expire(60_000);
    assert_eq!(governor.used(), 0, "shared fragments must release all reservations");
    if protocol == 6 {
        return shard.poll_outbound().is_some_and(|raw| {
            let packet = IpPacket::parse(&raw).unwrap();
            let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true).unwrap();
            assert!(tcp.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
            true
        });
    }
    match shard.poll_event() {
        Some(ShardEvent::Udp { payload, .. }) => { assert_eq!(payload.as_ref(), BODY); protocol == 17 }
        Some(ShardEvent::Icmp { message_type, code, rest_of_header, body, .. }) => {
            assert_eq!((message_type, code, rest_of_header, body.as_ref()), (128, 0, [1, 2, 3, 4], BODY));
            protocol == 58
        }
        None => false,
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn zero_segments_routing_continues_in_atomic_and_reassembled_packets() {
    for protocol in [17, 58, 6] {
        for count in [1, 2, 8, 9] {
            for mixed in [false, true] {
                let kinds: Vec<_> = (0..count).map(|i| if mixed && i % 2 == 0 { 60 } else { 43 }).collect();
                let content = chain_bytes(&kinds, protocol, &[]);
                let cut = count * 8 + if protocol == 6 { 24 } else { 8 };
                for form in 0..6 {
                    assert_eq!(delivers(protocol, kinds[0], &content, cut, form), count <= 8,
                        "protocol={protocol}, count={count}, mixed={mixed}, form={form}");
                }
            }
        }
    }
}

fn first_fragment_rejects(next: u8, content: &[u8], cut: usize) {
    let raw = frame(next, 0, true, &content[..cut]);
    let packet = IpPacket::parse(&raw).unwrap();
    let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert_eq!(table.ingest(&packet, 0), None, "next={next}, cut={cut}");
    assert_eq!(table.buffered_bytes(), 0);
    assert_eq!(table.stats().malformed_dropped, 1);
    let governor = MemoryGovernor::new(4096);
    let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
        &NetstackBudgetConfig::mobile(), &governor);
    let shard = NetstackShard::new(ShardConfig::default());
    assert!(shard.reassemble_shared_for_dispatch(&bucket, &packet, raw.len(), 0).0.is_none());
    assert_eq!(governor.used(), 0);
    assert_eq!(bucket.next_expiration(), None);
}

#[test]
fn routing_first_fragments_validate_full_chain_before_reserving_credit() {
    for protocol in [17, 58, 6] {
        let content = chain_bytes(&[43], protocol, &[]);
        first_fragment_rejects(43, &content, 8);
        let mut long_routing = content.clone();
        long_routing[1] = 1;
        first_fragment_rejects(43, &long_routing, 8);
    }
    let content = chain_bytes(&[43], 6, &[1; 20]);
    for cut in [16, 24, 32, 40] { first_fragment_rejects(43, &content, cut); }
    let content = chain_bytes(&[60, 43, 60], 6, &[1; 20]);
    for cut in [8, 16, 24, 32, 40, 48, 56] { first_fragment_rejects(60, &content, cut); }
}

#[test]
fn routing_receive_changes_preserve_discard_and_hop_by_hop_boundaries() {
    for protocol in [17, 58, 6] {
        for form in 0..6 {
            let kinds = [43, 60];
            let content = chain_bytes(&kinds, protocol, &[]);
            let cut = 16 + if protocol == 6 { 24 } else { 8 };
            for left in [1, 255] {
                let mut altered = content.clone();
                altered[3] = left;
                assert!(!delivers(protocol, 43, &altered, cut, form));
            }
            let mut truncated = content.clone();
            truncated[1] = 255;
            assert!(!delivers(protocol, 43, &truncated, cut, form));
            for discard in [0x5e, 0x9e, 0xde] {
                let mut altered = content.clone();
                altered[10..16].copy_from_slice(&[discard, 2, 1, 2, 1, 0]);
                assert!(!delivers(protocol, 43, &altered, cut, form));
            }
            let content = chain_bytes(&[43, 0], protocol, &[]);
            assert!(!delivers(protocol, 43, &content, cut, form));
        }
    }
}

#[test]
fn icmp_quotes_after_routing_keep_error_suppression_and_pointer() {
    for kinds in [&[43][..], &[60, 43, 60, 43][..]] {
        for kind in [1, 128, 137] {
            let mut content = chain_bytes(kinds, 58, &[]);
            content.truncate(kinds.len() * 8);
            content.extend_from_slice(&write_icmp(IpAddress::V6(SOURCE), IpAddress::V6(DESTINATION),
                kind, 0, [1, 2, 3, 4], BODY).unwrap());
            for form in 0..3 {
                let raw = envelopes(kinds[0], &content, kinds.len() * 8 + 8, form).remove(0);
                let port = build_icmp_unreachable_reply(&raw, IcmpUnreachableKind::Port);
                let protocol = build_icmp_unreachable_reply(&raw, IcmpUnreachableKind::Protocol);
                assert_eq!(port.is_some(), kind == 128, "kind={kind}, form={form}");
                assert_eq!(protocol.is_some(), kind == 128);
                if let Some(reply) = port { assert_eq!(reply.body, raw); }
                if let Some(reply) = protocol {
                    let expected = 40 + (kinds.len() - 1) * 8 + if form == 0 { 0 } else { 8 };
                    assert_eq!((reply.message_type, reply.code), (4, 1));
                    assert_eq!(u32::from_be_bytes(reply.rest_of_header), u32::try_from(expected).unwrap());
                }
            }
        }
    }
}

#[test]
fn seeded_routing_chains_follow_receiver_order_and_header_boundaries() {
    let seed = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4434_5749, |v| {
        v.strip_prefix("0x").map_or_else(|| v.parse::<u64>().unwrap(), |v| u64::from_str_radix(v, 16).unwrap())
    });
    let mut state = seed ^ 0xb83d_2af0_1ec9_6475;
    let mut next = |bound: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut v = state;
        v = (v ^ (v >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        v = (v ^ (v >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((v ^ (v >> 31)) % u64::try_from(bound).unwrap()).unwrap()
    };
    for case in 0..192 {
        let protocol = [17, 58, 6][next(3)];
        let count = 1 + next(9);
        let kinds: Vec<_> = (0..count).map(|_| if next(2) == 0 { 43 } else { 60 }).collect();
        let options = vec![1; if protocol == 6 { 4 * next(11) } else { 0 }];
        let content = chain_bytes(&kinds, protocol, &options);
        let required = count * 8 + if protocol == 6 { 20 + options.len() } else { 8 };
        let cut = 8 * (1 + next(content.len() / 8));
        let form = next(6);
        let eligible = count <= 8 && (form < 2 || cut >= required);
        assert_eq!(delivers(protocol, kinds[0], &content, cut, form), eligible,
            "seed={seed:#x}, case={case}, protocol={protocol}, count={count}, cut={cut}, required={required}, form={form}");
    }
}
