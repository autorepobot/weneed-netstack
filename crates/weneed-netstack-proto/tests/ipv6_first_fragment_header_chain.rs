// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 8200 section 4.5: every IPv6 first fragment carries the complete header chain.

use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::wire::fragment::SharedFragmentReassembler;
use weneed_netstack_proto::wire::ip::write_ipv6_fragment;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpWrite, write_icmp, write_tcp, write_udp};
use weneed_netstack_proto::wire::{FragmentReassembler, FragmentReassemblyConfig, IpAddress, IpPacket};
use weneed_netstack_proto::{IpEndpoint, NetstackShard, ShardConfig};

const SOURCE: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DESTINATION: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn transport(protocol: u8, options: &[u8]) -> Vec<u8> {
    let (source, destination) = (IpAddress::V6(SOURCE), IpAddress::V6(DESTINATION));
    match protocol {
        6 => write_tcp(source, destination, &TcpWrite {
            source_port: 1234, destination_port: 5678, sequence: 12345, acknowledgment: 0,
            flags: TcpFlags::SYN, window: 4096, urgent_pointer: 0, options,
            payload: &[42; 32],
        }).unwrap(),
        17 => write_udp(source, destination, 1234, 5678, &[42; 32]).unwrap(),
        58 => write_icmp(source, destination, 128, 0, [0; 4], &[42; 32]).unwrap(),
        _ => unreachable!(),
    }
}

fn frame(protocol: u8, offset: usize, more: bool, content: &[u8]) -> Vec<u8> {
    write_ipv6_fragment(SOURCE, DESTINATION, 17, protocol, offset, more, content).unwrap()
}

fn assert_first_rejected(protocol: u8, content: &[u8], cut: usize) {
    let first = frame(protocol, 0, true, &content[..cut]);
    let first = IpPacket::parse(&first).unwrap();
    let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
    assert_eq!(table.ingest(&first, 0), None, "protocol={protocol}, cut={cut}");
    assert_eq!(table.buffered_bytes(), 0);
    assert_eq!(table.stats().malformed_dropped, 1);

    let governor = MemoryGovernor::new(4096);
    let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
        &NetstackBudgetConfig::mobile(), &governor);
    let shard = NetstackShard::new(ShardConfig::default());
    assert!(shard.reassemble_shared_for_dispatch(&bucket, &first, 48 + cut, 0).0.is_none());
    assert_eq!(governor.used(), 0, "invalid first header must not pin shared credit");
    assert_eq!(bucket.next_expiration(), None);
}

#[test]
fn ipv6_first_fragment_rejects_split_tcp_fixed_header_and_options() {
    let plain = transport(6, &[]);
    for cut in [8, 16] { assert_first_rejected(6, &plain, cut); }
    let options = transport(6, &[1; 20]);
    for cut in [24, 32] { assert_first_rejected(6, &options, cut); }
}

#[test]
fn ipv6_first_fragment_rejects_split_destination_header_and_missing_upper_header() {
    for upper in [6, 17, 58] {
        let mut content = vec![upper, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        content.extend_from_slice(&transport(upper, &[]));
        assert_first_rejected(60, &content, 8);
        assert_first_rejected(60, &content, 16);
    }
}

#[test]
fn fragmented_headers_do_not_reach_transport_on_local_or_shared_ingress() {
    for upper in [6, 17, 58] {
        let mut content = vec![upper, 0, 1, 4, 0, 0, 0, 0];
        content.extend_from_slice(&transport(upper, &[]));
        let frames = [frame(60, 0, true, &content[..8]), frame(60, 8, false, &content[8..])];
        for reverse in [false, true] {
            for use_shared in [false, true] {
                let mut shard = NetstackShard::new(ShardConfig::default());
                if upper == 6 {
                    assert!(shard.listen(IpEndpoint::new(IpAddress::V6(DESTINATION), 5678), TcpFingerprintProfile::default()));
                }
                let governor = MemoryGovernor::new(4096);
                let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
                    &NetstackBudgetConfig::mobile(), &governor);
                for index in if reverse { [1, 0] } else { [0, 1] } {
                    let bytes = &frames[index];
                    if use_shared {
                        let packet = IpPacket::parse(bytes).unwrap();
                        if let Some((header, payload)) = shard.reassemble_shared_for_dispatch(&bucket, &packet, bytes.len(), 0).0 {
                            shard.handle_reassembled_transport(&header, payload, 0);
                        }
                    } else { shard.handle_packet(bytes, 0); }
                }
                assert!(shard.poll_event().is_none(), "upper={upper}, reverse={reverse}, shared={use_shared}");
                assert!(shard.poll_outbound().is_none(), "split TCP header must not elicit SYN-ACK");
                bucket.clear();
                assert_eq!(governor.used(), 0);
            }
        }
    }
}

#[test]
fn complete_first_headers_and_atomic_fragments_remain_accepted() {
    for upper in [6, 17, 58] {
        let mut content = vec![upper, 0, 1, 4, 0, 0, 0, 0];
        let options = if upper == 6 { &[1; 20][..] } else { &[][..] };
        content.extend_from_slice(&transport(upper, options));
        let cut = if upper == 6 { 48 } else { 16 };
        for reverse in [false, true] {
            let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
            let frames = [frame(60, 0, true, &content[..cut]), frame(60, cut, false, &content[cut..])];
            for (step, index) in (if reverse { [1, 0] } else { [0, 1] }).into_iter().enumerate() {
                let result = table.ingest(&IpPacket::parse(&frames[index]).unwrap(), 0);
                assert_eq!(result, if step == 0 { Some(None) } else { Some(Some(content.clone())) });
            }
            assert_eq!(table.buffered_bytes(), 0);
        }
        let atomic = frame(60, 0, false, &content);
        let parsed = IpPacket::parse(&atomic).unwrap();
        assert!(!parsed.is_fragment());
        assert_eq!(parsed.header.protocol, upper);
        assert_eq!(parsed.payload, &content[8..]);
    }
}

#[test]
fn seeded_first_fragment_cuts_obey_constructed_header_boundaries() {
    let seed = std::env::var("AUDIT_SEED").map_or(0x6ed3_21c5_4f08_9ab7, |value| {
        value.strip_prefix("0x").map_or_else(
            || value.parse::<u64>().unwrap(), |hex| u64::from_str_radix(hex, 16).unwrap())
    });
    let mut state = seed ^ 0x1cba_762e_54d8_f309;
    let mut next = |bound: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((value ^ (value >> 31)) % u64::try_from(bound).unwrap()).unwrap()
    };
    for case in 0..192 {
        let upper = [6, 17, 58][next(3)];
        let count = next(9);
        let options = vec![1; if upper == 6 { next(11) * 4 } else { 0 }];
        let mut content = Vec::new();
        for index in 0..count {
            content.extend_from_slice(&[if index + 1 == count { upper } else { 60 }, 0, 1, 4, 0, 0, 0, 0]);
        }
        content.extend_from_slice(&transport(upper, &options));
        let required = count * 8 + if upper == 6 { 20 + options.len() } else { 8 };
        let cut = (1 + next(content.len() / 8)) * 8;
        let protocol = if count == 0 { upper } else { 60 };
        let bytes = frame(protocol, 0, true, &content[..cut]);
        let packet = IpPacket::parse(&bytes).unwrap();
        let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
        let expected = (cut >= required).then_some(None);
        assert_eq!(table.ingest(&packet, 0), expected,
            "seed={seed:#x}, case={case}, upper={upper}, headers={count}, options={}, cut={cut}, required={required}", options.len());
        assert_eq!(table.buffered_bytes(), if cut >= required { cut } else { 0 });
        table.expire(60_000);
        assert_eq!(table.buffered_bytes(), 0);
    }
}
