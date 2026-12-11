// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An exact repeated fragment must agree about whether it ends the datagram.

use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::wire::fragment::SharedFragmentReassembler;
use weneed_netstack_proto::wire::ip::{write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::write_udp;
use weneed_netstack_proto::wire::{FragmentReassembler, FragmentReassemblyConfig, IpAddress, IpPacket};
use weneed_netstack_proto::{NetstackShard, ShardConfig};

fn addresses(ipv6: bool) -> (IpAddress, IpAddress) {
    if ipv6 { (IpAddress::V6([1; 16]), IpAddress::V6([2; 16])) }
    else { (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])) }
}

fn frame(ipv6: bool, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
    if ipv6 { write_ipv6_fragment([1; 16], [2; 16], 42, 17, offset, more, payload).unwrap() }
    else { write_ipv4_fragment([192, 0, 2, 1], [198, 51, 100, 2], 42, 17, offset, more, payload).unwrap() }
}

#[test]
fn same_payload_with_conflicting_terminal_flag_retires_the_partial_datagram() {
    for ipv6 in [true, false] {
        for original_more in [false, true] {
            let bytes = [42; 8];
            let original = frame(ipv6, 8, original_more, &bytes);
            let changed = frame(ipv6, 8, !original_more, &bytes);
            let original = IpPacket::parse(&original).unwrap();
            let changed = IpPacket::parse(&changed).unwrap();
            let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
            assert_eq!(table.ingest(&original, 0), Some(None));
            assert_eq!(table.buffered_bytes(), 8);
            assert_eq!(table.ingest(&changed, 1), None,
                "ipv6={ipv6}, original_more={original_more}: changed terminal semantics are not an exact duplicate");
            assert_eq!(table.buffered_bytes(), 0);
            let governor = MemoryGovernor::new(4096);
            let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
                &NetstackBudgetConfig::mobile(), &governor);
            let shard = NetstackShard::new(ShardConfig::default());
            assert!(shard.reassemble_shared_for_dispatch(&bucket, &original, 56, 0).0.is_none());
            assert_eq!(governor.used(), 8);
            assert!(shard.reassemble_shared_for_dispatch(&bucket, &changed, 56, 1).0.is_none());
            assert_eq!(governor.used(), 0, "contradictory repeated fragments retire shared credit");
            assert_eq!(bucket.next_expiration(), None);
        }
    }
}

#[test]
fn truly_repeated_terminal_and_nonterminal_fragments_keep_reassembly_working() {
    for ipv6 in [false, true] {
        let (source, destination) = addresses(ipv6);
        let datagram = write_udp(source, destination, 1234, 5678, &[42; 16]).unwrap();
        let frames = [frame(ipv6, 0, true, &datagram[..8]),
            frame(ipv6, 8, true, &datagram[8..16]), frame(ipv6, 16, false, &datagram[16..])];
        for order in [[0, 1, 2], [2, 1, 0]] {
            let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
            for (step, index) in order.into_iter().enumerate() {
                let packet = IpPacket::parse(&frames[index]).unwrap();
                if step < 2 {
                    assert_eq!(table.ingest(&packet, 0), Some(None));
                    let before = table.buffered_bytes();
                    assert_eq!(table.ingest(&packet, 1), Some(None));
                    assert_eq!(table.buffered_bytes(), before);
                } else { assert_eq!(table.ingest(&packet, 2), Some(Some(datagram.clone()))); }
            }
            assert_eq!(table.buffered_bytes(), 0);
        }
        // A nonterminal chunk may end where a distinct empty terminal begins.
        // Its duplicate must remain nonterminal even after total length is known.
        let datagram = write_udp(source, destination, 1234, 5678, &[42; 8]).unwrap();
        let first = frame(ipv6, 0, true, &datagram[..8]);
        let middle = frame(ipv6, 8, true, &datagram[8..]);
        let terminal = frame(ipv6, 16, false, &[]);
        let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
        for raw in [&middle, &terminal, &middle, &terminal] {
            assert_eq!(table.ingest(&IpPacket::parse(raw).unwrap(), 1), Some(None));
            assert_eq!(table.buffered_bytes(), 8);
        }
        assert_eq!(table.ingest(&IpPacket::parse(&first).unwrap(), 2), Some(Some(datagram)));
        assert_eq!(table.buffered_bytes(), 0);

        // A distinct empty terminal must not erase an earlier nonempty terminal.
        let last = frame(ipv6, 8, false, &[42; 8]);
        let changed_last = frame(ipv6, 8, true, &[42; 8]);
        for order in [[&last, &terminal], [&terminal, &last]] {
            let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
            for raw in order {
                assert_eq!(table.ingest(&IpPacket::parse(raw).unwrap(), 1), Some(None));
            }
            assert_eq!(table.ingest(&IpPacket::parse(&last).unwrap(), 2), Some(None));
            assert_eq!(table.buffered_bytes(), 8);
            assert_eq!(table.ingest(&IpPacket::parse(&changed_last).unwrap(), 3), None);
            assert_eq!(table.buffered_bytes(), 0);
        }
    }
}

#[test]
fn seeded_duplicate_fragment_flags_match_terminal_and_credit_model() {
    let mut input = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4434_5446_u64, |value| {
        value.strip_prefix("0x").map_or_else(|| value.parse::<u64>().unwrap(),
            |hex| u64::from_str_radix(hex, 16).unwrap())
    });
    let mut next = || {
        input = input.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = input;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    };
    for case in 0..192 {
        let ipv6 = next() & 1 != 0;
        let original_more = next() & 1 != 0;
        let duplicate_more = next() & 1 != 0;
        let offset = 8 * (1 + usize::try_from(next() % 7).unwrap());
        let length = 8 * (1 + usize::try_from(next() % 4).unwrap());
        let bytes: Vec<u8> = (0..length).map(|_| next().to_le_bytes()[0]).collect();
        let original = frame(ipv6, offset, original_more, &bytes);
        let repeated = frame(ipv6, offset, duplicate_more, &bytes);
        let original_packet = IpPacket::parse(&original).unwrap();
        let repeated_packet = IpPacket::parse(&repeated).unwrap();
        let same = original_more == duplicate_more;
        let mut table = FragmentReassembler::new(FragmentReassemblyConfig::default());
        assert_eq!(table.ingest(&original_packet, 1), Some(None));
        assert_eq!(table.ingest(&repeated_packet, 2), if same { Some(None) } else { None }, "case {case}");
        assert_eq!(table.buffered_bytes(), if same { length } else { 0 }, "case {case}");
        let governor = MemoryGovernor::new(4096);
        let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
            &NetstackBudgetConfig::mobile(), &governor);
        let shard = NetstackShard::new(ShardConfig::default());
        assert!(shard.reassemble_shared_for_dispatch(&bucket, &original_packet, original.len(), 1).0.is_none());
        assert_eq!(governor.used(), length);
        assert!(shard.reassemble_shared_for_dispatch(&bucket, &repeated_packet, repeated.len(), 2).0.is_none());
        assert_eq!(governor.used(), if same { length } else { 0 }, "case {case}");
        assert_eq!(shard.metrics_snapshot().malformed_dropped, u64::from(!same), "case {case}");
        bucket.clear();
        assert_eq!(governor.used(), 0);
    }
}
