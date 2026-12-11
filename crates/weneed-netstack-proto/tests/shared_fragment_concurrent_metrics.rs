// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared ingress accounts for each physical fragment across safe concurrent callers.
use std::sync::Barrier;

use weneed_netstack_proto::wire::fragment::SharedFragmentReassembler;
use weneed_netstack_proto::wire::ip::write_ipv6_fragment;
use weneed_netstack_proto::wire::transport::write_udp;
use weneed_netstack_proto::wire::{IpAddress, IpPacket};
use weneed_netstack_proto::{NetstackShard, ShardConfig};

#[test]
fn shared_fragment_dispatch_keeps_exact_concurrent_packet_and_byte_counts() {
    const CALLERS: usize = 8;
    const ROUNDS: usize = 1_024;
    let config = ShardConfig::default();
    let shard = NetstackShard::new(config.clone());
    let fragments = SharedFragmentReassembler::new(config.fragment, &config.budget, shard.governor());
    let source = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let destination = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let transport = write_udp(IpAddress::V6(source), IpAddress::V6(destination), 20_000, 30_000, &[0x5a; 24]).unwrap();
    let barrier = Barrier::new(CALLERS);
    std::thread::scope(|scope| {
        for caller in 0..CALLERS {
            let shard = &shard;
            let fragments = &fragments;
            let transport = &transport;
            let barrier = &barrier;
            scope.spawn(move || {
                let id = u32::try_from(caller + 1).unwrap();
                let first = write_ipv6_fragment(source, destination, id, 17, 0, true, &transport[..16]).unwrap();
                let last = write_ipv6_fragment(source, destination, id, 17, 16, false, &transport[16..]).unwrap();
                let first_packet = IpPacket::parse(&first).unwrap();
                let last_packet = IpPacket::parse(&last).unwrap();
                let mut intact = true;
                for round in 0..ROUNDS {
                    let now = u64::try_from(round).unwrap();
                    barrier.wait();
                    intact &= shard.reassemble_shared_for_dispatch(fragments, &first_packet, first.len(), now).0.is_none();
                    barrier.wait();
                    intact &= shard.reassemble_shared_for_dispatch(fragments, &last_packet, last.len(), now)
                        .0.is_some_and(|completed| &completed.1[..] == transport.as_slice());
                }
                // Complete every barrier before reporting a content mismatch.
                assert!(intact, "every concurrent datagram must reassemble byte-for-byte");
            });
        }
    });
    let snapshot = shard.metrics_snapshot();
    let datagrams = u64::try_from(CALLERS * ROUNDS).unwrap();
    assert_eq!(snapshot.packets_rx, 2 * datagrams, "every physical fragment must be counted once");
    assert_eq!(snapshot.bytes_rx, (96 + u64::try_from(transport.len()).unwrap()) * datagrams,
        "every physical IPv6 and Fragment header is part of its wire length");
    assert_eq!((snapshot.malformed_dropped, snapshot.resource_dropped), (0, 0));
    assert_eq!(shard.governor().used(), 0);
}
