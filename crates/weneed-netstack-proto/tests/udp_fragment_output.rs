// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use weneed_netstack_proto::budget::MemoryGovernor;
use weneed_netstack_proto::fingerprint::{IpIdMode, TcpFingerprintProfile};
use weneed_netstack_proto::wire::transport::{UdpDatagram, udp_fragment_count};
use weneed_netstack_proto::wire::{FragmentReassembler, FragmentReassemblyConfig, IpAddress, IpPacket};
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig};

fn flow(ipv6: bool, port: u16) -> FlowTuple {
    let (source, destination) = if ipv6 {
        (IpAddress::V6([0x21; 16]), IpAddress::V6([0x22; 16]))
    } else {
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]))
    };
    FlowTuple::new(IpEndpoint::new(source, port), IpEndpoint::new(destination, 5353))
}

fn fragmenter(governor: &MemoryGovernor) -> NetstackShard {
    let profile = TcpFingerprintProfile { ipv4_id_mode: IpIdMode::PerFlowSequential, ..TcpFingerprintProfile::default() };
    NetstackShard::with_governor(ShardConfig {
        fragment_oversized_udp: true, default_profile: profile, ..ShardConfig::default()
    }, governor.clone())
}

fn interleave(ipv6: bool) {
    let budget = MemoryGovernor::new(1 << 20);
    let mut senders = [fragmenter(&budget), fragmenter(&budget)];
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
    let mut delivered = Vec::new();
    let values = [0xa1, 0xb2];
    for (n, sender) in senders.iter_mut().enumerate() {
        assert!(sender.set_tcp_link_mtu(1280));
        let port = 40_000 + u16::try_from(n).unwrap();
        assert!(sender.send_udp(flow(ipv6, port), &[values[n]; 2100]));
    }
    for _ in 0..2 {
        for sender in &mut senders {
            let frame = sender.poll_outbound().unwrap();
            let packet = IpPacket::parse(&frame).unwrap();
            if let Some(Some(body)) = reassembler.ingest(&packet, 0) {
                let udp = UdpDatagram::parse(packet.header.source, packet.header.destination, &body, true).unwrap();
                delivered.push((udp.source_port, udp.payload.to_vec()));
            }
        }
    }
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered, [(40_000, vec![values[0]; 2100]), (40_001, vec![values[1]; 2100])]);
    assert_eq!(budget.used(), 0);
}

#[test]
fn parallel_udp_ports_reassemble_independently_across_ipv4_queues() { interleave(false); }

#[test]
fn parallel_udp_ports_reassemble_independently_across_ipv6_queues() { interleave(true); }

#[test]
fn ipv6_fragment_budget_includes_the_first_udp_header_and_rolls_back() {
    let route = flow(true, 40_000);
    let payload = vec![0xa1; 2519];
    let required = payload.len() + 8 + 3 * NetstackShard::DATAGRAM_SEND_OVERHEAD;
    let b = MemoryGovernor::new(required - 1);
    let mut s = fragmenter(&b);
    assert!(s.set_tcp_link_mtu(1280));
    assert!(!s.send_udp(route, &payload));
    assert_eq!(s.pending_outbound_packets(), 0);
    assert_eq!(b.used(), 0);
}

#[test]
fn releasing_one_fragment_releases_only_its_own_bytes_and_queue_entry() {
    for ipv6 in [false, true] {
        let route = flow(ipv6, 40_000);
        let body = vec![0x77; 2519];
        let budget = MemoryGovernor::new(1 << 20);
        let mut sender = fragmenter(&budget);
        assert!(sender.set_tcp_link_mtu(1280));
        assert!(sender.send_udp(route, &body));
        let entry = NetstackShard::DATAGRAM_SEND_OVERHEAD - 48;
        while let Some((frame, _, Some(lease))) = sender.poll_outbound_for_device() {
            let charged = budget.used();
            assert_eq!(lease.reserved(), frame.len() + entry);
            drop(lease);
            assert_eq!(budget.used(), charged - frame.len() - entry);
        }
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn holding_only_a_short_fragment_does_not_retain_other_frames() {
    for ipv6 in [false, true] {
        let budget = MemoryGovernor::new(1 << 20);
        let mut sender = fragmenter(&budget);
        assert!(sender.set_tcp_link_mtu(1280));
        assert!(sender.send_udp(flow(ipv6, 40_000), &[0x77; 2519]));
        while sender.pending_outbound_packets() > 1 { drop(sender.poll_outbound_for_device()); }
        let (tail, _, _lease) = sender.poll_outbound_for_device().unwrap();
        assert!(tail.len() < 1280);
        assert!(tail.is_unique());
        let allocation: Vec<u8> = tail.into();
        assert_eq!(allocation.capacity(), allocation.len());
    }
}

#[test]
fn precharged_single_and_batch_honor_the_current_mtu_without_fragmentation() {
    let b = MemoryGovernor::new(1 << 20);
    let mut s = NetstackShard::with_governor(ShardConfig::default(), b.clone());
    let routes = [flow(false, 40_000), flow(true, 40_001)];
    let bytes = Bytes::from(vec![0x77; 1300]);
    for route in routes {
        let charge = b.try_charge(bytes.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
        assert!(!s.send_udp_precharged_with_mtu(route, &bytes, Some(1280), charge));
        assert_eq!(b.used(), 0);
    }
    assert!(s.set_tcp_link_mtu(1280));
    let charge = b.try_charge(4000).unwrap();
    assert_eq!(s.send_udp_batch_precharged(&[(routes[0], bytes.clone()), (routes[1], bytes)], None, charge), 0);
    assert_eq!(s.pending_outbound_packets(), 0);
    assert_eq!(b.used(), 0);
}

#[test]
fn fragmented_udp_round_trips_at_minimum_mtu_and_maximum_wire_lengths() {
    for ipv6 in [false, true] {
        let source = flow(ipv6, 40_000);
        let max_payload = if ipv6 { 65_527 } else { 65_507 };
        let minimum = if ipv6 { 56 } else { 28 };
        for mtu in [minimum, minimum + 7, 1280, 1500, u16::MAX] {
            let payload: Vec<_> = (0..max_payload).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let b = MemoryGovernor::new(4 << 20);
            let mut s = fragmenter(&b);
            let required = NetstackShard::udp_send_charge_bytes(source.local.address, payload.len(), Some(mtu), true).unwrap();
            let charge = b.try_charge(required).unwrap();
            assert!(s.send_udp_precharged_with_mtu(source, &payload, Some(mtu), charge));
            let count = udp_fragment_count(source.local.address, payload.len(), Some(mtu), true).unwrap();
            assert_eq!(s.pending_outbound_packets(), count);
            let mut span = Vec::new();
            for i in 0..count {
                let raw = s.poll_outbound().unwrap();
                let ip = IpPacket::parse(&raw).unwrap();
                assert!(raw.len() <= usize::from(mtu));
                assert_eq!(ip.fragment_offset, span.len());
                assert_eq!(ip.more_fragments, i + 1 < count);
                span.extend_from_slice(ip.payload);
            }
            let result = UdpDatagram::parse(source.local.address, source.remote.address, &span, true).unwrap();
            assert_eq!(result.payload, payload);
            assert_eq!(b.used(), 0);
        }
    }
}

fn send_through_entry(shard: &mut NetstackShard, route: FlowTuple, body: &Bytes, entry: usize) {
    if entry == 0 {
        assert!(shard.send_udp(route, body));
        return;
    }
    let required = NetstackShard::udp_send_charge_bytes(route.local.address, body.len(), Some(1280), true).unwrap();
    let credit = shard.governor().try_charge(required).unwrap();
    match entry {
        1 => assert!(shard.send_udp_precharged(route, body, credit)),
        2 => assert!(shard.send_udp_precharged_with_mtu(route, body, None, credit)),
        _ => assert_eq!(shard.send_udp_batch_precharged(&[(route, body.clone())], None, credit), 1),
    }
}

// One sender fits the packet on its outgoing link; only the downstream router
// fragments it. The other sender can fragment locally or use that router too.
fn receive_after_router_fragmentation(second_fragments_locally: bool) {
    use std::collections::BTreeSet;
    use weneed_netstack_proto::wire::ip::write_ipv4_fragment;
    let mut senders = [false, second_fragments_locally].map(|enabled| NetstackShard::new(ShardConfig {
        fragment_oversized_udp: enabled,
        default_profile: TcpFingerprintProfile {
            ipv4_df: false, ipv4_id_mode: IpIdMode::Zero, ..TcpFingerprintProfile::default()
        }, ..ShardConfig::default()
    }));
    assert!(senders[0].set_tcp_link_mtu(9000));
    assert!(senders[1].set_tcp_link_mtu(if second_fragments_locally { 1280 } else { 9000 }));
    let mut ids = BTreeSet::new();
    let mut expected = BTreeSet::new();
    let mut delivered = BTreeSet::new();
    let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig::default());
    for api in 0..4 {
        let mut queues = [Vec::new(), Vec::new()];
        for (i, (sender, frames)) in senders.iter_mut().zip(&mut queues).enumerate() {
            let port = 40_000 + u16::try_from(api * 2 + i).unwrap();
            let route = flow(false, port);
            let body = Bytes::from(vec![port.to_be_bytes()[1]; 2100]);
            expected.insert((port, body.to_vec()));
            send_through_entry(sender, route, &body, api);
            while let Some(raw) = sender.poll_outbound() {
                let wire = IpPacket::parse(&raw).unwrap();
                if wire.fragment_offset == 0 {
                    assert!(ids.insert(wire.fragment_id), "non-atomic IPv4 ID reused");
                }
                if wire.is_fragment() {
                    frames.push(raw);
                } else {
                    assert!(!wire.header.dont_fragment);
                    let count = wire.payload.len().div_ceil(1256);
                    for (part, chunk) in wire.payload.chunks(1256).enumerate() {
                        let frag = write_ipv4_fragment([192,0,2,1], [192,0,2,2],
                            u16::try_from(wire.header.identification).unwrap(), 17,
                            part * 1256, part + 1 < count, chunk).unwrap();
                        frames.push(Bytes::from(frag));
                    }
                }
            }
            assert_eq!(frames.len(), 2);
        }
        for part in 0..2 {
            for frames in &queues {
                let wire = IpPacket::parse(&frames[part]).unwrap();
                if let Some(Some(payload)) = receiver.ingest(&wire, 1) {
                    let udp = UdpDatagram::parse(wire.header.source, wire.header.destination, &payload, true).unwrap();
                    assert!(delivered.insert((udp.source_port, udp.payload.to_vec())));
                }
            }
        }
    }
    assert_eq!(delivered.len(), 8);
    assert_eq!(delivered, expected);
    assert_eq!(ids.len(), 8);
}

#[test]
fn downstream_fragmentation_with_two_disabled_queues_uses_distinct_ids() {
    receive_after_router_fragmentation(false);
}

#[test]
fn downstream_and_local_fragmentation_share_an_id_namespace() {
    receive_after_router_fragmentation(true);
}

#[test]
fn fittable_df_set_udp_keeps_the_profile_even_with_a_zero_id() {
    for enabled in [false, true] {
        let mut sender = NetstackShard::new(ShardConfig {
            fragment_oversized_udp: enabled,
            default_profile: TcpFingerprintProfile {
                ipv4_df: true, ipv4_id_mode: IpIdMode::Zero, ..TcpFingerprintProfile::default()
            }, ..ShardConfig::default()
        });
        assert!(sender.set_tcp_link_mtu(1280));
        for api in 0..4 {
            send_through_entry(&mut sender, flow(false, 45_000), &Bytes::from_static(b"fits"), api);
            let frame = sender.poll_outbound().unwrap();
            let packet = IpPacket::parse(&frame).unwrap();
            assert!(packet.header.dont_fragment);
            assert_eq!(packet.header.identification, 0);
        }
    }
}

fn check_invalid_udp_before_batch_credit(normal: FlowTuple, invalid: FlowTuple) {
    for fragment in [false, true] {
        let b = MemoryGovernor::new(1 << 20);
        let mut s = NetstackShard::with_governor(ShardConfig {
            fragment_oversized_udp: fragment, ..Default::default()
        }, b.clone());
        assert!(s.set_tcp_link_mtu(1280));
        let bytes = Bytes::from(vec![0x55; if fragment { 1400 } else { 17 }]);
        let required = NetstackShard::udp_send_charge_bytes(normal.local.address, bytes.len(), Some(1280), fragment).unwrap();
        assert!(!s.send_udp(invalid, &bytes));
        let charge = b.try_charge(required).unwrap();
        assert!(!s.send_udp_precharged(invalid, &bytes, charge));
        assert_eq!(s.pending_outbound_packets(), 0);
        assert_eq!(b.used(), 0);
        // Only the valid datagram has credit, in either input position.
        for order in [[invalid, normal], [normal, invalid]] {
            let charge = b.try_charge(required).unwrap();
            let batch = order.map(|route| (route, bytes.clone()));
            assert_eq!(s.send_udp_batch_precharged(&batch, None, charge), 1);
            let mut frames = 0;
            while let Some(raw) = s.poll_outbound() {
                let ip = IpPacket::parse(&raw).unwrap();
                assert_eq!(ip.header.source, normal.local.address);
                assert_eq!(ip.header.destination, normal.remote.address);
                frames += 1;
            }
            assert_eq!(frames, if fragment { 2 } else { 1 });
            assert_eq!(b.used(), 0);
        }
    }
}

#[test]
fn direct_shard_datagrams_reject_wildcard_destinations_before_batch_credit_is_spent() {
    for ipv6 in [false, true] {
        let normal = flow(ipv6, 41_000);
        let wildcard = if ipv6 { IpAddress::V6([0; 16]) } else { IpAddress::V4([0; 4]) };
        let invalid = FlowTuple::new(normal.local, IpEndpoint::new(wildcard, normal.remote.port));
        check_invalid_udp_before_batch_credit(normal, invalid);
    }
}

#[test]
fn direct_shard_udp_skips_cross_family_and_invalid_sources_before_batch_credit_is_spent() {
    for ipv6 in [false, true] {
        let normal = flow(ipv6, 41_000);
        let cross_family = FlowTuple::new(normal.local, flow(!ipv6, 41_000).remote);
        check_invalid_udp_before_batch_credit(normal, cross_family);
        let multicast = if ipv6 { IpAddress::V6([0xff; 16]) } else { IpAddress::V4([224, 0, 0, 1]) };
        check_invalid_udp_before_batch_credit(normal, FlowTuple::new(IpEndpoint::new(multicast, normal.local.port), normal.remote));
        if !ipv6 {
            let broadcast = IpEndpoint::new(IpAddress::V4([255; 4]), normal.local.port);
            check_invalid_udp_before_batch_credit(normal, FlowTuple::new(broadcast, normal.remote));
        }
    }
}

#[test]
fn direct_shard_icmp_rejects_wildcard_destinations_and_preserves_initialization_sources() {
    let b = MemoryGovernor::new(1 << 20);
    let mut s = NetstackShard::with_governor(ShardConfig {
        default_profile: TcpFingerprintProfile { ipv6_hop_limit: 255, ..Default::default() }, ..Default::default()
    }, b.clone());
    for (source, wildcard, echo) in [
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([0; 4]), 8),
        (IpAddress::V6([0x21; 16]), IpAddress::V6([0; 16]), 128),
    ] {
        assert!(!s.send_icmp(source, wildcard, echo, 0, [0; 4], b"echo"));
        assert_eq!(s.pending_outbound_packets(), 0);
        assert_eq!(b.used(), 0);
    }
    // IPv6 Duplicate Address Detection uses an unspecified source and a solicited-node multicast destination.
    let mut group = [0; 16];
    group[0..2].copy_from_slice(&[0xff, 0x02]);
    group[11..].copy_from_slice(&[1, 0xff, 0x21, 0x21, 0x21]);
    assert!(s.send_icmp(IpAddress::V6([0; 16]), IpAddress::V6(group), 135, 0, [0; 4], &[0x21; 16]));
    let raw = s.poll_outbound().unwrap();
    assert_eq!(IpPacket::parse(&raw).unwrap().header.destination, IpAddress::V6(group));
    assert_eq!(b.used(), 0);
}

#[test]
fn restored_mtu_releases_unused_fragment_credit_before_device_completion() {
    for ipv6 in [false, true] {
        let route = flow(ipv6, 43000);
        let payload = [0x89; 1400];
        let before = NetstackShard::udp_send_charge_bytes(route.local.address, payload.len(), Some(1280), true).unwrap();
        let current = NetstackShard::udp_send_charge_bytes(route.local.address, payload.len(), Some(1500), true).unwrap();
        assert!(before > current);
        let governor = MemoryGovernor::new(before);
        let mut shard = fragmenter(&governor);
        let queued = governor.try_charge(before).unwrap();
        assert!(shard.send_udp_precharged_with_mtu(route, &payload, Some(1500), queued));
        assert_eq!(shard.pending_outbound_packets(), 1);
        let (frame, _, lease) = shard.poll_outbound_for_device().unwrap();
        let lease = lease.unwrap();
        assert_eq!(lease.reserved(), current, "obsolete charge from the old MTU: {before}; current charge: {current}");
        let spare = governor.try_charge(before - current).unwrap();
        let ip = IpPacket::parse(&frame).unwrap();
        let received = UdpDatagram::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
        assert_eq!(received.payload, payload);
        drop((spare, lease));
        assert_eq!(governor.used(), 0);
    }
}


#[test]
fn odd_mtu_terminal_fragment_fits_the_two_frame_budget_in_both_families() {
    // With one extra MTU byte the last fragment may be one byte larger than the first.
    // The contiguous 8-byte offset restriction applies only to non-final fragments.
    let mtu = 1281_u16;
    let mut observed = Vec::new();
    for ipv6 in [false, true] {
        let route = flow(ipv6, 41_123);
        let header = if ipv6 { 48 } else { 20 };
        let capacity = usize::from(mtu) - header;
        let aligned = capacity & !7;
        let body = vec![0xab; 2 * aligned + 1 - 8];
        let per_entry = NetstackShard::DATAGRAM_SEND_OVERHEAD - 48;
        let two_frame_budget = body.len() + 8 + 2 * (header + per_entry);
        let mut outcomes = Vec::new();
        for credit in [two_frame_budget - 1, two_frame_budget, 2 * two_frame_budget] {
            let governor = MemoryGovernor::new(credit);
            let mut shard = fragmenter(&governor);
            assert!(shard.set_tcp_link_mtu(mtu));
            let sent = shard.send_udp(route, &body);
            let count = shard.pending_outbound_packets();
            let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
            let mut delivered = false;
            while let Some(raw) = shard.poll_outbound() {
                assert!(raw.len() <= usize::from(mtu));
                let ip = IpPacket::parse(&raw).unwrap();
                if ip.more_fragments { assert!(ip.payload.len().is_multiple_of(8)); }
                if let Some(Some(transport)) = reassembler.ingest(&ip, 1) {
                    let udp = UdpDatagram::parse(ip.header.source, ip.header.destination, &transport, true).unwrap();
                    assert_eq!(udp.payload, body);
                    delivered = true;
                }
            }
            assert_eq!(delivered, sent);
            assert_eq!(governor.used(), 0);
            outcomes.push((sent, count));
        }
        let predicted = udp_fragment_count(route.local.address, body.len(), Some(mtu), true).unwrap();
        println!("ipv6={ipv6} mtu={mtu} payload={} two_frame_budget={two_frame_budget} predicted={predicted} outcomes={outcomes:?}", body.len());
        observed.push((predicted, outcomes));
    }
    let expected = (2, vec![(false, 0), (true, 2), (true, 2)]);
    assert_eq!(observed, vec![expected.clone(), expected]);
}

#[test]
fn neighbor_discovery_uses_link_local_hop_limit_and_echo_keeps_the_profile() {
    let mut a = [0; 16];
    a[0..2].copy_from_slice(&[0xfe, 0x80]);
    a[15] = 1;
    let mut b = a;
    b[15] = 2;
    let mut group = [0; 16];
    group[0..2].copy_from_slice(&[0xff, 2]);
    group[15] = 2; // all routers
    // The router redirects a unicast UDP sender to a separate on-link host.
    let mut client = [0; 16];
    client[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    client[15] = 2;
    let mut target = client;
    target[15] = 3;
    let mut sender = NetstackShard::new(ShardConfig::default());
    let invoked = FlowTuple::new(IpEndpoint::new(IpAddress::V6(client), 40001),
        IpEndpoint::new(IpAddress::V6(target), 5353));
    assert!(sender.send_udp(invoked, &[]));
    let original = sender.poll_outbound().unwrap();
    assert_eq!(original.len(), 48);
    let mut redirect = Vec::from(target);
    redirect.extend_from_slice(&target);
    redirect.extend_from_slice(&[4, 7, 0, 0, 0, 0, 0, 0]);
    redirect.extend_from_slice(&original);
    let mut results = Vec::new();
    for configured in [64, 42] {
        let mut shard = NetstackShard::new(ShardConfig {
            default_profile: TcpFingerprintProfile { ipv6_hop_limit: configured, ..Default::default() },
            ..Default::default()
        });
        let source = IpAddress::V6(a);
        for (kind, destination, rest, body) in [
            (133_u8, group, [0; 4], &[][..]),
            (134, b, [64, 0, 0, 0], &[0; 8][..]),
            (135, b, [0; 4], &b[..]),
            (136, b, [0x60, 0, 0, 0], &a[..]),
            (137, client, [0; 4], &redirect[..]),
            (128, b, [0, 1, 0, 1], &b"echo"[..]),
        ] {
            assert!(shard.send_icmp(source, IpAddress::V6(destination), kind, 0, rest, body));
            let bytes = shard.poll_outbound().unwrap();
            let ip = IpPacket::parse(&bytes).unwrap();
            let icmp = weneed_netstack_proto::wire::IcmpMessage::parse(source, IpAddress::V6(destination), ip.payload, true).unwrap();
            assert_eq!((icmp.message_type, icmp.rest_of_header, icmp.body), (kind, rest, body));
            results.push(ip.header.hop_limit);
        }
    }
    println!("ND types 133..137 and Echo, profiles 64/42: {results:?}");
    assert_eq!(results, [255, 255, 255, 255, 255, 64, 255, 255, 255, 255, 255, 42]);
}
