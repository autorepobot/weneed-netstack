// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Receiver equivalence with and without an IPv6 Fragment header.

use weneed_netstack_proto::wire::ip::{write_ip_packet, write_ipv6_fragment};
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::wire::fragment::SharedFragmentReassembler;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment, TcpWrite, write_icmp, write_tcp, write_udp};
use weneed_netstack_proto::wire::{FragmentReassemblyConfig, IcmpUnreachableKind, IpAddress, IpHeader, IpPacket,
    build_icmp_unreachable_reply};
use weneed_netstack_proto::{IpEndpoint, NetstackShard, ShardConfig, ShardEvent};

const SOURCE: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DESTINATION: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const PAYLOAD: &[u8] = b"transport bytes following destination options";

fn transport(protocol: u8) -> Vec<u8> {
    let (source, destination) = (IpAddress::V6(SOURCE), IpAddress::V6(DESTINATION));
    match protocol {
        17 => write_udp(source, destination, 1234, 5678, PAYLOAD).unwrap(),
        58 => write_icmp(source, destination, 128, 0, [1, 2, 3, 4], PAYLOAD).unwrap(),
        6 => write_tcp(source, destination, &TcpWrite {
            source_port: 1234, destination_port: 5678, sequence: 100, acknowledgment: 0,
            flags: TcpFlags::SYN, window: 4096, urgent_pointer: 0, options: &[], payload: PAYLOAD,
        }).unwrap(),
        _ => unreachable!(),
    }
}

fn destination_chain(count: usize, protocol: u8) -> Vec<u8> {
    let mut content = Vec::new();
    for index in 0..count {
        content.extend_from_slice(&[if index + 1 == count { protocol } else { 60 }, 0, 1, 4, 0, 0, 0, 0]);
    }
    content.extend_from_slice(&transport(protocol));
    content
}

fn envelopes(content: &[u8], protocol: u8, headers: usize, form: usize) -> Vec<Vec<u8>> {
    let header = IpHeader { source: IpAddress::V6(SOURCE), destination: IpAddress::V6(DESTINATION),
        protocol: 60, hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0 };
    match form {
        0 => vec![write_ip_packet(&header, content).unwrap()],
        1 => vec![write_ipv6_fragment(SOURCE, DESTINATION, 10, 60, 0, false, content).unwrap()],
        _ => {
            // Every first fragment contains the complete transport header, including TCP.
            let cut = 8 * headers + if protocol == 6 { 24 } else { 8 };
            vec![write_ipv6_fragment(SOURCE, DESTINATION, 11, 60, cut, false, &content[cut..]).unwrap(),
                write_ipv6_fragment(SOURCE, DESTINATION, 11, 60, 0, true, &content[..cut]).unwrap()]
        }
    }
}

fn delivered(content: &[u8], protocol: u8, headers: usize, form: usize) -> bool {
    let mut shard = NetstackShard::new(ShardConfig::default());
    if protocol == 6 {
        assert!(shard.listen(IpEndpoint::new(IpAddress::V6(DESTINATION), 5678), TcpFingerprintProfile::default()));
    }
    let governor = MemoryGovernor::new(8192);
    let bucket = SharedFragmentReassembler::new(FragmentReassemblyConfig::default(),
        &NetstackBudgetConfig::mobile(), &governor);
    for frame in envelopes(content, protocol, headers, form) {
        if form == 3 {
            let packet = IpPacket::parse(&frame).unwrap();
            let (complete, _) = shard.reassemble_shared_for_dispatch(&bucket, &packet, frame.len(), 0);
            if let Some((header, payload)) = complete { shard.handle_reassembled_transport(&header, payload, 0); }
        } else { shard.handle_packet(&frame, 0); }
    }
    // Invalid first headers are discarded at ingress. An earlier noninitial
    // fragment remains bounded in the bucket until its reassembly deadline.
    assert!(governor.used() <= content.len());
    let _ = bucket.expire(60_000);
    assert_eq!(governor.used(), 0);
    if protocol == 6 {
        return shard.poll_outbound().is_some_and(|raw| {
            let packet = IpPacket::parse(&raw).unwrap();
            let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true).unwrap();
            assert!(tcp.flags.contains(TcpFlags::SYN.union(TcpFlags::ACK)));
            true
        });
    }
    match shard.poll_event() {
        Some(ShardEvent::Udp { payload, .. }) => { assert_eq!(payload.as_ref(), PAYLOAD); protocol == 17 }
        Some(ShardEvent::Icmp { message_type, code, rest_of_header, body, .. }) => {
            assert_eq!((message_type, code, rest_of_header, body.as_ref()), (128, 0, [1, 2, 3, 4], PAYLOAD));
            protocol == 58
        }
        None => false,
        event => panic!("unexpected transport event: {event:?}"),
    }
}

#[test]
fn destination_header_chain_survives_atomic_and_reassembled_envelopes() {
    let (source, destination) = (IpAddress::V6(SOURCE), IpAddress::V6(DESTINATION));
    let body = b"two destination option headers before UDP";
    let mut content = vec![60, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0];
    content.extend_from_slice(&write_udp(source, destination, 1234, 5678, body).unwrap());
    let header = IpHeader { source, destination, protocol: 60, hop_limit: 64, traffic_class: 0,
        identification: 0, dont_fragment: false, flow_label: 0 };
    let forms = [
        vec![write_ip_packet(&header, &content).unwrap()],
        vec![write_ipv6_fragment(SOURCE, DESTINATION, 1, 60, 0, false, &content).unwrap()],
        vec![write_ipv6_fragment(SOURCE, DESTINATION, 2, 60, 24, false, &content[24..]).unwrap(),
            write_ipv6_fragment(SOURCE, DESTINATION, 2, 60, 0, true, &content[..24]).unwrap()],
    ];
    let mut delivered = Vec::new();
    for (form, frames) in forms.into_iter().enumerate() {
        let mut shard = NetstackShard::new(ShardConfig::default());
        for frame in frames { shard.handle_packet(&frame, 0); }
        if let Some(ShardEvent::Udp { payload, .. }) = shard.poll_event() {
            assert_eq!(payload.as_ref(), body);
            delivered.push(form);
        }
    }
    assert_eq!(delivered, [0, 1, 2]);
}

#[test]
fn bounded_destination_chains_deliver_udp_icmp_and_tcp_in_all_envelopes() {
    for protocol in [17, 58, 6] {
        for count in [1, 2, 8, 9] {
            let content = destination_chain(count, protocol);
            for form in 0..4 {
                assert_eq!(delivered(&content, protocol, count, form), count <= 8,
                    "protocol={protocol}, headers={count}, form={form}");
            }
        }
    }
}

#[test]
fn later_destination_discard_actions_still_block_every_transport() {
    for protocol in [17, 58, 6] {
        for position in [0, 1, 7] {
            for option in [0x1e, 0x5e, 0x9e, 0xde] {
                let mut content = destination_chain(8, protocol);
                content[position * 8 + 2..position * 8 + 8].copy_from_slice(&[option, 2, 1, 2, 1, 0]);
                for form in 0..4 {
                    assert_eq!(delivered(&content, protocol, 8, form), option == 0x1e,
                        "protocol={protocol}, position={position}, option={option:#x}, form={form}");
                }
            }
        }
    }
}

#[test]
fn later_destination_truncation_is_rejected_before_transport_dispatch() {
    for protocol in [17, 58, 6] {
        for malformed in [[1, 8, 0, 0, 0, 0], [0, 0, 0, 0, 0, 1]] {
            let mut content = destination_chain(2, protocol);
            content[10..16].copy_from_slice(&malformed);
            for form in 0..4 { assert!(!delivered(&content, protocol, 2, form)); }
        }
        let mut content = destination_chain(2, protocol);
        content[9] = 255;
        for form in 0..4 { assert!(!delivered(&content, protocol, 2, form)); }
    }
}

fn deep_fragment_invocation(before: usize, after: usize, message: Option<u8>, more: bool) -> Vec<u8> {
    let protocol = if message.is_some() { 58 } else { 17 };
    let mut content = destination_chain(after, protocol);
    if let Some(kind) = message {
        content.truncate(after * 8);
        content.extend_from_slice(&write_icmp(IpAddress::V6(SOURCE), IpAddress::V6(DESTINATION),
            kind, 0, [0; 4], PAYLOAD).unwrap());
    }
    if more { content.truncate(after * 8 + 8); }
    let mut raw = write_ipv6_fragment(SOURCE, DESTINATION, 42, 60, 0, more, &content).unwrap();
    if before > 0 {
        let mut prefix = Vec::new();
        for index in 0..before {
            prefix.extend_from_slice(&[if index + 1 == before { 44 } else { 60 }, 0, 1, 4, 0, 0, 0, 0]);
        }
        // A valid first Hop-by-Hop header, followed by any pre-Fragment Destination Options.
        raw[6] = 0;
        raw.splice(40..40, prefix);
        let length = u16::try_from(raw.len() - 40).unwrap();
        raw[4..6].copy_from_slice(&length.to_be_bytes());
    }
    raw
}

#[test]
fn icmp_quotes_share_pre_and_post_fragment_limits_and_error_suppression() {
    for before in [0, 1, 7] {
        for after in [1, 2, 8, 9] {
            for message in [None, Some(128), Some(1), Some(137)] {
                for more in [false, true] {
                    let raw = deep_fragment_invocation(before, after, message, more);
                    let eligible = after <= 8 && (message.is_none() || message == Some(128));
                    let reply = build_icmp_unreachable_reply(&raw, IcmpUnreachableKind::Port);
                    assert_eq!(reply.is_some(), eligible,
                        "before={before}, after={after}, message={message:?}, more={more}");
                    if let Some(reply) = reply { assert_eq!(reply.body, raw); }
                    let protocol_reply = build_icmp_unreachable_reply(&raw, IcmpUnreachableKind::Protocol);
                    assert_eq!(protocol_reply.is_some(), eligible);
                    if let Some(reply) = protocol_reply {
                        assert_eq!((reply.message_type, reply.code), (4, 1));
                        assert_eq!(u32::from_be_bytes(reply.rest_of_header), u32::try_from(40 + (before + after) * 8).unwrap());
                    }
                }
            }
        }
    }
}
