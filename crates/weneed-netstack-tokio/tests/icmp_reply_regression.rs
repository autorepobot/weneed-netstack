// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::ErrorKind;
use std::time::Duration;
use bytes::Bytes;
use weneed_netstack_proto::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::wire::checksum::checksum_bytes;
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, write_ip_packet, write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::write_icmp;
use weneed_netstack_tokio::{
    IcmpUnreachableKind, MemoryPacketDevice, Packet, PacketBatch, PacketDevice, ShardedNetstack,
    build_icmp_echo_reply, build_icmp_unreachable_reply,
};

fn v6(last: u8) -> [u8; 16] {
    [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}

fn ip(source: IpAddress, destination: IpAddress, protocol: u8, data: &[u8]) -> Vec<u8> {
    write_ip_packet(&IpHeader {
        source, destination, protocol, hop_limit: 64, traffic_class: 0,
        identification: 4, dont_fragment: false, flow_label: 0,
    }, data).unwrap()
}

#[test]
fn unreachable_ignores_unicast_nd_redirect() {
    let src = IpAddress::V6(v6(1));
    let dst = IpAddress::V6(v6(2));
    let kinds = [IcmpUnreachableKind::Host, IcmpUnreachableKind::Protocol, IcmpUnreachableKind::Port];
    // Redirects can be unicast; the informational type number alone is insufficient.
    let redirect = write_icmp(src, dst, 137, 0, [0; 4], &[0; 32]).unwrap();
    for kind in kinds {
        assert!(build_icmp_unreachable_reply(&ip(src, dst, 58, &redirect), kind).is_none());
    }
}

#[test]
fn unreachable_classifies_icmp_after_fragmentable_destination_options() {
    let src = IpAddress::V6(v6(1));
    let dst = IpAddress::V6(v6(2));
    let kinds = [IcmpUnreachableKind::Host, IcmpUnreachableKind::Protocol, IcmpUnreachableKind::Port];
    // The fragmentable part starts with Destination Options, then the ICMPv6 header.
    for message_type in [2, 128, 137] {
        let message = write_icmp(src, dst, message_type, 0, [0; 4], &[0; 40]).unwrap();
        let mut first_part = vec![58, 0, 1, 4, 0, 0, 0, 0];
        first_part.extend_from_slice(&message[..16]);
        let first = write_ipv6_fragment(v6(1), v6(2), 7, 60, 0, true, &first_part).unwrap();
        for kind in kinds {
            let reply = build_icmp_unreachable_reply(&first, kind);
            assert_eq!(reply.is_some(), message_type == 128);
            if let Some(spec) = reply {
                assert_eq!(spec.body, first);
                if kind == IcmpUnreachableKind::Protocol { assert_eq!(u32::from_be_bytes(spec.rest_of_header), 48); }
            }
        }
    }
}

#[test]
fn unreachable_distinguishes_no_next_header_and_unusable_v4_error_destinations() {
    let src = IpAddress::V6(v6(1));
    let dst = IpAddress::V6(v6(2));
    assert!(build_icmp_unreachable_reply(&ip(src, dst, 59, &[]), IcmpUnreachableKind::Protocol).is_none());
    for first in [0, 127, 240] {
        let local = IpAddress::V4([first, 0, 0, 1]);
        let peer = IpAddress::V4([192, 0, 2, 2]);
        assert!(build_icmp_unreachable_reply(&ip(local, peer, 17, &[0; 8]), IcmpUnreachableKind::Port).is_none());
    }
}

#[test]
fn echo_spec_accepts_only_encodable_body_lengths() {
    let bytes = vec![7; 65_528];
    for (source, destination, request, max) in [
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]), 8, 65_507),
        (IpAddress::V6(v6(1)), IpAddress::V6(v6(2)), 128, 65_527),
    ] {
        let valid = build_icmp_echo_reply(source, destination, request, 0, [0; 4], &bytes[..max]).unwrap();
        assert_eq!(valid.body.len(), max);
        assert!(build_icmp_echo_reply(source, destination, request, 0, [0; 4], &bytes[..=max]).is_none());
    }
}

fn echo_fragments(ipv6: bool) -> [Vec<u8>; 3] {
    let encode = |i: usize, bytes: &[u8]| {
        let ttl = [51, 49, 50][i];
        if ipv6 {
            let mut fragment = write_ipv6_fragment(v6(1), v6(2), 9, 58, i * 8, i < 2, bytes).unwrap();
            fragment[7] = ttl;
            fragment
        } else {
            let mut fragment = write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], 9, 1, i * 8, i < 2, bytes).unwrap();
            fragment[8] = ttl;
            fragment[10..12].fill(0);
            let sum = checksum_bytes(&fragment[..20]);
            fragment[10..12].copy_from_slice(&sum.to_be_bytes());
            fragment
        }
    };
    let (src, dst, ty) = if ipv6 { (IpAddress::V6(v6(1)), IpAddress::V6(v6(2)), 128) } else {
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]), 8)
    };
    let message = write_icmp(src, dst, ty, 0, [0, 2, 0, 1], b"hello world!").unwrap();
    [encode(0, &message[..8]), encode(1, &message[8..16]), encode(2, &message[16..])]
}

#[test]
fn icmp_event_ttl_belongs_to_offset_zero_in_every_arrival_order() {
    for ipv6 in [false, true] {
        let fragments = echo_fragments(ipv6);
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let mut shard = NetstackShard::new(ShardConfig::default());
            for i in order { shard.handle_packet(&fragments[i], 1); }
            let Some(ShardEvent::Icmp { ttl, body, .. }) = shard.poll_event() else { panic!("expected an ICMP event") };
            assert_eq!(body.as_ref(), b"hello world!");
            assert_eq!(ttl, 51);
        }
    }
}

fn inject(device: &mut MemoryPacketDevice, raw: Vec<u8>) {
    let mut batch = PacketBatch::with_capacity(1);
    assert!(batch.push(Packet::new(Bytes::from(raw))));
    assert_eq!(device.send_batch(&mut batch).unwrap(), 1);
}

#[tokio::test]
async fn transparent_icmp_preserves_fragment_ttl() {
    let (mut peers, devices) = MemoryPacketDevice::channels(2);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let channel = stack.bind_icmp_transparent().unwrap();
    stack.active_flow_count().await.unwrap();
    for ipv6 in [false, true] {
        for fragment in echo_fragments(ipv6) { inject(&mut peers[0], fragment); }
        let (body, handle) = tokio::time::timeout(Duration::from_secs(2), channel.recv_with_reply()).await.unwrap().unwrap();
        assert_eq!((body.as_ref(), handle.metadata().ttl), (b"hello world!".as_slice(), 51));
    }
    stack.shutdown().await;
}

#[tokio::test]
async fn transparent_echo_reports_unusable_source_for_group_capture() {
    let (mut peers, devices) = MemoryPacketDevice::channels(2);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let channel = stack.bind_icmp_transparent().unwrap();
    stack.active_flow_count().await.unwrap();
    let host = IpAddress::V6(v6(1));
    let group = IpAddress::V6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let message = write_icmp(host, group, 128, 0, [0; 4], b"group").unwrap();
    inject(&mut peers[1], ip(host, group, 58, &message));
    let (body, handle) = tokio::time::timeout(Duration::from_secs(2), channel.recv_with_reply()).await.unwrap().unwrap();
    assert_eq!(handle.reply_echo(body).unwrap_err().kind(), ErrorKind::AddrNotAvailable);
    stack.shutdown().await;
}

fn ipv6_echo_with_fragmentable_options() -> [Vec<u8>; 2] {
    let src = v6(1);
    let dst = v6(2);
    let mut part = vec![58, 0, 0, 0, 0, 0, 0, 0];
    let echo = write_icmp(IpAddress::V6(src), IpAddress::V6(dst), 128, 0, [0, 7, 0, 1], b"hello through options").unwrap();
    part.extend(echo);
    // RFC 8200 4.5 uses the offset-zero Next Header for the whole datagram.
    let first = write_ipv6_fragment(src, dst, 291, 60, 0, true, &part[..16]).unwrap();
    let last = write_ipv6_fragment(src, dst, 291, 59, 16, false, &part[16..]).unwrap();
    [first, last]
}

#[test]
fn only_offset_zero_selects_the_ipv6_fragment_next_header() {
    let fragments = ipv6_echo_with_fragmentable_options();
    for order in [[0, 1], [1, 0]] {
        let mut shard = NetstackShard::new(ShardConfig::default());
        for i in order { shard.handle_packet(&fragments[i], 7); }
        let Some(ShardEvent::Icmp { body, .. }) = shard.poll_event() else { panic!("expected reassembled echo"); };
        assert_eq!(body.as_ref(), b"hello through options");
        assert!(shard.poll_event().is_none());
    }
}

#[tokio::test]
async fn ipv6_fragment_dispatch_uses_the_same_owner_for_different_next_headers() {
    let (mut peers, devices) = MemoryPacketDevice::channels(4);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let binding = stack.bind_icmp_transparent().unwrap();
    stack.active_flow_count().await.unwrap();
    let [first, last] = ipv6_echo_with_fragmentable_options();
    inject(&mut peers[0], last);
    inject(&mut peers[2], first);
    let (body, reply) = tokio::time::timeout(Duration::from_secs(1), binding.recv_with_reply()).await.unwrap().unwrap();
    assert_eq!(body.as_ref(), b"hello through options");
    assert_eq!(reply.metadata().message_type, 128);
    stack.shutdown().await;
}
