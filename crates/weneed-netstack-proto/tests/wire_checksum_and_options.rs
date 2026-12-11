#![allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_possible_wrap)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod common;
use bytes::Bytes;
use common::SimWorld;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::{FingerprintPreset, StackOptions, TcpFingerprintProfile};
use weneed_netstack_proto::wire::checksum::{checksum_bytes, transport_checksum};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_header_bytes, write_ip_packet};
use weneed_netstack_proto::wire::transport::{IcmpMessage, SackBlocks, TcpFlags, TcpSegment, TcpWrite, UdpDatagram, decode_sack_blocks,
    write_icmp, write_icmp_ip_packet, write_icmp_ip_packet_into_slab, write_ip_tcp_packet, write_udp, write_udp_ip_packet,
    write_udp_ip_packet_into_slab};

fn reference_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([chunk[0], chunk[1]])));
    }
    if let Some(high) = remainder.first() {
        sum = sum.wrapping_add(u32::from(*high) << 8);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn checksum_u64_chunks_match_reference_for_every_length() {
    let mut bytes = Vec::new();
    for len in 0..=2048 {
        bytes.clear();
        for index in 0..len {
            bytes.push(((index * 31 + len * 7) & 0xff) as u8);
        }
        assert_eq!(checksum_bytes(&bytes), reference_checksum(&bytes), "pattern len={len}");
        assert_eq!(checksum_bytes(&vec![0_u8; len]), reference_checksum(&vec![0_u8; len]), "zero len={len}");
        assert_eq!(checksum_bytes(&vec![0xff_u8; len]), reference_checksum(&vec![0xff_u8; len]), "carry len={len}");
        let mut random = Vec::with_capacity(len);
        let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ len as u64;
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            random.push((state >> 32) as u8);
        }
        assert_eq!(checksum_bytes(&random), reference_checksum(&random), "random len={len}");
        let v4a = IpAddress::V4([192, 0, 2, 1]);
        let v4b = IpAddress::V4([198, 51, 100, 2]);
        let v6a = IpAddress::V6([1; 16]);
        let v6b = IpAddress::V6([2; 16]);
        assert_eq!(transport_checksum(v4a, v4b, 6, &bytes), reference_transport(v4a, v4b, 6, &bytes), "v4 len={len}");
        assert_eq!(transport_checksum(v6a, v6b, 58, &bytes), reference_transport(v6a, v6b, 58, &bytes), "v6 len={len}");
    }
}

fn reference_transport(source: IpAddress, destination: IpAddress, protocol: u8, bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let add = |data: &[u8], sum: &mut u32| {
        let (chunks, _) = data.as_chunks::<2>();
        for chunk in chunks {
            *sum = sum.wrapping_add(u32::from(u16::from_be_bytes([chunk[0], chunk[1]])));
        }
    };
    add(source.octets(), &mut sum);
    add(destination.octets(), &mut sum);
    if matches!(source, IpAddress::V6(_)) {
        sum = sum.wrapping_add((bytes.len() as u32 >> 16) & 0xffff);
        sum = sum.wrapping_add(bytes.len() as u32 & 0xffff);
    } else {
        sum = sum.wrapping_add(bytes.len() as u32 & 0xffff);
    }
    sum = sum.wrapping_add(u32::from(protocol));
    for chunk in bytes.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([chunk[0], chunk[1]])));
    }
    if !bytes.len().is_multiple_of(2) {
        sum = sum.wrapping_add(u32::from(*bytes.last().unwrap_or(&0)) << 8);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn stack_options_and_single_allocation_packets_match_parsers() {
    let mut options = StackOptions::new();
    for index in 0..40_u8 {
        assert!(options.push(index).is_some());
    }
    assert!(options.push(40).is_none());
    assert_eq!(options.len(), 40);
    let profile = TcpFingerprintProfile::preset(FingerprintPreset::LinuxModern);
    let options = profile.encode_syn_options(123).expect("options");
    let source = IpAddress::V4([10, 0, 0, 1]);
    let destination = IpAddress::V4([10, 0, 0, 2]);
    let header = IpHeader { source, destination, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 9, dont_fragment: true, flow_label: 0 };
    let raw = write_ip_tcp_packet(&header, &TcpWrite {
        source_port: 12345, destination_port: 443, sequence: 100, acknowledgment: 200,
        flags: TcpFlags::SYN, window: 64240, urgent_pointer: 0,
        options: options.as_slice(), payload: b"abc",
    }).expect("packet");
    let ip = IpPacket::parse(&raw).expect("IP");
    let tcp = TcpSegment::parse(source, destination, ip.payload, true).expect("TCP");
    assert_eq!(tcp.options, options.as_slice());
    assert_eq!(tcp.payload, b"abc");

    let udp_header = IpHeader { protocol: 17, ..header };
    let udp = write_udp_ip_packet(&udp_header, 1053, 53, b"dns").expect("udp");
    let ip = IpPacket::parse(&udp).expect("UDP IP");
    assert_eq!(UdpDatagram::parse(source, destination, ip.payload, true).expect("UDP").payload, b"dns");
    let icmp_header = IpHeader { protocol: 1, ..header };
    let icmp = write_icmp_ip_packet(&icmp_header, 3, 4, [0, 0, 4, 176], b"mtu").expect("icmp");
    let ip = IpPacket::parse(&icmp).expect("ICMP IP");
    assert_eq!(IcmpMessage::parse(source, destination, ip.payload, true).expect("ICMP").packet_too_big_mtu(), Some(1200));
}

#[test]
fn ipv4_icmp_checksum_covers_the_message() {
    let source = IpAddress::V4([192, 0, 2, 1]);
    let destination = IpAddress::V4([198, 51, 100, 2]);
    let wire = [8, 0, 0xf7, 0xff, 0, 0, 0, 0];
    assert!(IcmpMessage::parse(source, destination, &wire, true).is_some());
    assert_eq!(write_icmp(source, destination, 8, 0, [0; 4], &[]).expect("ICMP"), wire);
    let header = IpHeader { source, destination, protocol: 1, hop_limit: 64,
        traffic_class: 0, identification: 9, dont_fragment: true, flow_label: 0 };
    let frame = write_icmp_ip_packet(&header, 8, 0, [0; 4], &[]).expect("ICMP frame");
    let slab_frame = write_icmp_ip_packet_into_slab(&mut bytes::BytesMut::new(), &header, 8, 0, [0; 4], &[]).expect("ICMP slab");
    assert_eq!(frame, slab_frame);
    assert_eq!(IpPacket::parse(&frame).expect("IP").payload, wire);
}

#[test]
fn appended_ipv4_headers_checksum_only_their_own_bytes() {
    let source = IpAddress::V4([192, 0, 2, 1]);
    let destination = IpAddress::V4([198, 51, 100, 2]);
    let header = IpHeader { source, destination, protocol: 17, hop_limit: 64,
        traffic_class: 0x20, identification: 9, dont_fragment: true, flow_label: 0 };
    let payload = b"udp payload";
    let prefix = b"prefix";
    let mut out = bytes::BytesMut::from(prefix.as_slice());
    assert_eq!(write_ip_header_bytes(&mut out, &header, payload.len()), Some(20));
    assert_eq!(checksum_bytes(&out[prefix.len()..]), 0);
    out.extend_from_slice(payload);
    assert_eq!(&out[..prefix.len()], prefix);
    assert_eq!(&out[prefix.len()..], write_ip_packet(&header, payload).expect("IP packet"));
}

#[test]
fn udp_distinguishes_absent_checksums_from_a_computed_zero() {
    for (source, destination) in [
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2])),
        (IpAddress::V6([1; 16]), IpAddress::V6([2; 16])),
    ] {
        let mut wire = [0, 1, 0, 2, 0, 10, 0, 0, 0, 0];
        let payload = reference_transport(source, destination, 17, &wire).to_be_bytes();
        wire[8..].copy_from_slice(&payload);
        assert_eq!(
            UdpDatagram::parse(source, destination, &wire, true).is_some(),
            matches!(source, IpAddress::V4(_)),
        );
        let udp = write_udp(source, destination, 1, 2, &payload).expect("UDP");
        assert_eq!(&udp[6..8], &[0xff, 0xff]);
        let header = IpHeader { source, destination, protocol: 17, hop_limit: 64,
            traffic_class: 0, identification: 9, dont_fragment: true, flow_label: 0 };
        let frame = write_udp_ip_packet(&header, 1, 2, &payload).expect("UDP frame");
        let slab_frame = write_udp_ip_packet_into_slab(&mut bytes::BytesMut::new(), &header, 1, 2, &payload).expect("UDP slab");
        assert_eq!(frame, slab_frame);
        assert_eq!(IpPacket::parse(&frame).expect("IP").payload, udp);
        assert!(UdpDatagram::parse(source, destination, &udp, true).is_some());
    }
}

#[test]
fn sack_wrap_and_rfc6675_recovery_exit() {
    let bytes = (u32::MAX - 15).to_be_bytes().into_iter().chain(15_u32.to_be_bytes()).collect::<Vec<_>>();
    let mut blocks = SackBlocks::new();
    assert!(decode_sack_blocks(&bytes, &mut blocks));
    assert_eq!(blocks[0].left, u32::MAX - 15);
    assert_eq!(blocks[0].right, 15);
    let invalid = 20_u32.to_be_bytes().into_iter().chain(10_u32.to_be_bytes()).collect::<Vec<_>>();
    assert!(!decode_sack_blocks(&invalid, &mut SackBlocks::new()));

    let mut world = SimWorld::connect(ShardConfig::default());
    world.link_ab.drop_next(3);
    world.send_a(Bytes::from(vec![0x5a; 3 * 1460]));
    world.run_for(2500);
    assert_eq!(world.a.flow_is_recovering(&world.flow_a), Some(false));
}






