// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::BytesMut;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::wire::ip::{write_ip_packet, IpAddress, IpHeader, IpPacket};
use weneed_netstack_proto::wire::transport::{
    build_icmp_unreachable_reply, write_ip_tcp_packet, write_ip_tcp_packet_into_slab, write_tcp,
    write_udp, IcmpUnreachableKind, TcpFlags, TcpSegment, TcpWrite,
};

fn ipv6_header(protocol: u8) -> IpHeader {
    IpHeader { source: IpAddress::V6([0x20; 16]), destination: IpAddress::V6([0x21; 16]),
        protocol, hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 123 }
}

#[test]
fn exactly_eight_ipv6_extensions_leave_the_upper_layer_at_its_declared_offset() {
    let header = ipv6_header(60);
    let udp = write_udp(header.source, header.destination, 9001, 9002, b"sample").unwrap();
    for count in [7_usize, 8, 9] {
        let mut body = Vec::new();
        for index in 0..count {
            body.extend_from_slice(&[if index + 1 == count { 17 } else { 60 }, 0, 0, 0, 0, 0, 0, 0]);
        }
        body.extend_from_slice(&udp);
        let wire = write_ip_packet(&header, &body).unwrap();
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.handle_packet(&wire, 0);
        let event = shard.poll_event();
        println!("extensions={count} delivered={}", event.is_some());
        if count > 8 {
            assert!(IpPacket::parse(&wire).is_none());
            assert!(event.is_none());
        } else {
            let Some(ShardEvent::Udp { payload, .. }) = event else { panic!("expected ordinary UDP at depth {count}") };
            assert_eq!(&payload[..], b"sample");
            let reply = build_icmp_unreachable_reply(&wire, IcmpUnreachableKind::Port).unwrap();
            assert_eq!((reply.message_type, reply.code), (1, 4));
            assert_eq!(reply.body, wire);
        }
    }
}

#[test]
fn tcp_writer_keeps_the_data_offset_separate_from_public_flag_bits() {
    let header = ipv6_header(6);
    for options in [&[][..], &[1_u8, 1, 1, 0][..]] {
        let write = TcpWrite { source_port: 9001, destination_port: 9002, sequence: 5, acknowledgment: 8,
            flags: TcpFlags(0x110), window: 512, urgent_pointer: 0, options, payload: b"sample data" };
        let valid = write_tcp(header.source, header.destination, &write).unwrap();
        let segment = TcpSegment::parse(header.source, header.destination, &valid, true).unwrap();
        assert_eq!(segment.flags, write.flags);
        assert_eq!(segment.payload, write.payload);
        let inconsistent = TcpWrite { flags: TcpFlags(write.flags.0 | (1 << 15)), ..write };
        assert!(write_tcp(header.source, header.destination, &inconsistent).is_none());
        assert!(write_ip_tcp_packet(&header, &inconsistent).is_none());
        let mut slab = BytesMut::from(&b"queued record"[..]);
        assert!(write_ip_tcp_packet_into_slab(&mut slab, &header, &inconsistent).is_none());
        assert_eq!(&slab[..], b"queued record");
    }
}
