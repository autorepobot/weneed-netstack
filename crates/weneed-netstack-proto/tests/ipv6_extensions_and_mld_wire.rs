// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::{IcmpMessage, write_udp};
use weneed_netstack_proto::{NetstackShard, ShardConfig, ShardEvent};

fn endpoints() -> ([u8; 16], [u8; 16]) {
    (std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets(),
     std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16).octets())
}

#[test]
fn destination_option_actions_apply_before_local_udp_delivery() {
    let source = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    let destination = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();
    let header = IpHeader { source: IpAddress::V6(source), destination: IpAddress::V6(destination),
        protocol: 60, hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0 };
    let udp = write_udp(header.source, header.destination, 1021, 1022, b"local laboratory record").unwrap();
    let mut received = Vec::new();
    for option in [0x1e, 0x5e, 0x9e, 0xde] {
        let mut body = vec![17, 0, option, 2, 1, 2, 1, 0];
        body.extend_from_slice(&udp);
        for form in 0..3 {
            let frames = match form {
                0 => vec![write_ip_packet(&header, &body).unwrap()],
                1 => vec![write_ipv6_fragment(source, destination, 1, 60, 0, false, &body).unwrap()],
                _ => vec![write_ipv6_fragment(source, destination, 2, 60, 16, false, &body[16..]).unwrap(),
                          write_ipv6_fragment(source, destination, 2, 60, 0, true, &body[..16]).unwrap()],
            };
            let mut shard = NetstackShard::new(ShardConfig::default());
            for frame in frames { shard.handle_packet(&frame, 0); }
            assert_eq!(shard.metrics_snapshot().malformed_dropped, 0);
            let event = shard.poll_event();
            if let Some(ShardEvent::Udp { payload, .. }) = event {
                assert_eq!(payload.as_ref(), b"local laboratory record");
                received.push((option, form));
            }
        }
    }
    println!("delivered option/form pairs: {received:?}");
    assert_eq!(received, [(0x1e, 0), (0x1e, 1), (0x1e, 2)]);
}

#[test]
fn mldv2_report_has_link_scope_router_alert_and_exact_wire_backing() {
    let (src, dst) = endpoints();
    let (source, destination) = (IpAddress::V6(src), IpAddress::V6(dst));
    // One CHANGE_TO_EXCLUDE_MODE group record with no sources (RFC 9777 sections 5.2 and 6.1).
    let mut group_record = vec![4, 0, 0, 0];
    group_record.extend_from_slice(&std::net::Ipv6Addr::new(0xff02,0,0,0,0,0,1,3).octets());
    let mut shard = NetstackShard::new(ShardConfig::default());
    assert!(shard.send_icmp(source, destination, 143, 0, [0, 0, 0, 1], &group_record));
    let (wire, _, lease) = shard.poll_outbound_for_device().unwrap();
    let wire_len = wire.len();
    println!("MLD next_header={} hop={} wire={} bytes, charge={}", wire[6], wire[7], wire_len, lease.as_ref().unwrap().reserved());
    assert_eq!((wire[6], wire[7], wire_len), (0, 1, 76));
    assert_eq!(&wire[40..46], &[58, 0, 5, 2, 0, 0]);
    let ip = IpPacket::parse(&wire).unwrap();
    let message = IcmpMessage::parse(source, destination, ip.payload, true).unwrap();
    assert_eq!((message.message_type, message.rest_of_header, message.body), (143, [0,0,0,1], group_record.as_slice()));
    assert!(wire.is_unique());
    assert_eq!(Vec::from(wire).capacity(), wire_len);
    drop(lease);
    assert_eq!(shard.governor().used(), 0);
    assert!(shard.send_icmp(source,destination,128,0,[0;4],b"echo"));
    let ordinary = shard.poll_outbound().unwrap();
    assert_eq!((ordinary[6],ordinary[7]),(58,64));
}

#[test]
fn unimplemented_routing_type_stops_local_delivery_until_no_segments_remain() {
    let source = IpAddress::V6(std::net::Ipv6Addr::new(0x2001,0xdb8,0,0,0,0,0,1).octets());
    let destination = IpAddress::V6(std::net::Ipv6Addr::new(0x2001,0xdb8,0,0,0,0,0,2).octets());
    let header = IpHeader { source, destination, protocol: 43, hop_limit: 64, traffic_class: 0,
        identification: 0, dont_fragment: false, flow_label: 0 };
    let mut delivered = Vec::new();
    for left in [0, 1] {
        // RFC 4727 local experiment; Segments Left is part of the common routing header.
        let mut content = vec![17, 0, 253, left, 0, 0, 0, 0];
        content.extend_from_slice(&write_udp(source, destination, 1021, 1022, b"routing test").unwrap());
        let wire = write_ip_packet(&header, &content).unwrap();
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.handle_packet(&wire, 1);
        assert_eq!(shard.metrics_snapshot().malformed_dropped, 0);
        if let Some(ShardEvent::Udp { payload, .. }) = shard.poll_event() {
            assert_eq!(payload.as_ref(), b"routing test");
            delivered.push(left);
        }
    }
    println!("local UDP deliveries for Routing Header with Segments Left: {delivered:?}");
    assert_eq!(delivered, [0]);
}

#[test]
fn mld_mtu_budget_and_whole_ip_length_include_the_router_alert() {
    let (s, d) = endpoints();
    let (src, dst) = (IpAddress::V6(s), IpAddress::V6(d));
    let mut shard = NetstackShard::new(ShardConfig::default());
    assert!(shard.set_tcp_link_mtu(1280));
    // Exercise wire-size bounds without interpreting the caller-supplied ICMP body.
    for (ty, expected) in [(130, 1), (131, 1), (132, 1), (143, 1), (128, 64), (135, 255)] {
        let extra = if expected == 1 { 8 } else { 0 };
        let n = 1280 - 48 - extra;
        let mut body = vec![0; n];
        assert!(shard.send_icmp(src, dst, ty, 0, [0;4], &body));
        let (wire, _, lease) = shard.poll_outbound_for_device().unwrap();
        assert_eq!((wire.len(), wire[7]), (1280, expected));
        assert_eq!(lease.as_ref().unwrap().reserved(), n + NetstackShard::DATAGRAM_SEND_OVERHEAD + extra);
        drop(lease);
        body.push(0);
        assert!(!shard.send_icmp(src, dst, ty, 0, [0;4], &body));
        assert!(shard.poll_outbound().is_none());
    }
    assert_eq!(shard.governor().used(), 0);
    let mut unbounded_link = NetstackShard::new(ShardConfig::default());
    assert!(unbounded_link.send_icmp(src, dst, 143, 0, [0;4], &vec![0;65_519]));
    assert_eq!(unbounded_link.poll_outbound().unwrap().len(), 65_575);
    assert!(!unbounded_link.send_icmp(src, dst, 143, 0, [0;4], &vec![0;65_520]));
}

#[test]
fn unreachable_helper_observes_the_first_unprocessable_extension() {
    use weneed_netstack_proto::wire::{IcmpUnreachableKind, build_icmp_unreachable_reply};
    let source = IpAddress::V6(std::net::Ipv6Addr::new(0x2001,0xdb8,0,0,0,0,0,1).octets());
    let destination = IpAddress::V6(std::net::Ipv6Addr::new(0x2001,0xdb8,0,0,0,0,0,2).octets());
    for (protocol, extension, permit) in [
        (60, [17,0,0x1e,0,0,0,0,0], true),
        (60, [17,0,0x5e,0,0,0,0,0], false),
        (43, [17,0,253,0,0,0,0,0], true),
        (43, [17,0,253,1,0,0,0,0], false),
    ] {
        let header = IpHeader { source, destination, protocol, hop_limit: 64, traffic_class: 0,
            identification: 0, dont_fragment: false, flow_label: 0 };
        let mut content = extension.to_vec();
        content.extend_from_slice(&write_udp(source, destination, 1021, 1022, b"local test").unwrap());
        let wire = write_ip_packet(&header, &content).unwrap();
        let reply = build_icmp_unreachable_reply(&wire, IcmpUnreachableKind::Port);
        assert_eq!(reply.is_some(), permit);
        if let Some(reply) = reply { assert_eq!((reply.message_type, reply.code), (1,4)); }
    }
}

#[test]
fn multicast_router_discovery_exchanges_native_four_and_eight_byte_messages() {
    use weneed_netstack_proto::wire::checksum::transport_checksum;
    use weneed_netstack_proto::wire::transport::{write_icmp, write_icmp_ip_packet, write_icmp_ip_packet_into_slab};
    let (source, _) = endpoints();
    let src = IpAddress::V6(source);
    for (kind, last_group, interval, tail) in [(151,106,20,[0,125,0,2]),(152,2,0,[0;4]),(153,106,0,[0;4])] {
        let dst = IpAddress::V6(std::net::Ipv6Addr::new(0xff02,0,0,0,0,0,0,last_group).octets());
        let mut message = vec![kind, interval, 0, 0];
        if kind == 151 { message.extend_from_slice(&tail); }
        let sum = transport_checksum(src,dst,58,&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        let header = IpHeader { source:src, destination:dst, protocol:0, hop_limit:1, traffic_class:0,
            identification:0, dont_fragment:false, flow_label:0 };
        let mut envelope = vec![58,0,5,2,0,0,1,0];
        envelope.extend_from_slice(&message);
        let original = write_ip_packet(&header, &envelope).unwrap();
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.handle_packet(&original, 0);
        let parse = IcmpMessage::parse(src, dst, &message, true);
        let event = shard.poll_event();
        assert!(shard.send_icmp(src, dst, kind, interval, tail, &[]));
        let (wire, _, lease) = shard.poll_outbound_for_device().unwrap();
        println!("MRD type={kind} wire={} expected={} incoming={} event={} wire_equal={}",
            wire.len(), original.len(), parse.is_some(), event.is_some(), *wire==original);
        assert!(parse.is_some());
        assert!(matches!(event, Some(ShardEvent::Icmp { message_type, code, rest_of_header, body, ttl:1, .. })
            if (message_type,code,rest_of_header)==(kind,interval,tail) && body.is_empty()));
        assert_eq!(&wire[..], &original);
        assert_eq!(Vec::from(wire).capacity(), original.len());
        drop(lease);
        assert_eq!(shard.governor().used(), 0);
        // Lower-level writers honor the explicitly provided IPv6 envelope.
        let low = IpHeader { protocol:58, ..header };
        let expected = write_ip_packet(&low,&message).unwrap();
        assert_eq!(write_icmp(src,dst,kind,interval,tail,&[]).unwrap(),message);
        assert_eq!(&write_icmp_ip_packet(&low,kind,interval,tail,&[]).unwrap()[..],&expected);
        assert_eq!(&write_icmp_ip_packet_into_slab(&mut bytes::BytesMut::new(),&low,kind,interval,tail,&[]).unwrap()[..], &expected);
    }
}

#[test]
fn four_byte_mrd_receives_without_weakening_other_icmp_checks() {
    use weneed_netstack_proto::wire::checksum::transport_checksum;
    let (s, _) = endpoints();
    let source = IpAddress::V6(s);
    let mut actual = Vec::new();
    for (kind, destination) in [(152,2),(153,106),(128,2),(151,106)] {
        let dst = IpAddress::V6(std::net::Ipv6Addr::new(0xff02,0,0,0,0,0,0,destination).octets());
        let mut m = [kind,0,0,0];
        let sum = transport_checksum(source,dst,58,&m);
        m[2..].copy_from_slice(&sum.to_be_bytes());
        if IcmpMessage::parse(source,dst,&m,true).is_some(){actual.push(kind);}
        m[2] ^= 1;
        assert!(IcmpMessage::parse(source,dst,&m,true).is_none());
    }
    println!("valid four-byte ICMPv6 messages accepted {actual:?}");
    assert_eq!(actual, [152,153]);
}

#[test]
fn mrd_receivers_validate_the_complete_checksum_and_ignore_trailing_fields() {
    use weneed_netstack_proto::wire::checksum::transport_checksum;
    let source = IpAddress::V6(endpoints().0);
    let mut delivered = Vec::new();
    for (kind, group, interval, fields) in [
        (151, 106, 20, [0, 125, 0, 2]),
        (152, 2, 0, [0; 4]),
        (153, 106, 0, [0; 4]),
    ] {
        let destination = IpAddress::V6(std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, group).octets());
        let header = IpHeader { source, destination, protocol: 0, hop_limit: 1, traffic_class: 0,
            identification: 0, dont_fragment: false, flow_label: 0 };
        let mut message = vec![kind, interval, 0, 0];
        if kind == 151 { message.extend_from_slice(&fields); }
        message.extend_from_slice(&[17, 34, 51]);
        let checksum = transport_checksum(source, destination, 58, &message);
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
        let mut envelope = vec![58, 0, 5, 2, 0, 0, 1, 0];
        envelope.extend_from_slice(&message);
        let mut shard = NetstackShard::new(ShardConfig::default());
        shard.handle_packet(&write_ip_packet(&header, &envelope).unwrap(), 0);
        if let Some(ShardEvent::Icmp { message_type, code, rest_of_header, body, .. }) = shard.poll_event() {
            delivered.push((message_type, code, rest_of_header, body.len()));
        }
        // The extension data has no semantic fields, but remains covered by the checksum.
        *envelope.last_mut().unwrap() ^= 1;
        shard.handle_packet(&write_ip_packet(&header, &envelope).unwrap(), 1);
        assert!(shard.poll_event().is_none());
    }
    println!("MRD with trailing bytes: delivered type, interval, fixed fields and application body length {delivered:?}");
    assert_eq!(delivered, [(151, 20, [0, 125, 0, 2], 0), (152, 0, [0; 4], 0), (153, 0, [0; 4], 0)]);
}
