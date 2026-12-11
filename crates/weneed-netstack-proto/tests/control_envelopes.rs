// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::Ipv6Addr;
use weneed_netstack_proto::{NetstackShard, ShardConfig};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket};
use weneed_netstack_proto::wire::transport::IcmpMessage;

fn ipv6(text: &str) -> IpAddress {
    IpAddress::V6(text.parse::<Ipv6Addr>().unwrap().octets())
}

fn profile() -> NetstackShard {
    let mut config = ShardConfig::default();
    config.default_profile.ipv4_ttl = 37;
    config.default_profile.ipv6_hop_limit = 61;
    config.default_profile.ipv4_tos = 0xb8;
    config.default_profile.ipv4_df = false;
    NetstackShard::new(config)
}

fn send(shard: &mut NetstackShard, src: IpAddress, dst: IpAddress, kind: u8,
        code: u8, fields: [u8; 4], body: &[u8]) -> IpHeader {
    assert!(shard.send_icmp(src, dst, kind, code, fields, body));
    let wire = shard.poll_outbound().unwrap();
    let packet = IpPacket::parse(&wire).unwrap();
    assert_eq!((packet.header.source, packet.header.destination), (src, dst));
    assert!(!packet.is_fragment());
    let message = IcmpMessage::parse(src, dst, packet.payload, true).unwrap();
    assert_eq!((message.message_type, message.code, message.rest_of_header, message.body),
               (kind, code, fields, body));
    packet.header
}

#[test]
fn inverse_nd_and_send_discovery_remain_on_link() {
    let mut shard = profile();
    let node = ipv6("fe80::123");
    let router = ipv6("fe80::456");
    // RFC 3122 Source and Target Link-Layer Address options, then a one-address Target Address List.
    let request_options = [1, 1, 2, 0, 0, 0, 0, 1, 2, 1, 2, 0, 0, 0, 0, 2];
    let mut answer_options = vec![1, 1, 2, 0, 0, 0, 0, 2, 2, 1, 2, 0, 0, 0, 0, 1, 10, 3, 0, 0, 0, 0, 0, 0];
    answer_options.extend_from_slice(router.octets());
    // RFC 3971 Trust Anchor: X.501 name CN=Net encoded with DER and padded to 24 bytes.
    let anchor = [15, 3, 1, 4, 0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 3, 0x55, 4, 3,
        0x0c, 3, b'N', b'e', b't', 0, 0, 0, 0];
    // Reply when the requested path is unavailable, with zero components and the solicited anchor.
    let mut no_path = vec![0; 4];
    no_path.extend_from_slice(&anchor);
    let hops = [
        send(&mut shard, node, ipv6("ff02::1"), 141, 0, [0; 4], &request_options).hop_limit,
        send(&mut shard, router, node, 142, 0, [0; 4], &answer_options).hop_limit,
        send(&mut shard, node, ipv6("ff02::2"), 148, 0, [0, 7, 0xff, 0xff], &anchor).hop_limit,
        send(&mut shard, router, ipv6("ff02::1:ff00:123"), 149, 0, [0, 7, 0, 0], &no_path).hop_limit,
        send(&mut shard, node, router, 128, 0, [0, 1, 0, 2], b"echo").hop_limit,
    ];
    println!("IPv6 types 141/142/148/149 and ordinary Echo Hop Limits {hops:?}");
    assert_eq!(hops, [255, 255, 255, 255, 61]);
}

#[test]
fn ipv4_router_and_agent_discovery_set_ttl_one() {
    let mut shard = profile();
    let router = IpAddress::V4([192, 0, 2, 1]);
    let host = IpAddress::V4([192, 0, 2, 2]);
    let multicast_routers = IpAddress::V4([224, 0, 0, 2]);
    let multicast_hosts = IpAddress::V4([224, 0, 0, 1]);
    let record = [192, 0, 2, 1, 0, 0, 0, 0];
    let hops = [
        send(&mut shard, host, multicast_routers, 10, 0, [0; 4], &[]).hop_limit,
        send(&mut shard, router, multicast_hosts, 9, 0, [1, 2, 0, 60], &record).hop_limit,
        send(&mut shard, router, host, 9, 0, [1, 2, 0, 60], &record).hop_limit,
        send(&mut shard, host, IpAddress::V4([255; 4]), 10, 0, [0; 4], &[]).hop_limit,
        send(&mut shard, host, router, 8, 0, [0, 1, 0, 2], b"echo").hop_limit,
    ];
    println!("IPv4 multicast discovery, unicast advertisement, broadcast solicitation and ordinary Echo TTLs {hops:?}");
    assert_eq!(hops, [1, 1, 1, 1, 37]);
}

#[test]
fn extended_echo_replies_use_the_specified_ip_envelope() {
    let mut shard = profile();
    let v4 = send(&mut shard, IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]),
        43, 2, [0, 11, 3, 0], &[]);
    let v6 = send(&mut shard, ipv6("2001:db8::1"), ipv6("2001:db8::2"), 161, 2, [0, 11, 3, 0], &[]);
    let control = send(&mut shard, ipv6("2001:db8::1"), ipv6("2001:db8::2"), 129, 0, [0, 11, 0, 3], b"echo");
    println!("Extended Echo fields v4={:?} v6={:?} basic echo={:?}",
        (v4.hop_limit, v4.dont_fragment, v4.traffic_class >> 2), (v6.hop_limit, v6.traffic_class >> 2),
        (control.hop_limit, control.traffic_class >> 2));
    assert_eq!((v4.hop_limit, v4.dont_fragment, v4.traffic_class >> 2), (255, true, 0));
    assert_eq!((v6.hop_limit, v6.traffic_class >> 2), (255, 0));
    assert_eq!((control.hop_limit, control.traffic_class >> 2), (61, 46));
}

#[test]
fn fast_handover_proxy_discovery_uses_the_on_link_hop_limit() {
    let mut shard = profile();
    let node = ipv6("fe80::11");
    let router = ipv6("fe80::22");
    // RFC 5568 section 6.4.3, Ethernet New Access Point LLA plus padding.
    let request = [19, 2, 1, 2, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0];
    let mut reply = request;
    reply[2] = 5; // The AP shares the current router's interface.
    let hops = [
        send(&mut shard, node, router, 154, 0, [2, 0, 0, 9], &request).hop_limit,
        send(&mut shard, router, node, 154, 2, [3, 0, 0, 9], &reply).hop_limit,
        send(&mut shard, node, router, 128, 0, [0, 9, 0, 1], b"echo").hop_limit,
    ];
    assert_eq!(hops, [255, 255, 61]);
}

fn control_wire(kind: u8, source: IpAddress, destination: IpAddress, fields: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, 0, 0, 0];
    message.extend_from_slice(fields);
    let checksum = weneed_netstack_proto::wire::checksum::transport_checksum(source, destination, 58, &message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    message
}

fn check_control_replay(kind: u8, messages: &[&[u8]], destination: IpAddress, hop_limit: u8) {
    use weneed_netstack_proto::wire::ip::write_ip_packet;
    use weneed_netstack_proto::ShardEvent;
    let mut shard = profile();
    let source = ipv6("fe80::1");
    for &fields in messages {
        let message = control_wire(kind, source, destination, fields);
        let header = IpHeader { source, destination, protocol: 58, hop_limit, traffic_class: 0xb8,
            identification: 0, dont_fragment: false, flow_label: 0 };
        let frame = write_ip_packet(&header, &message).unwrap();
        shard.handle_packet(&frame, 0);
        let Some(ShardEvent::Icmp { rest_of_header, body, message_type, code, ttl, .. }) = shard.poll_event()
            else { panic!("missing {kind} control event of {} bytes", message.len()); };
        assert_eq!((message_type, code, ttl), (kind, 0, hop_limit));
        if let Some((first, remaining)) = fields.split_first_chunk::<4>() {
            assert_eq!((&rest_of_header, body.as_ref()), (first, remaining));
        } else {
            assert_eq!(body.as_ref(), fields);
        }
        assert!(shard.send_icmp(source, destination, kind, code, rest_of_header, &body));
        let outbound = shard.poll_outbound().unwrap();
        assert_eq!(outbound.as_ref(), frame);
    }
}

#[test]
fn compact_mpl_controls_round_trip_through_the_application() {
    let mut long_seed = vec![0, 0xff, 0xff, 0xff]; // 16-byte seed ID plus 63-byte bitmap.
    long_seed.resize(81, 1);
    check_control_replay(159, &[&[], &[7, 0], &[9, 4, 0x80], &[4, 1, 0x12, 0x34], &long_seed], ipv6("ff02::fc"), 255);
}

#[test]
fn compact_rpl_dis_round_trips_through_the_application() {
    check_control_replay(155, &[&[0, 0], &[0, 0, 0], &[0; 4]], ipv6("ff02::1a"), 61);
}

#[test]
fn mpl_full_seed_list_fits_the_exact_link_mtu_and_uses_hop_limit_255() {
    let mut shard = profile();
    let source = ipv6("fe80::1");
    let destination = ipv6("ff02::fc");
    let mut seeds = Vec::new();
    for id in 0..206_u16 {
        seeds.extend_from_slice(&[7, 9]); // 16-bit seed ID, two bitmap octets.
        seeds.extend_from_slice(&id.to_be_bytes());
        seeds.extend_from_slice(&[0x80, 1]);
    }
    let (first, rest) = seeds.split_first_chunk::<4>().unwrap();
    assert!(shard.set_tcp_link_mtu(1279));
    assert!(!shard.send_icmp(source, destination, 159, 0, *first, rest));
    assert!(shard.set_tcp_link_mtu(1280));
    assert!(shard.send_icmp(source, destination, 159, 0, *first, rest));
    let outbound = shard.poll_outbound().unwrap();
    assert_eq!(outbound.len(), 1280);
    let packet = IpPacket::parse(&outbound).unwrap();
    assert_eq!(packet.payload, control_wire(159, source, destination, &seeds));
    assert_eq!(packet.header.hop_limit, 255);
}
