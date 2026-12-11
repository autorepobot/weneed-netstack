// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Group destinations are valid for capture but cannot identify a replying host.
use bytes::Bytes;
use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::time::Duration;
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig};
use weneed_netstack_proto::wire::ip::{IpAddress, IpPacket};
use weneed_netstack_tokio::{MemoryPacketDevice, ShardedNetstack};

fn addresses() -> [(IpAddress, IpAddress, IpAddress); 3] {
    let client = IpAddress::V4([192, 0, 2, 1]);
    let host = IpAddress::V4([192, 0, 2, 2]);
    [
        (client, host, IpAddress::V4([224, 0, 0, 251])),
        (client, host, IpAddress::V4([255; 4])),
        (IpAddress::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets()),
         IpAddress::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).octets()),
         IpAddress::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb).octets())),
    ]
}

#[test]
fn core_datagram_sources_and_destinations_follow_distinct_rules() {
    let mut core = NetstackShard::new(ShardConfig::default());
    let mut invalid_outputs = Vec::new();
    for (local, _, group) in addresses() {
        let flow = FlowTuple::new(IpEndpoint::new(local, 50100), IpEndpoint::new(group, 5353));
        let request_type = if matches!(local, IpAddress::V4(_)) { 8 } else { 128 };
        assert!(core.send_udp(flow, b"query"));
        assert!(core.send_icmp(local, group, request_type, 0, [0; 4], b"echo"));
        for _ in 0..2 {
            let packet = core.poll_outbound().unwrap();
            let ip = IpPacket::parse(&packet).unwrap();
            assert_eq!((ip.header.source, ip.header.destination), (local, group));
        }
        invalid_outputs.push((core.send_udp(flow.reversed(), b"reply"),
            core.send_icmp(group, local, request_type, 0, [0; 4], b"echo")));
        while let Some(packet) = core.poll_outbound() {
            let ip = IpPacket::parse(&packet).unwrap();
            assert_eq!((ip.header.source, ip.header.destination), (group, local));
        }
    }
    assert_eq!(invalid_outputs, [(false, false); 3]);
    // The raw engine can still originate DHCP discovery from the unspecified address.
    let dhcp = FlowTuple::new(IpEndpoint::new(IpAddress::V4([0; 4]), 68),
        IpEndpoint::new(IpAddress::V4([255; 4]), 67));
    assert!(core.send_udp(dhcp, b"discover"));
}

#[tokio::test]
async fn transparent_group_capture_requires_a_host_source_for_replies() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut client = ShardedNetstack::from_devices(ShardConfig::default(), left).unwrap();
    let mut proxy = ShardedNetstack::from_devices(ShardConfig::default(), right).unwrap();
    let capture = proxy.bind_udp_transparent().unwrap();
    let mut invalid_outputs = Vec::new();
    for (local, host, group) in addresses() {
        let client_ep = IpEndpoint::new(local, 50100);
        let host_ep = IpEndpoint::new(host, 5353);
        let group_ep = IpEndpoint::new(group, 5353);
        let client_socket = client.bind_udp(client_ep).unwrap();
        client_socket.send_to(group_ep, Bytes::from_static(b"query")).unwrap();
        let (body, reply) = tokio::time::timeout(Duration::from_secs(2), capture.recv_with_reply()).await.unwrap().unwrap();
        assert_eq!((body.as_ref(), reply.local_endpoint(), reply.remote_endpoint()),
            (b"query".as_slice(), group_ep, client_ep));
        let invalid_udp = reply.send(Bytes::from_static(b"reply")).err().map(|error| error.kind());
        if invalid_udp.is_none() {
            let (payload, from) = tokio::time::timeout(Duration::from_secs(2), client_socket.recv_from()).await.unwrap().unwrap();
            assert_eq!((payload.as_ref(), from), (b"reply".as_slice(), group_ep));
        }
        let icmp = proxy.bind_icmp(group).unwrap();
        let request_type = if matches!(local, IpAddress::V4(_)) { 8 } else { 128 };
        let invalid_icmp = icmp.send_to(local, request_type, 0, [0; 4], Bytes::new()).err().map(|error| error.kind());
        invalid_outputs.push((invalid_udp, invalid_icmp));

        proxy.send_udp_from(host_ep, client_ep, Bytes::from_static(b"host reply")).unwrap();
        let (payload, from) = tokio::time::timeout(Duration::from_secs(2), client_socket.recv_from()).await.unwrap().unwrap();
        assert_eq!((payload.as_ref(), from), (b"host reply".as_slice(), host_ep));
    }
    client.shutdown().await;
    proxy.shutdown().await;
    assert_eq!(invalid_outputs, [(Some(ErrorKind::AddrNotAvailable), Some(ErrorKind::AddrNotAvailable)); 3]);
}
