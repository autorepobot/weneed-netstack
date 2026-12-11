// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Disambiguate an identical multicast query received on two logical interfaces.
use std::time::Duration;
use bytes::Bytes;
use weneed_netstack_proto::{IpEndpoint, ShardConfig};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_tokio::{MemoryPacketDevice, NetifDevice, NetifId, ShardedNetstack};

#[tokio::test]
async fn multicast_reply_sources_follow_the_retained_ingress_device_indices() {
    let host_addresses = [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 1])];
    let client_ep = IpEndpoint::new(IpAddress::V4([192, 0, 2, 42]), 42000);
    let group_ep = IpEndpoint::new(IpAddress::V4([224, 0, 0, 251]), 5353);
    let (peer_queues, proxy_queues) = MemoryPacketDevice::channels(2);
    let devices = proxy_queues.into_iter().zip(host_addresses).zip([NetifId(49), NetifId(7)])
        .map(|((device, address), id)| NetifDevice::new(id, vec![address], device)).collect();
    let mut proxy = ShardedNetstack::from_netifs(ShardConfig::default(), devices).unwrap();
    let capture = proxy.bind_udp_transparent().unwrap();

    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for queue in peer_queues {
        let peer = ShardedNetstack::from_devices(ShardConfig::default(), vec![queue]).unwrap();
        let receiver = peer.bind_udp(client_ep).unwrap();
        peers.push(peer);
        receivers.push(receiver);
    }

    let mut routes = Vec::new();
    for expected_index in [1, 0] {
        receivers[expected_index].send_to(group_ep, Bytes::from_static(b"same query")).unwrap();
        let (payload, route) = tokio::time::timeout(Duration::from_secs(2), capture.recv_with_reply())
            .await.expect("multicast query reached the capture").unwrap();
        assert_eq!((payload.as_ref(), route.local_endpoint(), route.remote_endpoint()),
            (b"same query".as_slice(), group_ep, client_ep));
        assert_eq!(route.ingress_queue_index(), expected_index);
        routes.push(route);
    }
    drop(capture);

    for route in routes {
        let index = route.ingress_queue_index();
        let source = IpEndpoint::new(host_addresses[index], route.local_endpoint().port);
        proxy.send_udp_from(source, route.remote_endpoint(), Bytes::from_static(b"host reply")).unwrap();
    }
    for (receiver, address) in receivers.iter().zip(host_addresses) {
        let (payload, source) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from())
            .await.expect("reply returned to the querying interface").unwrap();
        assert_eq!((payload.as_ref(), source), (b"host reply".as_slice(), IpEndpoint::new(address, group_ep.port)));
    }
    proxy.shutdown().await;
    for peer in &mut peers { peer.shutdown().await; }
}
