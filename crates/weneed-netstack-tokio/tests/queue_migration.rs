// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::Result;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::timeout;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::IpEndpoint;
use weneed_netstack_proto::wire::ip::{IpAddress, IpPacket, write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::write_udp;
use weneed_netstack_tokio::{Packet, PacketBatch, PacketDevice, ShardedNetstack};

#[derive(Default)]
struct RxQueue {
    packets: Mutex<VecDeque<Packet>>,
    ready: Arc<Notify>,
    arrivals: AtomicUsize,
}

#[derive(Default)]
struct TwoQueues {
    queues: [RxQueue; 2],
    next: AtomicUsize,
    fragment_ipv6_tcp: bool,
    next_fragment: AtomicU32,
}

impl TwoQueues {
    fn deliver(&self, packet: Packet) {
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.queues.len();
        let queue = &self.queues[index];
        queue.packets.lock().unwrap().push_back(packet);
        queue.arrivals.fetch_add(1, Ordering::Relaxed);
        queue.ready.notify_one();
    }

    fn deliver_from_device(&self, packet: Packet) {
        if !self.fragment_ipv6_tcp { self.deliver(packet); return; }
        let ip = IpPacket::parse(&packet.bytes).expect("outgoing IPv6 packet");
        let (IpAddress::V6(source), IpAddress::V6(destination)) = (ip.header.source, ip.header.destination)
            else { panic!("expected IPv6"); };
        assert_eq!(ip.header.protocol, 6);
        let id = self.next_fragment.fetch_add(1, Ordering::Relaxed);
        let data = [[6, 0, 1, 4, 0, 0, 0, 0].as_slice(), ip.payload].concat();
        let send = |offset, more, part: &[u8]| {
            let frame = write_ipv6_fragment(source, destination, id, 60, offset, more, part).unwrap();
            self.deliver(Packet::new(Bytes::from(frame)));
        };
        if data.len() <= 256 {
            send(0, false, &data);
        } else {
            let split = data.len() / 2 / 8 * 8;
            send(0, true, &data[..split]);
            send(split, false, &data[split..]);
        }
    }

    fn both_used(&self) -> bool {
        self.queues.iter().all(|queue| queue.arrivals.load(Ordering::Relaxed) > 0)
    }
}

struct AlternatingDevice {
    index: usize,
    rx: Arc<TwoQueues>,
    peer: Arc<TwoQueues>,
}

impl PacketDevice for AlternatingDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.rx.queues[self.index].ready)) }

    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        let mut input = self.rx.queues[self.index].packets.lock().unwrap();
        let initial = out.len();
        while out.remaining_capacity() != 0 {
            let Some(packet) = input.pop_front() else { break };
            assert!(out.push(packet));
        }
        Ok(out.len() - initial)
    }

    fn send_batch(&mut self, packets: &mut PacketBatch) -> Result<usize> {
        let total = packets.len();
        for packet in packets.drain() { self.peer.deliver_from_device(packet); }
        Ok(total)
    }
}

fn stack(rx: &Arc<TwoQueues>, peer: &Arc<TwoQueues>) -> ShardedNetstack {
    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let devices = (0..2).map(|index| AlternatingDevice {
        index, rx: Arc::clone(rx), peer: Arc::clone(peer),
    }).collect();
    ShardedNetstack::from_devices(config, devices).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplex_tcp_survives_receive_queue_changes_during_one_flow() {
    run_duplex(IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2]), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_tcp_destination_options_after_fragment_route_to_the_stream_owner() {
    run_duplex(IpAddress::V6([1; 16]), IpAddress::V6([2; 16]), true).await;
}

async fn run_duplex(source: IpAddress, destination: IpAddress, fragment_ipv6_tcp: bool) {
    let left = Arc::new(TwoQueues { fragment_ipv6_tcp, ..TwoQueues::default() });
    let right = Arc::new(TwoQueues { fragment_ipv6_tcp, ..TwoQueues::default() });
    let mut client_stack = stack(&left, &right);
    let mut server_stack = stack(&right, &left);
    let local = IpEndpoint::new(source, 48_952);
    let remote = IpEndpoint::new(destination, 443);
    let profile = TcpFingerprintProfile::default();
    let listener = server_stack.listen(remote, profile).unwrap();
    timeout(Duration::from_secs(5), async {
        let (client, server) = tokio::join!(client_stack.connect(local, remote, profile), listener.accept());
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        let request: Vec<u8> = (0_u32..12_345).map(|i| u8::try_from(i % 241).unwrap()).collect();
        let response: Vec<u8> = (0_u32..10_005).map(|i| u8::try_from(i % 173).unwrap()).collect();
        client.write_all(&request).await.unwrap();
        let mut received = vec![0; request.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        server.write_all(&response).await.unwrap();
        received.resize(response.len(), 0);
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, response);
        assert!(left.both_used() && right.both_used());
    }).await.expect("connection and both directions make progress across queues");
    client_stack.shutdown().await;
    server_stack.shutdown().await;
}

#[tokio::test]
async fn udp_fragments_on_different_queues_reach_the_same_reassembler() {
    let ingress = Arc::new(TwoQueues::default());
    let mut receiver = stack(&ingress, &Arc::new(TwoQueues::default()));
    let source = [192, 0, 2, 1];
    let destination = [198, 51, 100, 2];
    let remote = IpEndpoint::new(IpAddress::V4(source), 5_001);
    let local = IpEndpoint::new(IpAddress::V4(destination), 6_001);
    let binding = receiver.bind_udp(local).unwrap();
    let body: Vec<u8> = (0_u32..2_000).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let udp = write_udp(remote.address, local.address, remote.port, local.port, &body).unwrap();
    for (offset, more, part) in [(0, true, &udp[..1_480]), (1_480, false, &udp[1_480..])] {
        let frame = write_ipv4_fragment(source, destination, 99, 17, offset, more, part).unwrap();
        ingress.deliver(Packet::new(Bytes::from(frame)));
    }
    let (bytes, sender) = timeout(Duration::from_secs(2), binding.recv_from()).await.unwrap().unwrap();
    assert_eq!((bytes.as_ref(), sender), (body.as_slice(), remote));
    assert!(ingress.both_used());
    receiver.shutdown().await;
}

fn retirement_datagram(id: u16, body: u8) -> (Packet, Packet) {
    let src = [192, 0, 2, 7];
    let dst = [192, 0, 2, 9];
    let udp = write_udp(IpAddress::V4(src), IpAddress::V4(dst), 31000, 33000, &[body; 1500]).unwrap();
    let fragment = |offset, more, bytes: &[u8]| Packet::new(Bytes::from(
        write_ipv4_fragment(src, dst, id, 17, offset, more, bytes).unwrap()));
    (fragment(0, true, &udp[..1024]), fragment(1024, false, &udp[1024..]))
}

fn inject_fragment(device: &mut weneed_netstack_tokio::MemoryPacketDevice, packet: Packet) {
    let mut batch = PacketBatch::with_capacity(1);
    assert!(batch.push(packet));
    assert_eq!(device.send_batch(&mut batch).unwrap(), 1);
}

#[tokio::test]
async fn final_fragments_across_two_closed_memory_queues_reach_the_udp_binding() {
    use weneed_netstack_tokio::MemoryPacketDevice;
    for local_tx in [false, true] {
        let (devices, mut peer) = MemoryPacketDevice::channels(2);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 9]), 33000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 7]), 31000);
        let udp = stack.bind_udp(local).unwrap();
        if local_tx {
            assert_eq!(udp.send_batch((0..256).map(|_| (remote, Bytes::from_static(b"send")))).unwrap(), 256);
        }
        for value in 1..=64_u8 {
            let (head, tail) = retirement_datagram(u16::from(value), value);
            inject_fragment(&mut peer[0], head);
            inject_fragment(&mut peer[1], tail);
        }
        drop(peer);
        let mut seen = std::collections::BTreeSet::new();
        while let Ok((body, sender)) = udp.recv_from().await {
            assert_eq!(sender, remote);
            assert_eq!(body.as_ref(), &[body[0]; 1500]);
            assert!(seen.insert(body[0]));
        }
        assert_eq!(seen, (1..=64).collect(), "complete datagrams on the retiring netif, local_tx={local_tx}");
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn retiring_one_queue_preserves_shared_fragments_until_completion_or_timeout() {
    use weneed_netstack_tokio::MemoryPacketDevice;
    struct Queue { device: MemoryPacketDevice, stopped: Arc<Notify> }
    impl PacketDevice for Queue {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.device.rx_notifier() }
        fn recv_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> { self.device.recv_batch(batch) }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> { self.device.send_batch(batch) }
    }
    impl Drop for Queue { fn drop(&mut self) { self.stopped.notify_one(); } }
    for complete in [true, false] {
        let (devices, peer) = MemoryPacketDevice::channels(2);
        let stopped = [Arc::new(Notify::new()), Arc::new(Notify::new())];
        let mut peer: Vec<_> = peer.into_iter().map(Some).collect();
        let mut cfg = ShardConfig::default();
        cfg.fragment.timeout_ms = 10_000;
        let mut stack = ShardedNetstack::from_devices(cfg, devices.into_iter().zip(stopped.iter())
            .map(|(device, signal)| Queue { device, stopped: Arc::clone(signal) }).collect()).unwrap();
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 9]), 33000);
        let udp = stack.bind_udp(local).unwrap();
        // Find the observed completion queue for this key, then reuse the ID after a datagram lifetime.
        let (head, tail) = retirement_datagram(41, 1);
        inject_fragment(peer[0].as_mut().unwrap(), head);
        inject_fragment(peer[1].as_mut().unwrap(), tail);
        let (body, reply) = udp.recv_with_reply().await.unwrap();
        assert_eq!(body.as_ref(), &[1; 1500]);
        let old = reply.ingress_queue_index();
        drop(reply);
        tokio::time::advance(Duration::from_secs(130)).await;
        let (head, tail) = retirement_datagram(41, 2);
        inject_fragment(peer[old].as_mut().unwrap(), head);
        // A complete UDP message on the same physical queue witnesses admission of the preceding head.
        let marker = || {
            let udp = write_udp(IpAddress::V4([192,0,2,7]),local.address,31000,33000,b"mark").unwrap();
            Packet::new(Bytes::from(write_ipv4_fragment([192,0,2,7],[192,0,2,9],0,17,0,false,&udp).unwrap()))
        };
        inject_fragment(peer[old].as_mut().unwrap(), marker());
        assert_eq!(udp.recv_from().await.unwrap().0.as_ref(), b"mark");
        drop(peer[old].take());
        stopped[old].notified().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 1024, "the first fragment belongs to the logical interface");
        let live = peer[1-old].as_mut().unwrap();
        if complete {
            tokio::time::advance(Duration::from_secs(3)).await;
            inject_fragment(live, tail);
            assert_eq!(udp.recv_from().await.unwrap().0.as_ref(), &[2; 1500]);
        } else {
            tokio::time::advance(Duration::from_millis(9_999)).await;
            assert_eq!(stack.budget_snapshot().unwrap().0, 1024);
            tokio::time::advance(Duration::from_millis(1)).await;
            for _ in 0..32 { if stack.budget_snapshot().unwrap().0 == 0 { break; } tokio::task::yield_now().await; }
        }
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
        let (head, _) = retirement_datagram(42, 3);
        inject_fragment(live, head);
        inject_fragment(live, marker());
        assert_eq!(udp.recv_from().await.unwrap().0.as_ref(), b"mark");
        assert_eq!(stack.budget_snapshot().unwrap().0, 1024);
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}

#[tokio::test]
async fn packet_too_big_updates_tcp_owner_and_keeps_the_icmp_ingress_queue() {
    use weneed_netstack_proto::{NetstackShard, tcp::{FlowTuple, TcpState}, wire::transport::write_icmp};
    use weneed_netstack_tokio::MemoryPacketDevice;

    timeout(Duration::from_secs(5), async {
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for v6 in [false, true] {
            let addr = |id| if v6 { IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, id]) }
                            else { IpAddress::V4([192, 0, 2, id]) };
            let (source, destination, router) = (addr(1), addr(2), addr(3));
            let local = IpEndpoint::new(destination, 443);
            let remote = IpEndpoint::new(source, 50443);
            let route = FlowTuple::new(remote, local);
            let profile = TcpFingerprintProfile::default();
            for (ingress, fragmented) in [(0, false), (0, true), (1, false), (1, true)] {
                let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
                let (devices, mut wire) = MemoryPacketDevice::channels(2);
                let mut stack = ShardedNetstack::from_devices(config.clone(), devices).unwrap();
                let listener = stack.listen(local, profile).unwrap();
                let icmp = stack.bind_icmp(destination).unwrap();
                let mut peer = NetstackShard::new(config);
                peer.connect(remote, local, profile, 0).unwrap();
                while peer.flow_state(&route) != Some(TcpState::Established) {
                    while let Some(raw) = peer.poll_outbound() { inject_fragment(&mut wire[0], Packet::new(raw)); }
                    tokio::task::yield_now().await;
                    let mut batch = PacketBatch::with_capacity(8);
                    wire[0].recv_batch(&mut batch).unwrap();
                    for packet in batch.drain() { peer.handle_packet_bytes(packet.bytes, 1); }
                }
                while let Some(raw) = peer.poll_outbound() { inject_fragment(&mut wire[0], Packet::new(raw)); }
                let mut stream = listener.accept().await.unwrap();
                stream.write_all(&[0x5a; 3000]).await.unwrap();
                let mut batch = PacketBatch::with_capacity(16);
                let packet = loop {
                    tokio::task::yield_now().await;
                    wire[0].recv_batch(&mut batch).unwrap();
                    if let Some(packet) = batch.drain().find(|p| p.bytes.len() > 1280) { break packet; }
                };
                // Quote real unacknowledged data emitted on queue zero.
                let quoted = packet.bytes.slice(..240);
                let (ty, code, proto, echo) = if v6 { (2, 0, 58, 128) } else { (3, 4, 1, 8) };
                let msg = write_icmp(router, destination, ty, code, 1280_u32.to_be_bytes(), &quoted).unwrap();
                let ranges = if fragmented { vec![(0, true, &msg[..64]), (64, false, &msg[64..])] }
                             else { vec![(0, false, msg.as_slice())] };
                for (offset, more, part) in ranges {
                    let raw = match (router, destination) {
                        (IpAddress::V4(a), IpAddress::V4(b)) => write_ipv4_fragment(a,b,15,proto,offset,more,part).unwrap(),
                        (IpAddress::V6(a), IpAddress::V6(b)) if fragmented => write_ipv6_fragment(a,b,15,proto,offset,more,part).unwrap(),
                        (IpAddress::V6(_), IpAddress::V6(_)) => weneed_netstack_proto::wire::ip::write_ip_packet(
                            &weneed_netstack_proto::wire::ip::IpHeader {
                                source: router, destination, protocol: proto, hop_limit: 64, traffic_class: 0,
                                identification: 15, dont_fragment: false, flow_label: 0,
                            }, part).unwrap(),
                        _ => unreachable!(),
                    };
                    inject_fragment(&mut wire[ingress], Packet::new(Bytes::from(raw)));
                }
                let (body, reply) = icmp.recv_with_reply().await.unwrap();
                assert_eq!(body, quoted);
                assert_eq!((reply.local_address(), reply.remote_address()), (destination, router));
                reply.send(echo, 0, [0; 4], Bytes::from_static(b"queue check")).unwrap();
                let mut echo_queue = None;
                let mut retried = false;
                while echo_queue.is_none() || !retried {
                    tokio::task::yield_now().await;
                    for (index, device) in wire.iter_mut().enumerate() {
                        device.recv_batch(&mut batch).unwrap();
                        for packet in batch.drain() {
                            let ip = IpPacket::parse(&packet.bytes).unwrap();
                            if ip.header.protocol == proto && ip.payload.first() == Some(&echo) {
                                assert_eq!((ip.header.destination, &ip.payload[8..]), (router, b"queue check".as_slice()));
                                echo_queue = Some(index);
                            } else if index == 0 && ip.header.protocol == 6 && packet.bytes.len() == 1280 {
                                retried = true;
                            }
                        }
                    }
                }
                observed.push((v6, fragmented, ingress, reply.ingress_queue_index(), echo_queue));
                expected.push((v6, fragmented, ingress, ingress, Some(ingress)));
                stack.shutdown().await;
            }
        }
        assert_eq!(observed, expected, "address family, fragmentation, RX, reported RX, physical echo TX");
    }).await.expect("both control delivery and MTU-adjusted TCP retry");
}
