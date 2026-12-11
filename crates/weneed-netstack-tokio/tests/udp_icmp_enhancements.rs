// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::Duration;
use bytes::Bytes;
use tokio::sync::Notify;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::{IpIdMode, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::IpEndpoint;
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, write_ip_packet};
use weneed_netstack_proto::wire::transport::{write_icmp, write_udp};
use weneed_netstack_tokio::{
    IcmpUnreachableKind, MemoryPacketDevice, Packet, PacketBatch, PacketDevice, ShardedNetstack,
    build_icmp_echo_reply, build_icmp_unreachable_reply,
};

fn v4(octets: [u8; 4], port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V4(octets), port)
}

fn v6(last: u8, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]), port)
}

struct MtuCapDevice {
    inner: MemoryPacketDevice,
    mtu: u16,
    max_seen: Arc<AtomicUsize>,
    packets_seen: Arc<AtomicUsize>,
}

impl PacketDevice for MtuCapDevice {
    fn mtu(&self) -> Option<u16> { Some(self.mtu) }
    fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
        self.inner.recv_batch(out)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        let mut forward = PacketBatch::with_capacity(batch.len().max(1));
        while let Some(pkt) = batch.pop() {
            let len = pkt.bytes.len();
            assert!(len <= usize::from(self.mtu), "wire packet {len} exceeded MTU {}", self.mtu);
            self.max_seen.fetch_max(len, Ordering::Relaxed);
            self.packets_seen.fetch_add(1, Ordering::Relaxed);
            let _ = forward.push(Packet::new(pkt.bytes));
        }
        self.inner.send_batch(&mut forward)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_udp_recv_and_batch_avoid_unnecessary_waker_clones() {
    // Use safe std::task::Wake + Arc::strong_count check (workspace enforces #![forbid(unsafe_code)]).
    struct SafeProbe {
        wakes: AtomicUsize,
    }
    impl std::task::Wake for SafeProbe {
        fn wake(self: Arc<Self>) { self.wakes.fetch_add(1, Ordering::Relaxed); }
        fn wake_by_ref(self: &Arc<Self>) { self.wakes.fetch_add(1, Ordering::Relaxed); }
    }

    let (left, right) = MemoryPacketDevice::channels(1);
    let mut client = ShardedNetstack::from_devices(ShardConfig::default(), left).expect("client");
    let mut server = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("server");
    let src = v4([10, 1, 0, 1], 11_000);
    let dst = v4([10, 1, 0, 2], 12_000);
    let tx = client.bind_udp(src).expect("bind tx");
    let rx = server.bind_udp(dst).expect("bind rx");

    // A marker on a second port traverses the same sending and receiving queue
    // after these four records. Its arrival observes publication without consuming them.
    let marker_addr = v4([10, 1, 0, 2], 12_001);
    let marker = server.bind_udp(marker_addr).expect("bind marker");
    // Pre-populate 4 datagrams so rx queue is already non-empty (Ready path).
    for i in 0_u8..4 {
        tx.send_to(dst, Bytes::from(vec![i; 32])).expect("send");
    }
    tx.send_to(marker_addr, Bytes::from_static(b"ready")).expect("send marker");
    let (published, _) = tokio::time::timeout(Duration::from_secs(4), marker.recv_from())
        .await.expect("ready queue marker timed out").expect("receive marker");
    assert_eq!(&published[..], b"ready");

    let probe = Arc::new(SafeProbe {
        wakes: AtomicUsize::new(0),
    });
    let waker = Waker::from(Arc::clone(&probe));
    let mut cx = Context::from_waker(&waker);
    let initial_strong = Arc::strong_count(&probe);

    // Poll ready single recv_from once: must return Ready without cloning waker.
    {
        let mut single_fut = std::pin::pin!(rx.recv_from());
        let poll = std::future::Future::poll(single_fut.as_mut(), &mut cx);
        assert!(matches!(poll, std::task::Poll::Ready(Ok((ref b, from))) if b.as_ref() == [0_u8; 32] && from == src));
        assert_eq!(Arc::strong_count(&probe), initial_strong);
    }

    // Poll ready recv_batch for the remaining 3 packets under one lock.
    let mut batch = Vec::new();
    {
        let mut batch_fut = std::pin::pin!(rx.recv_batch(&mut batch, 8));
        let poll = std::future::Future::poll(batch_fut.as_mut(), &mut cx);
        assert!(matches!(poll, std::task::Poll::Ready(Ok(3))));
    }
    assert_eq!(batch.len(), 3);
    assert_eq!(Arc::strong_count(&probe), initial_strong);

    // Poll empty queue twice with same waker: second poll hits will_wake and keeps strong_count == initial + 1.
    let mut pending_batch = Vec::new();
    let probe2 = Arc::new(SafeProbe {
        wakes: AtomicUsize::new(0),
    });
    let waker2 = Waker::from(Arc::clone(&probe2));
    let mut cx2 = Context::from_waker(&waker2);
    {
        let mut wait_fut = std::pin::pin!(rx.recv_batch(&mut pending_batch, 4));
        assert!(std::future::Future::poll(wait_fut.as_mut(), &mut cx).is_pending());
        assert_eq!(Arc::strong_count(&probe), initial_strong + 1);
        assert!(std::future::Future::poll(wait_fut.as_mut(), &mut cx).is_pending());
        assert_eq!(Arc::strong_count(&probe), initial_strong + 1);

        // Replace with a second waker: old waker must be dropped and only new waker woken on arrival.
        assert!(std::future::Future::poll(wait_fut.as_mut(), &mut cx2).is_pending());
        assert_eq!(Arc::strong_count(&probe), initial_strong);
        assert_eq!(Arc::strong_count(&probe2), 3); // probe2 + waker2 + stored in DatagramState

        tx.send_to(dst, Bytes::from_static(b"wake-me")).expect("send wake");
        tokio::time::timeout(Duration::from_secs(4), async {
            while probe2.wakes.load(Ordering::Relaxed) == 0 { tokio::task::yield_now().await; }
        }).await.expect("registered task was not notified");
        assert_eq!(probe.wakes.load(Ordering::Relaxed), 0);
        assert!(probe2.wakes.load(Ordering::Relaxed) >= 1);
        assert!(matches!(std::future::Future::poll(wait_fut.as_mut(), &mut cx2), std::task::Poll::Ready(Ok(1))));
    }
    assert_eq!(pending_batch[0].0.as_ref(), b"wake-me");

    drop(tx);
    drop(rx);
    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().expect("client snap").0, 0);
    assert_eq!(server.budget_snapshot().expect("server snap").0, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_batch_and_sharded_transparent_roundtrip_with_partial_drop_guards() {
    let (left, right) = MemoryPacketDevice::channels(4);
    let cfg = ShardConfig { max_queued_datagrams: 2_048, ..ShardConfig::default() };
    let mut client = ShardedNetstack::from_devices(cfg.clone(), left).expect("client");
    let mut server = ShardedNetstack::from_devices(cfg, right).expect("server");

    let mut sharded = server.bind_udp_transparent_sharded().expect("sharded transparent");
    assert_eq!(sharded.len(), 4);
    for (idx, ch) in sharded.iter().enumerate() {
        assert!(ch.is_transparent());
        assert_eq!(ch.transparent_shard_index(), Some(idx));
    }
    // Mutual exclusion against both single and sharded transparent rebind.
    assert_eq!(server.bind_udp_transparent().err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
    assert_eq!(server.bind_udp_transparent_sharded().err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));

    // Spawn 4 parallel shard echo tasks using zero-clone UdpPacketMeta + reply_batch.
    let mut handles = Vec::new();
    let per_shard_total = Arc::new(AtomicUsize::new(0));
    let expected_total = 64_usize;
    let stop_flag = Arc::new(AtomicBool::new(false));
    for ch in sharded.drain(..) {
        let count = Arc::clone(&per_shard_total);
        let stop = Arc::clone(&stop_flag);
        handles.push(tokio::spawn(async move {
            let mut batch = Vec::with_capacity(32);
            loop {
                batch.clear();
                match tokio::time::timeout(Duration::from_millis(50), ch.recv_with_meta_batch(&mut batch, 32)).await {
                    Ok(Ok(n)) if n > 0 => {
                        let replies = batch.drain(..).map(|(p, m)| (m, p));
                        let sent = ch.reply_batch(replies).expect("reply_batch");
                        assert_eq!(sent, n);
                        count.fetch_add(n, Ordering::Relaxed);
                    }
                    _ if stop.load(Ordering::Acquire) => break,
                    _ => {}
                }
            }
            ch
        }));
    }

    // Send 64 datagrams across 16 distinct destination IPs/ports via send_batch.
    let local = v4([10, 2, 0, 1], 21_000);
    let tx = client.bind_udp(local).expect("client bind");
    let mut outgoing = Vec::new();
    for i in 0_usize..expected_total {
        let dst = v4([10, 2, 10, u8::try_from(1 + (i % 16)).unwrap_or(1)], u16::try_from(5_000 + (i % 16)).unwrap_or(5_000));
        outgoing.push((dst, Bytes::from(format!("pkt-{i:04}"))));
    }
    let queued = tx.send_batch(outgoing).expect("send_batch");
    assert_eq!(queued, expected_total);

    let mut received = Vec::new();
    while received.len() < expected_total {
        let n = tokio::time::timeout(Duration::from_secs(3), tx.recv_batch(&mut received, 32))
            .await.expect("recv timeout").expect("recv_batch");
        assert!(n > 0);
    }
    assert_eq!(received.len(), expected_total);
    assert_eq!(per_shard_total.load(Ordering::Relaxed), expected_total);

    stop_flag.store(true, Ordering::Release);
    let mut returned_channels = Vec::new();
    for h in handles {
        returned_channels.push(h.await.expect("join"));
    }

    // Dropping 3 of 4 channels must STILL prevent rebind until the last channel drops.
    let last = returned_channels.pop().expect("last shard");
    drop(returned_channels);
    assert_eq!(server.bind_udp_transparent().err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
    drop(last);
    let rebound = server.bind_udp_transparent().expect("rebind after all shards dropped");
    drop(rebound);
    drop(tx);

    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().expect("c").0, 0);
    assert_eq!(server.budget_snapshot().expect("s").0, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configurable_max_queued_datagrams_is_enforced() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let cfg = ShardConfig { max_queued_datagrams: 4, ..ShardConfig::default() };
    let mut client = ShardedNetstack::from_devices(cfg.clone(), left).expect("client");
    let mut server = ShardedNetstack::from_devices(cfg, right).expect("server");
    let src = v4([10, 3, 0, 1], 1000);
    let dst = v4([10, 3, 0, 2], 2000);
    let tx = client.bind_udp(src).expect("tx");
    let rx = server.bind_udp(dst).expect("rx");

    for i in 0_u8..12 {
        tx.send_to(dst, Bytes::from(vec![i; 16])).expect("send");
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut got = Vec::new();
    let n = rx.recv_batch(&mut got, 16).await.expect("recv_batch");
    assert_eq!(n, 4, "queue must cap at configured max_queued_datagrams=4");
    assert_eq!(got[0].0.as_ref(), &[0_u8; 16]);
    assert_eq!(got[3].0.as_ref(), &[3_u8; 16]);

    drop(tx);
    drop(rx);
    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().expect("c").0, 0);
    assert_eq!(server.budget_snapshot().expect("s").0, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_stack_outbound_udp_fragmentation_and_strict_mtu_mode() {
    // 1. Default strict mode rejects > MTU with InvalidInput and leaves budget at 0.
    {
        let (left, right) = MemoryPacketDevice::channels(1);
        let max_seen = Arc::new(AtomicUsize::new(0));
        let packets_seen = Arc::new(AtomicUsize::new(0));
        let capped_left = vec![MtuCapDevice {
            inner: left.into_iter().next().expect("left"),
            mtu: 1280,
            max_seen: Arc::clone(&max_seen),
            packets_seen: Arc::clone(&packets_seen),
        }];
        let mut client = ShardedNetstack::from_devices(ShardConfig::default(), capped_left).expect("client");
        let mut server = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("server");
        let err4 = client.send_udp_from(v4([10, 4, 0, 1], 5000), v4([10, 4, 0, 2], 5001), Bytes::from(vec![0x11; 2000]))
            .expect_err("strict IPv4 > MTU must error");
        assert_eq!(err4.kind(), std::io::ErrorKind::InvalidInput);
        let err6 = client.send_udp_from(v6(1, 5000), v6(2, 5001), Bytes::from(vec![0x22; 2000]))
            .expect_err("strict IPv6 > MTU must error");
        assert_eq!(err6.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(client.budget_snapshot().expect("c").0, 0);
        client.shutdown().await;
        server.shutdown().await;
    }

    // 2. fragment_oversized_udp = true fragments IPv4 & IPv6 (odd + even sizes) under odd MTU=1285,
    //    even with IpIdMode::Zero, and peer reassembles every byte with full checksum verification!
    {
        let (left, right) = MemoryPacketDevice::channels(1);
        let max_seen = Arc::new(AtomicUsize::new(0));
        let packets_seen = Arc::new(AtomicUsize::new(0));
        let capped_left = vec![MtuCapDevice {
            inner: left.into_iter().next().expect("left"),
            mtu: 1285,
            max_seen: Arc::clone(&max_seen),
            packets_seen: Arc::clone(&packets_seen),
        }];
        let profile = TcpFingerprintProfile {
            ipv4_id_mode: IpIdMode::Zero,
            ..TcpFingerprintProfile::default()
        };
        let cfg = ShardConfig {
            default_profile: profile,
            fragment_oversized_udp: true,
            ..ShardConfig::default()
        };
        let mut client = ShardedNetstack::from_devices(cfg.clone(), capped_left).expect("client");
        let mut server = ShardedNetstack::from_devices(cfg, right).expect("server");
        let rx4 = server.bind_udp(v4([10, 4, 0, 2], 5353)).expect("rx4");
        let rx6 = server.bind_udp(v6(2, 5353)).expect("rx6");

        for len in [3001_usize, 4096_usize] {
            let p4: Vec<u8> = (0..len).map(|i| u8::try_from((i * 13 + 5) & 0xff).unwrap_or(0)).collect();
            let p6: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 11) & 0xff).unwrap_or(0)).collect();
            client.send_udp_from(v4([10, 4, 0, 1], 40_000), v4([10, 4, 0, 2], 5353), Bytes::from(p4.clone()))
                .expect("send fragmented v4");
            client.send_udp_from(v6(1, 40_000), v6(2, 5353), Bytes::from(p6.clone()))
                .expect("send fragmented v6");

            let (got4, from4) = tokio::time::timeout(Duration::from_secs(3), rx4.recv_from())
                .await.expect("v4 reasm timeout").expect("v4 recv");
            assert_eq!(from4, v4([10, 4, 0, 1], 40_000));
            assert_eq!(got4.as_ref(), p4.as_slice());

            let (got6, from6) = tokio::time::timeout(Duration::from_secs(3), rx6.recv_from())
                .await.expect("v6 reasm timeout").expect("v6 recv");
            assert_eq!(from6, v6(1, 40_000));
            assert_eq!(got6.as_ref(), p6.as_slice());
        }
        assert!(max_seen.load(Ordering::Relaxed) <= 1285);
        assert!(packets_seen.load(Ordering::Relaxed) >= 12, "expected >= 3 fragments per oversized datagram");

        // Also test send_udp_from_batch with oversized datagram.
        let batch_data = Bytes::from(vec![0x5a; 3_500]);
        let n = client.send_udp_from_batch([(v4([10, 4, 0, 1], 40_001), v4([10, 4, 0, 2], 5353), batch_data.clone())])
            .expect("batch oversized v4");
        assert_eq!(n, 1);
        let (got_b, _) = tokio::time::timeout(Duration::from_secs(3), rx4.recv_from())
            .await.expect("batch v4 timeout").expect("batch v4 recv");
        assert_eq!(got_b, batch_data);

        drop(rx4);
        drop(rx6);
        client.shutdown().await;
        server.shutdown().await;
        assert_eq!(client.budget_snapshot().expect("c").0, 0);
        assert_eq!(server.budget_snapshot().expect("s").0, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn icmp_transparent_dual_stack_ping_ttl_and_unreachable_helpers() {
    let (left, right) = MemoryPacketDevice::channels(2);
    let mut client = ShardedNetstack::from_devices(ShardConfig::default(), left).expect("client");
    let mut server = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("server");

    let icmp_trans = server.bind_icmp_transparent().expect("bind transparent icmp");
    assert!(icmp_trans.is_transparent());
    assert_eq!(server.bind_icmp_transparent().err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));

    // Explicit bind takes precedence over transparent without duplicate delivery.
    let specific_ip = IpAddress::V4([10, 5, 0, 99]);
    let icmp_specific = server.bind_icmp(specific_ip).expect("specific icmp");

    let client_v4 = IpAddress::V4([10, 5, 0, 1]);
    let target_v4 = IpAddress::V4([198, 51, 100, 42]);
    let client_v6 = v6(1, 0).address;
    let target_v6 = v6(42, 0).address;
    let client_rx4 = client.bind_icmp(client_v4).expect("client rx4");
    let client_rx6 = client.bind_icmp(client_v6).expect("client rx6");

    // 1. Send IPv4 & IPv6 Echo Requests to arbitrary transparent IPs and reflect via IcmpReply::reply_echo.
    client.send_icmp_from(client_v4, target_v4, 8, 0, [0x12, 0x34, 0x00, 0x01], Bytes::from_static(b"ping-v4"))
        .expect("send ping v4");
    client.send_icmp_from(client_v6, target_v6, 128, 0, [0x56, 0x78, 0x00, 0x02], Bytes::from_static(b"ping-v6"))
        .expect("send ping v6");

    for _ in 0..2 {
        let (body, reply) = tokio::time::timeout(Duration::from_secs(3), icmp_trans.recv_with_reply())
            .await.expect("icmp trans timeout").expect("icmp trans recv");
        assert_eq!(reply.metadata().ttl, 64);
        assert!(reply.ingress_queue_index() < 2);
        reply.reply_echo(body).expect("reply_echo");
    }

    let (meta4, body4) = tokio::time::timeout(Duration::from_secs(3), client_rx4.recv())
        .await.expect("v4 pong timeout").expect("v4 pong");
    assert_eq!(meta4.source.address, target_v4);
    assert_eq!(meta4.destination.address, client_v4);
    assert_eq!((meta4.message_type, meta4.code, meta4.rest_of_header), (0, 0, [0x12, 0x34, 0x00, 0x01]));
    assert_eq!(meta4.ttl, 64);
    assert_eq!(body4.as_ref(), b"ping-v4");

    let (meta6, body6) = tokio::time::timeout(Duration::from_secs(3), client_rx6.recv())
        .await.expect("v6 pong timeout").expect("v6 pong");
    assert_eq!(meta6.source.address, target_v6);
    assert_eq!(meta6.destination.address, client_v6);
    assert_eq!((meta6.message_type, meta6.code, meta6.rest_of_header), (129, 0, [0x56, 0x78, 0x00, 0x02]));
    assert_eq!(meta6.ttl, 64);
    assert_eq!(body6.as_ref(), b"ping-v6");

    // 2. Specific binding receives its packet; transparent binding does NOT get a duplicate.
    client.send_icmp_from(client_v4, specific_ip, 8, 0, [0, 0, 0, 7], Bytes::from_static(b"specific"))
        .expect("send specific");
    let (s_meta, s_body) = tokio::time::timeout(Duration::from_secs(3), icmp_specific.recv())
        .await.expect("specific timeout").expect("specific recv");
    assert_eq!(s_body.as_ref(), b"specific");
    assert_eq!(s_meta.destination.address, specific_ip);
    assert!(tokio::time::timeout(Duration::from_millis(50), icmp_trans.recv()).await.is_err());

    // 3. Reject multicast / broadcast / unspecified / family mismatch on send_icmp_from.
    assert_eq!(
        icmp_trans.send_from(IpAddress::V4([224, 0, 0, 1]), client_v4, 0, 0, [0; 4], Bytes::new()).err().map(|e| e.kind()),
        Some(std::io::ErrorKind::AddrNotAvailable),
    );
    assert_eq!(
        icmp_trans.send_from(IpAddress::V4([0, 0, 0, 0]), client_v4, 0, 0, [0; 4], Bytes::new()).err().map(|e| e.kind()),
        Some(std::io::ErrorKind::AddrNotAvailable),
    );
    assert_eq!(
        icmp_trans.send_from(target_v4, client_v6, 0, 0, [0; 4], Bytes::new()).err().map(|e| e.kind()),
        Some(std::io::ErrorKind::InvalidInput),
    );

    // 4. Send IPv4 Port Unreachable end-to-end via send_from.
    let udp4_wire = write_udp(client_v4, target_v4, 12_345, 443, b"blocked-quic-hello").expect("udp4");
    let ip4_pkt = write_ip_packet(&IpHeader {
        source: client_v4, destination: target_v4, protocol: 17, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, &udp4_wire).expect("ip4");
    let unreach4 = build_icmp_unreachable_reply(&ip4_pkt, IcmpUnreachableKind::Port).expect("unreach4");
    assert_eq!((unreach4.source, unreach4.destination, unreach4.message_type, unreach4.code), (target_v4, client_v4, 3, 3));
    assert_eq!(unreach4.body.len(), 28);
    icmp_trans.send_from(
        unreach4.source, unreach4.destination, unreach4.message_type, unreach4.code,
        unreach4.rest_of_header, Bytes::from(unreach4.body.clone()),
    ).expect("send unreach4");
    let (u4_meta, u4_body) = tokio::time::timeout(Duration::from_secs(3), client_rx4.recv())
        .await.expect("u4 timeout").expect("u4 recv");
    assert_eq!((u4_meta.message_type, u4_meta.code), (3, 3));
    assert_eq!(u4_body.as_ref(), unreach4.body.as_slice());

    // Dropping transparent ICMP allows rebinding cleanly.
    drop(icmp_trans);
    let rebound = server.bind_icmp_transparent().expect("rebind transparent icmp");
    drop(rebound);
    drop(icmp_specific);
    drop(client_rx4);
    drop(client_rx6);
    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().expect("c").0, 0);
    assert_eq!(server.budget_snapshot().expect("s").0, 0);
}

#[test]
fn icmp_wire_helpers_enforce_rfc_quoting_and_storm_prevention() {
    let client_v4 = IpAddress::V4([10, 5, 0, 1]);
    let target_v4 = IpAddress::V4([198, 51, 100, 42]);
    let client_v6 = v6(1, 0).address;
    let target_v6 = v6(42, 0).address;

    // Non-Echo / NDP / MLD / multicast rejected by build_icmp_echo_reply.
    assert!(build_icmp_echo_reply(client_v6, target_v6, 135, 0, [0; 4], &[]).is_none());
    assert!(build_icmp_echo_reply(client_v6, target_v6, 133, 0, [0; 4], &[]).is_none());
    assert!(build_icmp_echo_reply(client_v4, IpAddress::V4([224, 0, 0, 1]), 8, 0, [0; 4], &[]).is_none());

    // IPv6 unreachable truncates oversized quote to <= 1232 B and maps Protocol -> Parameter Problem.
    let udp6_wire = write_udp(client_v6, target_v6, 12_345, 443, &[0xcd; 1400]).expect("udp6");
    let ip6_pkt = write_ip_packet(&IpHeader {
        source: client_v6, destination: target_v6, protocol: 17, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0,
    }, &udp6_wire).expect("ip6");
    let unreach6 = build_icmp_unreachable_reply(&ip6_pkt, IcmpUnreachableKind::AdminProhibited).expect("unreach6");
    assert_eq!((unreach6.message_type, unreach6.code), (1, 1));
    assert_eq!(unreach6.body.len(), 1232);
    let proto6 = build_icmp_unreachable_reply(&ip6_pkt, IcmpUnreachableKind::Protocol).expect("proto6");
    assert_eq!((proto6.message_type, proto6.code, proto6.rest_of_header), (4, 1, [0, 0, 0, 6]));

    // Never send ICMP errors in response to ICMPv4/ICMPv6 errors (RFC 1122 / RFC 4443).
    let icmp4_err_wire = write_icmp(client_v4, target_v4, 3, 3, [0; 4], &[0; 28]).expect("icmp4 err");
    let icmp4_err_ip = write_ip_packet(&IpHeader {
        source: client_v4, destination: target_v4, protocol: 1, hop_limit: 64,
        traffic_class: 0, identification: 2, dont_fragment: true, flow_label: 0,
    }, &icmp4_err_wire).expect("icmp4 err ip");
    assert!(build_icmp_unreachable_reply(&icmp4_err_ip, IcmpUnreachableKind::Host).is_none());

    let icmp6_err_wire = write_icmp(client_v6, target_v6, 1, 4, [0; 4], &[0; 48]).expect("icmp6 err");
    let icmp6_err_ip = write_ip_packet(&IpHeader {
        source: client_v6, destination: target_v6, protocol: 58, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0,
    }, &icmp6_err_wire).expect("icmp6 err ip");
    assert!(build_icmp_unreachable_reply(&icmp6_err_ip, IcmpUnreachableKind::Host).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_batch_validation_is_atomic_and_respects_tight_budget() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let budget = NetstackBudgetConfig { max_total_memory_bytes: 512, ..NetstackBudgetConfig::mobile() };
    let mut client = ShardedNetstack::from_devices(ShardConfig { budget, ..ShardConfig::default() }, left).expect("client");
    let mut server = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("server");
    let src = v4([10, 6, 0, 1], 1000);
    let dst = v4([10, 6, 0, 2], 2000);
    let tx = client.bind_udp(src).expect("tx");

    // Invalid second item (family mismatch) must fail BEFORE charging or sending first item.
    let err = tx.send_batch([
        (dst, Bytes::from_static(b"ok")),
        (v6(2, 2000), Bytes::from_static(b"mismatch")),
    ]).expect_err("mixed family batch must error");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(client.budget_snapshot().expect("c").0, 0);

    // Oversized batch exceeding 512B budget must return WouldBlock with 0 leaked budget.
    let err = tx.send_batch([
        (dst, Bytes::from(vec![0xaa; 300])),
        (dst, Bytes::from(vec![0xbb; 300])),
    ]).expect_err("over-budget batch must WouldBlock");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(client.budget_snapshot().expect("c").0, 0);

    drop(tx);
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_byte_udp_empty_batch_and_tiny_mtu_edges() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut client = ShardedNetstack::from_devices(
        ShardConfig { fragment_oversized_udp: true, ..ShardConfig::default() }, left,
    ).expect("client");
    let mut server = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("server");
    let src = v4([10, 7, 0, 1], 3000);
    let dst = v4([10, 7, 0, 2], 4000);
    let tx = client.bind_udp(src).expect("tx");
    let rx = server.bind_udp(dst).expect("rx");

    // Empty batch returns Ok(0) with zero budget charge.
    assert_eq!(tx.send_batch(std::iter::empty()).expect("empty batch"), 0);
    assert_eq!(client.budget_snapshot().expect("c").0, 0);

    // 0-byte UDP payload works via both send_to and send_batch.
    tx.send_to(dst, Bytes::new()).expect("0-byte send_to");
    assert_eq!(tx.send_batch([(dst, Bytes::new())]).expect("0-byte batch"), 1);
    for _ in 0..2 {
        let (data, from) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from())
            .await.expect("0-byte timeout").expect("0-byte recv");
        assert!(data.is_empty());
        assert_eq!(from, src);
    }

    drop(tx);
    drop(rx);
    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().expect("c").0, 0);
    assert_eq!(server.budget_snapshot().expect("s").0, 0);

    // Tiny unusable MTU (<28 for IPv4, <56 for IPv6) cleanly returns None in udp_fragment_count,
    // and ShardedNetstack rejects unusable device MTUs upfront.
    assert_eq!(weneed_netstack_proto::wire::transport::udp_fragment_count(src.address, 64, Some(27), true), None);
    assert!(weneed_netstack_proto::wire::transport::udp_fragment_count(src.address, 64, Some(28), true).is_some());
    assert_eq!(weneed_netstack_proto::wire::transport::udp_fragment_count(v6(1, 0).address, 64, Some(55), true), None);
    assert!(weneed_netstack_proto::wire::transport::udp_fragment_count(v6(1, 0).address, 64, Some(56), true).is_some());
    assert_eq!(weneed_netstack_proto::wire::transport::udp_fragment_count(src.address, 0, Some(1500), true), Some(1));

    let (tiny_l, _tiny_r) = MemoryPacketDevice::channels(1);
    let max_seen = Arc::new(AtomicUsize::new(0));
    let packets_seen = Arc::new(AtomicUsize::new(0));
    let tiny_err = ShardedNetstack::from_devices(
        ShardConfig { fragment_oversized_udp: true, ..ShardConfig::default() },
        vec![MtuCapDevice {
            inner: tiny_l.into_iter().next().expect("l"),
            mtu: 24,
            max_seen,
            packets_seen,
        }],
    ).err().expect("tiny mtu stack must fail");
    assert_eq!(tiny_err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_shard_udp_batch_is_all_or_nothing_on_tight_budget() {
    let (left, right) = MemoryPacketDevice::channels(4);
    // Budget fits 2 packets (~1 KiB) but NOT all 16 packets across 4 shards.
    let budget = NetstackBudgetConfig { max_total_memory_bytes: 1_500, ..NetstackBudgetConfig::mobile() };
    let mut client = ShardedNetstack::from_devices(ShardConfig { budget, ..ShardConfig::default() }, left).expect("client");
    let mut server = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("server");
    let rx = server.bind_udp_transparent().expect("rx");

    let mut batch = Vec::new();
    for i in 0_u16..16 {
        batch.push((v4([10, 8, 0, 1], 10_000 + i), v4([10, 8, 1, 2], 20_000 + i), Bytes::from(vec![0x33; 400])));
    }
    let err = client.send_udp_from_batch(batch).expect_err("must fail atomically across shards");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(client.budget_snapshot().expect("c").0, 0);
    // Verify ZERO partial packets leaked to server.
    assert!(tokio::time::timeout(Duration::from_millis(40), rx.recv_with_destination()).await.is_err());

    drop(rx);
    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().expect("c").0, 0);
    assert_eq!(server.budget_snapshot().expect("s").0, 0);
}

#[test]
fn icmp_unreachable_handles_ipv4_options_padding_fragments_and_ipv6_ext_pointer() {
    let src4 = IpAddress::V4([10, 9, 0, 1]);
    let dst4 = IpAddress::V4([10, 9, 0, 2]);
    let src6 = v6(1, 0).address;
    let dst6 = v6(2, 0).address;

    // 1. IPv4 with 4-byte IP option (IHL=6 -> 24B) + 8B UDP header + 10B trailing L2 padding beyond total_len.
    let udp4 = write_udp(src4, dst4, 1111, 2222, b"abcd").expect("udp4");
    let total_len = u16::try_from(24 + udp4.len()).expect("len");
    let mut ip4_opt = Vec::with_capacity(usize::from(total_len) + 10);
    ip4_opt.extend_from_slice(&[0x46, 0x00]); // v4, IHL=6 (24 bytes)
    ip4_opt.extend_from_slice(&total_len.to_be_bytes());
    ip4_opt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]); // id=1, DF
    ip4_opt.extend_from_slice(&[64, 17, 0, 0]);
    ip4_opt.extend_from_slice(&[10, 9, 0, 1, 10, 9, 0, 2]);
    ip4_opt.extend_from_slice(&[1, 1, 1, 0]); // 4-byte NOP/EOL options
    let ipv4_hdr_checksum = |header: &[u8]| -> u16 {
        let mut acc = 0_u32;
        for &[hi, lo] in header.as_chunks::<2>().0 {
            acc += u32::from(u16::from_be_bytes([hi, lo]));
        }
        while (acc >> 16) != 0 { acc = (acc & 0xffff) + (acc >> 16); }
        !u16::try_from(acc).unwrap_or(0)
    };
    let header_csum = ipv4_hdr_checksum(&ip4_opt);
    ip4_opt[10..12].copy_from_slice(&header_csum.to_be_bytes());
    ip4_opt.extend_from_slice(&udp4);
    ip4_opt.extend_from_slice(&[0xff; 10]); // trailing L2 padding outside IP total_len
    let spec4 = build_icmp_unreachable_reply(&ip4_opt, IcmpUnreachableKind::Port).expect("spec4");
    assert_eq!(spec4.body.len(), 32); // 24B IPv4 header + 8B UDP header
    assert_eq!(spec4.body.as_slice(), &ip4_opt[..32]);

    // 2. Non-first IPv4 fragment (offset=1) must return None.
    let mut frag = ip4_opt[..usize::from(total_len)].to_vec();
    frag[6..8].copy_from_slice(&0x0001_u16.to_be_bytes());
    frag[10..12].copy_from_slice(&[0, 0]);
    let frag_csum = ipv4_hdr_checksum(&frag[..24]);
    frag[10..12].copy_from_slice(&frag_csum.to_be_bytes());
    assert!(build_icmp_unreachable_reply(&frag, IcmpUnreachableKind::Host).is_none());

    // 3. Empty ICMPv4 payload must return None, whereas ICMPv4 Echo Request (type=8) is allowed.
    let empty_icmp4 = write_ip_packet(&IpHeader {
        source: src4, destination: dst4, protocol: 1, hop_limit: 64,
        traffic_class: 0, identification: 3, dont_fragment: true, flow_label: 0,
    }, &[]).expect("empty icmp4");
    assert!(build_icmp_unreachable_reply(&empty_icmp4, IcmpUnreachableKind::Host).is_none());

    let echo4_wire = write_icmp(src4, dst4, 8, 0, [0, 1, 0, 1], b"hi").expect("echo4");
    let echo4_ip = write_ip_packet(&IpHeader {
        source: src4, destination: dst4, protocol: 1, hop_limit: 64,
        traffic_class: 0, identification: 4, dont_fragment: true, flow_label: 0,
    }, &echo4_wire).expect("echo4 ip");
    assert!(build_icmp_unreachable_reply(&echo4_ip, IcmpUnreachableKind::AdminProhibited).is_some());

    // 4. IPv6 with 8-byte Destination Options extension header -> Protocol pointer must point to byte 40 (not 6).
    let udp6 = write_udp(src6, dst6, 1111, 2222, b"ext").expect("udp6");
    let mut ext_payload = Vec::with_capacity(8 + udp6.len());
    ext_payload.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]); // NextHeader=17 (UDP), HdrExtLen=0 (8B), PadN
    ext_payload.extend_from_slice(&udp6);
    let ip6_ext = write_ip_packet(&IpHeader {
        source: src6, destination: dst6, protocol: 60, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0,
    }, &ext_payload).expect("ip6 ext");
    let proto_spec = build_icmp_unreachable_reply(&ip6_ext, IcmpUnreachableKind::Protocol).expect("proto ext");
    assert_eq!((proto_spec.message_type, proto_spec.code, proto_spec.rest_of_header), (4, 1, [0, 0, 0, 40]));
}

#[tokio::test]
async fn terminal_batch_keeps_the_received_udp_prefix() {
    struct LastRead(MemoryPacketDevice);
    impl PacketDevice for LastRead {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.0.rx_notifier() }
        fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
            if self.0.recv_batch(out)? == 0 { return Ok(0); }
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> { self.0.send_batch(batch) }
    }

    let (mut peers, mut devices) = MemoryPacketDevice::channels(1);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![LastRead(devices.remove(0))]).unwrap();
    let udp = stack.bind_udp_transparent().unwrap();
    let source = IpAddress::V4([192, 0, 2, 1]);
    let destination = IpAddress::V4([192, 0, 2, 2]);
    let mut frames = PacketBatch::with_capacity(2);
    for body in [b"first", b"final"] {
        let payload = write_udp(source, destination, 12000, 12001, body).unwrap();
        let ip = write_ip_packet(&IpHeader {
            source, destination, protocol: 17, hop_limit: 64, traffic_class: 0,
            identification: 0, dont_fragment: true, flow_label: 0,
        }, &payload).unwrap();
        assert!(frames.push(Packet::new(Bytes::from(ip))));
    }
    assert_eq!(peers[0].send_batch(&mut frames).unwrap(), 2);
    tokio::time::timeout(Duration::from_secs(2), async {
        for body in [b"first", b"final"] {
            assert_eq!(udp.recv_with_meta().await.unwrap().0.as_ref(), body);
        }
        assert_eq!(udp.recv_with_meta().await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }).await.unwrap();
    drop(udp);
    stack.shutdown().await;
    assert_eq!(stack.budget_snapshot().unwrap().0, 0);
}

#[tokio::test]
async fn a_closed_memory_peer_delivers_its_accepted_input_even_if_local_tx_fails_first() {
    struct FinalInput {
        inner: MemoryPacketDevice,
        short_reads: bool,
    }
    impl PacketDevice for FinalInput {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
        fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
            if !self.short_reads { return self.inner.recv_batch(out); }
            let mut one = PacketBatch::with_capacity(1);
            match self.inner.recv_batch(&mut one) {
                Ok(n) => {
                    if let Some(frame) = one.pop() { assert!(out.push(frame)); }
                    Ok(n)
                }
                // A driver may leave the receive side open with nothing currently available.
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Err(std::io::ErrorKind::WouldBlock.into()),
                Err(e) => Err(e),
            }
        }
        fn send_batch(&mut self, frames: &mut PacketBatch) -> std::io::Result<usize> {
            self.inner.send_batch(frames)
        }
    }
    for (transmit_first, short_reads) in [(false, false), (true, false), (true, true)] {
        let (mut devices, mut peers) = MemoryPacketDevice::channels(1);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(),
            vec![FinalInput { inner: devices.pop().unwrap(), short_reads }]).unwrap();
        let local = v4([192, 0, 2, 2], 12001);
        let remote = v4([192, 0, 2, 1], 12000);
        let udp = stack.bind_udp(local).unwrap();
        if transmit_first {
            let batch = (0..128).map(|_| (remote, Bytes::from_static(b"outgoing")));
            assert_eq!(udp.send_batch(batch).unwrap(), 128);
        }
        // This current-thread test first yields after both sides have queued their data.
        let mut input = PacketBatch::with_capacity(3);
        for body in [b"one", b"two", b"end"] {
            let transport = write_udp(remote.address, local.address, remote.port, local.port, body).unwrap();
            let raw = write_ip_packet(&IpHeader {
                source: remote.address, destination: local.address, protocol: 17, hop_limit: 64,
                traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
            }, &transport).unwrap();
            assert!(input.push(Packet::new(Bytes::from(raw))));
        }
        assert_eq!(peers[0].send_batch(&mut input).unwrap(), 3);
        drop(peers);
        for expected in [b"one", b"two", b"end"] {
            let (data, source) = udp.recv_from().await.expect("the memory peer accepted this frame before closing");
            assert_eq!((data.as_ref(), source), (expected.as_slice(), remote));
        }
        assert_eq!(udp.recv_from().await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}

#[tokio::test]
async fn a_full_memory_peer_receive_queue_drains_in_order_on_terminal_write() {
    let (devices, mut peers) = MemoryPacketDevice::channels(1);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let local = v4([192, 0, 2, 20], 5300);
    let remote = v4([192, 0, 2, 21], 41000);
    let udp = stack.bind_udp(local).unwrap();
    let mut count = 0_u16;
    loop {
        let transport = write_udp(remote.address, local.address, remote.port, local.port, &count.to_be_bytes()).unwrap();
        let frame = write_ip_packet(&IpHeader {
            source: remote.address, destination: local.address, protocol: 17, hop_limit: 64,
            traffic_class: 0, identification: u32::from(count), dont_fragment: true, flow_label: 0,
        }, &transport).unwrap();
        let mut one = PacketBatch::with_capacity(1);
        assert!(one.push(Packet::new(Bytes::from(frame))));
        match peers[0].send_batch(&mut one) {
            Ok(1) => count += 1,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            result => panic!("unexpected in-memory device result {result:?}"),
        }
    }
    assert!(count > 0);
    assert_eq!(udp.send_batch((0..count).map(|_| (remote, Bytes::from_static(b"tx")))).unwrap(), usize::from(count));
    drop(peers);
    for expected in 0..count {
        let (bytes, from) = udp.recv_from().await.expect("every frame admitted before closing");
        assert_eq!((bytes.as_ref(), from), (expected.to_be_bytes().as_slice(), remote));
    }
    assert_eq!(udp.recv_from().await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    stack.shutdown().await;
    assert_eq!(stack.budget_snapshot().unwrap().0, 0);
}
