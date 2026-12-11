// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod adverse_device;

use std::collections::BTreeSet;
use std::pin::pin;
use std::task::{Context, Wake, Waker};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, TcpState};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment, TcpWrite, write_tcp};
use weneed_netstack_tokio::{MemoryPacketDevice, NetifDevice, NetifId, OffloadMeta, Packet, PacketBatch, PacketDevice, ShardedNetstack};

fn endpoint(port: u16, third: u8) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V4([10, 0, third, 1]), port)
}
fn config() -> ShardConfig {
    ShardConfig { local_no_control: true, ..ShardConfig::default() }
}
fn runtimes(shards: usize) -> (ShardedNetstack, ShardedNetstack) {
    let (left, right) = MemoryPacketDevice::channels(shards);
    let a = ShardedNetstack::from_devices(config(), left).expect("left runtime");
    let b = ShardedNetstack::from_devices(config(), right).expect("right runtime");
    (a, b)
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_connect_reports_an_error_instead_of_clean_eof() {
    let (mut a, mut b) = runtimes(1);
    let mut stream = tokio::time::timeout(Duration::from_secs(2), a.connect(
        endpoint(12_345, 1), endpoint(443, 2), TcpFingerprintProfile::default(),
    )).await.expect("refused connect must not hang").expect("a handle may be returned before the refusal");
    let mut buffer = [0_u8; 1];
    let error = stream.read(&mut buffer).await.expect_err("refusal must surface as an I/O error, not clean EOF");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ungraceful_drop_reports_reset_instead_of_clean_eof() {
    let (mut a, mut b) = runtimes(1);
    let profile = TcpFingerprintProfile::default();
    let remote = endpoint(443, 2);
    let listener = b.listen(remote, profile).expect("listen");
    let mut client = a.connect(endpoint(12_345, 1), remote, profile).await.expect("connect");
    let mut server = listener.accept().await.expect("accept");
    let server = tokio::spawn(async move {
        let result = server.write_all(&vec![0x5a; 1024 * 1024]).await;
        drop(server);
        result
    });
    let mut received = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut received)).await;
    server.await.expect("server task").expect("write before abort");
    let error = result.expect("reset must wake the reader").expect_err("RST must not look like clean EOF");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    assert!(received.len() < 1024 * 1024, "the truncated transfer must remain observable");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reused_tuple_gets_a_new_stream_and_stale_handle_cannot_close_it() {
    let (mut a, mut b) = runtimes(1);
    let profile = TcpFingerprintProfile::default();
    let local = endpoint(12_345, 1);
    let remote = endpoint(443, 2);
    let listener = b.listen(remote, profile).expect("listen");
    let first = a.connect(local, remote, profile).await.expect("first connect");
    let mut old_server = listener.accept().await.expect("first accept");
    drop(first);
    let mut old_buffer = [0_u8; 8];
    let reset = old_server.read(&mut old_buffer).await.expect_err("old stream must be reset");
    assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);

    let mut second = a.connect(local, remote, profile).await.expect("reused tuple must connect");
    let mut new_server = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
        .expect("new incarnation must be accepted").expect("second accept");
    second.write_all(b"new").await.expect("new client write");
    second.flush().await.expect("new client flush");
    let mut received = [0_u8; 3];
    new_server.read_exact(&mut received).await.expect("new server reads new data");
    assert_eq!(&received, b"new");
    assert!(old_server.read(&mut old_buffer).await.is_err(), "old handle must not read new data");

    drop(old_server);
    second.write_all(b"ok").await.expect("stale detach must not close the new stream");
    second.flush().await.expect("new stream still flushes");
    let mut tail = [0_u8; 2];
    new_server.read_exact(&mut tail).await.expect("new stream survives old handle drop");
    assert_eq!(&tail, b"ok");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepted_stream_uses_the_worker_that_received_the_syn() {
    let (mut client_devices, server_devices) = MemoryPacketDevice::channels(2);
    let mut client = ShardedNetstack::from_devices(config(), vec![client_devices.remove(1)]).expect("client");
    let mut server = ShardedNetstack::from_devices(config(), server_devices).expect("server");
    let remote = endpoint(443, 8);
    let local = (12_000..12_050).map(|port| endpoint(port, 7))
        .find(|&address| FlowTuple::new(address, remote).symmetric_hash().is_multiple_of(2))
        .expect("flow with nominal shard zero");
    let profile = TcpFingerprintProfile::default();
    let listener = server.listen(remote, profile).expect("listener");
    assert_eq!(server.active_flow_count().await.expect("listener synchronization"), 0);

    tokio::time::timeout(Duration::from_secs(2), async {
        let mut outgoing = client.connect(local, remote, profile).await.expect("connect on shard one");
        let mut accepted = listener.accept().await.expect("accept on shard one");
        accepted.write_all(b"reply").await.expect("write accepted stream");
        accepted.flush().await.expect("flush accepted stream");
        let mut received = [0; 5];
        outgoing.read_exact(&mut received).await.expect("read reply");
        assert_eq!(&received, b"reply");
    }).await.expect("accepted connection routed to its owning worker");
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn a_rejected_connect_does_not_remove_an_existing_flow() {
    let (mut runtime, mut peer) = runtimes(1);
    let local = endpoint(12_000, 1);
    let remote = endpoint(443, 2);
    let profile = TcpFingerprintProfile::default();
    let _listener = peer.listen(remote, profile).expect("peer listener");
    let existing = runtime.connect(local, remote, profile).await.expect("first connect is established");
    let Err(error) = runtime.connect(local, remote, profile).await else {
        panic!("a duplicate tuple must be rejected");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(error.to_string(), "operation is invalid in the current TCP state");
    assert_eq!(runtime.active_flow_count().await.expect("keep the first flow"), 1);
    drop(existing);
    runtime.shutdown().await;
    peer.shutdown().await;
    assert_eq!(runtime.budget_snapshot().expect("released connection budget").0, 0);
}

#[tokio::test]
async fn sharded_connect_uses_the_configured_default_and_custom_fingerprints() {
    let default = TcpFingerprintProfile { ipv4_ttl: 91, mss: 1_300, ..TcpFingerprintProfile::default() };
    let custom = TcpFingerprintProfile { ipv4_ttl: 55, mss: 1_100, ..default };
    let alternate = TcpFingerprintProfile { ipv4_ttl: 43, mss: 1_200, ..default };
    let (left, mut right) = MemoryPacketDevice::channels(1);
    let mut peer = right.pop().expect("peer device");
    let notifier = peer.rx_notifier().expect("packet notification");
    let mut runtime = ShardedNetstack::from_devices(ShardConfig { default_profile: default, ..config() }, left).expect("runtime");
    let remote = endpoint(443, 8);
    let mut packets = PacketBatch::with_capacity(1);
    for (port, profile) in [(12_000, default), (12_001, custom), (12_002, alternate), (12_003, custom)] {
        let local = endpoint(port, 7);
        let mut connected = std::pin::pin!(runtime.connect(local, remote, profile));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(connected.as_mut(), &mut cx).is_pending());
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if peer.recv_batch(&mut packets).expect("receive SYN") == 0 {
                    notifier.notified().await;
                    continue;
                }
                let frame = packets.pop().expect("packet");
                let ip = IpPacket::parse(&frame.bytes).expect("IP header");
                let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).expect("TCP header");
                if tcp.source_port != port || !tcp.flags.contains(TcpFlags::SYN) {
                    // Cancelling the previous connect can send a RST before this SYN.
                    continue;
                }
                assert_eq!(ip.header.hop_limit, profile.ipv4_ttl);
                assert!(tcp.options.windows(4).any(|option| option[..2] == [2, 4] && option[2..] == profile.mss.to_be_bytes()));
                break;
            }
        }).await.expect("SYN was sent");
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_a_listener_releases_unaccepted_connections() {
    let (mut client, mut server) = runtimes(2);
    let remote = endpoint(443, 8);
    let local = endpoint(21_100, 7);
    let kept_shard = FlowTuple::new(local, remote).symmetric_hash() % 2;
    let other_local = (21_101..21_150).map(|port| endpoint(port, 7))
        .find(|&address| FlowTuple::new(address, remote).symmetric_hash() % 2 != kept_shard)
        .expect("flow on the other shard");
    let profile = TcpFingerprintProfile::default();
    let listener = server.listen(remote, profile).expect("listener");
    assert_eq!(server.active_flow_count().await.expect("listener synchronization"), 0);

    let mut client_stream = client.connect(local, remote, profile).await.expect("kept connection");
    let mut kept = listener.accept().await.expect("accept kept connection");
    let _unaccepted = client.connect(other_local, remote, profile).await.expect("unaccepted connection");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let flows = server.flow_states().await.expect("server states");
            if flows.len() == 2 && flows.iter().all(|(_, state)| *state == TcpState::Established) { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("two established connections");
    let charged_with_two = server.budget_snapshot().expect("budget held by both connections").0;

    drop(listener);
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.active_flow_count().await.expect("server flow count") != 1 {
            tokio::task::yield_now().await;
        }
    }).await.expect("listener released the unaccepted connection");
    assert!(server.budget_snapshot().expect("remaining budget").0 < charged_with_two);
    tokio::time::timeout(Duration::from_secs(2), async {
        kept.write_all(b"reply").await.expect("kept stream write");
        let mut received = [0; 5];
        client_stream.read_exact(&mut received).await.expect("kept stream read");
        assert_eq!(&received, b"reply");
    }).await.expect("retained accepted connection");
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_the_connect_future_releases_its_flow() {
    let (devices, _peer) = MemoryPacketDevice::channels(1);
    let mut runtime = ShardedNetstack::from_devices(config(), devices).expect("client");
    let remote = endpoint(443, 8);
    let profile = TcpFingerprintProfile::default();
    for response_sent in [true, false] {
        let local = endpoint(21_200 + u16::from(response_sent), 7);
        {
            let mut connecting = std::pin::pin!(runtime.connect(local, remote, profile));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(std::future::Future::poll(connecting.as_mut(), &mut context).is_pending());
            if response_sent {
                assert_eq!(runtime.active_flow_count().await.expect("worker installed the flow"), 1);
            }
        }
        assert_eq!(runtime.active_flow_count().await.expect("flow count after cancellation"), 0,
            "cancelled connect leaves no flow, response_sent={response_sent}");
        assert_eq!(runtime.budget_snapshot().expect("budget after cancellation").0, 0);
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_graceful_stream_drains_the_peers_remaining_bytes() {
    let (left, right) = MemoryPacketDevice::channels(2);
    let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..config() };
    let mut client = ShardedNetstack::from_devices(config.clone(), left).expect("client");
    let mut server = ShardedNetstack::from_devices(config, right).expect("server");
    let target = endpoint(443, 8);
    let profile = TcpFingerprintProfile::default();
    let listener = server.listen(target, profile).expect("listener");
    assert_eq!(server.active_flow_count().await.expect("listener synchronization"), 0);
    let mut leaving = client.connect(endpoint(21_301, 7), target, profile).await.expect("client stream");
    let mut peer = listener.accept().await.expect("peer stream");
    leaving.shutdown().await.expect("finish writing");
    drop(leaving);

    let bytes = vec![0x5a; 256 * 1_024];
    tokio::time::timeout(Duration::from_secs(2), async {
        peer.write_all(&bytes).await.expect("peer writes the rest of its data");
        peer.flush().await.expect("peer flushes the remaining data");
        peer.shutdown().await.expect("peer closes");
    }).await.expect("peer can drain data after the stream is dropped");
    drop(peer);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if client.active_flow_count().await.expect("client count") == 0
                && server.active_flow_count().await.expect("server count") == 0 { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("graceful detach releases both connections");
    assert_eq!(client.budget_snapshot().expect("client budget").0, 0);
    assert_eq!(server.budget_snapshot().expect("server budget").0, 0);
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn failed_datagram_binding_leaves_no_queue_on_the_live_worker() {
    struct TestDevice {
        inner: MemoryPacketDevice,
        fail: bool,
    }
    impl PacketDevice for TestDevice {
        fn rx_notifier(&self) -> Option<Arc<tokio::sync::Notify>> { self.inner.rx_notifier() }
        fn recv_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            if self.fail { return Err(std::io::ErrorKind::ConnectionAborted.into()); }
            self.inner.recv_batch(batch)
        }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> { self.inner.send_batch(batch) }
    }

    let (mut client_devices, server_devices) = MemoryPacketDevice::channels(2);
    let devices = server_devices.into_iter().enumerate()
        .map(|(index, inner)| TestDevice { inner, fail: index == 1 }).collect();
    let mut server = ShardedNetstack::from_devices(config(), devices).expect("server");
    let mut client = ShardedNetstack::from_devices(config(), vec![client_devices.remove(0)]).expect("client");
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.active_flow_count().await.is_ok() { tokio::task::yield_now().await; }
    }).await.expect("one worker stopped");
    let destination = endpoint(6_001, 8);
    assert!(server.bind_udp(destination).is_err());
    let source = client.bind_udp(endpoint(6_002, 7)).expect("source");
    source.send_to(destination, Bytes::from_static(b"datagram")).expect("send");
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.budget_snapshot().expect("client budget").0 != 0 { tokio::task::yield_now().await; }
    }).await.expect("device accepted the datagram");
    for _ in 0..2 { assert!(server.active_flow_count().await.is_err()); }
    assert_eq!(server.budget_snapshot().expect("server budget after failed bind").0, 0,
        "failed bind left a charged datagram queue");
    client.shutdown().await;
    server.shutdown().await;
}

struct MtuCheckedDevice {
    inner: MemoryPacketDevice,
    mtu: u16,
    largest: Arc<AtomicUsize>,
    forwarding: PacketBatch,
}

impl PacketDevice for MtuCheckedDevice {
    fn mtu(&self) -> Option<u16> { Some(self.mtu) }

    fn rx_notifier(&self) -> Option<Arc<tokio::sync::Notify>> { self.inner.rx_notifier() }

    fn recv_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        self.inner.recv_batch(batch)
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        for packet in batch.drain() {
            let length = packet.bytes.len();
            assert!(length <= usize::from(self.mtu), "packet {length} exceeds device MTU {}", self.mtu);
            self.largest.fetch_max(length, Ordering::Relaxed);
            assert!(self.forwarding.push(packet));
        }
        self.inner.send_batch(&mut self.forwarding)
    }
}

#[tokio::test]
async fn one_worker_keeps_ipv4_and_ipv6_streams_independent() {
    let (mut client, mut server) = runtimes(1);
    let local_v4 = endpoint(12_000, 1);
    let remote_v4 = endpoint(443, 2);
    let local_v6 = IpEndpoint::new(IpAddress::V6([1; 16]), 12_000);
    let remote_v6 = IpEndpoint::new(IpAddress::V6([2; 16]), 443);
    let profile = TcpFingerprintProfile::default();
    let listener_v4 = server.listen(remote_v4, profile).expect("IPv4 listen");
    let listener_v6 = server.listen(remote_v6, profile).expect("IPv6 listen");

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut send_v4 = client.connect(local_v4, remote_v4, profile).await.expect("IPv4 connect");
        let mut send_v6 = client.connect(local_v6, remote_v6, profile).await.expect("IPv6 connect");
        let mut recv_v4 = listener_v4.accept().await.expect("IPv4 accept");
        let mut recv_v6 = listener_v6.accept().await.expect("IPv6 accept");
        send_v6.write_u8(6).await.expect("send IPv6");
        send_v4.write_u8(4).await.expect("send IPv4");
        assert_eq!(recv_v4.read_u8().await.expect("receive IPv4"), 4);
        assert_eq!(recv_v6.read_u8().await.expect("receive IPv6"), 6);
        send_v4.shutdown().await.expect("close IPv4");
        assert_eq!(recv_v4.read(&mut [0]).await.expect("IPv4 EOF"), 0);
        drop((send_v4, recv_v4));
        recv_v6.write_u8(9).await.expect("reverse IPv6");
        assert_eq!(send_v6.read_u8().await.expect("receive IPv6 reply"), 9);
    }).await.expect("dual-family exchange");

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn one_worker_routes_udp_for_both_families_on_the_same_port() {
    let (mut client, mut server) = runtimes(1);
    let local_v4 = endpoint(9_000, 1);
    let peer_v4 = endpoint(9_100, 2);
    let local_v6 = IpEndpoint::new(IpAddress::V6([1; 16]), 9_000);
    let peer_v6 = IpEndpoint::new(IpAddress::V6([2; 16]), 9_100);
    let send_v4 = client.bind_udp(local_v4).expect("client IPv4");
    let send_v6 = client.bind_udp(local_v6).expect("client IPv6");
    let recv_v4 = server.bind_udp(peer_v4).expect("server IPv4");
    let recv_v6 = server.bind_udp(peer_v6).expect("server IPv6");
    server.flow_diagnostics().await.expect("bindings installed");

    tokio::time::timeout(Duration::from_secs(5), async {
        send_v4.send_to(peer_v4, Bytes::from_static(b"v4")).expect("send IPv4");
        send_v6.send_to(peer_v6, Bytes::from_static(b"v6")).expect("send IPv6");
        assert_eq!(recv_v4.recv_from().await.expect("receive IPv4"), (Bytes::from_static(b"v4"), local_v4));
        assert_eq!(recv_v6.recv_from().await.expect("receive IPv6"), (Bytes::from_static(b"v6"), local_v6));
        drop(recv_v4);
        let rebound = server.bind_udp(peer_v4).expect("replace IPv4 binding");
        server.flow_diagnostics().await.expect("binding replaced");
        send_v4.send_to(peer_v4, Bytes::from_static(b"rebound")).expect("send after rebind");
        recv_v6.send_to(local_v6, Bytes::from_static(b"reply")).expect("reply IPv6");
        assert_eq!(rebound.recv_from().await.expect("receive replacement"), (Bytes::from_static(b"rebound"), local_v4));
        assert_eq!(send_v6.recv_from().await.expect("receive IPv6 reply"), (Bytes::from_static(b"reply"), peer_v6));
    }).await.expect("dual-family UDP exchange");

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn first_tcp_data_respects_the_device_mtu() {
    for (source, destination, mtu, mss) in [
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2]), 1_280, 1_460),
        (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]), 9_000, 8_940),
    ] {
        let largest = Arc::new(AtomicUsize::new(0));
        let wrap = |devices: Vec<MemoryPacketDevice>| devices.into_iter().map(|inner| {
            MtuCheckedDevice { inner, mtu, largest: Arc::clone(&largest), forwarding: PacketBatch::with_capacity(128) }
        }).collect();
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut a = ShardedNetstack::from_devices(config(), wrap(left)).expect("left");
        let mut b = ShardedNetstack::from_devices(config(), wrap(right)).expect("right");
        let profile = TcpFingerprintProfile { mss, ..TcpFingerprintProfile::default() };
        let local = IpEndpoint::new(source, 12_000);
        let remote = IpEndpoint::new(destination, 443);
        let listener = b.listen(remote, profile).expect("listen");
        let payload: Vec<u8> = (0..65_536).map(|index| u8::try_from(index % 251).expect("pattern")).collect();
        let mut received = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = a.connect(local, remote, profile).await.expect("connect");
            let mut server = listener.accept().await.expect("accept");
            tokio::try_join!(client.write_all(&payload), server.read_exact(&mut received)).expect("transfer");
        }).await.expect("MTU-limited transfer");
        assert_eq!(received, payload);
        assert_eq!(largest.load(Ordering::Relaxed), usize::from(mtu));
        a.shutdown().await;
        b.shutdown().await;
    }
}

#[tokio::test]
async fn datagram_send_staging_reserves_memory_until_delivery() {
    let budget = NetstackBudgetConfig { max_total_memory_bytes: 4096, ..NetstackBudgetConfig::mobile() };
    let config = ShardConfig { budget, ..ShardConfig::default() };
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut a = ShardedNetstack::from_devices(config.clone(), left).expect("left runtime");
    let mut b = ShardedNetstack::from_devices(config, right).expect("right runtime");
    let source = a.bind_udp(endpoint(12345, 1)).expect("source");
    let destination = endpoint(53, 2);
    let listener = b.bind_udp(destination).expect("destination");
    let payload = Bytes::from(vec![0x2d; 2500]);

    source.send_to(destination, payload.clone()).expect("queued datagram");
    assert!(a.budget_snapshot().expect("queued send budget").0 >= payload.len());
    assert_eq!(
        source.send_to(destination, payload.clone()).expect_err("bounded send queue").kind(),
        std::io::ErrorKind::WouldBlock,
    );
    let (received, endpoint) = tokio::time::timeout(Duration::from_secs(5), listener.recv_from())
        .await.expect("receive timeout").expect("receive datagram");
    assert_eq!(received, payload);
    assert_eq!(endpoint, source.local_endpoint());
    assert_eq!(a.budget_snapshot().expect("released send budget").0, 0);

    source.send_to(destination, payload).expect("queue after release");
    a.shutdown().await;
    b.shutdown().await;
}

struct BackpressuredDevice {
    inner: MemoryPacketDevice,
    pause_calls: u8,
}

impl PacketDevice for BackpressuredDevice {
    fn rx_notifier(&self) -> Option<Arc<tokio::sync::Notify>> { self.inner.rx_notifier() }

    fn recv_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        let received = self.inner.recv_batch(batch)?;
        if received == 0 { Err(std::io::ErrorKind::WouldBlock.into()) } else { Ok(received) }
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        if self.pause_calls != 0 {
            self.pause_calls -= 1;
            return if self.pause_calls == 0 { Ok(0) } else { Err(std::io::ErrorKind::WouldBlock.into()) };
        }
        let Some(packet) = batch.pop() else { return Ok(0) };
        let mut accepted = PacketBatch::with_capacity(1);
        assert!(accepted.push(packet));
        self.pause_calls = 2;
        self.inner.send_batch(&mut accepted)
    }
}

#[tokio::test]
async fn a_partial_device_send_keeps_unaccepted_datagrams() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let devices = left.into_iter().map(|inner| BackpressuredDevice { inner, pause_calls: 2 }).collect();
    let mut a = ShardedNetstack::from_devices(config(), devices).expect("left");
    let mut b = ShardedNetstack::from_devices(config(), right).expect("right");
    let sender = a.bind_udp(endpoint(12_345, 1)).expect("sender");
    let receiver = b.bind_udp(endpoint(53, 2)).expect("receiver");
    assert_eq!(b.active_flow_count().await.expect("process bind"), 0);
    for id in 0..8_u8 {
        sender.send_to(receiver.local_endpoint(), Bytes::copy_from_slice(&[id])).expect("queue datagram");
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        for id in 0..8_u8 {
            let (data, source) = receiver.recv_from().await.expect("receive datagram");
            assert_eq!(source, sender.local_endpoint());
            assert_eq!(data.as_ref(), &[id]);
        }
    }).await.expect("the packet device must retry the unsent portion");
    assert_eq!(a.budget_snapshot().expect("send budget").0, 0);
    a.shutdown().await;
    b.shutdown().await;
}

struct GatedWriteDevice {
    inner: MemoryPacketDevice,
    open: Arc<AtomicBool>,
    writable: Arc<tokio::sync::Notify>,
    blocked: Arc<tokio::sync::Notify>,
}

impl PacketDevice for GatedWriteDevice {
    fn rx_notifier(&self) -> Option<Arc<tokio::sync::Notify>> { self.inner.rx_notifier() }
    fn tx_notifier(&self) -> Option<Arc<tokio::sync::Notify>> { Some(Arc::clone(&self.writable)) }

    fn recv_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        self.inner.recv_batch(batch)
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        if !self.open.swap(false, Ordering::AcqRel) {
            self.blocked.notify_one();
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let Some(packet) = batch.pop() else { return Ok(0) };
        let mut accepted = PacketBatch::with_capacity(1);
        assert!(accepted.push(packet));
        self.inner.send_batch(&mut accepted)
    }
}

#[tokio::test]
async fn accepted_datagrams_release_their_budget_during_device_backpressure() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let open = Arc::new(AtomicBool::new(true));
    let writable = Arc::new(tokio::sync::Notify::new());
    let blocked = Arc::new(tokio::sync::Notify::new());
    let devices = left.into_iter().map(|inner| GatedWriteDevice {
        inner, open: Arc::clone(&open), writable: Arc::clone(&writable), blocked: Arc::clone(&blocked),
    }).collect();
    let mut a = ShardedNetstack::from_devices(config(), devices).expect("left");
    let mut b = ShardedNetstack::from_devices(config(), right).expect("right");
    let sender = a.bind_udp(endpoint(12_345, 1)).expect("sender");
    let receiver = b.bind_udp(endpoint(53, 2)).expect("receiver");
    assert_eq!(b.active_flow_count().await.expect("process bind"), 0);
    sender.send_to(receiver.local_endpoint(), Bytes::from_static(&[0x11; 1_000])).expect("first packet");
    sender.send_to(receiver.local_endpoint(), Bytes::from_static(&[0x22; 900])).expect("second packet");
    let receive = || tokio::time::timeout(Duration::from_secs(5), receiver.recv_from());
    assert_eq!(receive().await.expect("first receive timeout").expect("first packet").0.as_ref(), &[0x11; 1_000]);
    tokio::time::timeout(Duration::from_secs(5), blocked.notified()).await.expect("second packet is blocked");
    let second_charge = a.budget_snapshot().expect("blocked output budget").0;
    assert!((900..1_900).contains(&second_charge), "budget must only cover the unsent packet: {second_charge}");
    sender.send_to(receiver.local_endpoint(), Bytes::from_static(&[0x33; 900])).expect("third packet");
    assert_eq!(a.active_flow_count().await.expect("queue the third packet"), 0);
    assert_eq!(a.budget_snapshot().expect("two equal unsent charges").0, 2 * second_charge);

    open.store(true, Ordering::Release);
    writable.notify_one();
    assert_eq!(receive().await.expect("second receive timeout").expect("second packet").0.as_ref(), &[0x22; 900]);
    assert_eq!(a.active_flow_count().await.expect("release the accepted prefix"), 0);
    assert_eq!(a.budget_snapshot().expect("one remaining charge").0, second_charge);

    open.store(true, Ordering::Release);
    writable.notify_one();
    assert_eq!(receive().await.expect("third receive timeout").expect("third packet").0.as_ref(), &[0x33; 900]);
    assert_eq!(a.active_flow_count().await.expect("release the final packet"), 0);
    assert_eq!(a.budget_snapshot().expect("send budget").0, 0);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn application_writes_progress_with_a_small_protocol_send_buffer() {
    let budget = NetstackBudgetConfig {
        per_flow_initial_tx_bytes: 4096,
        per_flow_max_tx_bytes: 4096,
        ..NetstackBudgetConfig::mobile()
    };
    let config = ShardConfig { budget, ..config() };
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut a = ShardedNetstack::from_devices(config.clone(), left).expect("left runtime");
    let mut b = ShardedNetstack::from_devices(config, right).expect("right runtime");
    let profile = TcpFingerprintProfile::default();
    let listener = b.listen(endpoint(443, 2), profile).expect("listen");
    let client = a.connect(endpoint(12345, 1), endpoint(443, 2), profile).await.expect("connect");
    let server = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await.expect("accept timeout").expect("accept");
    let (mut a_reader, mut a_writer) = tokio::io::split(client);
    let (mut b_reader, mut b_writer) = tokio::io::split(server);
    let a_payload = vec![0x39; 16 * 1024];
    let b_payload = vec![0x27; 19 * 1024];
    let mut a_received = vec![0; b_payload.len()];
    let mut b_received = vec![0; a_payload.len()];
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            a_writer.write_all(&a_payload),
            b_writer.write_all(&b_payload),
            a_reader.read_exact(&mut a_received),
            b_reader.read_exact(&mut b_received),
        )
    }).await.expect("write was stalled").expect("transfer");
    assert_eq!(a_received, b_payload);
    assert_eq!(b_received, a_payload);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writer_resumes_when_another_shard_releases_its_receive_bytes() {
    // Zero unused initial TX credit makes the reader the only source of new
    // capacity once these two established flows and their unread data fill the pool.
    let budget = NetstackBudgetConfig {
        per_flow_initial_tx_bytes: 0, per_flow_initial_rx_bytes: 8192,
        per_flow_max_rx_bytes: 8192, max_total_memory_bytes: 22 * 1024,
        ..NetstackBudgetConfig::mobile()
    };
    let tight = ShardConfig { budget, ..config() };
    let (left, right) = MemoryPacketDevice::channels(2);
    let mut a = ShardedNetstack::from_devices(tight, left).expect("tight runtime");
    let mut b = ShardedNetstack::from_devices(config(), right).expect("peer runtime");
    let profile = TcpFingerprintProfile::default();
    let remote = endpoint(443, 2);
    let first = endpoint(12_345, 1);
    let first_shard = FlowTuple::new(first, remote).symmetric_hash() % 2;
    let second = (12_346..12_400).map(|port| endpoint(port, 1))
        .find(|&local| FlowTuple::new(local, remote).symmetric_hash() % 2 != first_shard)
        .expect("second shard");
    let listener = b.listen(remote, profile).expect("listen");
    let mut held = a.connect(first, remote, profile).await.expect("first stream");
    let mut holder = listener.accept().await.expect("first peer");
    let mut writer = a.connect(second, remote, profile).await.expect("second stream");
    let mut reader = listener.accept().await.expect("second peer");
    let ordinary_limit = budget.max_total_memory_bytes - a.ingress_handoff_limit();
    let room = ordinary_limit - a.budget_snapshot().expect("two established flows").0;
    assert!((3000..=budget.per_flow_initial_rx_bytes).contains(&room));
    holder.write_all(&vec![0x41; room]).await.expect("hold the shared budget");
    tokio::time::timeout(Duration::from_secs(5), async {
        while a.budget_snapshot().expect("used budget").0 < ordinary_limit {
            tokio::task::yield_now().await;
        }
    }).await.expect("fill the ordinary budget");

    let payload: Vec<u8> = (0..3 * room).map(|index| u8::try_from(index % 251).expect("pattern")).collect();
    let mut received = vec![0; payload.len()];
    let mut release = vec![0; room];
    tokio::time::timeout(Duration::from_secs(5), async {
        use std::future::{Future, poll_fn};
        let mut waiting = pin!(writer.write_all(&payload));
        let first = poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the writer must wait while the other shard holds the credit");
        tokio::try_join!(waiting, held.read_exact(&mut release), reader.read_exact(&mut received))
            .expect("read frees credit for the other writer");
    }).await.expect("cross-shard writer did not wake");
    writer.flush().await.expect("drain accepted writes");
    assert!(release.iter().all(|&value| value == 0x41));
    assert_eq!(received, payload);
    let peak = a.budget_snapshot().expect("peak budget").1;
    assert!((ordinary_limit..=budget.max_total_memory_bytes).contains(&peak));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn unread_stream_bytes_remain_charged_until_consumed() {
    let (mut a, mut b) = runtimes(1);
    let profile = TcpFingerprintProfile::default();
    let listener = b.listen(endpoint(443, 2), profile).expect("listen");
    let mut client = a.connect(endpoint(12345, 1), endpoint(443, 2), profile).await.expect("connect");
    let mut server = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await.expect("accept timeout").expect("accept");
    let initial_usage = b.budget_snapshot().expect("initial receive budget").0;
    assert!(initial_usage > 0);

    let data = [0x39; 97];
    client.write_all(&data).await.expect("write");
    let mut first = [0; 1];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut first))
        .await.expect("read timeout").expect("read one byte");
    assert_eq!(first, [data[0]]);
    assert_eq!(b.budget_snapshot().expect("budget with unread bytes").0, initial_usage + data.len() - 1);

    let mut remainder = [0; 96];
    server.read_exact(&mut remainder).await.expect("read remaining bytes");
    assert_eq!(remainder, data[1..]);
    assert_eq!(b.budget_snapshot().expect("budget after consume").0, initial_usage);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn unread_stream_bytes_hold_receive_window_credit() {
    const CAPACITY: usize = 4_096;
    let budget = NetstackBudgetConfig {
        per_flow_initial_rx_bytes: CAPACITY,
        per_flow_max_rx_bytes: CAPACITY,
        ..NetstackBudgetConfig::mobile()
    };
    let config = ShardConfig { budget, ..config() };
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut a = ShardedNetstack::from_devices(config.clone(), left).expect("left runtime");
    let mut b = ShardedNetstack::from_devices(config, right).expect("right runtime");
    let profile = TcpFingerprintProfile {
        initial_window: 4_096,
        window_scale: Some(0),
        ..TcpFingerprintProfile::default()
    };
    let listener = b.listen(endpoint(443, 2), profile).expect("listen");
    let mut client = a.connect(endpoint(12345, 1), endpoint(443, 2), profile).await.expect("connect");
    let mut server = listener.accept().await.expect("accept");
    let initial = b.budget_snapshot().expect("initial budget").0;

    let data = [0x39; CAPACITY];
    client.write_all(&data).await.expect("fill receive window");
    tokio::time::timeout(Duration::from_secs(5), async {
        while b.budget_snapshot().expect("unread receive budget").0 < initial + CAPACITY {
            tokio::task::yield_now().await;
        }
        server.write_all(b"x").await.expect("send window on reverse traffic");
        client.read_exact(&mut [0]).await.expect("receive reverse data");
    }).await.expect("reverse traffic timeout");
    let sender = a.flow_diagnostics().await.expect("sender state");
    assert!(sender.iter().any(|flow| flow.contains(" peer_window=0 ")), "read data is still queued: {sender:?}");

    let mut received = [0; CAPACITY];
    server.read_exact(&mut received).await.expect("read full window");
    assert_eq!(received, data);
    tokio::time::timeout(Duration::from_secs(5), async {
        client.write_all(&data).await.expect("write after read");
        server.read_exact(&mut received).await.expect("read after reopening window");
    }).await.expect("receive window did not reopen");
    assert_eq!(received, data);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_streams_half_close_and_graceful_shutdown() {
    let (mut a, mut b) = runtimes(2);
    let listener = b.listen(endpoint(443, 2), TcpFingerprintProfile::default()).expect("listen");
    let accept = tokio::spawn(async move { listener.accept().await });
    let mut client = a.connect(endpoint(12345, 1), endpoint(443, 2), TcpFingerprintProfile::default()).await.expect("connect");
    let mut server = tokio::time::timeout(Duration::from_secs(5), accept).await.expect("accept timeout").expect("accept join").expect("accepted");
    let payload = (0..1024 * 1024).map(|index| u8::try_from(index % 251).expect("pattern")).collect::<Vec<_>>();
    client.write_all(&payload).await.expect("write");
    let mut received = vec![0; payload.len()];
    server.read_exact(&mut received).await.expect("read exact");
    assert_eq!(received, payload);
    client.shutdown().await.expect("client FIN");
    let mut trailing = Vec::new();
    server.read_to_end(&mut trailing).await.expect("server EOF");
    assert_eq!(trailing, Vec::<u8>::new());
    server.write_all(b"peer-read-half-remains").await.expect("half close response");
    server.shutdown().await.expect("server FIN");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.expect("client response EOF");
    assert_eq!(response, b"peer-read-half-remains");
    drop(client);
    drop(server);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(a.active_flow_count().await.expect("count a"), 0);
    assert_eq!(b.active_flow_count().await.expect("count b"), 0);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fin_waits_for_all_protocol_bytes_with_batched_consume() {
    let (mut a, mut b) = runtimes(1);
    let listener = b.listen(endpoint(443, 2), TcpFingerprintProfile::default()).expect("listen");
    let accept = tokio::spawn(async move { listener.accept().await });
    let mut client = a.connect(endpoint(12345, 1), endpoint(443, 2), TcpFingerprintProfile::default()).await.expect("connect");
    let mut server = tokio::time::timeout(Duration::from_secs(5), accept).await.expect("accept timeout").expect("accept join").expect("accepted");
    let payload = (0..32 * 1024 * 1024).map(|index| u8::try_from((index * 31 + 7) & 0xff).expect("pattern")).collect::<Vec<_>>();
    let writer = tokio::spawn(async move {
        client.write_all(&payload).await.expect("write");
        client.shutdown().await.expect("FIN");
    });
    let mut received = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(20), server.read_to_end(&mut received)).await;
    let Ok(result) = read else {
        let (left, right) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(1), a.flow_diagnostics()),
            tokio::time::timeout(Duration::from_secs(1), b.flow_diagnostics()),
        );
        panic!("read timeout after {} bytes, writer finished={}, left={left:?}, right={right:?}",
            received.len(), writer.is_finished());
    };
    result.expect("read");
    writer.await.expect("writer");
    assert_eq!(received.len(), 32 * 1024 * 1024);
    assert!(received.iter().enumerate().all(|(index, byte)| *byte == u8::try_from((index * 31 + 7) & 0xff).expect("pattern")));
    drop(server);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_streams_use_symmetric_shards_without_leaks() {
    let (mut a, mut b) = runtimes(4);
    let listener = b.listen(endpoint(8443, 2), TcpFingerprintProfile::default()).expect("listen");
    let acceptor = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let mut stream = listener.accept().await.expect("accept");
            tasks.push(tokio::spawn(async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.expect("server read");
                stream.write_all(&data).await.expect("echo");
                stream.shutdown().await.expect("echo FIN");
            }));
        }
        for task in tasks { task.await.expect("echo task"); }
    });
    let mut clients = Vec::new();
    let mut shards = BTreeSet::new();
    for index in 0..32 {
        let local = endpoint(20_000 + index, 1);
        let flow = FlowTuple::new(local, endpoint(8443, 2));
        shards.insert(usize::try_from(flow.symmetric_hash() % 4).expect("shard"));
        assert_eq!(flow.symmetric_hash(), flow.reversed().symmetric_hash());
        let stream = a.connect(local, endpoint(8443, 2), TcpFingerprintProfile::default()).await.expect("connect");
        clients.push(tokio::spawn(async move {
            let mut stream = stream;
            let payload = vec![u8::try_from(index).expect("payload"); 4096 + usize::from(index)];
            stream.write_all(&payload).await.expect("client write");
            stream.shutdown().await.expect("client FIN");
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.expect("client echo");
            assert_eq!(echoed, payload);
        }));
    }
    for client in clients { client.await.expect("client task"); }
    tokio::time::timeout(Duration::from_secs(10), acceptor).await.expect("acceptor timeout").expect("acceptor join");
    assert!(shards.len() > 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(a.active_flow_count().await.expect("count a"), 0);
    assert_eq!(b.active_flow_count().await.expect("count b"), 0);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_icmp_channels_and_ungraceful_drop_recover() {
    let (mut a, mut b) = runtimes(2);
    let udp_a = a.bind_udp(endpoint(1053, 1)).expect("udp a");
    let udp_b = b.bind_udp(endpoint(53, 2)).expect("udp b");
    udp_a.send_to(endpoint(53, 2), Bytes::from_static(b"dns-request")).expect("udp send");
    let (request, from) = tokio::time::timeout(Duration::from_secs(5), udp_b.recv_from()).await.expect("udp timeout").expect("udp recv");
    assert_eq!(request, Bytes::from_static(b"dns-request"));
    assert_eq!(from, endpoint(1053, 1));
    udp_b.send_to(from, Bytes::from_static(b"dns-response")).expect("udp response");
    let (response, _) = udp_a.recv_from().await.expect("udp response recv");
    assert_eq!(response, Bytes::from_static(b"dns-response"));

    let icmp_a = a.bind_icmp(IpAddress::V4([10, 0, 1, 1])).expect("icmp a");
    let icmp_b = b.bind_icmp(IpAddress::V4([10, 0, 2, 1])).expect("icmp b");
    icmp_a.send_to(IpAddress::V4([10, 0, 2, 1]), 8, 0, [0, 1, 0, 1], Bytes::from_static(b"ping")).expect("icmp send");
    let (metadata, body) = tokio::time::timeout(Duration::from_secs(5), icmp_b.recv()).await.expect("icmp timeout").expect("icmp recv");
    assert_eq!(metadata.message_type, 8);
    assert_eq!(body, Bytes::from_static(b"ping"));

    let listener = b.listen(endpoint(9443, 2), TcpFingerprintProfile::default()).expect("listen");
    let accept = tokio::spawn(async move { let _ = listener.accept().await; });
    let stream = a.connect(endpoint(23456, 1), endpoint(9443, 2), TcpFingerprintProfile::default()).await.expect("connect");
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(a.active_flow_count().await.expect("drop count"), 0);
    accept.abort();
    drop(udp_a);
    drop(udp_b);
    drop(icmp_a);
    drop(icmp_b);
    a.shutdown().await;
    b.shutdown().await;
}





#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mobile_budget_is_one_hard_cap_across_four_shards() {
    let (left, right) = MemoryPacketDevice::channels(4);
    let shard_config = ShardConfig {
        budget: NetstackBudgetConfig::mobile(),
        local_no_control: true,
        ..ShardConfig::default()
    };
    let mut a = ShardedNetstack::from_devices(shard_config.clone(), left).expect("left");
    let mut b = ShardedNetstack::from_devices(shard_config, right).expect("right");
    let listener = b.listen(endpoint(443, 2), TcpFingerprintProfile::default()).expect("listen");
    let acceptor = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..256 {
            let mut stream = listener.accept().await.expect("accept");
            tasks.push(tokio::spawn(async move {
                let mut body = Vec::new();
                stream.read_to_end(&mut body).await.expect("server read");
                assert_eq!(body.len(), 16 * 1024);
                stream.shutdown().await.expect("server close");
            }));
        }
        for task in tasks { task.await.expect("server task"); }
    });
    let mut clients = Vec::new();
    for index in 0..256_u16 {
        if index > 0 && index % 64 == 0 { tokio::time::sleep(Duration::from_millis(1)).await; }
        let stream = a.connect(endpoint(30_000 + index, 1), endpoint(443, 2), TcpFingerprintProfile::default()).await.expect("connect");
        clients.push(tokio::spawn(async move {
            let mut stream = stream;
            stream.write_all(&vec![0x5a; 16 * 1024]).await.expect("client write");
            stream.shutdown().await.expect("client close");
        }));
    }
    for client in clients { client.await.expect("client task"); }
    tokio::time::timeout(Duration::from_secs(30), acceptor).await.expect("timeout").expect("acceptor");
    let (_, client_peak) = a.budget_snapshot().expect("client budget");
    let (_, server_peak) = b.budget_snapshot().expect("server budget");
    assert!(client_peak > 0 && server_peak > 0);
    assert!(client_peak <= 20 * 1024 * 1024, "client peak {client_peak}");
    assert!(server_peak <= 20 * 1024 * 1024, "server peak {server_peak}");
    a.shutdown().await;
    b.shutdown().await;
}





#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_duplex_simultaneous_zero_loss() {
    run_full_duplex(0, 0, 0, 256 * 1024).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_duplex_simultaneous_adverse_loss_and_reorder() {
    run_full_duplex(40, 2, 25, 512 * 1024).await;
}

async fn run_full_duplex(rtt_ms: u64, loss_percent: u32, reorder_percent: u32, payload_bytes: usize) {
    let (left, right, mut hub) = adverse_device::channels(1, adverse_device::LinkConfig { rtt_ms, loss_percent, reorder_percent });
    let mut a = ShardedNetstack::from_devices(ShardConfig::default(), left).expect("left full-duplex runtime");
    let mut b = ShardedNetstack::from_devices(ShardConfig::default(), right).expect("right full-duplex runtime");
    let listener = b.listen(endpoint(443, 2), TcpFingerprintProfile::default()).expect("full-duplex listen");
    let accept = tokio::spawn(async move { listener.accept().await });
    let client = a.connect(endpoint(12345, 1), endpoint(443, 2), TcpFingerprintProfile::default()).await.expect("full-duplex connect");
    let server = tokio::time::timeout(Duration::from_secs(10), accept).await.expect("full-duplex accept timeout")
        .expect("full-duplex accept join").expect("full-duplex accepted");
    let outgoing_a = (0..payload_bytes).map(|index| u8::try_from((index * 31 + 7) & 0xff).expect("pattern a")).collect::<Vec<_>>();
    let outgoing_b = (0..payload_bytes).map(|index| u8::try_from((index * 17 + 11) & 0xff).expect("pattern b")).collect::<Vec<_>>();
    let client_task = tokio::spawn(exchange_full_duplex(client, outgoing_a.clone(), outgoing_b.clone()));
    let server_task = tokio::spawn(exchange_full_duplex(server, outgoing_b, outgoing_a));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let exchange = tokio::time::timeout_at(deadline, async {
        tokio::join!(client_task, server_task)
    }).await;
    let Ok((client_result, server_result)) = exchange else {
        let states = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(a.flow_diagnostics(), b.flow_diagnostics())
        }).await;
        panic!("full-duplex exchange timeout: {states:?}");
    };
    client_result.expect("client join").expect("client full-duplex hash");
    server_result.expect("server join").expect("server full-duplex hash");
    tokio::time::timeout_at(deadline, async {
        loop {
            let left = a.active_flow_count().await.expect("full-duplex count a");
            let right = b.active_flow_count().await.expect("full-duplex count b");
            if left == 0 && right == 0 { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("full-duplex closing flows did not retire");
    a.shutdown().await;
    b.shutdown().await;
    for join in hub.joins.drain(..) { join.abort(); }
}

async fn exchange_full_duplex(stream: weneed_netstack_tokio::NetstackTcpStream, outgoing: Vec<u8>, expected: Vec<u8>) -> Result<(), String> {
    let expected_hash = expected.iter().fold(14_695_981_039_346_655_037_u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(1_099_511_628_211)
    });
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        writer.write_all(&outgoing).await.map_err(|error| error.to_string())?;
        writer.shutdown().await.map_err(|error| error.to_string())
    };
    let read = async {
        let mut hash = 14_695_981_039_346_655_037_u64;
        let mut length = 0_usize;
        let mut buffer = [0_u8; 8192];
        loop {
            let amount = reader.read(&mut buffer).await.map_err(|error| error.to_string())?;
            if amount == 0 { break; }
            for byte in &buffer[..amount] { hash = (hash ^ u64::from(*byte)).wrapping_mul(1_099_511_628_211); }
            length = length.saturating_add(amount);
        }
        if hash == expected_hash && length == expected.len() { Ok(()) } else { Err("full-duplex hash mismatch".to_string()) }
    };
    let (write_result, read_result) = tokio::join!(write, read);
    write_result?;
    read_result
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_tcp_listen_is_rejected_without_disturbing_the_original() {
    let (mut a, mut b) = runtimes(2);
    let remote = endpoint(443, 2);
    let listener = b.listen(remote, TcpFingerprintProfile::default()).expect("original listener");
    let Err(error) = b.listen(remote, TcpFingerprintProfile::default()) else {
        panic!("duplicate listener must be rejected");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);

    let _client = a.connect(endpoint(12_345, 1), remote, TcpFingerprintProfile::default()).await.expect("connect");
    let _accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
        .expect("original listener still accepts").expect("accepted stream");
    drop(listener);
    let replacement = b.listen(remote, TcpFingerprintProfile::default()).expect("endpoint can be reserved after close");
    drop(replacement);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_udp_bind_is_rejected_without_disturbing_the_original() {
    let (mut a, mut b) = runtimes(2);
    let remote = endpoint(6_000, 2);
    let local = endpoint(6_001, 1);
    let original = b.bind_udp(remote).expect("original UDP binding");
    let Err(error) = b.bind_udp(remote) else {
        panic!("duplicate UDP binding must be rejected");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);

    let sender = a.bind_udp(local).expect("sender");
    sender.send_to(remote, Bytes::from_static(b"original")).expect("send to original");
    let (payload, source) = tokio::time::timeout(Duration::from_secs(2), original.recv_from()).await
        .expect("original binding still receives").expect("datagram");
    assert_eq!((payload, source), (Bytes::from_static(b"original"), local));
    drop(original);

    let rebound = b.bind_udp(remote).expect("UDP endpoint can be reserved after close");
    sender.send_to(remote, Bytes::from_static(b"rebound")).expect("send to rebound");
    let (payload, source) = tokio::time::timeout(Duration::from_secs(2), rebound.recv_from()).await
        .expect("rebound receives").expect("datagram");
    assert_eq!((payload, source), (Bytes::from_static(b"rebound"), local));
    a.shutdown().await;
    b.shutdown().await;
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_accepts_removes_only_their_own_wakers() {
    use std::future::Future;
    use std::task::{Context, Wake, Waker};

    struct Observed(AtomicUsize);
    impl Wake for Observed {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }

    let (_left, _right) = MemoryPacketDevice::channels(1);
    let (left, _peers) = MemoryPacketDevice::channels(1);
    let mut runtime = ShardedNetstack::from_devices(config(), left).expect("runtime");
    let listener = runtime.listen(endpoint(443, 2), TcpFingerprintProfile::default()).expect("listener");

    let older_probe = Arc::new(Observed(AtomicUsize::new(0)));
    let older_weak = Arc::downgrade(&older_probe);
    let older_waker = Waker::from(Arc::clone(&older_probe));
    let mut older_context = Context::from_waker(&older_waker);
    let mut older = Box::pin(listener.accept());
    assert!(older.as_mut().poll(&mut older_context).is_pending());

    let current_probe = Arc::new(Observed(AtomicUsize::new(0)));
    let current_weak = Arc::downgrade(&current_probe);
    let current_waker = Waker::from(Arc::clone(&current_probe));
    let mut current_context = Context::from_waker(&current_waker);
    let mut current = Box::pin(listener.accept());
    assert!(current.as_mut().poll(&mut current_context).is_pending());

    drop(older);
    drop(older_waker);
    drop(older_probe);
    assert!(older_weak.upgrade().is_none(), "the superseded waker was released");
    assert!(current_weak.upgrade().is_some(), "older cancellation must not remove the current waker");

    drop(current);
    drop(current_waker);
    drop(current_probe);
    assert!(current_weak.upgrade().is_none(), "current cancellation releases its registration");
    drop(listener);
    runtime.shutdown().await;
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_netifs_pin_tcp_and_udp_to_the_source_interface() {
    let netif_a = NetifId(10);
    let netif_b = NetifId(20);
    let remote_a = endpoint(443, 8);
    let remote_b = endpoint(8_443, 10);
    let local_a = (12_000..12_100).map(|port| endpoint(port, 7))
        .find(|address| FlowTuple::new(*address, remote_a).symmetric_hash() % 2 == 1)
        .expect("flow that used to select the other device");
    let local_b = endpoint(12_100, 9);

    let (client_devices, server_devices) = MemoryPacketDevice::channels(2);
    let mut client_iter = client_devices.into_iter();
    let client_primary = client_iter.next().expect("client device A");
    let client_secondary = client_iter.next().expect("client device B");
    let mut client = ShardedNetstack::from_netifs(config(), vec![
        NetifDevice::new(netif_a, vec![local_a.address], client_primary),
        NetifDevice::new(netif_b, vec![local_b.address], client_secondary),
    ]).expect("client netifs");
    let mut server_iter = server_devices.into_iter();
    let server_primary = server_iter.next().expect("server device A");
    let server_secondary = server_iter.next().expect("server device B");
    let mut server = ShardedNetstack::from_netifs(config(), vec![
        NetifDevice::new(netif_a, vec![remote_a.address], server_primary),
        NetifDevice::new(netif_b, vec![remote_b.address], server_secondary),
    ]).expect("server netifs");

    let Err(error) = client.connect(endpoint(12_000, 42), remote_a, TcpFingerprintProfile::default()).await else {
        panic!("unassigned source address must be rejected");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);

    let listener_a = server.listen(remote_a, TcpFingerprintProfile::default()).expect("listener A");
    let listener_b = server.listen(remote_b, TcpFingerprintProfile::default()).expect("listener B");
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client_stream = client.connect(local_a, remote_a, TcpFingerprintProfile::default()).await.expect("connect A");
        let mut server_stream = listener_a.accept().await.expect("accept A");
        server_stream.write_all(b"A").await.expect("write A");
        let mut received = [0; 1];
        client_stream.read_exact(&mut received).await.expect("read A");
        assert_eq!(&received, b"A");

        let mut client_stream = client.connect(local_b, remote_b, TcpFingerprintProfile::default()).await.expect("connect B");
        let mut server_stream = listener_b.accept().await.expect("accept B");
        server_stream.write_all(b"B").await.expect("write B");
        client_stream.read_exact(&mut received).await.expect("read B");
        assert_eq!(&received, b"B");
    }).await.expect("TCP stays on the owning netif");

    let udp_a = server.bind_udp(remote_a).expect("UDP A");
    let udp_b = server.bind_udp(remote_b).expect("UDP B");
    let sender_a = client.bind_udp(local_a).expect("UDP sender A");
    let sender_b = client.bind_udp(local_b).expect("UDP sender B");
    sender_a.send_to(remote_a, Bytes::from_static(b"A")).expect("send A");
    sender_b.send_to(remote_b, Bytes::from_static(b"B")).expect("send B");
    assert_eq!(udp_a.recv_from().await.expect("receive A"), (Bytes::from_static(b"A"), local_a));
    assert_eq!(udp_b.recv_from().await.expect("receive B"), (Bytes::from_static(b"B"), local_b));
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn multiple_netifs_reject_an_address_shared_by_different_interfaces() {
    let (devices, _peers) = MemoryPacketDevice::channels(2);
    let address = endpoint(12_000, 1).address;
    let mut devices = devices.into_iter();
    let result = ShardedNetstack::from_netifs(config(), vec![
        NetifDevice::new(NetifId(1), vec![address], devices.next().expect("first device")),
        NetifDevice::new(NetifId(2), vec![address], devices.next().expect("second device")),
    ]);
    let Err(error) = result else { panic!("cross-netif address alias must be rejected"); };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}


#[derive(Debug)]
struct OffloadDevice {
    packet: Option<Packet>,
    notify: Arc<Notify>,
}
impl PacketDevice for OffloadDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.notify)) }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
        let Some(packet) = self.packet.take() else { return Ok(0) };
        Ok(usize::from(out.push(packet)))
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        let mut accepted = 0;
        while batch.pop().is_some() { accepted += 1; }
        Ok(accepted)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_packets_are_rejected_before_they_can_create_a_flow() {
    let local = endpoint(12_000, 1);
    let remote = endpoint(443, 2);
    let tcp = write_tcp(local.address, remote.address, &TcpWrite {
        source_port: local.port, destination_port: remote.port, sequence: 1, acknowledgment: 0,
        flags: TcpFlags::SYN, window: 65_535, urgent_pointer: 0, options: &[], payload: &[],
    }).expect("TCP");
    let frame = write_ip_packet(&IpHeader {
        source: local.address, destination: remote.address, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, &tcp).expect("frame");
    let device = OffloadDevice {
        packet: Some(Packet {
            bytes: frame.into(),
            offload: Some(OffloadMeta { gso_segment_size: None, gro_packet_count: Some(2) }),
        }),
        notify: Arc::new(Notify::new()),
    };
    let mut runtime = ShardedNetstack::from_devices(config(), vec![device]).expect("runtime");
    let _listener = runtime.listen(remote, TcpFingerprintProfile::default()).expect("listener");
    runtime.active_flow_count().await.expect("synchronize listener");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(runtime.active_flow_count().await.expect("offload was rejected"), 0);
    runtime.shutdown().await;
}




struct TestWake(AtomicUsize);
impl Wake for TestWake {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_accept_and_receive_waiters_all_wake() {
    let (mut a, mut b) = runtimes(1);
    let profile = TcpFingerprintProfile::default();
    let remote = endpoint(443, 2);
    let listener = b.listen(remote, profile).expect("listen");
    let first_wake = Arc::new(TestWake(AtomicUsize::new(0)));
    let second_wake = Arc::new(TestWake(AtomicUsize::new(0)));
    let first_waker = Waker::from(Arc::clone(&first_wake));
    let second_waker = Waker::from(Arc::clone(&second_wake));
    let mut first_accept = pin!(listener.accept());
    let mut second_accept = pin!(listener.accept());
    assert!(first_accept.as_mut().poll(&mut Context::from_waker(&first_waker)).is_pending());
    assert!(second_accept.as_mut().poll(&mut Context::from_waker(&second_waker)).is_pending());
    let _first = a.connect(endpoint(20_001, 1), remote, profile).await.expect("first connection");
    let _second = a.connect(endpoint(20_002, 1), remote, profile).await.expect("second connection");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(first_accept.as_mut().poll(&mut Context::from_waker(&first_waker)).is_ready());
    assert!(second_accept.as_mut().poll(&mut Context::from_waker(&second_waker)).is_ready());
    assert!(first_wake.0.load(Ordering::SeqCst) > 0 && second_wake.0.load(Ordering::SeqCst) > 0);

    let udp_a = a.bind_udp(endpoint(10_053, 1)).expect("udp sender");
    let udp_b = b.bind_udp(endpoint(53, 2)).expect("udp receiver");
    let mut first_recv = pin!(udp_b.recv_from());
    let mut second_recv = pin!(udp_b.recv_from());
    assert!(first_recv.as_mut().poll(&mut Context::from_waker(&first_waker)).is_pending());
    assert!(second_recv.as_mut().poll(&mut Context::from_waker(&second_waker)).is_pending());
    udp_a.send_to(endpoint(53, 2), Bytes::from_static(b"one")).expect("first datagram");
    udp_a.send_to(endpoint(53, 2), Bytes::from_static(b"two")).expect("second datagram");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(first_recv.as_mut().poll(&mut Context::from_waker(&first_waker)).is_ready());
    assert!(second_recv.as_mut().poll(&mut Context::from_waker(&second_waker)).is_ready());
    a.shutdown().await;
    b.shutdown().await;
}

#[test]
fn runtime_cancellation_fails_stream_reads() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("runtime");
    let (mut a, mut b, _client, mut server) = runtime.block_on(async {
        let (a, b) = runtimes(1);
        let profile = TcpFingerprintProfile::default();
        let remote = endpoint(443, 2);
        let listener = b.listen(remote, profile).expect("listen");
        let client = a.connect(endpoint(12_345, 1), remote, profile).await.expect("connect");
        let server = listener.accept().await.expect("accept");
        (a, b, client, server)
    });
    drop(runtime);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("new runtime");
    let result = runtime.block_on(async {
        let mut buf = [0_u8; 1];
        tokio::time::timeout(Duration::from_secs(1), server.read(&mut buf)).await
    });
    let error = result.expect("worker cleanup must wake the reader").expect_err("cancelled worker must fail the read");
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    runtime.block_on(async { a.shutdown().await; b.shutdown().await; });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wildcard_udp_receives_but_rejects_unspecified_source_send() {
    let (mut a, mut b) = runtimes(1);
    let wildcard = b.bind_udp(IpEndpoint::new(IpAddress::V4([0, 0, 0, 0]), 53)).expect("wildcard bind");
    let error = wildcard.send_to(endpoint(1053, 1), Bytes::from_static(b"invalid-source")).expect_err("unspecified source send");
    assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
    let sender = a.bind_udp(endpoint(1053, 1)).expect("sender");
    sender.send_to(endpoint(53, 2), Bytes::from_static(b"wildcard")).expect("send to wildcard port");
    let (payload, source) = tokio::time::timeout(Duration::from_secs(2), wildcard.recv_from()).await
        .expect("wildcard receive timeout").expect("wildcard receive");
    assert_eq!(payload, Bytes::from_static(b"wildcard"));
    assert_eq!(source, endpoint(1053, 1));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn icmp_delivery_is_filtered_by_local_address() {
    let (mut a, mut b) = runtimes(1);
    let sender = a.bind_icmp(IpAddress::V4([10, 0, 1, 1])).expect("icmp sender");
    let matching = b.bind_icmp(IpAddress::V4([10, 0, 2, 1])).expect("matching channel");
    let other = b.bind_icmp(IpAddress::V4([10, 0, 2, 2])).expect("other channel");
    sender.send_to(IpAddress::V4([10, 0, 2, 1]), 8, 0, [0, 1, 0, 1], Bytes::from_static(b"ping")).expect("icmp send");
    let (metadata, body) = tokio::time::timeout(Duration::from_secs(2), matching.recv()).await
        .expect("matching ICMP timeout").expect("matching ICMP receive");
    assert_eq!(metadata.destination.address, IpAddress::V4([10, 0, 2, 1]));
    assert_eq!(body, Bytes::from_static(b"ping"));
    assert!(tokio::time::timeout(Duration::from_millis(200), other.recv()).await.is_err(), "other channel must not receive");
    a.shutdown().await;
    b.shutdown().await;
}


#[tokio::test]
async fn idle_device_without_an_rx_signal_receives_its_first_packet() {
    struct PollOnly(MemoryPacketDevice);
    impl PacketDevice for PollOnly {
        fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
            self.0.recv_batch(out)
        }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            self.0.send_batch(batch)
        }
    }

    let (left, right) = MemoryPacketDevice::channels(1);
    let mut sender = ShardedNetstack::from_devices(config(), left).expect("sender");
    let mut receiver = ShardedNetstack::from_devices(config(), right.into_iter().map(PollOnly).collect()).expect("receiver");
    let destination = endpoint(53, 8);
    let channel = receiver.bind_udp(destination).expect("bind");
    receiver.active_flow_count().await.expect("binding installed");
    tokio::time::sleep(Duration::from_millis(20)).await;
    sender.send_udp_from(endpoint(15_000, 1), destination, Bytes::from_static(b"first")).expect("send");
    let (data, _) = tokio::time::timeout(Duration::from_secs(1), channel.recv_from())
        .await.expect("receive without another control command").expect("receive");
    assert_eq!(data.as_ref(), b"first");
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_shutdown_still_joins_every_worker_on_retry() {
    let (devices, mut peers) = MemoryPacketDevice::channels(2);
    let mut stack = ShardedNetstack::from_devices(config(), devices).expect("stack");
    // Neither worker can run until this task yields on the current-thread runtime.
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(stack.shutdown()).poll(&mut cx).is_pending());
    {
        let mut retry = pin!(stack.shutdown());
        assert!(retry.as_mut().poll(&mut cx).is_pending());
        retry.await;
    }
    for peer in &mut peers {
        let mut packet = PacketBatch::default();
        assert!(packet.push(Packet::new(Bytes::from_static(b"after shutdown"))));
        assert_eq!(peer.send_batch(&mut packet).expect_err("worker dropped its device").kind(),
            std::io::ErrorKind::BrokenPipe);
    }
}

#[test]
fn registrations_close_when_the_worker_is_cancelled_before_its_first_poll() {
    use std::future::Future;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let (stack, listener, udp, icmp) = {
        let _entered = runtime.enter();
        let (devices, _peer) = MemoryPacketDevice::channels(1);
        let stack = ShardedNetstack::from_devices(config(), devices).expect("stack");
        let listener = stack.listen_transparent(TcpFingerprintProfile::default()).expect("listen");
        let udp = stack.bind_udp_transparent().expect("UDP");
        let icmp = stack.bind_icmp(IpAddress::V4([0; 4])).expect("ICMP");
        (stack, listener, udp, icmp)
    };
    drop(runtime);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(pin!(listener.accept()).poll(&mut cx), std::task::Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe));
    assert!(matches!(pin!(udp.recv_from()).poll(&mut cx), std::task::Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe));
    assert!(matches!(pin!(icmp.recv()).poll(&mut cx), std::task::Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe));
    drop(stack);
}

#[tokio::test]
async fn configured_netifs_accept_family_wildcards_on_their_supported_interfaces() {
    let (devices, _peers) = MemoryPacketDevice::channels(2);
    let mut devices = devices.into_iter();
    let ipv4 = IpAddress::V4([192, 0, 2, 1]);
    let ipv6 = IpAddress::V6(std::net::Ipv6Addr::LOCALHOST.octets());
    let mut stack = ShardedNetstack::from_netifs(config(), vec![
        NetifDevice::new(NetifId(1), vec![ipv4], devices.next().expect("IPv4")),
        NetifDevice::new(NetifId(2), vec![ipv6], devices.next().expect("IPv6")),
    ]).expect("stack");
    for wildcard in [IpAddress::V4([0; 4]), IpAddress::V6([0; 16])] {
        let listen = stack.listen(IpEndpoint::new(wildcard, 443), TcpFingerprintProfile::default()).expect("TCP wildcard");
        let udp = stack.bind_udp(IpEndpoint::new(wildcard, 0)).expect("UDP wildcard");
        let icmp = stack.bind_icmp(wildcard).expect("ICMP wildcard");
        stack.active_flow_count().await.expect("install bindings");
        drop((listen, udp, icmp));
    }
    stack.shutdown().await;
}

#[tokio::test]
async fn one_stopped_worker_preserves_other_workers_transparent_udp_binding() {
    struct SwitchableDevice {
        inner: MemoryPacketDevice,
        stop: Arc<AtomicBool>,
    }
    impl PacketDevice for SwitchableDevice {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
        fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
            if self.stop.load(Ordering::Acquire) { return Err(std::io::ErrorKind::ConnectionAborted.into()); }
            self.inner.recv_batch(out)
        }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> { self.inner.send_batch(batch) }
    }
    let (mut left, mut right) = MemoryPacketDevice::channels(2);
    let stop = Arc::new(AtomicBool::new(false));
    let secondary = right.pop().expect("second queue");
    let signal = secondary.rx_notifier().expect("device signal");
    let devices = vec![
        SwitchableDevice { inner: right.pop().expect("first queue"), stop: Arc::new(AtomicBool::new(false)) },
        SwitchableDevice { inner: secondary, stop: Arc::clone(&stop) },
    ];
    let mut stack = ShardedNetstack::from_devices(config(), devices).expect("server");
    let mut sender = ShardedNetstack::from_devices(config(), vec![left.remove(0)]).expect("sender");
    let binding = stack.bind_udp_transparent().expect("bind");
    stack.active_flow_count().await.expect("installed on both workers");
    stop.store(true, Ordering::Release);
    signal.notify_one();
    tokio::time::timeout(Duration::from_secs(1), async {
        while stack.active_flow_count().await.is_ok() { tokio::task::yield_now().await; }
    }).await.expect("worker stopped");

    let dst = endpoint(53, 8);
    let src = (15_000..15_100).map(|port| endpoint(port, 1))
        .find(|src| FlowTuple::new(*src, dst).symmetric_hash().is_multiple_of(2)).expect("primary queue");
    sender.send_udp_from(src, dst, Bytes::from_static(b"alive")).expect("send");
    let (bytes, from, target) = tokio::time::timeout(Duration::from_secs(1), binding.recv_with_destination())
        .await.expect("healthy device receives").expect("binding stays open");
    assert_eq!((bytes.as_ref(), from, target), (b"alive".as_slice(), src, dst));
    sender.shutdown().await;
    stack.shutdown().await;
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows", target_os = "macos"))]
#[tokio::test]
async fn one_device_message_size_error_does_not_stop_later_datagrams() {
    struct RejectFirst { inner: MemoryPacketDevice, rejected: bool }
    impl PacketDevice for RejectFirst {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
        fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> { self.inner.recv_batch(out) }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            if !self.rejected {
                self.rejected = true;
                #[cfg(unix)] let code = libc::EMSGSIZE;
                #[cfg(windows)] let code = 10040;
                return Err(std::io::Error::from_raw_os_error(code));
            }
            self.inner.send_batch(batch)
        }
    }
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut receiver = ShardedNetstack::from_devices(config(), right).expect("receiver");
    let devices = left.into_iter().map(|inner| RejectFirst { inner, rejected: false }).collect();
    let mut sender = ShardedNetstack::from_devices(config(), devices).expect("sender");
    let src = endpoint(15_000, 1);
    let dst = endpoint(53, 8);
    let channel = receiver.bind_udp(dst).expect("bind");
    receiver.active_flow_count().await.expect("ready");
    sender.send_udp_from(src, dst, Bytes::from_static(b"first")).expect("first queued");
    sender.send_udp_from(src, dst, Bytes::from_static(b"next")).expect("next queued");
    let (data, _) = tokio::time::timeout(Duration::from_secs(1), channel.recv_from())
        .await.expect("worker stays live").expect("receive");
    assert_eq!(data.as_ref(), b"next");
    sender.active_flow_count().await.expect("worker survived");
    assert_eq!(sender.budget_snapshot().expect("snapshot").0, 0);
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_blocked_device_still_expires_an_uncompleted_handshake() {
    let (mut devices, _peer) = MemoryPacketDevice::channels(1);
    let blocked = Arc::new(Notify::new());
    let gate = GatedWriteDevice {
        inner: devices.pop().expect("device"), open: Arc::new(AtomicBool::new(false)),
        writable: Arc::new(Notify::new()), blocked: Arc::clone(&blocked),
    };
    let mut stack = ShardedNetstack::from_devices(config(), vec![gate]).expect("stack");
    let mut stream = stack.connect(endpoint(15_000, 1), endpoint(443, 8), TcpFingerprintProfile::default())
        .await.expect("install flow");
    blocked.notified().await;
    tokio::time::advance(Duration::from_secs(11)).await;
    let mut buffer = [0; 1];
    let error = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buffer))
        .await.expect("handshake expiry must wake the reader while TX remains blocked")
        .expect_err("handshake failed");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(stack.active_flow_count().await.expect("flow count"), 0);
    stack.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_an_unanswered_active_open_reports_the_handshake_error() {
    use std::future::{Future, poll_fn};
    let (devices, _unserviced_peer) = MemoryPacketDevice::channels(1);
    let mut stack = ShardedNetstack::from_devices(config(), devices).expect("stack");
    let mut stream = stack.connect(endpoint(15_000, 1), endpoint(443, 8), TcpFingerprintProfile::default())
        .await.expect("get half-open stream");
    let mut closing = pin!(stream.shutdown());
    let first = poll_fn(|cx| std::task::Poll::Ready(closing.as_mut().poll(cx))).await;
    assert!(first.is_pending());
    stack.active_flow_count().await.expect("process close intent");
    let after_install = poll_fn(|cx| std::task::Poll::Ready(closing.as_mut().poll(cx))).await;
    assert!(after_install.is_pending(), "a deferred FIN has not yet closed the write half");
    tokio::time::advance(Duration::from_secs(11)).await;
    let error = tokio::time::timeout(Duration::from_secs(1), closing).await
        .expect("shutdown wakes").expect_err("unanswered handshake cannot shut down cleanly");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(stack.active_flow_count().await.expect("flow count"), 0);
    stack.shutdown().await;
}

#[tokio::test]
async fn abort_discards_an_unaccepted_syn_and_preserves_the_queued_datagram() {
    let (mut left, mut right) = MemoryPacketDevice::channels(1);
    let open = Arc::new(AtomicBool::new(false));
    let writable = Arc::new(Notify::new());
    let blocked = Arc::new(Notify::new());
    let gate = GatedWriteDevice { inner: left.pop().unwrap(), open: Arc::clone(&open),
        writable: Arc::clone(&writable), blocked: Arc::clone(&blocked) };
    let mut stack = ShardedNetstack::from_devices(config(), vec![gate]).unwrap();
    let mut peer = right.pop().unwrap();
    let ready = peer.rx_notifier().unwrap();
    let local = endpoint(15_000, 1);
    let remote = endpoint(443, 8);
    let stream = stack.connect(local, remote, TcpFingerprintProfile::default()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), blocked.notified()).await.expect("SYN pending on device");
    stack.send_udp_from(local, remote, Bytes::from_static(b"queued")).unwrap();
    drop(stream);
    assert_eq!(stack.active_flow_count().await.unwrap(), 0);

    let mut saw_reset = false;
    let mut saw_udp = false;
    for _ in 0..2 {
        open.store(true, Ordering::Release);
        writable.notify_one();
        tokio::time::timeout(Duration::from_secs(1), ready.notified()).await.expect("packet ready");
        let mut batch = PacketBatch::with_capacity(1);
        assert_eq!(peer.recv_batch(&mut batch).unwrap(), 1);
        let packet = batch.pop().unwrap();
        let ip = IpPacket::parse(&packet.bytes).unwrap();
        if ip.header.protocol == 6 {
            let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            assert!(tcp.flags.contains(TcpFlags::RST), "cancelled SYN reached the device");
            saw_reset = true;
        } else {
            assert_eq!(ip.header.protocol, 17);
            saw_udp = true;
        }
    }
    assert!(saw_reset && saw_udp);
    stack.active_flow_count().await.unwrap();
    assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    stack.shutdown().await;
}

#[tokio::test]
async fn unlisten_discards_an_unaccepted_handshake_reply_at_the_device() {
    use weneed_netstack_proto::engine::NetstackShard;

    let profile = TcpFingerprintProfile::default();
    let server = endpoint(443, 8);
    let client = endpoint(15_000, 1);
    let unspecified = IpAddress::V4([0; 4]);
    for binding in [Some(server), Some(IpEndpoint::new(unspecified, 443)),
        Some(IpEndpoint::new(unspecified, 0)), None]
    {
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        let open = Arc::new(AtomicBool::new(false));
        let writable = Arc::new(Notify::new());
        let blocked = Arc::new(Notify::new());
        let gate = GatedWriteDevice { inner: left.pop().unwrap(), open: Arc::clone(&open),
            writable: Arc::clone(&writable), blocked: Arc::clone(&blocked) };
        let mut stack = ShardedNetstack::from_devices(config(), vec![gate]).unwrap();
        let mut peer = right.pop().unwrap();
        let ready = peer.rx_notifier().unwrap();
        let listener = match binding {
            Some(local) => stack.listen(local, profile),
            None => stack.listen_transparent(profile),
        }.unwrap();
        stack.active_flow_count().await.unwrap();
        let mut client_stack = NetstackShard::new(config());
        client_stack.connect(client, server, profile, 0).unwrap();
        let mut input = PacketBatch::with_capacity(1);
        assert!(input.push(Packet::new(client_stack.poll_outbound().unwrap())));
        assert_eq!(peer.send_batch(&mut input).unwrap(), 1);
        tokio::time::timeout(Duration::from_secs(2), blocked.notified()).await.unwrap();
        drop(listener);
        assert_eq!(stack.active_flow_count().await.unwrap(), 0);
        stack.send_udp_from(server, client, Bytes::from_static(b"marker")).unwrap();
        stack.active_flow_count().await.unwrap();

        open.store(true, Ordering::Release);
        writable.notify_one();
        tokio::time::timeout(Duration::from_secs(2), ready.notified()).await.unwrap();
        let mut output = PacketBatch::with_capacity(1);
        assert_eq!(peer.recv_batch(&mut output).unwrap(), 1);
        let packet = output.pop().unwrap();
        let ip = IpPacket::parse(&packet.bytes).unwrap();
        assert_eq!(ip.header.protocol, 17, "a cancelled listener's SYN-ACK escaped the device queue");
        assert!(ip.payload.ends_with(b"marker"));
        stack.active_flow_count().await.unwrap();
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
        stack.shutdown().await;
    }
}

#[tokio::test]
async fn peer_cancellation_and_reconnect_in_one_batch_retires_the_old_device_reply() {
    use weneed_netstack_proto::engine::NetstackShard;

    let (mut left, mut right) = MemoryPacketDevice::channels(1);
    let open = Arc::new(AtomicBool::new(false));
    let writable = Arc::new(Notify::new());
    let blocked = Arc::new(Notify::new());
    let gate = GatedWriteDevice { inner: left.pop().unwrap(), open: Arc::clone(&open),
        writable: Arc::clone(&writable), blocked: Arc::clone(&blocked) };
    let mut stack = ShardedNetstack::from_devices(config(), vec![gate]).unwrap();
    let mut peer = right.pop().unwrap();
    let ready = peer.rx_notifier().unwrap();
    let server = endpoint(443, 8);
    let client = endpoint(15_000, 1);
    let profile = TcpFingerprintProfile::default();
    let _listener = stack.listen(server, profile).unwrap();
    stack.active_flow_count().await.unwrap();
    let mut client_stack = NetstackShard::new(config());
    let flow = client_stack.connect(client, server, profile, 0).unwrap();
    let mut input = PacketBatch::with_capacity(2);
    assert!(input.push(Packet::new(client_stack.poll_outbound().unwrap())));
    assert_eq!(peer.send_batch(&mut input).unwrap(), 1);
    tokio::time::timeout(Duration::from_secs(2), blocked.notified()).await.unwrap();

    client_stack.abort(&flow, 1);
    assert!(input.push(Packet::new(client_stack.poll_outbound().unwrap())));
    client_stack.connect(client, server, profile, 2).unwrap();
    assert!(input.push(Packet::new(client_stack.poll_outbound().unwrap())));
    assert_eq!(peer.send_batch(&mut input).unwrap(), 2);
    stack.active_flow_count().await.unwrap();
    open.store(true, Ordering::Release);
    writable.notify_one();
    tokio::time::timeout(Duration::from_secs(2), ready.notified()).await.unwrap();
    let mut output = PacketBatch::with_capacity(1);
    assert_eq!(peer.recv_batch(&mut output).unwrap(), 1);
    client_stack.handle_packet_bytes(output.pop().unwrap().bytes, 3);
    assert_eq!(client_stack.flow_state(&flow), Some(TcpState::Established),
        "the first accepted reply must complete the replacement connection");
    stack.shutdown().await;
}

#[cfg(any(unix, windows))]
#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn tcp_recovers_after_the_device_reports_a_smaller_link_mtu() {
    use std::sync::atomic::AtomicU16;
    struct ChangingMtu {
        inner: MemoryPacketDevice,
        mtu: Arc<AtomicU16>,
        rejected: Arc<AtomicUsize>,
        mtu_reads: Arc<AtomicUsize>,
        changed: Arc<Notify>,
        largest: Arc<AtomicUsize>,
    }
    impl PacketDevice for ChangingMtu {
        fn mtu(&self) -> Option<u16> {
            self.mtu_reads.fetch_add(1, Ordering::Relaxed);
            Some(self.mtu.load(Ordering::Acquire))
        }
        fn mtu_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.changed)) }
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
        fn recv_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            self.inner.recv_batch(batch)
        }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            if batch.front().is_some_and(|p| p.bytes.len() > usize::from(self.mtu.load(Ordering::Acquire))) {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                #[cfg(unix)] let code = libc::EMSGSIZE;
                #[cfg(windows)] let code = 10040;
                return Err(std::io::Error::from_raw_os_error(code));
            }
            let Some(packet) = batch.pop() else { return Ok(0) };
            self.largest.fetch_max(packet.bytes.len(), Ordering::Relaxed);
            let mut prefix = PacketBatch::with_capacity(1);
            assert!(prefix.push(packet));
            self.inner.send_batch(&mut prefix)
        }
    }
    let (mut left, right) = MemoryPacketDevice::channels(1);
    let mtu = Arc::new(AtomicU16::new(1500));
    let rejected = Arc::new(AtomicUsize::new(0));
    let mtu_reads = Arc::new(AtomicUsize::new(0));
    let changed = Arc::new(Notify::new());
    let largest = Arc::new(AtomicUsize::new(0));
    let device = ChangingMtu { inner: left.pop().unwrap(), mtu: Arc::clone(&mtu), rejected: Arc::clone(&rejected),
        mtu_reads: Arc::clone(&mtu_reads), changed: Arc::clone(&changed), largest: Arc::clone(&largest) };
    let mut client = ShardedNetstack::from_devices(config(), vec![device]).unwrap();
    let mut server = ShardedNetstack::from_devices(config(), right).unwrap();
    let remote = endpoint(443, 8);
    let profile = TcpFingerprintProfile::default();
    let listener = server.listen(remote, profile).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut sender = client.connect(endpoint(15_000, 1), remote, profile).await.unwrap();
        let mut receiver = listener.accept().await.unwrap();
        let udp_local = endpoint(15_001, 1);
        let udp_remote = endpoint(53, 8);
        let udp = client.bind_udp(udp_local).unwrap();
        let remote_udp = server.bind_udp(udp_remote).unwrap();
        let icmp = client.bind_icmp(udp_local.address).unwrap();
        client.active_flow_count().await.unwrap();
        server.send_udp_from(udp_remote, udp_local, Bytes::from_static(b"request")).unwrap();
        let (_, reply) = udp.recv_with_reply().await.unwrap();
        assert_eq!(mtu_reads.load(Ordering::Relaxed), 1, "use the validated startup snapshot");

        mtu.store(576, Ordering::Release);
        let payload = [0x6a; 1290];
        sender.write_all(&payload).await.unwrap();
        let mut read_buf = [0; 1290];
        receiver.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(read_buf, payload);
        assert!(rejected.load(Ordering::Relaxed) > 0);
        let oversized = Bytes::from(vec![0; 600]);
        for result in [
            client.send_udp_from(udp_local, udp_remote, oversized.clone()),
            udp.send_to(udp_remote, oversized.clone()),
            reply.send(oversized.clone()),
            icmp.send_to(udp_remote.address, 8, 0, [0; 4], oversized),
        ] {
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        }
        let reads_before = mtu_reads.load(Ordering::Relaxed);
        mtu.store(1500, Ordering::Release);
        tokio::time::advance(Duration::from_secs(6)).await;
        for _ in 0..20 {
            if mtu_reads.load(Ordering::Relaxed) != reads_before { break; }
            tokio::task::yield_now().await;
        }
        assert!(mtu_reads.load(Ordering::Relaxed) > reads_before, "idle fallback refreshes without traffic");
        let restored = Bytes::from(vec![0x37; 1200]);
        reply.send(restored.clone()).expect("existing reply handle observes the restored link");
        assert_eq!(remote_udp.recv_from().await.unwrap().0, restored);

        largest.store(0, Ordering::Relaxed);
        let mut next = client.connect(endpoint(15_002, 1), remote, profile).await.unwrap();
        let mut incoming = listener.accept().await.unwrap();
        next.write_all(&payload).await.unwrap();
        incoming.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(read_buf, payload);
        assert!(largest.load(Ordering::Relaxed) > 576, "new TCP flows pick up the restored MTU");

        let reads_before = mtu_reads.load(Ordering::Relaxed);
        let rejected_before = rejected.load(Ordering::Relaxed);
        mtu.store(700, Ordering::Release);
        changed.notify_one();
        for _ in 0..20 {
            if mtu_reads.load(Ordering::Relaxed) != reads_before { break; }
            tokio::task::yield_now().await;
        }
        assert!(mtu_reads.load(Ordering::Relaxed) > reads_before, "link notification refreshes immediately");
        assert_eq!(reply.send(restored).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        largest.store(0, Ordering::Relaxed);
        next.write_all(&payload).await.unwrap();
        incoming.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(read_buf, payload);
        assert!((577..=700).contains(&largest.load(Ordering::Relaxed)),
            "the established flow must use the notified MTU for new data");
        largest.store(0, Ordering::Relaxed);
        sender.write_all(&payload).await.unwrap();
        receiver.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(read_buf, payload);
        assert!(largest.load(Ordering::Relaxed) <= 576, "preserve the smaller limit already learned on this flow");
        assert_eq!(rejected.load(Ordering::Relaxed), rejected_before);
    }).await.expect("traffic must follow the current device MTU");
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn busy_worker_applies_a_signalled_mtu_change_before_periodic_refresh() {
    use std::sync::atomic::AtomicU16;
    struct Device {
        mtu: Arc<AtomicU16>,
        changed: Arc<Notify>,
        frame: Bytes,
        reads: Arc<AtomicUsize>,
    }
    impl PacketDevice for Device {
        fn mtu(&self) -> Option<u16> { Some(self.mtu.load(Ordering::Acquire)) }
        fn mtu_notifier(&self) -> Option<Arc<Notify>> { Some(self.changed.clone()) }
        fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Release);
            assert!(out.push(Packet::new(self.frame.clone())));
            Ok(1)
        }
        fn send_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
            let count = out.len();
            out.clear();
            Ok(count)
        }
    }
    let local = endpoint(41100, 1);
    let remote = endpoint(41101, 2);
    let frame = weneed_netstack_proto::wire::transport::write_udp_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol: 17, hop_limit: 64,
        traffic_class: 0, identification: 1, dont_fragment: true, flow_label: 0,
    }, remote.port, local.port, b"sample").unwrap();
    let changed = Arc::new(Notify::new());
    let reads = Arc::new(AtomicUsize::new(0));
    let mtu = Arc::new(AtomicU16::new(1500));
    let mut stack = ShardedNetstack::from_devices(config(), vec![Device {
        mtu: mtu.clone(), changed: changed.clone(), frame, reads: reads.clone(),
    }]).unwrap();
    let channel = stack.bind_udp(local).unwrap();
    let start = tokio::time::Instant::now();
    while reads.load(Ordering::Acquire) < 32 { tokio::task::yield_now().await; }
    let before = reads.load(Ordering::Acquire);
    mtu.store(576, Ordering::Release);
    changed.notify_one();
    while reads.load(Ordering::Acquire) < before + 256 { tokio::task::yield_now().await; }
    assert_eq!(start.elapsed(), Duration::ZERO);
    let result = channel.send_to(remote, Bytes::from(vec![1; 900]));
    assert!(matches!(result, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput),
        "link notification was ignored during uninterrupted packet processing");
    stack.shutdown().await;
}

#[tokio::test]
async fn accept_after_link_closure_delivers_the_completed_connection_before_the_listener_error() {
    for (accept_early, fin) in [(true, true), (false, true), (true, false), (false, false)] {
        let (mut client, mut server) = runtimes(1);
        let service = endpoint(443, 2);
        let source = endpoint(18_233, 1);
        let marker_endpoint = endpoint(8443, 2);
        let marker = server.bind_udp(marker_endpoint).unwrap();
        let profile = TcpFingerprintProfile::default();
        let listener = server.listen(service, profile).unwrap();
        let mut sender = client.connect(source, service, profile).await.unwrap();
        let early = if accept_early { Some(listener.accept().await.unwrap()) } else { None };
        sender.write_all(b"complete request").await.unwrap();
        sender.flush().await.unwrap();
        if fin {
            sender.shutdown().await.unwrap();
        }
        // Same device FIFO. The receive path has handled the TCP prefix before this marker.
        client.send_udp_from(source, marker_endpoint, Bytes::from_static(b"after")).unwrap();
        assert_eq!(marker.recv_from().await.unwrap().0.as_ref(), b"after");
        if fin {
            assert!(server.flow_states().await.unwrap().iter().any(|(_, state)| *state == TcpState::CloseWait));
        }

        client.shutdown().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.active_flow_count().await.is_ok() { tokio::task::yield_now().await; }
        }).await.unwrap();
        server.shutdown().await;
        let mut received = match early {
            Some(stream) => stream,
            None => listener.accept().await.expect("the completed request was still in the accept queue"),
        };
        assert_eq!(received.remote_endpoint(), source);
        let mut bytes = Vec::new();
        let end = received.read_to_end(&mut bytes).await;
        assert_eq!(bytes.as_slice(), b"complete request");
        if fin { assert_eq!(end.unwrap(), bytes.len()); }
        else { assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe); }
        assert_eq!(listener.accept().await.err().unwrap().kind(), std::io::ErrorKind::BrokenPipe);
        drop((sender, received, listener, marker));
        assert_eq!(server.budget_snapshot().unwrap().0, 0);
    }
}

#[tokio::test]
async fn shutdown_reset_and_empty_link_closure_retire_unaccepted_streams() {
    for reason in ["shutdown", "reset", "empty link"] {
        let (mut client, mut server) = runtimes(1);
        let service = endpoint(443, 2);
        let source = endpoint(18_234, 1);
        let profile = TcpFingerprintProfile::default();
        let listener = server.listen(service, profile).unwrap();
        let mut sender = client.connect(source, service, profile).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !server.flow_states().await.unwrap().iter().any(|(_, state)| *state == TcpState::Established) {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        if reason == "empty link" {
            client.shutdown().await;
            tokio::time::timeout(Duration::from_secs(2), async {
                while server.active_flow_count().await.is_ok() { tokio::task::yield_now().await; }
            }).await.unwrap();
        } else {
            sender.write_all(b"request").await.unwrap();
            sender.flush().await.unwrap();
            if reason == "reset" {
                drop(sender);
                tokio::time::timeout(Duration::from_secs(2), async {
                    while server.active_flow_count().await.unwrap() != 0 { tokio::task::yield_now().await; }
                }).await.unwrap();
            }
        }
        server.shutdown().await;
        assert_eq!(listener.accept().await.err().unwrap().kind(), std::io::ErrorKind::BrokenPipe, "{reason}");
        drop(listener);
        assert_eq!(server.budget_snapshot().unwrap().0, 0);
    }
}

#[tokio::test]
async fn terminal_transmit_settles_pending_stream_io_even_if_receives_remain_ready_or_interrupted() {
    use std::pin::Pin;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use weneed_netstack_proto::wire::transport::write_udp;

    struct FinishingDevice {
        inner: MemoryPacketDevice,
        armed: Arc<AtomicBool>,
        rx_calls: Arc<AtomicUsize>,
        failed: bool,
        interrupted: bool,
        frame: Bytes,
    }
    impl PacketDevice for FinishingDevice {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
        fn recv_batch(&mut self, output: &mut PacketBatch) -> std::io::Result<usize> {
            if !self.failed { return self.inner.recv_batch(output); }
            let calls = self.rx_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if calls > 512 { return Err(std::io::ErrorKind::WouldBlock.into()); }
            if self.interrupted { return Err(std::io::ErrorKind::Interrupted.into()); }
            assert!(output.push(Packet::new(self.frame.clone())));
            Ok(1)
        }
        fn send_batch(&mut self, output: &mut PacketBatch) -> std::io::Result<usize> {
            if self.armed.load(Ordering::Relaxed) {
                self.failed = true;
                Err(std::io::ErrorKind::BrokenPipe.into())
            } else { self.inner.send_batch(output) }
        }
    }
    struct Signal(AtomicUsize);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }
    for interrupted in [false, true] {
        let (mut devices, _peer) = MemoryPacketDevice::channels(1);
        let local = endpoint(36000, 1);
        let remote = endpoint(443, 2);
        let transport = write_udp(remote.address, local.address, 1000, 2000, b"data").unwrap();
        let raw = write_ip_packet(&IpHeader {
            source: remote.address, destination: local.address, protocol: 17, hop_limit: 64,
            traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
        }, &transport).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let device = FinishingDevice { inner: devices.pop().unwrap(), armed: armed.clone(), rx_calls: calls.clone(),
            failed: false, interrupted, frame: Bytes::from(raw) };
        let mut stack = ShardedNetstack::from_devices(config(), vec![device]).unwrap();
        let mut stream = stack.connect(local, remote, TcpFingerprintProfile::default()).await.unwrap();
        let inputs = Arc::new(Signal(AtomicUsize::new(0)));
        let outputs = Arc::new(Signal(AtomicUsize::new(0)));
        let mut buf = [0_u8];
        assert!(Pin::new(&mut stream).poll_read(&mut Context::from_waker(&Waker::from(inputs.clone())),
            &mut ReadBuf::new(&mut buf)).is_pending());
        assert!(Pin::new(&mut stream).poll_write(&mut Context::from_waker(&Waker::from(outputs.clone())), b"wait").is_pending());
        armed.store(true, Ordering::Relaxed);
        stack.send_udp_from(local, remote, Bytes::from_static(b"close")).unwrap();
        while stack.active_flow_count().await.is_ok() { tokio::task::yield_now().await; }
        assert!(inputs.0.load(Ordering::Relaxed) > 0 && outputs.0.load(Ordering::Relaxed) > 0);
        assert_eq!(stream.read(&mut buf).await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(stream.write(b"stop").await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(stack.send_udp_from(local, remote, Bytes::new()).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        let cap = if interrupted { 8 } else { 128 };
        assert!(calls.load(Ordering::Relaxed) <= cap, "failed TX exceeded final RX allowance");
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}
