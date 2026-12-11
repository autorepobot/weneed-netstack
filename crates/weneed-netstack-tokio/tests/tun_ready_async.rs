// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pre-launch proxy/TUN async runtime regression and capability tests.

use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{IpEndpoint, TcpState};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_tokio::{MemoryPacketDevice, NetifDevice, NetifId, PacketBatch, PacketDevice, ShardedNetstack};

fn v4(octets: [u8; 4], port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V4(octets), port)
}

fn v6(addr: u128, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V6(addr.to_be_bytes()), port)
}

fn local_config() -> ShardConfig {
    ShardConfig { local_no_control: true, ..ShardConfig::default() }
}

struct GateDevice {
    inner: MemoryPacketDevice,
    tx_blocked: Arc<AtomicBool>,
    tx_notify: Arc<Notify>,
    mtu: Option<u16>,
}

impl PacketDevice for GateDevice {
    fn mtu(&self) -> Option<u16> { self.mtu }
    fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
    fn tx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.tx_notify)) }
    fn recv_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> { self.inner.recv_batch(batch) }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        if self.tx_blocked.load(Ordering::Acquire) {
            return Err(Error::from(ErrorKind::WouldBlock));
        }
        self.inner.send_batch(batch)
    }
}

struct EintrDevice {
    inner: MemoryPacketDevice,
    rx_eintr_remaining: Arc<AtomicUsize>,
    tx_eintr_remaining: Arc<AtomicUsize>,
}

impl PacketDevice for EintrDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }
    fn tx_notifier(&self) -> Option<Arc<Notify>> { self.inner.tx_notifier() }
    fn recv_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        if self.rx_eintr_remaining.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_ok() {
            return Err(Error::from(ErrorKind::Interrupted));
        }
        self.inner.recv_batch(batch)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        if self.tx_eintr_remaining.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_ok() {
            return Err(Error::from(ErrorKind::Interrupted));
        }
        self.inner.send_batch(batch)
    }
}

// P0-6: Purging queued TCP packets on abort/release must not drift UDP/ICMP device_datagram_lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_6_tcp_queue_purge_does_not_drift_udp_memory_lease() {
    let (mut left, right) = MemoryPacketDevice::channels(1);
    let tx_blocked = Arc::new(AtomicBool::new(false));
    let tx_notify = Arc::new(Notify::new());
    let gated = GateDevice {
        inner: left.pop().expect("left device"),
        tx_blocked: Arc::clone(&tx_blocked),
        tx_notify: Arc::clone(&tx_notify),
        mtu: None,
    };
    let budget = NetstackBudgetConfig {
        max_total_memory_bytes: 256 * 1024,
        ..NetstackBudgetConfig::mobile()
    };
    let cfg = ShardConfig { budget, local_no_control: true, ..ShardConfig::default() };
    let mut a = ShardedNetstack::from_devices(cfg.clone(), vec![gated]).expect("a");
    let mut b = ShardedNetstack::from_devices(cfg, right).expect("b");

    let profile = TcpFingerprintProfile::default();
    let dst_tcp = v4([10, 0, 2, 1], 443);
    let listener = b.listen(dst_tcp, profile).expect("listen");
    let mut client = a.connect(v4([10, 0, 1, 1], 10_000), dst_tcp, profile).await.expect("connect");
    let _server = listener.accept().await.expect("accept");

    let udp_a = a.bind_udp(v4([10, 0, 1, 1], 5_000)).expect("udp a");
    let udp_b = b.bind_udp(v4([10, 0, 2, 1], 5_001)).expect("udp b");

    // Block TX so queued TCP segments and UDP datagrams sit together in shard.outbound.
    tx_blocked.store(true, Ordering::Release);
    client.write_all(&vec![0xaa; 16 * 1024]).await.expect("queue tcp");
    tokio::time::sleep(Duration::from_millis(20)).await;
    udp_a.send_to(v4([10, 0, 2, 1], 5_001), Bytes::from(vec![0xbb; 1_000])).expect("udp 1");
    // Ungraceful drop aborts the TCP flow and purges its queued TCP packets before the UDP packet!
    drop(client);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Unblock TX: the UDP packet must deliver and release its full device_datagram_lease.
    tx_blocked.store(false, Ordering::Release);
    tx_notify.notify_one();
    let (payload, _) = tokio::time::timeout(Duration::from_secs(2), udp_b.recv_from())
        .await.expect("udp recv timeout").expect("udp recv");
    assert_eq!(payload.len(), 1_000);

    // Wait for TCP reset cleanup on `a` and assert budget returns to 0 with no pinned UDP lease.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if a.active_flow_count().await.expect("flows") == 0 && a.budget_snapshot().expect("budget").0 == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("a budget must return to 0 after TCP purge + UDP send");

    // Follow-up UDP send must succeed without being pinned.
    udp_a.send_to(v4([10, 0, 2, 1], 5_001), Bytes::from_static(b"after-purge")).expect("udp 2");
    let (payload2, _) = tokio::time::timeout(Duration::from_secs(2), udp_b.recv_from())
        .await.expect("udp2 timeout").expect("udp2");
    assert_eq!(payload2.as_ref(), b"after-purge");

    a.shutdown().await;
    b.shutdown().await;
}

// P1-6a: Shutdown during SynSent defers FIN until handshake completes instead of leaking Established flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_shutdown_in_syn_sent_closes_cleanly_without_leaking_flow() {
    let (mut left, right) = MemoryPacketDevice::channels(1);
    let tx_blocked = Arc::new(AtomicBool::new(true));
    let tx_notify = Arc::new(Notify::new());
    let gated = GateDevice {
        inner: left.pop().expect("left"),
        tx_blocked: Arc::clone(&tx_blocked),
        tx_notify: Arc::clone(&tx_notify),
        mtu: None,
    };
    let mut a = ShardedNetstack::from_devices(local_config(), vec![gated]).expect("a");
    let mut b = ShardedNetstack::from_devices(local_config(), right).expect("b");
    let profile = TcpFingerprintProfile::default();
    let dst = v4([10, 0, 2, 1], 443);
    let listener = b.listen(dst, profile).expect("listen");

    // Connect installs flow in SynSent while SYN is held by tx_blocked.
    let mut client = a.connect(v4([10, 0, 1, 1], 11_000), dst, profile).await.expect("connect");
    // Queue FIN intent during the handshake. Its future stays pending until the
    // protocol can close the write half, even after the worker processes the command.
    {
        use std::future::{Future, poll_fn};
        let mut closing = std::pin::pin!(client.shutdown());
        let first = poll_fn(|cx| std::task::Poll::Ready(closing.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        a.active_flow_count().await.expect("close intent installed");
        let again = poll_fn(|cx| std::task::Poll::Ready(closing.as_mut().poll(cx))).await;
        assert!(again.is_pending());
        tx_blocked.store(false, Ordering::Release);
        tx_notify.notify_one();
        tokio::time::timeout(Duration::from_secs(2), closing).await.expect("handshake timeout")
            .expect("FIN accepted after handshake");
    }
    drop(client);
    let mut server = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await.expect("accept timeout").expect("accept");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), server.read_to_end(&mut buf))
        .await.expect("server eof timeout").expect("server eof");
    assert_eq!(buf, Vec::<u8>::new());
    server.shutdown().await.expect("server shutdown");
    drop(server);

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let states = a.flow_states().await.expect("states");
            if states.iter().all(|(_, st)| matches!(st, TcpState::Closed | TcpState::TimeWait)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("SynSent shutdown must not leak an Established flow");

    a.shutdown().await;
    b.shutdown().await;
}

// P1-6b: Dual-stack wildcard UDP and ICMP isolate IPv4 vs IPv6 bindings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_dual_stack_wildcard_udp_and_icmp_isolate_families() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut a = ShardedNetstack::from_devices(local_config(), left).expect("a");
    let mut b = ShardedNetstack::from_devices(local_config(), right).expect("b");

    let udp_v4_any = b.bind_udp(v4([0, 0, 0, 0], 5353)).expect("v4 wildcard udp");
    let udp_v6_any = b.bind_udp(v6(0, 5353)).expect("v6 wildcard udp");
    let src4 = v4([10, 0, 1, 1], 40_000);
    let dst4 = v4([198, 51, 100, 1], 5353);
    let src6 = v6(0x2001_0db8_0000_0000_0000_0000_0000_0001, 40_000);
    let dst6 = v6(0x2001_0db8_0000_0000_0000_0000_0000_0002, 5353);

    a.send_udp_from(src4, dst4, Bytes::from_static(b"only-v4")).expect("send v4");
    a.send_udp_from(src6, dst6, Bytes::from_static(b"only-v6")).expect("send v6");

    let (p4, s4, d4) = tokio::time::timeout(Duration::from_secs(2), udp_v4_any.recv_with_destination())
        .await.expect("v4 timeout").expect("v4 recv");
    assert_eq!((p4.as_ref(), s4, d4), (b"only-v4".as_slice(), src4, dst4));
    let (p6, s6, d6) = tokio::time::timeout(Duration::from_secs(2), udp_v6_any.recv_with_destination())
        .await.expect("v6 timeout").expect("v6 recv");
    assert_eq!((p6.as_ref(), s6, d6), (b"only-v6".as_slice(), src6, dst6));

    assert!(tokio::time::timeout(Duration::from_millis(120), udp_v4_any.recv_from()).await.is_err());
    assert!(tokio::time::timeout(Duration::from_millis(120), udp_v6_any.recv_from()).await.is_err());

    // Dual-stack wildcard ICMP isolation.
    let icmp_v4_any = b.bind_icmp(IpAddress::V4([0, 0, 0, 0])).expect("v4 wildcard icmp");
    let icmp_v6_any = b.bind_icmp(IpAddress::V6([0; 16])).expect("v6 wildcard icmp");
    let icmp_s4 = a.bind_icmp(src4.address).expect("s4 icmp");
    let icmp_s6 = a.bind_icmp(src6.address).expect("s6 icmp");
    icmp_s4.send_to(dst4.address, 8, 0, [0, 1, 0, 1], Bytes::from_static(b"p4")).expect("ping4");
    icmp_s6.send_to(dst6.address, 128, 0, [0, 2, 0, 2], Bytes::from_static(b"p6")).expect("ping6");

    let (m4, b4) = tokio::time::timeout(Duration::from_secs(2), icmp_v4_any.recv())
        .await.expect("icmp4 timeout").expect("icmp4");
    assert_eq!((m4.destination.address, b4.as_ref()), (dst4.address, b"p4".as_slice()));
    let (m6, b6) = tokio::time::timeout(Duration::from_secs(2), icmp_v6_any.recv())
        .await.expect("icmp6 timeout").expect("icmp6");
    assert_eq!((m6.destination.address, b6.as_ref()), (dst6.address, b"p6".as_slice()));
    assert!(tokio::time::timeout(Duration::from_millis(120), icmp_v4_any.recv()).await.is_err());
    assert!(tokio::time::timeout(Duration::from_millis(120), icmp_v6_any.recv()).await.is_err());

    a.shutdown().await;
    b.shutdown().await;
}

// P1-6c: Worker exit closes unconsumed Listen / UdpBind / IcmpBind channels promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_worker_exit_closes_unconsumed_bind_and_listen_channels() {
    let (left, _right) = MemoryPacketDevice::channels(1);
    let mut stack = ShardedNetstack::from_devices(local_config(), left).expect("stack");
    let listener = stack.listen_transparent(TcpFingerprintProfile::default()).expect("transparent tcp");
    let udp = stack.bind_udp_transparent().expect("transparent udp");
    let icmp = stack.bind_icmp(IpAddress::V4([0, 0, 0, 0])).expect("icmp");

    // Shut down immediately (commands may still be unconsumed in the worker channel).
    stack.shutdown().await;

    let tcp_err = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await.expect("accept must not hang").err().expect("accept must fail");
    assert_eq!(tcp_err.kind(), ErrorKind::BrokenPipe);
    let udp_err = tokio::time::timeout(Duration::from_secs(2), udp.recv_with_destination())
        .await.expect("udp recv must not hang").expect_err("udp recv must fail");
    assert_eq!(udp_err.kind(), ErrorKind::BrokenPipe);
    let icmp_err = tokio::time::timeout(Duration::from_secs(2), icmp.recv())
        .await.expect("icmp recv must not hang").expect_err("icmp recv must fail");
    assert_eq!(icmp_err.kind(), ErrorKind::BrokenPipe);
}

// P1-6d: Rapid 4-tuple reuse preserves unread tail bytes and clean EOF on the previous stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_rapid_tuple_reuse_preserves_old_stream_tail_and_clean_eof() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut a = ShardedNetstack::from_devices(local_config(), left).expect("a");
    let mut b = ShardedNetstack::from_devices(local_config(), right).expect("b");
    let profile = TcpFingerprintProfile::default();
    let local = v4([10, 0, 1, 1], 22_222);
    let remote = v4([10, 0, 2, 1], 443);
    let listener = b.listen(remote, profile).expect("listen");

    // Generation 1: client writes tail payload + FIN first so server deterministically enters
    // CloseWait (never TimeWait), then server shuts down -> LastAck -> Closed while `s1` still
    // holds its unread tail bytes + peer_closed = true.
    let mut c1 = a.connect(local, remote, profile).await.expect("c1");
    let mut s1 = listener.accept().await.expect("s1");
    c1.write_all(b"gen1-tail-data").await.expect("c1 write");
    c1.shutdown().await.expect("c1 shutdown");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if b.flow_states().await.expect("b states").iter().any(|(_, st)| *st == TcpState::CloseWait) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.expect("wait for server CloseWait");
    s1.shutdown().await.expect("s1 shutdown");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if b.active_flow_count().await.expect("b flows") == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.expect("wait for server LastAck -> Closed");
    // Drop c1 cleanly after c1 has received server's FIN (entering TimeWait -> released on drop).
    let mut c1_eof = Vec::new();
    c1.read_to_end(&mut c1_eof).await.expect("c1 reads server FIN");
    drop(c1);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if a.active_flow_count().await.expect("a flows") == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.expect("wait for client TimeWait release");

    // Generation 2 reuses the exact same 4-tuple while `s1` is still unread.
    let mut c2 = a.connect(local, remote, profile).await.expect("c2");
    let mut s2 = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await.expect("s2 accept timeout").expect("s2 accept");
    c2.write_all(b"gen2-body").await.expect("c2 write");
    c2.shutdown().await.expect("c2 shutdown");

    // Old stream `s1` must still read its complete tail bytes + clean EOF (NOT ConnectionReset).
    let mut old_data = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s1.read_to_end(&mut old_data))
        .await.expect("s1 read timeout").expect("s1 must finish with clean EOF");
    assert_eq!(old_data, b"gen1-tail-data");

    let mut new_data = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s2.read_to_end(&mut new_data))
        .await.expect("s2 read timeout").expect("s2 read");
    assert_eq!(new_data, b"gen2-body");

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn old_stream_drop_during_a_new_passive_handshake_preserves_the_new_reader() {
    let (left, mut right) = MemoryPacketDevice::channels(1);
    let blocked = Arc::new(AtomicBool::new(false));
    let writable = Arc::new(Notify::new());
    let gate = GateDevice {
        inner: right.pop().unwrap(), tx_blocked: Arc::clone(&blocked),
        tx_notify: Arc::clone(&writable), mtu: None,
    };
    let mut client = ShardedNetstack::from_devices(local_config(), left).unwrap();
    let mut server = ShardedNetstack::from_devices(local_config(), vec![gate]).unwrap();
    let profile = TcpFingerprintProfile::default();
    let local = v4([10, 0, 1, 1], 22_222);
    let remote = v4([10, 0, 2, 1], 443);
    let listener = server.listen(remote, profile).unwrap();

    let mut previous_client = client.connect(local, remote, profile).await.unwrap();
    let mut previous_server = listener.accept().await.unwrap();
    previous_client.write_all(b"old").await.unwrap();
    previous_client.shutdown().await.unwrap();
    previous_server.shutdown().await.unwrap();
    assert_eq!(previous_client.read(&mut [0]).await.unwrap(), 0);
    drop(previous_client);
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.active_flow_count().await.unwrap() != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.unwrap();

    // Hold the new SYN-ACK so the old handle is dropped while the new tuple is half-open.
    blocked.store(true, Ordering::Release);
    let mut next_client = client.connect(local, remote, profile).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.flow_states().await.unwrap().iter().any(|(_, state)| *state == TcpState::SynReceived) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.unwrap();
    let mut old_tail = [0; 3];
    previous_server.read_exact(&mut old_tail).await.unwrap();
    assert_eq!(&old_tail, b"old");
    drop(previous_server);
    server.active_flow_count().await.unwrap();
    blocked.store(false, Ordering::Release);
    writable.notify_one();
    let mut next_server = listener.accept().await.unwrap();
    next_server.shutdown().await.unwrap();
    assert_eq!(next_client.read(&mut [0]).await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.flow_states().await.unwrap().iter().any(|(_, state)| *state == TcpState::FinWait2) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await.unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    next_client.write_all(b"reply").await.unwrap();
    next_client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    next_server.read_to_end(&mut reply).await.expect("the new reader remains attached");
    assert_eq!(reply, b"reply");
    client.shutdown().await;
    server.shutdown().await;
}

// P1-6e: Sub-mobile budget (strictly `< mobile()`) still applies mobile write_segment_hint and
// recovers from tight-budget stalls without lost wakeups across shards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_tight_sub_mobile_budget_wakes_and_completes_without_lost_wakeup() {
    let (left, right) = MemoryPacketDevice::channels(2);
    let tight = NetstackBudgetConfig {
        max_total_memory_bytes: 512 * 1024,
        ..NetstackBudgetConfig::mobile()
    };
    let cfg = ShardConfig { budget: tight, ..ShardConfig::default() };
    let mut a = ShardedNetstack::from_devices(cfg.clone(), left).expect("a");
    let mut b = ShardedNetstack::from_devices(cfg, right).expect("b");
    let profile = TcpFingerprintProfile::default();
    let dst = v4([10, 0, 2, 1], 443);
    let listener = b.listen(dst, profile).expect("listen");

    let mut clients = Vec::new();
    let mut servers = Vec::new();
    for i in 0..8_u16 {
        let c = a.connect(v4([10, 0, 1, 1], 45_000 + i), dst, profile).await.expect("connect");
        let s = listener.accept().await.expect("accept");
        clients.push(c);
        servers.push(s);
    }

    let payload = vec![0x3d_u8; 64 * 1024];
    let mut tasks = Vec::new();
    for (mut c, mut s) in clients.into_iter().zip(servers.into_iter()) {
        let expected = payload.clone();
        tasks.push(tokio::spawn(async move {
            let writer = tokio::spawn(async move {
                c.write_all(&expected).await.expect("write");
                c.shutdown().await.expect("shutdown");
            });
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.expect("read");
            writer.await.expect("writer join");
            assert_eq!(got.len(), 64 * 1024);
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        for task in tasks {
            task.await.expect("flow task");
        }
    }).await.expect("tight sub-mobile budget transfers must not stall on lost wakeup");

    a.shutdown().await;
    b.shutdown().await;
}

// TUN-1: Transparent catch-all TCP listener & dual-stack wildcard TCP listener on ShardedNetstack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_1_transparent_and_wildcard_tcp_listen_preserve_original_destination() {
    let (left, right) = MemoryPacketDevice::channels(2);
    let mut client = ShardedNetstack::from_devices(local_config(), left).expect("client");
    let mut proxy = ShardedNetstack::from_devices(local_config(), right).expect("proxy");
    let profile = TcpFingerprintProfile::default();

    // Specific IP with port 0 must be rejected cleanly with InvalidInput.
    let err = proxy.listen(v4([10, 0, 2, 1], 0), profile).err().expect("specific ip port 0 must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Wildcard IPv4 port 8080 works independently alongside transparent catch-all.
    let wildcard_8080 = proxy.listen(v4([0, 0, 0, 0], 8080), profile).expect("wildcard 8080");
    let transparent = proxy.listen_transparent(profile).expect("transparent");
    assert!(transparent.is_transparent());
    assert_eq!(
        proxy.listen_transparent(profile).err().expect("dup transparent").kind(),
        ErrorKind::AddrInUse,
    );

    let dst_8080 = v4([198, 51, 100, 10], 8080);
    let dst_v4_any = v4([203, 0, 113, 42], 8443);
    let dst_v6_any = v6(0x2001_0db8_0000_0000_0000_0000_0000_0042, 443);

    let mut c_8080 = client.connect(v4([10, 0, 1, 1], 31_000), dst_8080, profile).await.expect("c_8080");
    let mut s_8080 = tokio::time::timeout(Duration::from_secs(2), wildcard_8080.accept())
        .await.expect("accept 8080").expect("stream 8080");
    assert_eq!(s_8080.local_endpoint(), dst_8080);
    assert_eq!(s_8080.local_addr(), SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 8080));
    c_8080.write_all(b"http").await.expect("w8080");
    let mut buf = [0_u8; 4];
    s_8080.read_exact(&mut buf).await.expect("r8080");
    assert_eq!(&buf, b"http");

    // Arbitrary IPv4 and IPv6 destinations route to transparent listener with exact original local_addr().
    let mut c_v4 = client.connect(v4([10, 0, 1, 2], 31_001), dst_v4_any, profile).await.expect("c_v4");
    let mut s_v4 = tokio::time::timeout(Duration::from_secs(2), transparent.accept())
        .await.expect("accept v4").expect("stream v4");
    assert_eq!(s_v4.local_endpoint(), dst_v4_any);
    assert_eq!(s_v4.local_addr(), SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 8443));
    c_v4.write_all(b"t4").await.expect("wv4");
    s_v4.write_all(b"r4").await.expect("swv4");
    let mut b2 = [0_u8; 2];
    s_v4.read_exact(&mut b2).await.expect("rv4");
    assert_eq!(&b2, b"t4");
    c_v4.read_exact(&mut b2).await.expect("crv4");
    assert_eq!(&b2, b"r4");

    let src_v6 = v6(0x2001_0db8_0000_0000_0000_0000_0000_0001, 31_002);
    let mut c_v6 = client.connect(src_v6, dst_v6_any, profile).await.expect("c_v6");
    let mut s_v6 = tokio::time::timeout(Duration::from_secs(2), transparent.accept())
        .await.expect("accept v6").expect("stream v6");
    assert_eq!(s_v6.local_endpoint(), dst_v6_any);
    assert_eq!(s_v6.local_addr(), SocketAddr::new(IpAddr::V6(Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0042)), 443));
    c_v6.write_all(b"t6").await.expect("wv6");
    s_v6.read_exact(&mut b2).await.expect("rv6");
    assert_eq!(&b2, b"t6");

    client.shutdown().await;
    proxy.shutdown().await;
}

// TUN-2: Transparent catch-all UDP NAT capture returning (payload, src, dst) and replying via send_udp_from / send_from,
// plus address-family, unspecified-address, and device-MTU validation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_2_transparent_udp_nat_round_trip_and_validation() {
    let (mut left, mut right) = MemoryPacketDevice::channels(1);
    let mtu_left = GateDevice {
        inner: left.pop().expect("left"),
        tx_blocked: Arc::new(AtomicBool::new(false)),
        tx_notify: Arc::new(Notify::new()),
        mtu: Some(1_280),
    };
    let mtu_right = GateDevice {
        inner: right.pop().expect("right"),
        tx_blocked: Arc::new(AtomicBool::new(false)),
        tx_notify: Arc::new(Notify::new()),
        mtu: Some(1_280),
    };
    let mut client = ShardedNetstack::from_devices(local_config(), vec![mtu_left]).expect("client");
    let mut proxy = ShardedNetstack::from_devices(local_config(), vec![mtu_right]).expect("proxy");

    let nat = proxy.bind_udp_transparent().expect("transparent udp");
    assert!(nat.is_transparent());
    assert_eq!(
        proxy.bind_udp_transparent().err().expect("dup transparent udp").kind(),
        ErrorKind::AddrInUse,
    );

    let c4 = v4([10, 0, 1, 5], 50_001);
    let dns4 = v4([8, 8, 8, 8], 53);
    let c4_sock = client.bind_udp(c4).expect("c4 udp");
    c4_sock.send_to(dns4, Bytes::from_static(b"q4")).expect("send q4");

    let (payload, src, dst) = tokio::time::timeout(Duration::from_secs(2), nat.recv_with_destination())
        .await.expect("nat v4 timeout").expect("nat v4");
    assert_eq!((payload.as_ref(), src, dst), (b"q4".as_slice(), c4, dns4));
    // Reply spoofing original destination IP (8.8.8.8:53) as source via ShardedNetstack::send_udp_from.
    proxy.send_udp_from(dst, src, Bytes::from_static(b"a4")).expect("send_udp_from v4");
    let (reply4, from4) = tokio::time::timeout(Duration::from_secs(2), c4_sock.recv_from())
        .await.expect("c4 reply timeout").expect("c4 reply");
    assert_eq!((reply4.as_ref(), from4), (b"a4".as_slice(), dns4));

    let c6 = v6(0x2001_0db8_0000_0000_0000_0000_0000_0005, 50_002);
    let dns6 = v6(0x2001_4860_4860_0000_0000_0000_0000_8888, 53);
    let c6_sock = client.bind_udp(c6).expect("c6 udp");
    c6_sock.send_to(dns6, Bytes::from_static(b"q6")).expect("send q6");

    let (payload6, src6, dst6) = tokio::time::timeout(Duration::from_secs(2), nat.recv_with_destination())
        .await.expect("nat v6 timeout").expect("nat v6");
    assert_eq!((payload6.as_ref(), src6, dst6), (b"q6".as_slice(), c6, dns6));
    // Reply via NetstackUdpChannel::send_from.
    nat.send_from(dst6, src6, Bytes::from_static(b"a6")).expect("send_from v6");
    let (reply6, from6) = tokio::time::timeout(Duration::from_secs(2), c6_sock.recv_from())
        .await.expect("c6 reply timeout").expect("c6 reply");
    assert_eq!((reply6.as_ref(), from6), (b"a6".as_slice(), dns6));

    // Validation checks: address-family mismatch, unspecified address, and MTU overflow.
    assert_eq!(
        proxy.send_udp_from(dns4, c6, Bytes::from_static(b"bad")).expect_err("family mismatch").kind(),
        ErrorKind::InvalidInput,
    );
    assert_eq!(
        proxy.send_udp_from(v4([0, 0, 0, 0], 53), c4, Bytes::from_static(b"bad")).expect_err("unspec src").kind(),
        ErrorKind::AddrNotAvailable,
    );
    assert_eq!(
        proxy.send_udp_from(dns4, v4([0, 0, 0, 0], 53), Bytes::from_static(b"bad")).expect_err("unspec dst").kind(),
        ErrorKind::AddrNotAvailable,
    );
    // IPv4 header (20) + UDP (8) + 1253 = 1281 > MTU 1280 -> InvalidInput; 1252 == 1280 -> Ok.
    assert_eq!(
        proxy.send_udp_from(dns4, c4, Bytes::from(vec![0u8; 1_253])).expect_err("v4 > mtu").kind(),
        ErrorKind::InvalidInput,
    );
    proxy.send_udp_from(dns4, c4, Bytes::from(vec![0u8; 1_252])).expect("v4 == mtu succeeds");
    // IPv6 header (40) + UDP (8) + 1233 = 1281 > MTU 1280 -> InvalidInput; 1232 == 1280 -> Ok.
    assert_eq!(
        proxy.send_udp_from(dns6, c6, Bytes::from(vec![0u8; 1_233])).expect_err("v6 > mtu").kind(),
        ErrorKind::InvalidInput,
    );
    proxy.send_udp_from(dns6, c6, Bytes::from(vec![0u8; 1_232])).expect("v6 == mtu succeeds");

    for (src, dst, kind, limit) in [(dns4.address, c4.address, 8, 1_252), (dns6.address, c6.address, 128, 1_232)] {
        let sender = proxy.bind_icmp(src).unwrap();
        let receiver = client.bind_icmp(dst).unwrap();
        let too_big = sender.send_to(dst, kind, 0, [0; 4], Bytes::from(vec![0; limit + 1]));
        assert_eq!(too_big.unwrap_err().kind(), ErrorKind::InvalidInput);
        sender.send_to(dst, kind, 0, [0; 4], Bytes::from(vec![0; limit])).unwrap();
        let (_, payload) = tokio::time::timeout(Duration::from_secs(2), receiver.recv()).await.unwrap().unwrap();
        assert_eq!(payload.len(), limit);
    }

    client.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn transparent_udp_replies_to_identical_flows_on_their_ingress_netifs() {
    let (left, mut first_proxy) = MemoryPacketDevice::channels(1);
    let (right, mut second_proxy) = MemoryPacketDevice::channels(1);
    let mut first = ShardedNetstack::from_devices(local_config(), left).unwrap();
    let mut second = ShardedNetstack::from_devices(local_config(), right).unwrap();
    let mut proxy = ShardedNetstack::from_netifs(local_config(), vec![
        NetifDevice::new(NetifId(1), vec![IpAddress::V4([192, 0, 2, 1])], first_proxy.pop().unwrap()),
        NetifDevice::new(NetifId(2), vec![IpAddress::V4([192, 0, 2, 2])], second_proxy.pop().unwrap()),
    ]).unwrap();
    let nat = proxy.bind_udp_transparent().unwrap();
    let client = v4([10, 0, 0, 1], 4460);
    let server = v4([198, 51, 100, 53], 53);
    let first_socket = first.bind_udp(client).unwrap();
    let second_socket = second.bind_udp(client).unwrap();
    first_socket.send_to(server, Bytes::from_static(b"first")).unwrap();
    second_socket.send_to(server, Bytes::from_static(b"second")).unwrap();
    for _ in 0..2 {
        let (body, reply) = tokio::time::timeout(Duration::from_secs(2), nat.recv_with_reply()).await.unwrap().unwrap();
        assert_eq!((reply.local_endpoint(), reply.remote_endpoint()), (server, client));
        reply.send(body).unwrap();
    }
    for (socket, expected) in [(&first_socket, b"first".as_slice()), (&second_socket, b"second".as_slice())] {
        let (data, source) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from()).await.unwrap().unwrap();
        assert_eq!((data.as_ref(), source), (expected, server));
    }
    first.shutdown().await;
    second.shutdown().await;
    proxy.shutdown().await;
}

// TUN-3a: EINTR (ErrorKind::Interrupted) on recv_batch and send_batch retries without killing worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_3_eintr_on_device_io_retries_without_killing_worker() {
    let (mut left, right) = MemoryPacketDevice::channels(1);
    let rx_eintr = Arc::new(AtomicUsize::new(12));
    let tx_eintr = Arc::new(AtomicUsize::new(12));
    let flaky = EintrDevice {
        inner: left.pop().expect("left"),
        rx_eintr_remaining: Arc::clone(&rx_eintr),
        tx_eintr_remaining: Arc::clone(&tx_eintr),
    };
    let mut a = ShardedNetstack::from_devices(local_config(), vec![flaky]).expect("a");
    let mut b = ShardedNetstack::from_devices(local_config(), right).expect("b");

    let profile = TcpFingerprintProfile::default();
    let dst = v4([10, 0, 2, 1], 443);
    let listener = b.listen(dst, profile).expect("listen");
    let mut client = tokio::time::timeout(Duration::from_secs(3), a.connect(v4([10, 0, 1, 1], 19_000), dst, profile))
        .await.expect("connect timeout").expect("connect under EINTR");
    let mut server = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await.expect("accept timeout").expect("accept under EINTR");

    let payload = vec![0x5c_u8; 32 * 1024];
    client.write_all(&payload).await.expect("write under EINTR");
    client.shutdown().await.expect("shutdown");
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), server.read_to_end(&mut received))
        .await.expect("read timeout").expect("read under EINTR");
    assert_eq!(received, payload);
    assert_eq!(rx_eintr.load(Ordering::Acquire), 0);
    assert_eq!(tx_eintr.load(Ordering::Acquire), 0);

    a.shutdown().await;
    b.shutdown().await;
}

// TUN-3b: Small initial receive window (< 32 KiB, e.g. 8 KiB mobile window) flushes Consume
// immediately after reading a frame, preventing zero-window stall before next read call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_3_small_initial_receive_window_flushes_consume_without_zero_window_stall() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let small_budget = NetstackBudgetConfig {
        per_flow_initial_rx_bytes: 8 * 1024,
        per_flow_max_rx_bytes: 8 * 1024,
        ..NetstackBudgetConfig::mobile()
    };
    let cfg = ShardConfig { budget: small_budget, ..ShardConfig::default() };
    let mut a = ShardedNetstack::from_devices(cfg.clone(), left).expect("a");
    let mut b = ShardedNetstack::from_devices(cfg, right).expect("b");

    let profile = TcpFingerprintProfile::default();
    let dst = v4([10, 0, 2, 1], 443);
    let listener = b.listen(dst, profile).expect("listen");
    let mut client = a.connect(v4([10, 0, 1, 1], 25_000), dst, profile).await.expect("connect");
    let mut server = listener.accept().await.expect("accept");

    // Sender writes two 8 KiB frames; the first fills the entire 8 KiB receive window to 0.
    let writer = tokio::spawn(async move {
        client.write_all(&vec![0x11_u8; 8 * 1024]).await.expect("frame 1");
        client.write_all(&vec![0x22_u8; 8 * 1024]).await.expect("frame 2");
        client.flush().await.expect("flush");
        client
    });

    // Reader consumes EXACTLY 8 KiB with read_exact (which returns immediately without a trailing
    // Pending poll_read!). Small-window Consume must still fire promptly so sender unblocks and
    // finishes flushing frame 2 even BEFORE the reader starts reading frame 2!
    let mut frame1 = vec![0_u8; 8 * 1024];
    tokio::time::timeout(Duration::from_secs(2), server.read_exact(&mut frame1))
        .await.expect("frame1 timeout").expect("frame1");
    assert!(frame1.iter().all(|&b| b == 0x11));

    // Wait for writer to complete flushing frame 2 while reader has NOT called read() again yet!
    let mut client = tokio::time::timeout(Duration::from_secs(2), writer)
        .await.expect("sender must unblock from zero-window after reader drains 8 KiB frame")
        .expect("writer join");

    let mut frame2 = vec![0_u8; 8 * 1024];
    tokio::time::timeout(Duration::from_secs(2), server.read_exact(&mut frame2))
        .await.expect("frame2 timeout").expect("frame2");
    assert!(frame2.iter().all(|&b| b == 0x22));

    client.shutdown().await.expect("shutdown");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn passive_handshake_keeps_the_listener_that_received_its_syn() {
    let (client_devices, mut server_devices) = MemoryPacketDevice::channels(1);
    let blocked = Arc::new(AtomicBool::new(true));
    let writable = Arc::new(Notify::new());
    let device = GateDevice {
        inner: server_devices.pop().unwrap(), tx_blocked: Arc::clone(&blocked),
        tx_notify: Arc::clone(&writable), mtu: None,
    };
    let mut client = ShardedNetstack::from_devices(local_config(), client_devices).unwrap();
    let mut server = ShardedNetstack::from_devices(local_config(), vec![device]).unwrap();
    let profile = TcpFingerprintProfile::default();
    let wildcard = v4([0; 4], 443);
    let destination = v4([10, 0, 2, 1], 443);
    let original = server.listen(wildcard, profile).unwrap();
    server.active_flow_count().await.unwrap();
    let first = client.connect(v4([10, 0, 1, 1], 44_000), destination, profile).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.active_flow_count().await.unwrap() != 1 { tokio::task::yield_now().await; }
    }).await.unwrap();
    let exact = server.listen(destination, profile).unwrap();
    drop(exact);
    assert_eq!(server.active_flow_count().await.unwrap(), 1, "closing an unrelated exact listener cancelled the wildcard SYN");
    let exact = server.listen(destination, profile).unwrap();
    server.active_flow_count().await.unwrap();
    blocked.store(false, Ordering::Release);
    writable.notify_one();
    let first_accepted = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::select! {
            accepted = original.accept() => accepted.unwrap(),
            _ = exact.accept() => panic!("existing wildcard handshake moved to a later exact listener"),
        }
    }).await.unwrap();
    assert_eq!(first_accepted.remote_endpoint(), first.local_endpoint());
    let second = client.connect(v4([10, 0, 1, 1], 44_001), destination, profile).await.unwrap();
    let next_accepted = tokio::time::timeout(Duration::from_secs(2), exact.accept()).await.unwrap().unwrap();
    assert_eq!(next_accepted.remote_endpoint(), second.local_endpoint());
    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn active_open_rejects_wildcard_addresses_before_queueing() {
    let (devices, mut peers) = MemoryPacketDevice::channels(2);
    let mut stack = ShardedNetstack::from_devices(local_config(), devices).unwrap();
    let profile = TcpFingerprintProfile::default();
    let v4_peer = v4([192, 0, 2, 1], 443);
    let v6_peer = v6(1, 443);
    for (wildcard, peer) in [(v4([0; 4], 49_152), v4_peer), (v6(0, 49_152), v6_peer)] {
        for (source, destination) in [(wildcard, peer), (peer, wildcard)] {
            let Err(error) = stack.connect(source, destination, profile).await else { panic!("unusable TCP endpoint accepted") };
            assert_eq!(error.kind(), ErrorKind::AddrNotAvailable);
        }
        let _listener = stack.listen(wildcard, profile).expect("a wildcard can still bind");
    }
    let Err(error) = stack.connect(v4_peer, v6_peer, profile).await else { panic!("mixed families accepted") };
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(stack.active_flow_count().await.unwrap(), 0);
    assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    for peer in &mut peers {
        assert_eq!(peer.recv_batch(&mut PacketBatch::default()).unwrap(), 0);
    }
    stack.shutdown().await;
}

#[test]
fn constructing_stack_on_a_sync_thread_reports_no_runtime() {
    let (queues, _peers) = MemoryPacketDevice::channels(2);
    let error = ShardedNetstack::from_devices(local_config(), queues).err().expect("missing runtime");
    assert_eq!(error.kind(), ErrorKind::NotConnected);
}

#[test]
fn constructing_netifs_on_a_sync_thread_reports_no_runtime() {
    let (queues, _peers) = MemoryPacketDevice::channels(1);
    let netifs = queues.into_iter().map(|device| {
        NetifDevice::new(NetifId(1), vec![IpAddress::V4([192, 0, 2, 1])], device)
    }).collect();
    let error = ShardedNetstack::from_netifs(local_config(), netifs).err().expect("missing runtime");
    assert_eq!(error.kind(), ErrorKind::NotConnected);
}

// The worker can be descheduled inside a device read after its command pass.
// Every registration which returned before a peer sent its packet must apply.
mod committed_bind_ingress {
    use super::*;
    use std::sync::mpsc;
    use weneed_netstack_tokio::Packet;
    use weneed_netstack_proto::wire::{IpPacket, TcpSegment, transport::TcpFlags};

    const WATCHDOG: Duration = Duration::from_secs(3);

    struct ReadGate {
        armed: Arc<AtomicBool>,
        entered: mpsc::Sender<()>,
        resume: mpsc::Receiver<()>,
    }

    #[derive(Default)]
    struct HandshakeObservation {
        client_syn: Option<u32>,
        server_syn: Option<u32>,
        incoming_syns: usize,
        delivered_syns: usize,
        final_ack: bool,
    }

    impl HandshakeObservation {
        fn deliver(&mut self, packet: &Packet, from_client: bool) -> bool {
            let Some(ip) = IpPacket::parse(&packet.bytes) else { return true };
            if ip.header.protocol != 6 { return true; }
            let Some(segment) = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true) else {
                return true;
            };
            let sequence = segment.sequence;
            let acknowledgment = segment.acknowledgment;
            let syn = segment.flags.contains(TcpFlags::SYN);
            let ack = segment.flags.contains(TcpFlags::ACK);
            if from_client && syn && !ack {
                self.incoming_syns += 1;
                if let Some(original) = self.client_syn {
                    assert_eq!(sequence, original, "retry must repeat the original SYN sequence");
                    // Only the first SYN reaches the listener. A timer retry cannot rescue
                    // an original SYN missed during the registration handoff.
                    return false;
                }
                self.client_syn = Some(sequence);
                self.delivered_syns += 1;
            } else if !from_client && syn && ack {
                assert_eq!(Some(acknowledgment), self.client_syn.map(|n| n.wrapping_add(1)),
                    "SYN-ACK must acknowledge the only delivered SYN");
                assert_eq!(*self.server_syn.get_or_insert(sequence), sequence);
            } else if from_client && ack && !self.final_ack && self.server_syn.is_some() {
                assert_eq!(Some(sequence), self.client_syn.map(|n| n.wrapping_add(1)));
                assert_eq!(Some(acknowledgment), self.server_syn.map(|n| n.wrapping_add(1)));
                self.final_ack = true;
            }
            true
        }
    }

    struct ObservedDevice {
        inner: MemoryPacketDevice,
        gate: Option<ReadGate>,
        transmitted: Option<mpsc::Sender<usize>>,
        handshake: Arc<std::sync::Mutex<HandshakeObservation>>,
    }

    impl PacketDevice for ObservedDevice {
        fn mtu(&self) -> Option<u16> { Some(1_280) }
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.inner.rx_notifier() }

        fn recv_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
            if let Some(gate) = &self.gate && gate.armed.swap(false, Ordering::AcqRel) {
                gate.entered.send(()).expect("observer alive");
                gate.resume.recv_timeout(WATCHDOG).expect("release simulated scheduling pause");
            }
            if batch.remaining_capacity() == 0 { return Ok(0); }
            let mut incoming = PacketBatch::with_capacity(batch.remaining_capacity());
            let result = self.inner.recv_batch(&mut incoming);
            let mut delivered = 0;
            let mut handshake = self.handshake.lock().unwrap();
            for packet in incoming.drain() {
                if handshake.deliver(&packet, self.gate.is_some()) {
                    assert!(batch.push(packet));
                    delivered += 1;
                }
            }
            result.map(|_| delivered)
        }

        fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
            let sent = self.inner.send_batch(batch)?;
            if let Some(observer) = &self.transmitted && sent != 0 {
                let _ = observer.send(sent);
            }
            Ok(sent)
        }
    }

    async fn check_family(local: IpEndpoint, remote: IpEndpoint, echo_type: u8, body_len: usize) -> [bool; 3] {
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        let armed = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let (posted_tx, posted_rx) = mpsc::channel();
        let handshake = Arc::new(std::sync::Mutex::new(HandshakeObservation::default()));
        let receiving = ObservedDevice {
            inner: left.pop().unwrap(),
            gate: Some(ReadGate { armed: Arc::clone(&armed), entered: entered_tx, resume: resume_rx }),
            transmitted: None, handshake: Arc::clone(&handshake),
        };
        let wake_reader = receiving.rx_notifier().unwrap();
        let sending = ObservedDevice {
            inner: right.pop().unwrap(), gate: None, transmitted: Some(posted_tx), handshake: Arc::clone(&handshake),
        };
        let mut receiving_stack = ShardedNetstack::from_devices(local_config(), vec![receiving]).unwrap();
        let mut sender = ShardedNetstack::from_devices(local_config(), vec![sending]).unwrap();
        let old_udp = receiving_stack.bind_udp(local).unwrap();
        receiving_stack.active_flow_count().await.unwrap();

        armed.store(true, Ordering::Release);
        wake_reader.notify_one();
        entered_rx.recv_timeout(WATCHDOG).expect("receiver paused inside read");
        drop(old_udp);
        // Exercise more than a full worker command pass (32), including a stale
        // unbind of the exact address reused by the new UDP receiver.
        let mut other_bindings = Vec::new();
        for port in 10_000..10_065 {
            other_bindings.push(receiving_stack.bind_udp(IpEndpoint::new(local.address, port)).unwrap());
        }
        let udp = receiving_stack.bind_udp(local).unwrap();
        let icmp = receiving_stack.bind_icmp(local.address).unwrap();
        let tcp = receiving_stack.listen(local, TcpFingerprintProfile::default()).unwrap();

        let body = Bytes::from(vec![0x61; body_len]);
        sender.send_udp_from(remote, local, body.clone()).unwrap();
        assert_eq!(posted_rx.recv_timeout(WATCHDOG).unwrap(), 1);
        sender.send_icmp_from(remote.address, local.address, echo_type, 0, [0; 4], body.clone()).unwrap();
        assert_eq!(posted_rx.recv_timeout(WATCHDOG).unwrap(), 1);
        let mut client = sender.connect(remote, local, TcpFingerprintProfile::default()).await.unwrap();
        assert_eq!(posted_rx.recv_timeout(WATCHDOG).unwrap(), 1);
        resume_tx.send(()).unwrap();

        let (udp_result, icmp_result, accepted) = tokio::join!(
            tokio::time::timeout(WATCHDOG, udp.recv_from()),
            tokio::time::timeout(WATCHDOG, icmp.recv()),
            tokio::time::timeout(WATCHDOG, tcp.accept()),
        );
        let udp_ok = udp_result.ok().and_then(Result::ok).is_some_and(|(data, peer)| data == body && peer == remote);
        let icmp_ok = icmp_result.ok().and_then(Result::ok).is_some_and(|(meta, data)| {
            data == body && meta.source.address == remote.address && meta.destination.address == local.address
        });
        let mut server = accepted.expect("listener timed out after the first SYN")
            .expect("listener failed after the first SYN");
        tokio::time::timeout(WATCHDOG, client.write_all(b"T")).await.unwrap().unwrap();
        let mut received = [0; 1];
        tokio::time::timeout(WATCHDOG, server.read_exact(&mut received)).await.unwrap().unwrap();
        tokio::time::timeout(WATCHDOG, server.write_all(b"R")).await.unwrap().unwrap();
        let mut reply = [0; 1];
        tokio::time::timeout(WATCHDOG, client.read_exact(&mut reply)).await.unwrap().unwrap();
        let tcp_ok = {
            let seen = handshake.lock().unwrap();
            eprintln!("family {:?}: observed SYNs={}, delivered SYNs={}, final ACK={}, server={received:?}, client={reply:?}",
                local.address.version(), seen.incoming_syns, seen.delivered_syns, seen.final_ack);
            seen.delivered_syns == 1 && seen.final_ack && received == *b"T" && reply == *b"R"
        };
        receiving_stack.shutdown().await;
        sender.shutdown().await;
        [udp_ok, icmp_ok, tcp_ok]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn first_peer_packet_observes_committed_post_bind_registrations() {
        let v4_result = check_family(v4([192, 0, 2, 1], 5000), v4([198, 51, 100, 1], 6000), 8, 1_252).await;
        let v6_result = check_family(v6(0x2001_0db8_0000_0000_0000_0000_0000_0001, 5000),
            v6(0x2001_0db8_0000_0000_0000_0000_0000_0002, 6000), 128, 1_232).await;
        assert_eq!([v4_result, v6_result], [[true; 3]; 2], "per family: exact UDP rebind, ICMP echo, TCP handshake and data");
    }
}
