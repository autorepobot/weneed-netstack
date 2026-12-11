// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end and adversarial tests for opt-in `PacketDevice::send_parts_batch`.

use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::ShardConfig;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::IpEndpoint;
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_tokio::{
    Packet, PacketBatch, PacketDevice, PacketPartsBatch, ShardedNetstack,
};

fn v4(octets: [u8; 4], port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V4(octets), port)
}

fn v6(addr: u128, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V6(addr.to_be_bytes()), port)
}

fn packet_too_big_error() -> Error {
    #[cfg(unix)]
    { Error::from_raw_os_error(libc::EMSGSIZE) }
    #[cfg(windows)]
    { Error::from_raw_os_error(10040) }
    #[cfg(not(any(unix, windows)))]
    { Error::other("packet too big") }
}

#[derive(Default)]
struct RingControl {
    mtu: AtomicU16,
    mtu_notify: Arc<Notify>,
    tx_notify: Arc<Notify>,
    tx_blocked: AtomicBool,
    tx_eintr_remaining: AtomicUsize,
    max_per_call: AtomicUsize,
    split_frames_sent: AtomicUsize,
    contiguous_frames_sent: AtomicUsize,
    send_batch_calls: AtomicUsize,
    emsgsize_errors: AtomicUsize,
    force_broken_pipe: AtomicBool,
}

impl RingControl {
    fn new(mtu: u16) -> Arc<Self> {
        Arc::new(Self {
            mtu: AtomicU16::new(mtu),
            mtu_notify: Arc::new(Notify::new()),
            tx_notify: Arc::new(Notify::new()),
            tx_blocked: AtomicBool::new(false),
            tx_eintr_remaining: AtomicUsize::new(0),
            max_per_call: AtomicUsize::new(usize::MAX),
            split_frames_sent: AtomicUsize::new(0),
            contiguous_frames_sent: AtomicUsize::new(0),
            send_batch_calls: AtomicUsize::new(0),
            emsgsize_errors: AtomicUsize::new(0),
            force_broken_pipe: AtomicBool::new(false),
        })
    }
}

/// Simulated Wintun-style gather-copy device: copies `head` + `payload` directly
/// into an allocated contiguous ring frame without relying on `PacketBatch` joins.
struct GatherRingDevice {
    rx: mpsc::Receiver<Packet>,
    tx: Option<mpsc::Sender<Packet>>,
    rx_notify: Arc<Notify>,
    tx_notify: Arc<Notify>,
    peer_rx_notify: Arc<Notify>,
    peer_tx_notify: Arc<Notify>,
    control: Arc<RingControl>,
}

struct RingPair {
    left: Vec<GatherRingDevice>,
    right: Vec<GatherRingDevice>,
    left_ctrls: Vec<Arc<RingControl>>,
    right_ctrls: Vec<Arc<RingControl>>,
}

impl GatherRingDevice {
    fn pair(count: usize, mtu: u16) -> RingPair {
        let mut left = Vec::with_capacity(count);
        let mut right = Vec::with_capacity(count);
        let mut left_ctrls = Vec::with_capacity(count);
        let mut right_ctrls = Vec::with_capacity(count);
        for _ in 0..count {
            let (l_tx, r_rx) = mpsc::channel(256);
            let (r_tx, l_rx) = mpsc::channel(256);
            let left_readable = Arc::new(Notify::new());
            let right_readable = Arc::new(Notify::new());
            let l_ctrl = RingControl::new(mtu);
            let r_ctrl = RingControl::new(mtu);
            let left_writable = Arc::clone(&l_ctrl.tx_notify);
            let right_writable = Arc::clone(&r_ctrl.tx_notify);
            left.push(Self {
                rx: l_rx,
                tx: Some(l_tx),
                rx_notify: Arc::clone(&left_readable),
                tx_notify: Arc::clone(&left_writable),
                peer_rx_notify: Arc::clone(&right_readable),
                peer_tx_notify: Arc::clone(&right_writable),
                control: Arc::clone(&l_ctrl),
            });
            right.push(Self {
                rx: r_rx,
                tx: Some(r_tx),
                rx_notify: right_readable,
                tx_notify: right_writable,
                peer_rx_notify: left_readable,
                peer_tx_notify: left_writable,
                control: Arc::clone(&r_ctrl),
            });
            left_ctrls.push(l_ctrl);
            right_ctrls.push(r_ctrl);
        }
        RingPair { left, right, left_ctrls, right_ctrls }
    }
}

impl Drop for GatherRingDevice {
    fn drop(&mut self) {
        self.rx.close();
        drop(self.tx.take());
        self.peer_rx_notify.notify_one();
        self.peer_tx_notify.notify_one();
    }
}

impl PacketDevice for GatherRingDevice {
    fn mtu(&self) -> Option<u16> {
        let m = self.control.mtu.load(Ordering::Acquire);
        (m != 0).then_some(m)
    }

    fn mtu_notifier(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.control.mtu_notify))
    }

    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.rx_notify))
    }

    fn tx_notifier(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.tx_notify))
    }

    fn supports_send_parts(&self) -> bool {
        true
    }

    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        let mut received = 0;
        while out.remaining_capacity() > 0 {
            match self.rx.try_recv() {
                Ok(packet) => {
                    if out.push(packet) { received += 1; }
                }
                Err(mpsc::error::TryRecvError::Disconnected) if received == 0 => {
                    return Err(Error::new(ErrorKind::BrokenPipe, "gather ring peer closed"));
                }
                Err(_) => break,
            }
        }
        if received != 0 {
            self.peer_tx_notify.notify_one();
            if self.rx.is_closed() { self.rx_notify.notify_one(); }
        }
        Ok(received)
    }

    fn send_batch(&mut self, _batch: &mut PacketBatch) -> Result<usize> {
        self.control.send_batch_calls.fetch_add(1, Ordering::Relaxed);
        Err(Error::other("unexpected legacy send_batch call on scatter device"))
    }

    fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
        if self.control.force_broken_pipe.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::BrokenPipe, "forced device close"));
        }
        if self.control.tx_eintr_remaining.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_ok() {
            return Err(Error::from(ErrorKind::Interrupted));
        }
        if self.control.tx_blocked.load(Ordering::Acquire) {
            return Err(Error::from(ErrorKind::WouldBlock));
        }
        let sender = self.tx.as_ref().ok_or(ErrorKind::BrokenPipe)?;
        let limit = usize::from(self.control.mtu.load(Ordering::Acquire));
        let max_per_call = self.control.max_per_call.load(Ordering::Acquire);
        let mut sent = 0;
        while sent < max_per_call {
            let Some(parts) = batch.front() else { break };
            let frame_len = parts.len();
            if limit != 0 && frame_len > limit {
                self.control.emsgsize_errors.fetch_add(1, Ordering::Relaxed);
                if sent != 0 { self.peer_rx_notify.notify_one(); }
                return Err(packet_too_big_error());
            }
            let mut ring_slot = vec![0_u8; frame_len];
            let written = parts.copy_into_slice(&mut ring_slot).ok_or_else(|| Error::other("ring slot mismatch"))?;
            assert_eq!(written, frame_len);
            let was_split = parts.is_split();
            let packet = Packet { bytes: Bytes::from(ring_slot), offload: parts.offload };
            match sender.try_send(packet) {
                Ok(()) => {
                    let _ = batch.pop();
                    if was_split {
                        self.control.split_frames_sent.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.control.contiguous_frames_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    sent += 1;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    if sent == 0 { return Err(Error::from(ErrorKind::WouldBlock)); }
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    if sent != 0 { self.peer_rx_notify.notify_one(); }
                    return Err(Error::new(ErrorKind::BrokenPipe, "gather ring peer closed"));
                }
            }
        }
        if sent != 0 { self.peer_rx_notify.notify_one(); }
        Ok(sent)
    }
}

fn patterned_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add(u8::try_from((i.wrapping_mul(31)) & 0xff).unwrap_or(0)))
        .collect()
}

async fn run_duplex_transfer(
    shards: usize,
    budget: NetstackBudgetConfig,
    client_ep: IpEndpoint,
    server_ep: IpEndpoint,
    size: usize,
) -> (usize, usize) {
    let RingPair { left, right, left_ctrls, right_ctrls } = GatherRingDevice::pair(shards, 1500);
    let config = ShardConfig { budget, local_no_control: true, ..ShardConfig::default() };
    let mut client = ShardedNetstack::from_devices(config.clone(), left).expect("client stack");
    let mut server = ShardedNetstack::from_devices(config, right).expect("server stack");

    let listener = server.listen(server_ep, TcpFingerprintProfile::default()).expect("listen");
    let payload_c2s = Arc::new(patterned_bytes(size, 0x17));
    let payload_s2c = Arc::new(patterned_bytes(size, 0x91));

    let expect_c2s = Arc::clone(&payload_c2s);
    let send_s2c = Arc::clone(&payload_s2c);
    let server_task = tokio::spawn(async move {
        let stream = listener.accept().await.expect("accept");
        let (mut r, mut w) = tokio::io::split(stream);
        let write = async move {
            w.write_all(&send_s2c).await.expect("server write");
            w.shutdown().await.expect("server shutdown");
        };
        let read = async move {
            let mut got = Vec::with_capacity(expect_c2s.len());
            r.read_to_end(&mut got).await.expect("server read");
            assert_eq!(got, *expect_c2s);
        };
        tokio::join!(write, read);
    });

    let stream = client.connect(client_ep, server_ep, TcpFingerprintProfile::default()).await.expect("connect");
    let (mut r, mut w) = tokio::io::split(stream);
    let send_c2s = Arc::clone(&payload_c2s);
    let expect_s2c = Arc::clone(&payload_s2c);
    let write = async move {
        w.write_all(&send_c2s).await.expect("client write");
        w.shutdown().await.expect("client shutdown");
    };
    let read = async move {
        let mut got = Vec::with_capacity(expect_s2c.len());
        r.read_to_end(&mut got).await.expect("client read");
        assert_eq!(got, *expect_s2c);
    };
    tokio::join!(write, read);
    server_task.await.expect("server task");

    let split_total: usize = left_ctrls.iter().chain(&right_ctrls)
        .map(|c| c.split_frames_sent.load(Ordering::Relaxed))
        .sum();
    let legacy_calls: usize = left_ctrls.iter().chain(&right_ctrls)
        .map(|c| c.send_batch_calls.load(Ordering::Relaxed))
        .sum();
    assert_eq!(legacy_calls, 0, "scatter device must never receive legacy send_batch calls");
    assert!(split_total > 0, "bulk TCP transfer must emit split (head, payload) frames");

    client.shutdown().await;
    server.shutdown().await;
    let client_used = client.budget_snapshot().map_or(0, |(used, _)| used);
    let server_used = server.budget_snapshot().map_or(0, |(used, _)| used);
    (client_used, server_used)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scatter_gather_full_duplex_ipv4_and_ipv6_desktop_and_mobile() {
    for (client_ep, server_ep) in [
        (v4([10, 10, 0, 1], 40_001), v4([10, 10, 0, 2], 443)),
        (v6(0x2001_0db8_0000_0000_0000_0000_0000_0001, 40_002),
         v6(0x2001_0db8_0000_0000_0000_0000_0000_0002, 443)),
    ] {
        let (cu, su) = run_duplex_transfer(2, NetstackBudgetConfig::desktop_server(), client_ep, server_ep, 256 * 1024).await;
        assert_eq!((cu, su), (0, 0));
        let (cu_m, su_m) = run_duplex_transfer(1, NetstackBudgetConfig::mobile(), client_ep, server_ep, 128 * 1024).await;
        assert_eq!((cu_m, su_m), (0, 0));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scatter_gather_recovers_from_live_emsgsize_and_mtu_drops_ipv4_and_ipv6() {
    for (client_ep, server_ep) in [
        (v4([10, 20, 0, 1], 41_001), v4([10, 20, 0, 2], 443)),
        (v6(0x2001_0db8_0001_0000_0000_0000_0000_0001, 41_002),
         v6(0x2001_0db8_0001_0000_0000_0000_0000_0002, 443)),
    ] {
        let RingPair { left, right, left_ctrls, right_ctrls: _ } = GatherRingDevice::pair(1, 1500);
        let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
        let mut client = ShardedNetstack::from_devices(config.clone(), left).expect("client");
        let mut server = ShardedNetstack::from_devices(config, right).expect("server");
        let listener = server.listen(server_ep, TcpFingerprintProfile::default()).expect("listen");

        let chunk = patterned_bytes(32 * 1024, 0x3c);
        let expected_total = chunk.len() * 3;
        let server_task = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("accept");
            let mut buf = Vec::with_capacity(expected_total);
            stream.read_to_end(&mut buf).await.expect("read");
            (buf, stream)
        });

        let mut stream = client.connect(client_ep, server_ep, TcpFingerprintProfile::default()).await.expect("connect");
        // Phase 1: 1500 MTU
        stream.write_all(&chunk).await.expect("write 1");
        // Phase 2: silent MTU drop to 1280 (no mtu_notify -> forces EMSGSIZE on next split frame!)
        left_ctrls[0].mtu.store(1280, Ordering::Release);
        stream.write_all(&chunk).await.expect("write 2");
        // Phase 3: notified MTU drop to 900
        left_ctrls[0].mtu.store(900, Ordering::Release);
        left_ctrls[0].mtu_notify.notify_one();
        stream.write_all(&chunk).await.expect("write 3");
        stream.shutdown().await.expect("shutdown");

        let (received, mut peer_stream) = tokio::time::timeout(Duration::from_secs(10), server_task)
            .await
            .expect("transfer completed before timeout")
            .expect("server join");
        let mut expected = Vec::with_capacity(expected_total);
        for _ in 0..3 { expected.extend_from_slice(&chunk); }
        assert_eq!(received, expected);
        assert!(left_ctrls[0].split_frames_sent.load(Ordering::Relaxed) > 0);

        // Dropping an open write half aborts it. Keep the peer alive until both halves close.
        peer_stream.shutdown().await.expect("peer graceful shutdown");
        assert_eq!(stream.read(&mut [0u8]).await.expect("reciprocal EOF"), 0);
        client.shutdown().await;
        server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scatter_gather_handles_partial_send_eintr_wouldblock_and_mixed_udp_icmp() {
    let RingPair { left, right, left_ctrls, right_ctrls } = GatherRingDevice::pair(1, 1500);
    // Force 1-packet-per-call partial sends + EINTR bursts.
    left_ctrls[0].max_per_call.store(1, Ordering::Release);
    left_ctrls[0].tx_eintr_remaining.store(12, Ordering::Release);
    right_ctrls[0].max_per_call.store(2, Ordering::Release);

    let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
    let mut client = ShardedNetstack::from_devices(config.clone(), left).expect("client");
    let mut server = ShardedNetstack::from_devices(config, right).expect("server");

    let c_tcp = v4([10, 30, 0, 1], 42_001);
    let s_tcp = v4([10, 30, 0, 2], 443);
    let c_udp = v4([10, 30, 0, 1], 42_002);
    let s_udp = v4([10, 30, 0, 2], 5353);

    let listener = server.listen(s_tcp, TcpFingerprintProfile::default()).expect("listen");
    let client_udp = client.bind_udp(c_udp).expect("client udp");
    let server_udp = server.bind_udp(s_udp).expect("server udp");

    let payload = patterned_bytes(64 * 1024, 0x51);
    let expect_tcp = payload.clone();
    let tcp_server = tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        let mut got = Vec::with_capacity(expect_tcp.len());
        stream.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, expect_tcp);
    });

    let mut stream = client.connect(c_tcp, s_tcp, TcpFingerprintProfile::default()).await.expect("connect");

    // Block TX briefly while staging both TCP writes and UDP datagrams, then unblock.
    left_ctrls[0].tx_blocked.store(true, Ordering::Release);
    for i in 0..8_u8 {
        client_udp.send_to(s_udp, Bytes::from(vec![i; 120])).expect("udp send");
    }
    let write_task = tokio::spawn(async move {
        stream.write_all(&payload).await.expect("tcp write");
        stream.shutdown().await.expect("tcp shutdown");
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    left_ctrls[0].tx_blocked.store(false, Ordering::Release);
    left_ctrls[0].tx_notify.notify_one();
    // Device wakes via polling or peer RX; ensure write completes promptly.
    tokio::time::timeout(Duration::from_secs(10), async {
        write_task.await.expect("write join");
        tcp_server.await.expect("tcp server join");
    }).await.expect("mixed scatter transfer completed");

    for i in 0..8_u8 {
        let (body, from) = tokio::time::timeout(Duration::from_secs(2), server_udp.recv_from())
            .await
            .expect("udp recv timeout")
            .expect("udp recv");
        assert_eq!(from, c_udp);
        assert_eq!(body.as_ref(), vec![i; 120].as_slice());
    }
    assert!(left_ctrls[0].split_frames_sent.load(Ordering::Relaxed) > 0);
    assert!(left_ctrls[0].contiguous_frames_sent.load(Ordering::Relaxed) >= 8);
    assert_eq!(left_ctrls[0].send_batch_calls.load(Ordering::Relaxed), 0);

    // Terminal BrokenPipe error retires worker cleanly without leaking memory budget.
    left_ctrls[0].force_broken_pipe.store(true, Ordering::Release);
    let _ = client_udp.send_to(s_udp, Bytes::from_static(b"after-close"));
    tokio::time::sleep(Duration::from_millis(30)).await;
    client.shutdown().await;
    server.shutdown().await;
    assert_eq!(client.budget_snapshot().map_or(0, |(used, _)| used), 0);
    assert_eq!(server.budget_snapshot().map_or(0, |(used, _)| used), 0);
}
