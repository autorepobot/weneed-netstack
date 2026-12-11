#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use std::io::Result;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use weneed_netstack_proto::{IpEndpoint, ShardConfig};
use weneed_netstack_proto::wire::{IpAddress, ip::write_ipv4_fragment, transport::write_udp};
use weneed_netstack_tokio::{Packet, PacketBatch, PacketDevice, ShardedNetstack};

struct State {
    edge: Arc<Notify>,
    pending: Option<Bytes>,
    arriving: Option<Bytes>,
}
struct SwitchableReceive {
    state: Mutex<State>,
    reads: Arc<AtomicUsize>,
}
impl PacketDevice for SwitchableReceive {
    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        let mut state = self.state.lock().unwrap();
        // A completion is published to the previous device registration immediately
        // before the next wait handle is armed. No other consumer steals its permit.
        if let Some(frame) = state.arriving.take() {
            state.pending = Some(frame);
            state.edge.notify_one();
        }
        state.edge = Arc::new(Notify::new());
        Some(state.edge.clone())
    }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let Some(frame) = self.state.lock().unwrap().pending.take() else { return Ok(0) };
        assert!(out.push(Packet::new(frame)));
        Ok(1)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        Ok(batch.drain().count())
    }
}
#[tokio::test]
async fn single_queue_observes_completion_that_preceded_wait_handle_replacement() {
    let src = [192,0,2,10]; let dst = [192,0,2,20];
    let payload = b"normal reply";
    let udp = write_udp(IpAddress::V4(src),IpAddress::V4(dst),5300,49000,payload).unwrap();
    let packet = Bytes::from(write_ipv4_fragment(src,dst,9,17,0,false,&udp).unwrap());
    let reads = Arc::new(AtomicUsize::default());
    let dev = SwitchableReceive { state: Mutex::new(State {
        edge: Arc::new(Notify::new()), pending: None, arriving: Some(packet),
    }), reads: reads.clone() };
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(),vec![dev]).unwrap();
    let udp = stack.bind_udp(IpEndpoint::new(IpAddress::V4(dst),49000)).unwrap();
    let (data, source) = tokio::time::timeout(Duration::from_secs(2),udp.recv_from()).await
        .expect("one ordinary datagram already pending in the receive ring").unwrap();
    assert_eq!(&data[..],payload);
    assert_eq!(source,IpEndpoint::new(IpAddress::V4(src),5300));
    for _ in 0..8 { tokio::task::yield_now().await; }
    let idle = reads.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(12)).await;
    assert_eq!(reads.load(Ordering::Relaxed),idle, "rotating registrations should still sleep");
    stack.shutdown().await;
}

struct SwitchableWrite {
    read: Arc<Notify>,
    write: Mutex<Arc<Notify>>,
    writable: std::sync::atomic::AtomicBool,
    delivered: tokio::sync::mpsc::UnboundedSender<Bytes>,
}

impl PacketDevice for SwitchableWrite {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(self.read.clone()) }
    fn tx_notifier(&self) -> Option<Arc<Notify>> {
        let mut previous = self.write.lock().unwrap();
        self.writable.store(true, Ordering::Release);
        previous.notify_one();
        *previous = Arc::new(Notify::new());
        Some(previous.clone())
    }
    fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
    fn send_batch(&mut self, packets: &mut PacketBatch) -> Result<usize> {
        if !self.writable.load(Ordering::Acquire) { return Err(std::io::ErrorKind::WouldBlock.into()); }
        let n = packets.len();
        for packet in packets.drain() { self.delivered.send(packet.bytes).unwrap(); }
        Ok(n)
    }
}

#[tokio::test]
async fn a_single_blocked_transmitter_rechecks_only_the_rearmed_interest() {
    let (delivered, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let dev = SwitchableWrite { read: Arc::new(Notify::new()), write: Mutex::new(Arc::new(Notify::new())),
        writable: false.into(), delivered };
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![dev]).unwrap();
    let local = IpEndpoint::new(IpAddress::V4([192,0,2,10]), 49000);
    let dst = IpEndpoint::new(IpAddress::V4([192,0,2,20]),5300);
    let bytes = Bytes::from_static(b"one queued UDP datagram");
    stack.send_udp_from(local,dst,bytes.clone()).unwrap();
    let wire = tokio::time::timeout(Duration::from_secs(2), receiver.recv()).await
        .expect("writable before the new wait handle was armed").unwrap();
    let ip = weneed_netstack_proto::wire::IpPacket::parse(&wire).unwrap();
    assert_eq!(&ip.payload[8..],&bytes[..]);
    stack.shutdown().await;
}

struct SwitchableMtu {
    change: Arc<Notify>,
    receive: Arc<Notify>,
    mtu: std::sync::atomic::AtomicU16,
    samples: Arc<AtomicUsize>,
    shared_with_rx: bool,
}
impl PacketDevice for SwitchableMtu {
    fn mtu(&self) -> Option<u16> {
        self.samples.fetch_add(1, Ordering::Relaxed);
        Some(self.mtu.load(Ordering::Acquire))
    }
    fn mtu_notifier(&self) -> Option<Arc<Notify>> {
        self.mtu.store(1280, Ordering::Release);
        self.change.notify_one();
        Some(if self.shared_with_rx { self.receive.clone() } else { Arc::new(Notify::new()) })
    }
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(self.receive.clone()) }
    fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
    fn send_batch(&mut self, packets: &mut PacketBatch) -> Result<usize> { Ok(packets.drain().count()) }
}

#[tokio::test]
async fn single_device_resamples_link_size_after_arming_an_independent_mtu_handle() {
    for shared_with_rx in [false, true] {
        let samples = Arc::new(AtomicUsize::default());
        let dev = SwitchableMtu { change: Arc::new(Notify::new()), receive: Arc::new(Notify::new()), mtu: 1500.into(),
            samples: samples.clone(), shared_with_rx };
        let config = ShardConfig { fragment_oversized_udp: false, ..ShardConfig::default() };
        let mut stack = ShardedNetstack::from_devices(config,vec![dev]).unwrap();
        assert_eq!(stack.active_flow_count().await.unwrap(),0);
        assert_eq!(samples.load(Ordering::Relaxed),1, "one validated startup snapshot");
        let local = IpEndpoint::new(IpAddress::V4([192,0,2,10]), 49000);
        let dst = IpEndpoint::new(IpAddress::V4([192,0,2,20]),5300);
        let error = stack.send_udp_from(local,dst,Bytes::from(vec![0x62;1300])).unwrap_err();
        assert_eq!(error.kind(),std::io::ErrorKind::InvalidInput);
        stack.send_udp_from(local,dst,Bytes::from_static(b"small")).unwrap();
        stack.shutdown().await;
    }
}

#[test]
fn synchronous_construction_validates_mtu_without_registering_async_interest() {
    for (mtu, expected) in [(1500, std::io::ErrorKind::NotConnected), (1, std::io::ErrorKind::InvalidInput)] {
        let change = Arc::new(Notify::new());
        let dev = SwitchableMtu { change: change.clone(), receive: Arc::new(Notify::new()), mtu: mtu.into(),
            samples: Arc::new(AtomicUsize::default()), shared_with_rx: false };
        let error = ShardedNetstack::from_devices(ShardConfig::default(), vec![dev]).err().unwrap();
        assert_eq!(error.kind(), expected);
        assert!(!std::pin::pin!(change.notified()).enable(), "no runtime available to register");
    }
}

async fn udp_at_mtu_change(idle: bool) -> Vec<Vec<usize>> {
    use std::sync::atomic::AtomicU16;

    struct Link {
        limit: AtomicU16,
        event: Arc<Notify>,
        sent: Notify,
        idle_armed: Notify,
        sizes: Mutex<Vec<usize>>,
    }
    struct Device {
        link: Arc<Link>,
        rx: Arc<Notify>,
    }
    impl PacketDevice for Device {
        fn mtu(&self) -> Option<u16> { Some(self.link.limit.load(Ordering::Acquire)) }
        fn mtu_notifier(&self) -> Option<Arc<Notify>> { Some(self.link.event.clone()) }
        fn rx_notifier(&self) -> Option<Arc<Notify>> {
            self.link.idle_armed.notify_one();
            Some(self.rx.clone())
        }
        fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
        fn send_batch(&mut self, frames: &mut PacketBatch) -> Result<usize> {
            let count = frames.len();
            self.link.sizes.lock().unwrap().extend(frames.drain().map(|p| p.bytes.len()));
            if count != 0 { self.link.sent.notify_one(); }
            Ok(count)
        }
    }

    let mut observations = Vec::new();
    let attempts = if idle { 32 } else { 2 };
    for shared_rx in [false, true].into_iter().cycle().take(attempts) {
        let link = Arc::new(Link {
            limit: AtomicU16::new(1500), event: Arc::new(Notify::new()),
            sent: Notify::new(), idle_armed: Notify::new(), sizes: Mutex::new(Vec::new()),
        });
        let rx = if shared_rx { link.event.clone() } else { Arc::new(Notify::new()) };
        let device = Device { link: link.clone(), rx };
        let config = ShardConfig { fragment_oversized_udp: false, ..ShardConfig::default() };
        let mut stack = ShardedNetstack::from_devices(config, vec![device]).unwrap();
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 48001);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 48002);
        if idle {
            stack.active_flow_count().await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), link.idle_armed.notified()).await.unwrap();
        }
        stack.send_udp_from(local, remote, Bytes::from(vec![0x7a; 1400])).unwrap();
        // No worker can run between these calls on this current-thread runtime.
        link.limit.store(1280, Ordering::Release);
        link.event.notify_one();
        stack.send_udp_from(local, remote, Bytes::from_static(b"next")).unwrap();
        tokio::time::timeout(Duration::from_secs(3), link.sent.notified()).await.unwrap();
        stack.shutdown().await;
        let accepted = link.sizes.lock().unwrap().clone();
        println!("idle={idle} initial=1500 now=1280 rx_alias={shared_rx} device_lengths={accepted:?}");
        assert_eq!(accepted.last(), Some(&32));
        observations.push(accepted);
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
    observations
}


#[tokio::test]
async fn stored_mtu_edge_revalidates_queued_udp_before_the_first_worker_step() {
    assert_eq!(udp_at_mtu_change(false).await, [vec![32], vec![32]]);
}


#[tokio::test]
async fn idle_mtu_edge_is_applied_before_a_simultaneously_ready_send_command() {
    let observed = udp_at_mtu_change(true).await;
    let stale = observed.iter().filter(|frames| frames.as_slice() != [32]).count();
    println!("idle sends: stale={stale} total={}", observed.len());
    assert_eq!(stale, 0);
}
