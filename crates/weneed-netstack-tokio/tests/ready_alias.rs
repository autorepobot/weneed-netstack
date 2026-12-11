#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use bytes::Bytes;
use std::io::{ErrorKind, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use weneed_netstack_proto::{IpEndpoint, ShardConfig, wire::{IpAddress, IpPacket}};
use weneed_netstack_tokio::{PacketBatch, PacketDevice, ShardedNetstack};

#[derive(Default)]
struct Link {
    private_rx: Arc<Notify>,
    write_and_mtu: Arc<Notify>,
    switch_on_arm: AtomicBool,
    writable: AtomicBool,
    send_attempts: AtomicUsize,
    sent: AtomicUsize,
}

struct Queue(Arc<Link>);

impl PacketDevice for Queue {
    fn mtu(&self) -> Option<u16> { Some(1500) }
    fn mtu_notifier(&self) -> Option<Arc<Notify>> { Some(self.0.write_and_mtu.clone()) }
    fn tx_notifier(&self) -> Option<Arc<Notify>> { Some(self.0.write_and_mtu.clone()) }
    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        if self.0.switch_on_arm.swap(false, Ordering::AcqRel) {
            // Device completion races installing RX on the existing combined source.
            self.0.writable.store(true, Ordering::Release);
            self.0.write_and_mtu.notify_one();
        }
        Some(if self.0.writable.load(Ordering::Acquire) {
            self.0.write_and_mtu.clone()
        } else {
            self.0.private_rx.clone()
        })
    }
    fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
    fn send_batch(&mut self, packets: &mut PacketBatch) -> Result<usize> {
        self.0.send_attempts.fetch_add(1, Ordering::Relaxed);
        if !self.0.writable.load(Ordering::Acquire) { return Err(ErrorKind::WouldBlock.into()); }
        let count = packets.len();
        for packet in packets.drain() {
            let parsed = IpPacket::parse(&packet.bytes).unwrap();
            assert_eq!(&parsed.payload[8..], b"ready on combined handle");
        }
        self.0.sent.fetch_add(count, Ordering::Release);
        Ok(count)
    }
}

#[tokio::test(start_paused = true)]
async fn tx_edge_survives_rx_switch_to_an_existing_combined_tx_mtu_source() {
    let link = Arc::new(Link::default());
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![Queue(link.clone())]).unwrap();
    let local = IpEndpoint::new(IpAddress::V4([192,0,2,1]), 50300);
    let peer = IpEndpoint::new(IpAddress::V4([192,0,2,2]), 50301);
    stack.send_udp_from(local, peer, Bytes::from_static(b"ready on combined handle")).unwrap();
    for _ in 0..16 { tokio::task::yield_now().await; }
    assert!(link.send_attempts.load(Ordering::Relaxed) >= 1);
    assert_eq!(link.sent.load(Ordering::Acquire), 0);
    tokio::time::advance(Duration::from_millis(2)).await;
    link.switch_on_arm.store(true, Ordering::Release);
    link.private_rx.notify_one();
    for _ in 0..16 { tokio::task::yield_now().await; }
    assert!(link.writable.load(Ordering::Acquire), "device granted the write while RX was rearmed");
    let observed = link.sent.load(Ordering::Acquire);
    tokio::time::advance(Duration::from_millis(5001)).await;
    for _ in 0..16 { tokio::task::yield_now().await; }
    let eventual = link.sent.load(Ordering::Acquire);
    println!("single queue: accepted on readiness={observed}; after periodic MTU refresh={eventual}");
    stack.shutdown().await;
    assert_eq!(eventual, 1);
    assert_eq!(observed, 1, "the write-ready edge must reach existing TX interest");
}
