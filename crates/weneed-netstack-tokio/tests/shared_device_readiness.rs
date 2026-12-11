#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use std::io::{ErrorKind, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use weneed_netstack_proto::{IpEndpoint, ShardConfig};
use weneed_netstack_proto::wire::IpAddress;
use weneed_netstack_tokio::{PacketBatch, PacketDevice, ShardedNetstack};

struct ReadyDevice {
    edge: Arc<Notify>,
    writable: AtomicBool,
    tag: u8,
    deliveries: mpsc::UnboundedSender<u8>,
}

impl PacketDevice for ReadyDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.edge)) }
    fn tx_notifier(&self) -> Option<Arc<Notify>> {
        // The device changes from WouldBlock to writable during readiness registration.
        if !self.writable.swap(true, Ordering::AcqRel) { self.edge.notify_one(); }
        Some(Arc::clone(&self.edge))
    }
    fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        if !self.writable.load(Ordering::Acquire) { return Err(ErrorKind::WouldBlock.into()); }
        let count = batch.len();
        for frame in batch.drain() {
            assert_eq!(frame.bytes.last(), Some(&self.tag));
            self.deliveries.send(self.tag).unwrap();
        }
        Ok(count)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn shared_device_event_delivers_each_blocked_write_without_an_unrelated_wakeup() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut stacks = Vec::new();
    for tag in 0..48_u8 {
        let device = ReadyDevice {
            edge: Arc::new(Notify::new()), writable: AtomicBool::new(false),
            tag, deliveries: tx.clone(),
        };
        let stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![device]).unwrap();
        let src = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 1234);
        let dst = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 4321);
        stack.send_udp_from(src, dst, Bytes::from(vec![tag])).unwrap();
        stacks.push(stack);
    }
    let mut received = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        while received.len() < stacks.len() { received.push(rx.recv().await.unwrap()); }
    }).await;
    println!("single shared RX/TX edge: {}/{} tagged datagrams accepted", received.len(), stacks.len());
    assert!(result.is_ok(), "a single device readiness edge must retry pending TX");
    received.sort_unstable();
    assert_eq!(received, (0..48_u8).collect::<Vec<_>>());
    for mut stack in stacks {
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}
