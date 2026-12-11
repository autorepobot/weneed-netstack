// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::Instant;
use bytes::Bytes;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use weneed_netstack_tokio::{Packet, PacketBatch, PacketDevice};

#[derive(Clone, Copy, Debug)]
pub struct LinkConfig { pub rtt_ms: u64, pub loss_percent: u32, pub reorder_percent: u32 }

#[derive(Debug)]
struct Scheduled { deliver_at: u64, id: u64, bytes: Bytes }
impl PartialEq for Scheduled { fn eq(&self, other: &Self) -> bool { self.deliver_at == other.deliver_at && self.id == other.id } }
impl Eq for Scheduled {}
impl PartialOrd for Scheduled { fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) } }
impl Ord for Scheduled {
    fn cmp(&self, other: &Self) -> Ordering { other.deliver_at.cmp(&self.deliver_at).then_with(|| other.id.cmp(&self.id)) }
}

#[derive(Debug)]
struct Link { config: LinkConfig, queue: BinaryHeap<Scheduled>, rng: u64, next_id: u64 }
impl Link {
    fn new(config: LinkConfig, seed: u64) -> Self { Self { config, queue: BinaryHeap::new(), rng: seed, next_id: 0 } }
    fn random(&mut self) -> u32 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 32) as u32
    }
}

#[derive(Debug)]
struct HubPacket { direction: usize, bytes: Bytes }
#[derive(Debug)]
struct Delivery { sender: mpsc::UnboundedSender<Bytes>, notifier: Arc<Notify> }
impl Delivery {
    fn send(&self, bytes: Bytes) -> bool {
        let delivered = self.sender.send(bytes).is_ok();
        if delivered { self.notifier.notify_one(); }
        delivered
    }
}

#[derive(Debug)]
pub struct AdverseDevice {
    sender: mpsc::UnboundedSender<HubPacket>,
    receiver: mpsc::UnboundedReceiver<Bytes>,
    notifier: Arc<Notify>,
    direction: usize,
}
pub struct HubHandle { pub joins: Vec<JoinHandle<()>> }

#[must_use]
pub fn channels(count: usize, config: LinkConfig) -> (Vec<AdverseDevice>, Vec<AdverseDevice>, HubHandle) {
    let mut left = Vec::with_capacity(count);
    let mut right = Vec::with_capacity(count);
    let mut joins = Vec::with_capacity(count);
    for shard in 0..count {
        let (output_tx, output_rx) = mpsc::unbounded_channel::<HubPacket>();
        let left_notifier = Arc::new(Notify::new());
        let right_notifier = Arc::new(Notify::new());
        let (left_tx, left_rx) = mpsc::unbounded_channel();
        let (right_tx, right_rx) = mpsc::unbounded_channel();
        left.push(AdverseDevice { sender: output_tx.clone(), receiver: left_rx, notifier: Arc::clone(&left_notifier), direction: 0 });
        right.push(AdverseDevice { sender: output_tx, receiver: right_rx, notifier: Arc::clone(&right_notifier), direction: 1 });
        let left_delivery = Delivery { sender: left_tx, notifier: left_notifier };
        let right_delivery = Delivery { sender: right_tx, notifier: right_notifier };
        joins.push(tokio::spawn(run_lane(output_rx, left_delivery, right_delivery, config, shard)));
    }
    (left, right, HubHandle { joins })
}

async fn run_lane(mut output_rx: mpsc::UnboundedReceiver<HubPacket>, left_delivery: Delivery, right_delivery: Delivery, config: LinkConfig, shard: usize) {
    let start = Instant::now();
    let mut links = [Link::new(config, 0x1234_5678_9abc_def0 ^ shard as u64), Link::new(config, 0xfedc_ba98_7654_3210 ^ shard as u64)];
    let mut output_closed = false;
    loop {
        let now = elapsed(start);
        while let Ok(packet) = output_rx.try_recv() {
            if packet.direction < 2 && !schedule(&mut links[packet.direction], packet, now, &left_delivery, &right_delivery) { return; }
        }
        for (direction, link) in links.iter_mut().enumerate() {
            while link.queue.peek().is_some_and(|packet| packet.deliver_at <= now) {
                let Some(packet) = link.queue.pop() else { break };
                let delivered = if direction == 0 { right_delivery.send(packet.bytes) } else { left_delivery.send(packet.bytes) };
                if !delivered { return; }
            }
        }
        if output_closed && links.iter().all(|link| link.queue.is_empty()) { break; }
        let next = links.iter().filter_map(|link| link.queue.peek().map(|packet| packet.deliver_at)).min();
        let delay = next.map(|deadline| std::time::Duration::from_millis(deadline.saturating_sub(now)));
        tokio::select! {
            packet = output_rx.recv() => {
                match packet {
                    Some(packet) => {
                        if packet.direction < 2 && !schedule(&mut links[packet.direction], packet, elapsed(start), &left_delivery, &right_delivery) { return; }
                    }
                    None => output_closed = true,
                }
            }
            () = wait_delay(delay) => {}
        }
    }
}

fn elapsed(start: Instant) -> u64 { u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX) }
async fn wait_delay(delay: Option<std::time::Duration>) {
    if let Some(delay) = delay { tokio::time::sleep(delay).await; } else { std::future::pending::<()>().await; }
}

fn schedule(link: &mut Link, packet: HubPacket, now: u64, left: &Delivery, right: &Delivery) -> bool {
    if link.random() % 100 < link.config.loss_percent { return true; }
    if link.config.rtt_ms == 0 && link.config.reorder_percent == 0 {
        return if packet.direction == 0 { right.send(packet.bytes) } else { left.send(packet.bytes) };
    }
    let jitter = if link.random() % 100 < link.config.reorder_percent {
        u64::from(link.random()) % link.config.rtt_ms.max(1)
    } else { 0 };
    link.next_id += 1;
    link.queue.push(Scheduled { deliver_at: now.saturating_add(link.config.rtt_ms / 2).saturating_add(jitter), id: link.next_id, bytes: packet.bytes });
    true
}

impl PacketDevice for AdverseDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.notifier)) }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        let mut received = 0;
        while out.remaining_capacity() > 0 {
            match self.receiver.try_recv() {
                Ok(bytes) => { if out.push(Packet::new(bytes)) { received += 1; } else { break; } }
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        Ok(received)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let mut sent = 0;
        while let Some(packet) = batch.pop() {
            self.sender.send(HubPacket { direction: self.direction, bytes: packet.bytes })
                .map_err(|_| Error::new(ErrorKind::BrokenPipe, "adverse hub stopped"))?;
            sent += 1;
        }
        Ok(sent)
    }
}
