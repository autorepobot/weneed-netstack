// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Instant;
use bytes::Bytes;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use weneed_netstack_tokio::{Packet, PacketBatch, PacketDevice};

#[derive(Clone, Copy, Debug, Default)]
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

#[derive(Debug, Default)]
pub struct HubStats { pub packets: AtomicU64, pub dropped: AtomicU64 }
impl HubStats {
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64) {
        (self.packets.load(AtomicOrdering::Acquire), self.dropped.load(AtomicOrdering::Acquire))
    }
}
pub struct HubHandle { pub joins: Vec<JoinHandle<()>>, pub stats: Arc<HubStats> }

#[derive(Debug)]
struct HubPacket { direction: usize, bytes: Bytes }
#[derive(Debug)]
struct Delivery {
    sender: Option<mpsc::UnboundedSender<Bytes>>,
    notifier: Arc<Notify>,
}
impl Delivery {
    fn send(&self, bytes: Bytes) -> bool {
        let delivered = self.sender.as_ref().is_some_and(|sender| sender.send(bytes).is_ok());
        if delivered { self.notifier.notify_one(); }
        delivered
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        drop(self.sender.take());
        self.notifier.notify_one();
    }
}

#[derive(Debug)]
pub struct BenchDevice {
    sender: mpsc::UnboundedSender<HubPacket>,
    receiver: mpsc::UnboundedReceiver<Bytes>,
    notifier: Arc<Notify>,
    direction: usize,
}

pub fn channels(count: usize, config: LinkConfig) -> (Vec<BenchDevice>, Vec<BenchDevice>, HubHandle) {
    let mut left = Vec::with_capacity(count);
    let mut right = Vec::with_capacity(count);
    let mut joins = Vec::with_capacity(count);
    let stats = Arc::new(HubStats::default());
    for shard in 0..count {
        let (output_tx, output_rx) = mpsc::unbounded_channel::<HubPacket>();
        let left_notifier = Arc::new(Notify::new());
        let right_notifier = Arc::new(Notify::new());
        let (left_tx, left_rx) = mpsc::unbounded_channel();
        let (right_tx, right_rx) = mpsc::unbounded_channel();
        left.push(BenchDevice { sender: output_tx.clone(), receiver: left_rx, notifier: Arc::clone(&left_notifier), direction: 0 });
        right.push(BenchDevice { sender: output_tx, receiver: right_rx, notifier: Arc::clone(&right_notifier), direction: 1 });
        let left_delivery = Delivery { sender: Some(left_tx), notifier: left_notifier };
        let right_delivery = Delivery { sender: Some(right_tx), notifier: right_notifier };
        joins.push(tokio::spawn(run_lane(output_rx, left_delivery, right_delivery, config, Arc::clone(&stats), shard)));
    }
    (left, right, HubHandle { joins, stats })
}

async fn run_lane(mut output_rx: mpsc::UnboundedReceiver<HubPacket>, left_delivery: Delivery, right_delivery: Delivery, config: LinkConfig, stats: Arc<HubStats>, shard: usize) {
    let start = Instant::now();
    let mut links = [
        Link::new(config, 0x1234_5678_9abc_def0 ^ shard as u64),
        Link::new(config, 0xfedc_ba98_7654_3210 ^ shard as u64),
    ];
    let mut output_closed = false;
    loop {
        let now = elapsed(start);
        while let Ok(packet) = output_rx.try_recv() {
            if packet.direction < 2 && !schedule(&mut links[packet.direction], packet, now, &stats, &left_delivery, &right_delivery) { return; }
        }
        for (direction, link) in links.iter_mut().enumerate() {
            while link.queue.peek().is_some_and(|packet| packet.deliver_at <= now) {
                let Some(packet) = link.queue.pop() else { break };
                let delivered = if direction == 0 {
                    right_delivery.send(packet.bytes)
                } else {
                    left_delivery.send(packet.bytes)
                };
                if !delivered { return; }
            }
        }
        if output_closed && links.iter().all(|link| link.queue.is_empty()) { break; }
        let next = links.iter().filter_map(|link| link.queue.peek().map(|packet| packet.deliver_at)).min();
        let delay = next.map(|deadline| std::time::Duration::from_millis(deadline.saturating_sub(now)));
        tokio::select! {
            packet = output_rx.recv(), if !output_closed => {
                if let Some(packet) = packet {
                    if packet.direction < 2 && !schedule(&mut links[packet.direction], packet, elapsed(start), &stats, &left_delivery, &right_delivery) { return; }
                } else {
                    #[cfg(test)]
                    assert!(!output_closed, "a closed input was polled again");
                    output_closed = true;
                }
            }
            () = wait_delay(delay) => {}
        }
    }
}

fn elapsed(start: Instant) -> u64 { u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX) }
async fn wait_delay(delay: Option<std::time::Duration>) {
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn schedule(link: &mut Link, packet: HubPacket, now: u64, stats: &HubStats, left: &Delivery, right: &Delivery) -> bool {
    stats.packets.fetch_add(1, AtomicOrdering::AcqRel);
    if link.random() % 100 < link.config.loss_percent {
        stats.dropped.fetch_add(1, AtomicOrdering::AcqRel);
        return true;
    }
    if link.config.rtt_ms == 0 && link.config.reorder_percent == 0 {
        return if packet.direction == 0 { right.send(packet.bytes) } else { left.send(packet.bytes) };
    }
    let jitter = if link.random() % 100 < link.config.reorder_percent {
        // Keep at least two delay values at millisecond clock resolution.
        u64::from(link.random()) % link.config.rtt_ms.max(2)
    } else { 0 };
    // Assign the residual millisecond of an odd RTT to the return path.
    let propagation = if packet.direction == 0 { link.config.rtt_ms / 2 } else { link.config.rtt_ms.div_ceil(2) };
    link.next_id += 1;
    link.queue.push(Scheduled {
        deliver_at: now.saturating_add(propagation).saturating_add(jitter),
        id: link.next_id, bytes: packet.bytes,
    });
    true
}

impl BenchDevice {
    pub(super) fn input_ended(&self) -> bool {
        self.receiver.is_closed() && self.receiver.is_empty()
    }
}

impl PacketDevice for BenchDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.notifier)) }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        let mut received = 0;
        while out.remaining_capacity() > 0 {
            match self.receiver.try_recv() {
                Ok(bytes) => { if out.push(Packet::new(bytes)) { received += 1; } else { break; } }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(Error::new(ErrorKind::BrokenPipe, "benchmark hub stopped"));
                }
            }
        }
        // A full batch can use up the last notification and exactly fill all
        // slots. Report closure in the same call if its final frame is in out.
        if received != 0 && out.remaining_capacity() == 0 && self.input_ended() {
            return Err(Error::new(ErrorKind::BrokenPipe, "benchmark hub stopped"));
        }
        Ok(received)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let mut sent = 0;
        while let Some(packet) = batch.front() {
            if self.sender.send(HubPacket { direction: self.direction, bytes: packet.bytes.clone() }).is_err() {
                if sent != 0 { break; }
                return Err(Error::new(ErrorKind::BrokenPipe, "benchmark hub stopped"));
            }
            batch.pop();
            sent += 1;
        }
        Ok(sent)
    }
}

pub struct SmolRxToken(pub Vec<u8>);
pub struct SmolTxToken<'a>(pub &'a mut BenchDevice);
impl smoltcp::phy::RxToken for SmolRxToken {
    fn consume<R, F>(self, f: F) -> R where F: FnOnce(&[u8]) -> R { f(&self.0) }
}
impl smoltcp::phy::TxToken for SmolTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R where F: FnOnce(&mut [u8]) -> R {
        let mut bytes = vec![0_u8; len];
        let result = f(&mut bytes);
        let _ = self.0.sender.send(HubPacket { direction: self.0.direction, bytes: Bytes::from(bytes) });
        result
    }
}
impl smoltcp::phy::Device for BenchDevice {
    type RxToken<'a> = SmolRxToken;
    type TxToken<'a> = SmolTxToken<'a>;
    fn receive(&mut self, _timestamp: smoltcp::time::Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let bytes = self.receiver.try_recv().ok()?.to_vec();
        Some((SmolRxToken(bytes), SmolTxToken(self)))
    }
    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        (!self.sender.is_closed()).then_some(SmolTxToken(self))
    }
    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut capabilities = smoltcp::phy::DeviceCapabilities::default();
        capabilities.medium = smoltcp::phy::Medium::Ip;
        capabilities.max_transmission_unit = 1500;
        capabilities.max_burst_size = Some(64);
        capabilities
    }
}

#[must_use]
pub fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|index| index.to_le_bytes()[0].wrapping_mul(31).wrapping_add(7)).collect()
}
#[must_use]
pub fn hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes { hash ^= u64::from(*byte); hash = hash.wrapping_mul(1_099_511_628_211); }
    hash
}
#[must_use]
pub fn payload_hash(bytes: &[u8]) -> u64 { hash_bytes(14_695_981_039_346_655_037, bytes) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_delay_schedule_delivers_without_heap_or_cross_notification() {
        let config = LinkConfig { rtt_ms: 0, loss_percent: 0, reorder_percent: 0 };
        let mut link = Link::new(config, 1);
        let stats = HubStats::default();
        let (left_tx, mut left_rx) = mpsc::unbounded_channel();
        let (right_tx, mut right_rx) = mpsc::unbounded_channel();
        let left_notify = Arc::new(Notify::new());
        let right_notify = Arc::new(Notify::new());
        let left = Delivery { sender: Some(left_tx), notifier: Arc::clone(&left_notify) };
        let right = Delivery { sender: Some(right_tx), notifier: Arc::clone(&right_notify) };
        let packet = HubPacket { direction: 0, bytes: Bytes::from_static(b"direct") };
        assert!(schedule(&mut link, packet, 0, &stats, &left, &right));
        assert!(link.queue.is_empty());
        let delivered = right_rx.try_recv();
        assert!(matches!(&delivered, Ok(bytes) if bytes.as_ref() == b"direct"));
        assert!(left_rx.try_recv().is_err());
        assert!(!Arc::ptr_eq(&left_notify, &right_notify));
    }

    #[tokio::test]
    async fn channels_use_independent_device_notifiers() {
        let (mut left, mut right, hub) = channels(1, LinkConfig { rtt_ms: 0, loss_percent: 0, reorder_percent: 0 });
        assert!(!Arc::ptr_eq(&left[0].notifier, &right[0].notifier));
        assert!(left[0].sender.send(HubPacket { direction: 0, bytes: Bytes::from_static(b"one-way") }).is_ok());
        let received = tokio::time::timeout(std::time::Duration::from_secs(1), right[0].receiver.recv()).await;
        assert!(matches!(&received, Ok(Some(bytes)) if bytes.as_ref() == b"one-way"));
        assert!(left[0].receiver.try_recv().is_err());
        for join in hub.joins { join.abort(); }
    }
}






#[cfg(test)]
mod shutdown_wait_tests {
    use super::*;
    #[tokio::test]
    async fn stopping_hub_notifies_idle_reader_and_retains_final_frames() {
        for capacity in [1, 2] {
            let (mut left, mut right, hub) = channels(1, LinkConfig::default());
            let mut batch = PacketBatch::with_capacity(capacity);
            assert!(left[0].sender.send(HubPacket { direction: 0, bytes: Bytes::from_static(b"last") }).is_ok());
            let duration = std::time::Duration::from_secs(1);
            tokio::time::timeout(duration, right[0].notifier.notified()).await.unwrap();
            assert_eq!(left[0].recv_batch(&mut batch).unwrap(), 0);
            for task in hub.joins { task.abort(); let _ = task.await; }
            for device in [&left[0], &right[0]] {
                tokio::time::timeout(duration, device.notifier.notified()).await.unwrap();
            }
            assert_eq!(left[0].recv_batch(&mut batch).unwrap_err().kind(), ErrorKind::BrokenPipe);
            assert!(batch.is_empty());
            assert_eq!(right[0].recv_batch(&mut batch).unwrap_err().kind(), ErrorKind::BrokenPipe);
            assert_eq!(batch.pop().unwrap().bytes.as_ref(), b"last");
            assert!(right[0].input_ended());
        }
    }

    #[tokio::test]
    async fn closed_lane_drains_the_last_scheduled_delivery() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (left_tx, _left_rx) = mpsc::unbounded_channel();
        let (right_tx, mut right_rx) = mpsc::unbounded_channel();
        let delivery = |sender| Delivery { sender: Some(sender), notifier: Arc::new(Notify::new()) };
        tx.send(HubPacket { direction: 0, bytes: Bytes::from_static(b"last") }).unwrap();
        drop(tx);
        let config = LinkConfig { rtt_ms: 140, ..LinkConfig::default() };
        run_lane(rx, delivery(left_tx), delivery(right_tx), config, Arc::new(HubStats::default()), 0).await;
        assert_eq!(right_rx.try_recv().unwrap().as_ref(), b"last");
    }
}

#[cfg(test)]
mod batch_contract_tests {
    use super::*;


    #[test]
    fn short_rtt_bursts_exercise_configured_reordering_without_loss() {
        let seeds = [0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210];
        for (direction, seed) in seeds.into_iter().enumerate() {
            for rtt_ms in [0, 1, 2, 40] {
                for reorder_percent in [0, 25, 100] {
                    let config = LinkConfig { rtt_ms, loss_percent: 0, reorder_percent };
                    let mut link = Link::new(config, seed);
                    let (tx, mut direct) = mpsc::unbounded_channel();
                    let side = Delivery { sender: Some(tx), notifier: Arc::new(Notify::new()) };
                    let stats = HubStats::default();
                    let sent: Vec<u8> = (0..64).collect();
                    for &tag in &sent {
                        let packet = HubPacket { direction, bytes: Bytes::copy_from_slice(&[tag]) };
                        assert!(schedule(&mut link, packet, 10, &stats, &side, &side));
                    }
                    let mut received = Vec::new();
                    while let Ok(bytes) = direct.try_recv() { received.push(bytes[0]); }
                    while let Some(packet) = link.queue.pop() { received.push(packet.bytes[0]); }
                    assert_eq!(stats.snapshot(), (64, 0));
                    assert_eq!(received == sent, reorder_percent == 0,
                        "direction={direction} rtt_ms={rtt_ms} reorder_percent={reorder_percent}");
                    received.sort_unstable();
                    assert_eq!(received, sent);
                }
            }
        }
    }

    #[test]
    fn two_one_way_delays_preserve_configured_round_trip() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let side = Delivery { sender: Some(tx), notifier: Arc::new(Notify::new()) };
        let stats = HubStats::default();
        for rtt in [1_u64, 5, 25, 40, u64::MAX] {
            let mut sum = 0;
            for direction in 0..2 {
                let mut link = Link::new(LinkConfig { rtt_ms: rtt, ..LinkConfig::default() }, 1);
                let frame = HubPacket { direction, bytes: Bytes::from_static(b"sample") };
                assert!(schedule(&mut link, frame, 0, &stats, &side, &side));
                sum += link.queue.pop().unwrap().deliver_at;
            }
            assert_eq!(sum, rtt);
        }
    }
    #[tokio::test]
    async fn closed_hub_leaves_the_unaccepted_batch_intact() {
        let (mut left, _right, hub) = channels(1, LinkConfig::default());
        for task in hub.joins { task.abort(); let _ = task.await; }
        let mut pending = PacketBatch::with_capacity(2);
        for body in [b"a", b"b"] { assert!(pending.push(Packet::new(Bytes::from_static(body)))); }
        assert_eq!(left[0].send_batch(&mut pending).unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(pending.len(), 2);
        assert_eq!(pending.pop().unwrap().bytes.as_ref(), b"a");
        assert_eq!(pending.pop().unwrap().bytes.as_ref(), b"b");
    }
}
