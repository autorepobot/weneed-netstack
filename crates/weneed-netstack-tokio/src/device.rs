// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use bytes::{Bytes, BytesMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use tokio::sync::{Notify, mpsc};

/// Marks a frame needing segmentation or aggregation handling. Both fields absent
/// describe an ordinary IP frame, which the worker still validates normally.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OffloadMeta {
    pub gso_segment_size: Option<u16>,
    pub gro_packet_count: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub bytes: Bytes,
    pub offload: Option<OffloadMeta>,
}
impl Packet {
    #[must_use]
    pub fn new(bytes: Bytes) -> Self { Self { bytes, offload: None } }

    pub(crate) fn has_offload(&self) -> bool {
        self.offload.is_some_and(|meta| meta.gso_segment_size.is_some() || meta.gro_packet_count.is_some())
    }
}

#[derive(Clone, Debug)]
pub struct PacketBatch {
    packets: VecDeque<Packet>,
    capacity: usize,
}
impl Default for PacketBatch {
    fn default() -> Self { Self::with_deferred_storage(1) }
}

impl PacketBatch {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let mut batch = Self::with_deferred_storage(capacity);
        // A logical limit may exceed the allocator's largest possible reservation.
        // Preserve normal preallocation; on failure, grow only as packets arrive.
        let _ = batch.packets.try_reserve_exact(capacity);
        batch
    }
    pub(crate) fn with_deferred_storage(capacity: usize) -> Self {
        Self { packets: VecDeque::new(), capacity: capacity.max(1) }
    }
    #[must_use] pub fn len(&self) -> usize { self.packets.len() }
    #[must_use] pub fn is_empty(&self) -> bool { self.packets.is_empty() }
    #[must_use] pub fn remaining_capacity(&self) -> usize { self.capacity.saturating_sub(self.packets.len()) }
    #[must_use] pub fn front(&self) -> Option<&Packet> { self.packets.front() }
    pub fn push(&mut self, packet: Packet) -> bool {
        if self.packets.len() >= self.capacity { return false; }
        self.packets.push_back(packet);
        true
    }
    pub fn pop(&mut self) -> Option<Packet> { self.packets.pop_front() }
    pub fn clear(&mut self) { self.packets.clear(); }
    pub(crate) fn retain_mut(&mut self, predicate: impl FnMut(&mut Packet) -> bool) { self.packets.retain_mut(predicate); }
    pub(crate) fn has_excess_storage(&self) -> bool { self.packets.capacity() > 1 }
    pub(crate) fn release_idle_storage(&mut self) {
        if self.packets.is_empty() && self.has_excess_storage() { self.packets.shrink_to(1); }
    }
    // A device may exchange the queue to accept a batch. Its replacement
    // supplies storage; the caller still owns the logical batch limit.
    pub(crate) fn send_to_device(&mut self, device: &mut impl PacketDevice) -> Result<usize> {
        let limit = self.capacity;
        let result = device.send_batch(self);
        self.capacity = limit;
        result
    }
    pub(crate) fn recv_from_device(&mut self, device: &mut impl PacketDevice, max_packets: usize) -> Result<usize> {
        let capacity = self.capacity;
        let limit = capacity.min(max_packets);
        self.capacity = limit;
        let result = device.recv_batch(self);
        self.capacity = capacity;
        if self.packets.len() > limit {
            self.packets.truncate(limit);
            return Err(Error::new(ErrorKind::InvalidData, "packet device exceeded receive batch limit"));
        }
        result
    }
    /// On a link decrease, offer only the still-valid prefix. An oversized
    /// head follows the same retirement path as a device message-size error.
    pub(crate) fn send_revalidated(&mut self, device: &mut impl PacketDevice, limit: u16, pending: usize) -> Option<Result<usize>> {
        match self.packets.iter().take(pending).position(|packet| packet.bytes.len() > usize::from(limit)) {
            None => Some(self.send_to_device(device)),
            Some(0) => None,
            Some(end) => {
                let mut suffix = self.packets.split_off(end);
                let result = self.send_to_device(device);
                self.packets.append(&mut suffix);
                Some(result)
            }
        }
    }
    pub fn drain(&mut self) -> impl Iterator<Item = Packet> + '_ { self.packets.drain(..) }
}

/// Outbound IP frame represented as a contiguous header prefix (`head`) plus an
/// optional trailing payload slice (`payload`).
///
/// When `payload` is empty, `head` contains the complete contiguous IP frame.
/// When `payload` is non-empty, `head` contains the complete IP and transport
/// headers (including options and final transport checksum) and `payload` carries
/// the transport payload bytes.
#[derive(Clone, Debug)]
pub struct PacketParts {
    pub head: Bytes,
    pub payload: Bytes,
    pub offload: Option<OffloadMeta>,
}

impl PacketParts {
    #[inline]
    #[must_use]
    pub fn new(head: Bytes) -> Self {
        Self { head, payload: Bytes::new(), offload: None }
    }

    #[inline]
    #[must_use]
    pub fn new_split(head: Bytes, payload: Bytes) -> Self {
        Self { head, payload, offload: None }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.head.len().saturating_add(self.payload.len())
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head.is_empty() && self.payload.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn is_split(&self) -> bool {
        !self.payload.is_empty()
    }

    /// Returns both slices (`[head, payload]`) for vectored `writev`-style I/O.
    /// When the frame is contiguous, the second slice is empty.
    #[inline]
    #[must_use]
    pub fn as_slices(&self) -> [&[u8]; 2] {
        [self.head.as_ref(), self.payload.as_ref()]
    }

    /// Copies the complete IP frame (`head` followed by `payload`) into `dst`.
    /// Returns the total bytes written, or `None` if `dst` is smaller than the frame.
    #[inline]
    #[must_use]
    pub fn copy_into_slice(&self, dst: &mut [u8]) -> Option<usize> {
        let total = self.head.len().checked_add(self.payload.len())?;
        let target = dst.get_mut(..total)?;
        let (head_dst, payload_dst) = target.split_at_mut_checked(self.head.len())?;
        head_dst.copy_from_slice(&self.head);
        if !self.payload.is_empty() {
            payload_dst.copy_from_slice(&self.payload);
        }
        Some(total)
    }

    /// Converts these parts into a single contiguous `Packet`, reusing `head`
    /// without copying when `payload` is empty.
    #[must_use]
    pub fn into_packet(self) -> Packet {
        let bytes = if self.payload.is_empty() {
            self.head
        } else if self.head.is_empty() {
            self.payload
        } else {
            let mut out = BytesMut::with_capacity(self.head.len().saturating_add(self.payload.len()));
            out.extend_from_slice(&self.head);
            out.extend_from_slice(&self.payload);
            out.freeze()
        };
        Packet { bytes, offload: self.offload }
    }

    /// Materializes a contiguous `Packet` without consuming `self`.
    #[must_use]
    pub fn to_packet(&self) -> Packet {
        self.clone().into_packet()
    }
}

#[derive(Clone, Debug)]
pub struct PacketPartsBatch {
    packets: VecDeque<PacketParts>,
    capacity: usize,
}

impl Default for PacketPartsBatch {
    fn default() -> Self { Self::with_deferred_storage(1) }
}

impl PacketPartsBatch {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let mut batch = Self::with_deferred_storage(capacity);
        // A logical limit may exceed the allocator's largest possible reservation.
        // Preserve normal preallocation; on failure, grow only as packets arrive.
        let _ = batch.packets.try_reserve_exact(capacity);
        batch
    }
    pub(crate) fn with_deferred_storage(capacity: usize) -> Self {
        Self { packets: VecDeque::new(), capacity: capacity.max(1) }
    }
    #[inline] #[must_use] pub fn len(&self) -> usize { self.packets.len() }
    #[inline] #[must_use] pub fn is_empty(&self) -> bool { self.packets.is_empty() }
    #[inline] #[must_use] pub fn remaining_capacity(&self) -> usize { self.capacity.saturating_sub(self.packets.len()) }
    #[inline] #[must_use] pub fn front(&self) -> Option<&PacketParts> { self.packets.front() }
    #[inline] #[must_use] pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, PacketParts> { self.packets.iter() }
    #[inline]
    pub fn push(&mut self, packet: PacketParts) -> bool {
        if self.packets.len() >= self.capacity { return false; }
        self.packets.push_back(packet);
        true
    }
    #[inline] pub fn pop(&mut self) -> Option<PacketParts> { self.packets.pop_front() }
    pub fn clear(&mut self) { self.packets.clear(); }
    pub(crate) fn release_idle_storage(&mut self) {
        if self.packets.is_empty() && self.packets.capacity() > 1 { self.packets.shrink_to(1); }
    }
    pub(crate) fn compact_waiting_payloads(&mut self, shard: &weneed_netstack_proto::engine::NetstackShard) {
        for parts in &mut self.packets {
            shard.compact_unowned_tcp_payload(&parts.head, &mut parts.payload);
        }
    }
    // A device may exchange the queue to accept a batch. Its replacement
    // supplies storage; the caller still owns the logical batch limit.
    pub(crate) fn send_to_device(&mut self, device: &mut impl PacketDevice) -> Result<usize> {
        let limit = self.capacity;
        let result = device.send_parts_batch(self);
        self.capacity = limit;
        result
    }
    /// On a link decrease, offer only the still-valid prefix. An oversized
    /// head follows the same retirement path as a device message-size error.
    pub(crate) fn send_revalidated(&mut self, device: &mut impl PacketDevice, limit: u16, pending: usize) -> Option<Result<usize>> {
        match self.packets.iter().take(pending).position(|packet| packet.len() > usize::from(limit)) {
            None => Some(self.send_to_device(device)),
            Some(0) => None,
            Some(end) => {
                let mut suffix = self.packets.split_off(end);
                let result = self.send_to_device(device);
                self.packets.append(&mut suffix);
                Some(result)
            }
        }
    }
    pub fn drain(&mut self) -> impl Iterator<Item = PacketParts> + '_ { self.packets.drain(..) }
}

impl<'a> IntoIterator for &'a PacketPartsBatch {
    type Item = &'a PacketParts;
    type IntoIter = std::collections::vec_deque::Iter<'a, PacketParts>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// One link limit shared by its worker and send handles. Zero means unknown.
pub(crate) struct DeviceMtu(AtomicU16);

impl DeviceMtu {
    pub(crate) fn new(mtu: Option<u16>) -> Self { Self(AtomicU16::new(mtu.unwrap_or(0))) }
    pub(crate) fn get(&self) -> Option<u16> {
        std::num::NonZeroU16::new(self.0.load(Ordering::Relaxed)).map(std::num::NonZeroU16::get)
    }
    pub(crate) fn observe(&self, mtu: u16) { self.0.store(mtu, Ordering::Relaxed); }
}

/// Batch-oriented packet device. Implementations must not perform OS TUN,
/// raw-socket, route, or privileged operations in the phase-one laboratory.
pub trait PacketDevice: Send + 'static {
    /// The maximum IP packet size when the device has a configured MTU.
    fn mtu(&self) -> Option<u16> { None }

    /// Signal a changed link MTU with `notify_one` for prompt revalidation.
    /// Workers also refresh a known MTU periodically.
    fn mtu_notifier(&self) -> Option<Arc<Notify>> { None }

    /// Signal arriving packets with `notify_one` to retain readiness across the empty-read race.
    /// Devices without a signal are polled periodically even when the protocol is idle.
    fn rx_notifier(&self) -> Option<Arc<Notify>> { None }
    /// An optional notification for writable progress, signaled with `notify_one`.
    fn tx_notifier(&self) -> Option<Arc<Notify>> { None }
    /// # Errors
    /// Returns an I/O error when the device cannot receive more packets. Entries already appended
    /// to `out` are completed receives, including when the following read reports a terminal error.
    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize>;
    /// Removes accepted entries from the front and returns the number accepted.
    /// On a partial send or error, only the successfully accepted prefix may be removed.
    /// For an OS message-size error, leave the offending packet at the front.
    ///
    /// # Errors
    /// Returns `WouldBlock` while the device is temporarily unable to accept the remaining packets.
    /// After a terminal write error, the worker also reads up to one additional worker batch
    /// (currently 128 frames) before retiring. An empty read, `WouldBlock`, a terminal read error
    /// or repeated interruptions without receiving a frame end that final drain early.
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize>;

    /// Reports whether this device natively consumes split `(head, payload)` frames
    /// via `send_parts_batch` (e.g. Wintun ring slot copy or POSIX `writev`).
    ///
    /// Workers sample this once during initialization. Implementations returning `true`
    /// should copy or consume frame slices during `send_parts_batch` rather than retaining
    /// `PacketParts::payload` indefinitely after acceptance, as split TCP payloads share
    /// backing storage with the TCP send queue.
    fn supports_send_parts(&self) -> bool { false }

    /// Scatter-gather variant of `send_batch`. Removes accepted entries from the front
    /// and returns the number accepted, following the same partial-send, `WouldBlock`,
    /// and message-size error semantics as `send_batch`.
    ///
    /// The default implementation materializes each entry into a contiguous `Packet`
    /// and delegates to `send_batch`, removing only the exact accepted prefix from `batch`.
    ///
    /// # Errors
    /// Returns `WouldBlock` while the device is temporarily unable to accept the remaining packets,
    /// or another I/O error if sending fails or the underlying `send_batch` violates batch bounds.
    fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
        if batch.is_empty() { return Ok(0); }
        let queued = batch.len();
        let mut contiguous = PacketBatch::with_capacity(queued);
        for parts in batch.iter() {
            let _ = contiguous.push(parts.to_packet());
        }
        let result = self.send_batch(&mut contiguous);
        let remaining = contiguous.len();
        if remaining > queued {
            return Err(Error::new(ErrorKind::InvalidData, "packet device grew send batch"));
        }
        let accepted = queued - remaining;
        for _ in 0..accepted {
            let _ = batch.pop();
        }
        match result {
            Ok(sent) if sent != accepted => Err(Error::new(ErrorKind::InvalidData, "packet device send count does not match removed prefix")),
            other => other,
        }
    }
}

// A stalled peer can retain at most one worker-sized batch per direction.
const MEMORY_LINK_FRAMES: usize = super::sharded::WORKER_BATCH_SIZE;

#[derive(Debug, Default)]
struct MemoryReadiness {
    readable: Arc<Notify>,
    writable: Arc<Notify>,
}

#[derive(Debug)]
pub struct MemoryPacketDevice {
    receiver: mpsc::Receiver<Packet>,
    sender: Option<mpsc::Sender<Packet>>,
    readiness: Arc<MemoryReadiness>,
    peer_readiness: Arc<MemoryReadiness>,
}
impl MemoryPacketDevice {
    /// Each direction has a bounded packet queue. Drain the peer and retry a
    /// partial batch after transmit readiness when the queue becomes full.
    #[must_use]
    pub fn channels(count: usize) -> (Vec<Self>, Vec<Self>) {
        let mut left = Vec::with_capacity(count);
        let mut right = Vec::with_capacity(count);
        for _ in 0..count {
            let left_ready = Arc::new(MemoryReadiness::default());
            let right_ready = Arc::new(MemoryReadiness::default());
            let (left_tx, right_rx) = mpsc::channel(MEMORY_LINK_FRAMES);
            let (right_tx, left_rx) = mpsc::channel(MEMORY_LINK_FRAMES);
            left.push(Self {
                receiver: left_rx, sender: Some(left_tx),
                readiness: Arc::clone(&left_ready), peer_readiness: Arc::clone(&right_ready),
            });
            right.push(Self {
                receiver: right_rx, sender: Some(right_tx),
                readiness: right_ready, peer_readiness: left_ready,
            });
        }
        (left, right)
    }
}
impl Drop for MemoryPacketDevice {
    fn drop(&mut self) {
        // Publish both closures before waking the peer on either readiness path.
        self.receiver.close();
        drop(self.sender.take());
        self.peer_readiness.readable.notify_one();
        self.peer_readiness.writable.notify_one();
    }
}
impl PacketDevice for MemoryPacketDevice {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.readiness.readable)) }
    fn tx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.readiness.writable)) }

    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        let mut received = 0;
        while out.remaining_capacity() > 0 {
            match self.receiver.try_recv() {
                Ok(packet) => { if out.push(packet) { received += 1; } }
                Err(mpsc::error::TryRecvError::Disconnected) if received == 0 => {
                    return Err(Error::new(ErrorKind::BrokenPipe, "memory packet peer closed"));
                }
                Err(_) => break,
            }
        }
        if received != 0 {
            self.peer_readiness.writable.notify_one();
            // Let a reader observe closure after consuming the final successful prefix.
            if self.receiver.is_closed() { self.readiness.readable.notify_one(); }
        }
        Ok(received)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let sender = self.sender.as_ref().ok_or(ErrorKind::BrokenPipe)?;
        let mut sent = 0;
        while let Some(packet) = batch.pop() {
            match sender.try_send(packet) {
                Ok(()) => sent += 1,
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    batch.packets.push_front(packet);
                    if sent == 0 { return Err(ErrorKind::WouldBlock.into()); }
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    batch.packets.push_front(packet);
                    if sent != 0 { self.peer_readiness.readable.notify_one(); }
                    return Err(Error::new(ErrorKind::BrokenPipe, "memory packet peer closed"));
                }
            }
        }
        if sent != 0 { self.peer_readiness.readable.notify_one(); }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_unrepresentable_initial_packet_reservation_preserves_the_logical_capacity() {
        for limit in [isize::MAX as usize / std::mem::size_of::<Packet>() + 1, usize::MAX] {
            let mut batch = PacketBatch::with_capacity(limit);
            assert_eq!(batch.remaining_capacity(), limit);
            assert!(batch.push(Packet::new(Bytes::from_static(b"one"))));
            assert_eq!(batch.remaining_capacity(), limit - 1);
            assert_eq!(batch.pop().unwrap().bytes.as_ref(), b"one");
            assert_eq!(batch.remaining_capacity(), limit);
        }
    }

    use super::*;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn default_batch_can_receive_and_reuse_a_packet_slot() {
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        let mut batch = PacketBatch::default();
        assert!(batch.push(Packet::new(Bytes::from_static(b"hello"))));
        assert_eq!(left[0].send_batch(&mut batch).unwrap(), 1);
        assert_eq!(right[0].recv_batch(&mut batch).unwrap(), 1);
        assert_eq!(batch.pop().unwrap().bytes.as_ref(), b"hello");
    }

    #[test]
    fn idle_batch_reclaims_physical_slots_without_changing_its_limit() {
        let mut batch = PacketBatch::with_capacity(128);
        assert!(batch.remaining_capacity() >= 128);
        batch.release_idle_storage();
        assert_eq!(batch.remaining_capacity(), 128);
        assert!(batch.push(Packet::new(Bytes::from_static(b"packet"))));
        assert_eq!(batch.pop().expect("packet").bytes.as_ref(), b"packet");
    }
    #[test]
    fn memory_device_preserves_per_packet_offload_metadata() {
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        let marks = [None, Some(OffloadMeta { gso_segment_size: Some(1200), gro_packet_count: Some(2) }), None];
        let mut tx = PacketBatch::with_capacity(marks.len());
        for (i, offload) in marks.iter().copied().enumerate() {
            tx.push(Packet { bytes: Bytes::from(vec![u8::try_from(i).unwrap()]), offload });
        }
        assert_eq!(left[0].send_batch(&mut tx).unwrap(), marks.len());
        let mut rx = PacketBatch::with_capacity(marks.len());
        assert_eq!(right[0].recv_batch(&mut rx).unwrap(), marks.len());
        for (i, expected) in marks.iter().copied().enumerate() {
            let packet = rx.pop().unwrap();
            assert_eq!(packet.bytes.as_ref(), [u8::try_from(i).unwrap()]);
            assert_eq!(packet.offload, expected);
        }
    }

    #[test]
    fn memory_device_wakes_only_the_receiving_side() {
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        let mut left = left.pop().expect("left device");
        let mut right = right.pop().expect("right device");
        let left_signal = left.rx_notifier().expect("left signal");
        let right_signal = right.rx_notifier().expect("right signal");
        let mut left_wait = std::pin::pin!(left_signal.notified());
        let mut right_wait = std::pin::pin!(right_signal.notified());
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(left_wait.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(right_wait.as_mut().poll(&mut cx), Poll::Pending);

        let mut outgoing = PacketBatch::with_capacity(2);
        assert!(outgoing.push(Packet::new(Bytes::from_static(b"first"))));
        assert!(outgoing.push(Packet::new(Bytes::from_static(b"second"))));
        assert_eq!(left.send_batch(&mut outgoing).expect("send"), 2);
        assert_eq!(left_wait.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(right_wait.as_mut().poll(&mut cx), Poll::Ready(()));

        let mut incoming = PacketBatch::with_capacity(2);
        assert_eq!(right.recv_batch(&mut incoming).expect("receive"), 2);
        assert_eq!(incoming.pop().expect("first packet").bytes, b"first"[..]);
        assert_eq!(incoming.pop().expect("second packet").bytes, b"second"[..]);
    }
    #[test]
    fn a_full_memory_link_preserves_the_suffix_and_wakes_on_read_or_close() {
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        let mut batch = PacketBatch::with_capacity(MEMORY_LINK_FRAMES + 1);
        for _ in 0..MEMORY_LINK_FRAMES {
            assert!(batch.push(Packet::new(Bytes::from_static(b"first"))));
        }
        assert!(batch.push(Packet::new(Bytes::from_static(b"last"))));
        assert_eq!(left[0].send_batch(&mut batch).unwrap(), MEMORY_LINK_FRAMES);
        let signal = left[0].tx_notifier().unwrap();
        let mut wake = std::pin::pin!(signal.notified());
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(wake.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(left[0].send_batch(&mut batch).unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!(batch.front().unwrap().bytes.as_ref(), b"last");

        let mut first = PacketBatch::default();
        assert_eq!(right[0].recv_batch(&mut first).unwrap(), 1);
        assert_eq!(wake.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(left[0].send_batch(&mut batch).unwrap(), 1);
        let mut closing = std::pin::pin!(signal.notified());
        let readable = left[0].rx_notifier().unwrap();
        let mut waiting_read = std::pin::pin!(readable.notified());
        assert_eq!(closing.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(waiting_read.as_mut().poll(&mut cx), Poll::Pending);
        drop(right);
        assert_eq!(closing.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(waiting_read.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(left[0].recv_batch(&mut PacketBatch::default()).unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert!(batch.push(Packet::new(Bytes::from_static(b"closed"))));
        assert_eq!(left[0].send_batch(&mut batch).unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(batch.front().unwrap().bytes.as_ref(), b"closed");
    }

    #[test]
    fn memory_device_error_preserves_the_unaccepted_front() {
        let (mut left, right) = MemoryPacketDevice::channels(1);
        let mut sender = left.pop().expect("sender");
        drop(right);
        let mut outgoing = PacketBatch::with_capacity(1);
        assert!(outgoing.push(Packet::new(Bytes::from_static(b"retain"))));
        assert_eq!(sender.send_batch(&mut outgoing).expect_err("peer stopped").kind(), ErrorKind::BrokenPipe);
        assert_eq!(outgoing.front().expect("retained packet").bytes.as_ref(), b"retain");
    }

    #[test]
    fn packet_parts_helpers_cover_contiguous_split_and_copy_bounds() {
        let contig = PacketParts::new(Bytes::from_static(b"whole"));
        assert_eq!(contig.len(), 5);
        assert!(!contig.is_empty());
        assert!(!contig.is_split());
        assert_eq!(contig.as_slices(), [b"whole".as_slice(), b"".as_slice()]);
        let ptr = contig.head.as_ptr();
        let pkt = contig.into_packet();
        assert_eq!(pkt.bytes.as_ptr(), ptr, "contiguous into_packet must not copy");

        let meta = Some(OffloadMeta { gso_segment_size: Some(1400), gro_packet_count: None });
        let split = PacketParts {
            head: Bytes::from_static(b"HDR:"),
            payload: Bytes::from_static(b"PAYLOAD"),
            offload: meta,
        };
        assert_eq!(split.len(), 11);
        assert!(split.is_split());
        assert_eq!(split.as_slices(), [b"HDR:".as_slice(), b"PAYLOAD".as_slice()]);
        let mut small = [0xee_u8; 10];
        assert_eq!(split.copy_into_slice(&mut small), None);
        assert_eq!(small, [0xee_u8; 10]);
        let mut exact = [0_u8; 11];
        assert_eq!(split.copy_into_slice(&mut exact), Some(11));
        assert_eq!(&exact, b"HDR:PAYLOAD");
        let joined = split.to_packet();
        assert_eq!(joined.bytes.as_ref(), b"HDR:PAYLOAD");
        assert_eq!(joined.offload, meta);

        let empty = PacketParts::new(Bytes::new());
        assert!(empty.is_empty());
        assert_eq!(empty.copy_into_slice(&mut []), Some(0));
    }

    #[test]
    fn packet_parts_batch_capacity_overflow_and_idle_reclaim() {
        for limit in [isize::MAX as usize / std::mem::size_of::<PacketParts>() + 1, usize::MAX] {
            let mut batch = PacketPartsBatch::with_capacity(limit);
            assert_eq!(batch.remaining_capacity(), limit);
            assert!(batch.push(PacketParts::new_split(Bytes::from_static(b"a"), Bytes::from_static(b"b"))));
            assert_eq!(batch.remaining_capacity(), limit - 1);
            assert_eq!(batch.pop().expect("parts").into_packet().bytes.as_ref(), b"ab");
            assert_eq!(batch.remaining_capacity(), limit);
        }
        let mut batch = PacketPartsBatch::with_capacity(128);
        assert!(batch.remaining_capacity() >= 128);
        batch.release_idle_storage();
        assert_eq!(batch.remaining_capacity(), 128);
        assert!(batch.push(PacketParts::new(Bytes::from_static(b"one"))));
        let collected: Vec<&[u8]> = (&batch).into_iter().map(|p| p.head.as_ref()).collect();
        assert_eq!(collected, vec![b"one".as_slice()]);
    }

    #[test]
    fn default_send_parts_batch_delegates_partial_wouldblock_error_and_guards_growth() {
        struct FailSecond;
        impl PacketDevice for FailSecond {
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let _ = batch.pop();
                Err(Error::new(ErrorKind::BrokenPipe, "second rejected"))
            }
        }
        struct GrowingDevice;
        impl PacketDevice for GrowingDevice {
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let _ = batch.pop();
                let mut replacement = PacketBatch::with_capacity(4);
                for _ in 0..3 { replacement.push(Packet::new(Bytes::from_static(b"x"))); }
                *batch = replacement;
                Ok(0)
            }
        }

        // 1. Full + partial + WouldBlock via MemoryPacketDevice (supports_send_parts() == false).
        let (mut left, mut right) = MemoryPacketDevice::channels(1);
        assert!(!left[0].supports_send_parts());
        let mut parts = PacketPartsBatch::with_capacity(MEMORY_LINK_FRAMES + 1);
        for i in 0..MEMORY_LINK_FRAMES {
            let tag = u8::try_from(i & 0xff).unwrap_or(0);
            parts.push(PacketParts {
                head: Bytes::from(vec![0xaa, tag]),
                payload: Bytes::from(vec![0xbb, tag]),
                offload: (i == 0).then_some(OffloadMeta { gso_segment_size: Some(1200), gro_packet_count: None }),
            });
        }
        parts.push(PacketParts::new_split(Bytes::from_static(b"TAIL_H"), Bytes::from_static(b"TAIL_P")));
        assert_eq!(left[0].send_parts_batch(&mut parts).expect("partial send"), MEMORY_LINK_FRAMES);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts.front().expect("suffix").to_packet().bytes.as_ref(), b"TAIL_HTAIL_P");
        assert_eq!(left[0].send_parts_batch(&mut parts).unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!(parts.len(), 1);
        let mut rx = PacketBatch::with_capacity(2);
        assert_eq!(right[0].recv_batch(&mut rx).expect("recv"), 2);
        let first = rx.pop().expect("first");
        assert_eq!(first.bytes.as_ref(), &[0xaa, 0, 0xbb, 0]);
        assert_eq!(first.offload, Some(OffloadMeta { gso_segment_size: Some(1200), gro_packet_count: None }));
        assert_eq!(left[0].send_parts_batch(&mut parts).expect("drain tail"), 1);
        assert!(parts.is_empty());

        // 2. Partial accept followed by error leaves the offending entry at the front.
        let mut dev = FailSecond;
        let mut batch = PacketPartsBatch::with_capacity(3);
        batch.push(PacketParts::new(Bytes::from_static(b"ok")));
        batch.push(PacketParts::new_split(Bytes::from_static(b"bad_"), Bytes::from_static(b"head")));
        batch.push(PacketParts::new(Bytes::from_static(b"after")));
        assert_eq!(dev.send_parts_batch(&mut batch).unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.front().expect("offending front").to_packet().bytes.as_ref(), b"bad_head");

        // 3. Buggy device that pushes extra items into contiguous batch must return Err without underflow.
        let mut buggy = GrowingDevice;
        let mut batch = PacketPartsBatch::with_capacity(2);
        batch.push(PacketParts::new(Bytes::from_static(b"one")));
        assert!(buggy.send_parts_batch(&mut batch).is_err());
        assert_eq!(batch.len(), 1);
    }
    #[test]
    fn parts_fallback_rejects_inconsistent_device_reports_and_keeps_unaccepted_originals() {
        struct Reports(usize);
        impl PacketDevice for Reports {
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }

            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let _ = batch.pop();
                Ok(self.0)
            }
        }
        struct GrowsOnError;
        impl PacketDevice for GrowsOnError {
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }

            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let mut replacement = PacketBatch::with_capacity(2);
                assert!(replacement.push(batch.pop().unwrap()));
                assert!(replacement.push(Packet::new(Bytes::from_static(b"extra"))));
                *batch = replacement;
                Err(ErrorKind::WouldBlock.into())
            }
        }
        for reported in [0, 2, 3] {
            let mut parts = PacketPartsBatch::with_capacity(2);
            assert!(parts.push(PacketParts::new(Bytes::from_static(b"accepted"))));
            assert!(parts.push(PacketParts::new_split(Bytes::from_static(b"header"), Bytes::from_static(b"body"))));
            assert_eq!(Reports(reported).send_parts_batch(&mut parts).unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(parts.len(), 1);
            assert_eq!(parts.front().unwrap().as_slices(), [&b"header"[..], &b"body"[..]]);
        }

        let mut parts = PacketPartsBatch::default();
        assert!(parts.push(PacketParts::new(Bytes::from_static(b"original"))));
        assert_eq!(GrowsOnError.send_parts_batch(&mut parts).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(&parts.front().unwrap().head[..], b"original");
    }

}
