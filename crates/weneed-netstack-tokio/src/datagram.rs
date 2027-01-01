// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use weneed_netstack_proto::budget::{MemoryCharge, MemoryGovernor, MemoryLease, NetstackBudgetConfig};
use weneed_netstack_proto::engine::NetstackShard;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint};
use weneed_netstack_proto::wire::{build_icmp_echo_reply, compact_bytes, ip::IpAddress};
use super::device::DeviceMtu;
use super::sharded::{NetifRouting, RegistrationTable, ShardCommand, SharedRegistrations};

#[cfg(all(test, panic = "unwind"))]
mod wake_unwind_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    struct Task {
        calls: Arc<AtomicUsize>,
        unwind: bool,
    }

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert!(!self.unwind, "custom executor wake unwind");
        }
    }

    fn check_wake_unwind(action: impl FnOnce(&DatagramState<u8>)) {
        let governor = MemoryGovernor::new(4096);
        let state = DatagramState::<u8>::new(&governor);
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let a = Waker::from(Arc::new(Task { calls: first.clone(), unwind: true }));
        let b = Waker::from(Arc::new(Task { calls: second.clone(), unwind: false }));
        let mut pending_a = std::pin::pin!(state.receive());
        let mut pending_b = std::pin::pin!(state.receive());
        assert!(pending_a.as_mut().poll(&mut Context::from_waker(&a)).is_pending());
        assert!(pending_b.as_mut().poll(&mut Context::from_waker(&b)).is_pending());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(&state)));
        assert!(result.is_err());
        assert!(!state.inner.is_poisoned(), "callbacks must run after releasing the state lock");
        assert_eq!(first.load(Ordering::Acquire), 1);
        assert_eq!(second.load(Ordering::Acquire), 1, "a removed waiter still requires a wake");
    }

    #[test]
    fn one_panicking_datagram_waker_does_not_strand_other_receivers() {
        check_wake_unwind(|state| state.push(Datagram::new(0, Bytes::from_static(b"x")), Instant::now()));
    }

    #[test]
    fn datagram_batch_wake_unwind_notifies_the_remaining_receivers() {
        check_wake_unwind(|state| {
            let mut datagrams = vec![Datagram::new(0, Bytes::from_static(b"x"))];
            state.push_batch(&mut datagrams, Instant::now());
        });
    }

    #[test]
    fn datagram_close_wake_unwind_notifies_the_remaining_receivers() {
        check_wake_unwind(|state| state.close(false));
    }
}

const RETAINED_DATAGRAM_SLOTS: usize = 128;
#[cfg(test)]
const MAX_QUEUED_DATAGRAMS: usize = 1024;
const MAX_SHARED_DATAGRAMS: usize = 64;
const MIN_STALLED_DATAGRAMS: usize = 8;
const DATAGRAM_READ_STALL: Duration = Duration::from_millis(8);

#[derive(Clone, Debug)]
pub struct IcmpMetadata {
    pub source: IpEndpoint,
    pub destination: IpEndpoint,
    pub message_type: u8,
    pub code: u8,
    pub rest_of_header: [u8; 4],
    pub ttl: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct IcmpIngress {
    pub metadata: IcmpMetadata,
    pub worker: usize,
}
#[derive(Clone, Debug)]
pub(crate) struct Datagram<M> {
    metadata: M,
    payload: Bytes,
}
impl<M> Datagram<M> {
    pub fn new(metadata: M, payload: Bytes) -> Self {
        Self { metadata, payload }
    }

    fn queued_bytes(&self) -> usize {
        self.payload.len().saturating_add(std::mem::size_of::<Self>())
    }

    fn compact_payload(&mut self) -> Bytes {
        let compact = Bytes::copy_from_slice(&self.payload);
        std::mem::replace(&mut self.payload, compact)
    }
}

#[derive(Debug, Eq, PartialEq)]
enum ReadProgress { Unread, UnreadCompact, Pending, Observed }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DatagramActivity { Idle, Active }

#[derive(Debug)]
pub(crate) struct DatagramInner<M> {
    queue: VecDeque<Datagram<M>>,
    max_queued: usize,
    memory: MemoryLease,
    wakers: BTreeMap<NonZeroU64, Waker>,
    receive_generation: NonZeroU64,
    closed: bool,
    read_progress: ReadProgress,
    progress_at: Instant,
    compact_payloads: bool,
    queue_activity: DatagramActivity,
    pub registration_committed: bool,
}

impl<M> DatagramInner<M> {
    pub(crate) fn require_compact_first_batch(&mut self) {
        if self.read_progress == ReadProgress::Unread {
            self.read_progress = ReadProgress::UnreadCompact;
        }
    }

    fn reclaim_idle_slots(&mut self) {
        let len = self.queue.len();
        if self.queue.capacity() > 1 && (len <= 1 || len <= self.queue.capacity() / 4) {
            self.queue.shrink_to(len.max(1));
        }
    }

    fn reserve_datagram(&mut self, datagram: &Datagram<M>) -> bool {
        if self.closed || self.queue.len() >= self.max_queued { return false; }
        let reserved = self.memory.reserved().saturating_add(datagram.queued_bytes());
        self.memory.resize(reserved).is_ok()
    }

    fn prepare_payloads(&mut self, arrived: Instant, incoming: usize, retired: &mut Option<Vec<Bytes>>) -> bool {
        self.queue_activity = DatagramActivity::Active;
        if self.queue.is_empty() {
            let reader_waiting = !self.wakers.is_empty();
            if reader_waiting && incoming == 1 && self.queue.capacity() == 0 {
                self.queue.reserve_exact(1);
            }
            self.compact_payloads = match self.read_progress {
                ReadProgress::UnreadCompact => true,
                ReadProgress::Unread => !reader_waiting,
                ReadProgress::Pending | ReadProgress::Observed => {
                    !reader_waiting && arrived.saturating_duration_since(self.progress_at) >= DATAGRAM_READ_STALL
                }
            };
            self.progress_at = arrived;
        }
        if self.compact_payloads { return true; }
        if self.read_progress == ReadProgress::Pending {
            self.read_progress = ReadProgress::Observed;
            self.progress_at = self.progress_at.max(arrived);
        }
        let stalled = self.queue.len() >= MIN_STALLED_DATAGRAMS
            && arrived.saturating_duration_since(self.progress_at) >= DATAGRAM_READ_STALL;
        if stalled || self.queue.len() + incoming > MAX_SHARED_DATAGRAMS {
            debug_assert!(retired.is_none());
            *retired = Some(self.compact_queued_payloads());
            self.compact_payloads = true;
        }
        self.compact_payloads
    }

    #[cold]
    fn compact_queued_payloads(&mut self) -> Vec<Bytes> {
        // Packet owners can run application code when released.
        self.queue.iter_mut().map(Datagram::compact_payload).collect()
    }
}
#[derive(Debug)]
pub(crate) struct DatagramState<M> {
    inner: Mutex<DatagramInner<M>>,
    compact_empty_queue: bool,
}
impl<M> DatagramState<M> {
    #[cfg(test)]
    pub fn new(governor: &MemoryGovernor) -> Self {
        Self::with_capacity(governor, MAX_QUEUED_DATAGRAMS)
    }

    pub fn with_capacity(governor: &MemoryGovernor, max_queued: usize) -> Self {
        Self {
            inner: Mutex::new(DatagramInner {
                queue: VecDeque::new(),
                max_queued,
                memory: governor.empty_lease(),
                wakers: BTreeMap::new(),
                receive_generation: NonZeroU64::MIN,
                closed: false,
                read_progress: ReadProgress::Unread,
                progress_at: Instant::now(),
                compact_payloads: false,
                queue_activity: DatagramActivity::Active,
                registration_committed: false,
            }),
            compact_empty_queue: governor.limit() <= NetstackBudgetConfig::mobile().max_total_memory_bytes,
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, DatagramInner<M>> {
        match self.inner.lock() { Ok(guard) => guard, Err(poisoned) => poisoned.into_inner() }
    }
    pub fn push(&self, mut datagram: Datagram<M>, arrived: Instant) {
        let mut retired = None;
        let mut inner = self.lock();
        if !inner.reserve_datagram(&datagram) {
            drop(inner);
            return;
        }
        let original = (self.compact_empty_queue && inner.prepare_payloads(arrived, 1, &mut retired))
            .then(|| datagram.compact_payload());
        inner.queue.push_back(datagram);
        let wakers = std::mem::take(&mut inner.wakers);
        drop(inner);
        let wakers = super::WakeOnDrop::new(wakers.into_values());
        drop(retired);
        drop(original);
        drop(wakers);
    }

    pub fn push_batch(&self, datagrams: &mut Vec<Datagram<M>>, arrived: Instant)
    where M: Copy {
        let mut retired = None;
        let mut inner = self.lock();
        let previous_len = inner.queue.len();
        let count = inner.max_queued.saturating_sub(previous_len).min(datagrams.len());
        if inner.closed || count == 0 {
            drop(inner);
            datagrams.clear();
            return;
        }
        let queue_metadata = count.saturating_mul(std::mem::size_of::<Datagram<M>>());
        let initial = inner.memory.reserved().saturating_add(queue_metadata);
        let reserved = datagrams[..count].iter()
            .fold(initial, |bytes, datagram| bytes.saturating_add(datagram.payload.len()));
        let mobile_arrival = self.compact_empty_queue.then_some(arrived);
        if inner.memory.resize(reserved).is_ok() {
            if mobile_arrival.is_some_and(|arrived| inner.prepare_payloads(arrived, count, &mut retired)) {
                inner.queue.extend(datagrams[..count].iter().map(|datagram| {
                    Datagram::new(datagram.metadata, Bytes::copy_from_slice(&datagram.payload))
                }));
            } else {
                inner.queue.extend(datagrams.drain(..count));
            }
        } else {
            for datagram in datagrams.iter_mut() {
                if inner.queue.len() == inner.max_queued { break; }
                if !inner.reserve_datagram(datagram) { continue; }
                let payload = if mobile_arrival.is_some_and(|arrived| inner.prepare_payloads(arrived, 1, &mut retired)) {
                    Bytes::copy_from_slice(&datagram.payload)
                } else {
                    std::mem::take(&mut datagram.payload)
                };
                inner.queue.push_back(Datagram::new(datagram.metadata, payload));
            }
        }
        let wakers = if previous_len < inner.queue.len() { std::mem::take(&mut inner.wakers) } else { BTreeMap::new() };
        drop(inner);
        let wakers = super::WakeOnDrop::new(wakers.into_values());
        drop(retired);
        datagrams.clear();
        drop(wakers);
    }
    pub(crate) fn release_idle_queue(&self) {
        let mut inner = self.lock();
        // A slow reader can finish after this worker stops waking for idle maintenance.
        inner.queue_activity = DatagramActivity::Idle;
        inner.reclaim_idle_slots();
    }
    pub fn close(&self, discard_pending: bool) {
        let mut inner = self.lock();
        inner.closed = true;
        let queued = (discard_pending && !inner.queue.is_empty()).then(|| std::mem::take(&mut inner.queue));
        let detached = queued.as_ref().map(|_| inner.memory.detach(usize::MAX));
        super::reclaim_finished_queue(&mut inner.queue);
        let wakers = std::mem::take(&mut inner.wakers);
        drop(inner);
        let wakers = super::WakeOnDrop::new(wakers.into_values());
        drop(queued);
        drop(detached);
        drop(wakers);
    }
    fn receive(&self) -> DatagramReceive<'_, M> {
        DatagramReceive { state: self, registration: None }
    }

    fn receive_batch<'a, T, F>(&'a self, out: &'a mut Vec<T>, max: usize, map: F) -> DatagramReceiveBatch<'a, M, T, F>
    where
        F: FnMut(Datagram<M>) -> T,
    {
        DatagramReceiveBatch { state: self, registration: None, out, max, map }
    }

    #[inline]
    fn poll_recv(&self, context: &mut Context<'_>, registration: &mut Option<NonZeroU64>) -> Poll<Result<Datagram<M>>> {
        let mut cloned_waker = None;
        loop {
            let mut inner = self.lock();
            if let Some(datagram) = inner.queue.pop_front() {
                let previous = registration.take().and_then(|id| inner.wakers.remove(&id));
                let charged = datagram.queued_bytes();
                let detached = inner.memory.detach(charged);
                debug_assert_eq!(detached.reserved(), charged);
                self.finish_dequeue(&mut inner);
                drop(inner);
                drop(previous);
                drop(cloned_waker);
                drop(detached);
                return Poll::Ready(Ok(datagram));
            }
            if let Some(ready) = Self::poll_empty_or_register(inner, context, registration, &mut cloned_waker) {
                return ready;
            }
        }
    }

    #[inline]
    fn poll_recv_batch<T>(
        &self,
        context: &mut Context<'_>,
        registration: &mut Option<NonZeroU64>,
        max: usize,
        out: &mut Vec<T>,
        map: &mut impl FnMut(Datagram<M>) -> T,
    ) -> Poll<Result<usize>> {
        if max == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut cloned_waker = None;
        loop {
            let inner = self.lock();
            if !inner.queue.is_empty() {
                let popped = self.pop_batch_locked(inner, registration, max, out, map);
                drop(cloned_waker);
                return Poll::Ready(Ok(popped));
            }
            if let Some(ready) = Self::poll_empty_or_register(inner, context, registration, &mut cloned_waker) {
                return ready;
            }
        }
    }

    #[inline]
    fn pop_batch_locked<T>(
        &self,
        mut inner: MutexGuard<'_, DatagramInner<M>>,
        registration: &mut Option<NonZeroU64>,
        max: usize,
        out: &mut Vec<T>,
        map: &mut impl FnMut(Datagram<M>) -> T,
    ) -> usize {
        let previous = registration.take().and_then(|id| inner.wakers.remove(&id));
        let take = inner.queue.len().min(max);
        out.reserve(take);
        let mut charged = 0_usize;
        let mut popped = 0_usize;
        while popped < take {
            let Some(datagram) = inner.queue.pop_front() else { break };
            charged = charged.saturating_add(datagram.queued_bytes());
            out.push(map(datagram));
            popped += 1;
        }
        let detached = inner.memory.detach(charged);
        debug_assert_eq!(detached.reserved(), charged);
        self.finish_dequeue(&mut inner);
        drop(inner);
        drop(previous);
        drop(detached);
        popped
    }

    #[inline]
    fn finish_dequeue(&self, inner: &mut DatagramInner<M>) {
        if inner.closed {
            super::reclaim_finished_queue(&mut inner.queue);
        } else if self.compact_empty_queue {
            inner.read_progress = ReadProgress::Pending;
            if inner.queue_activity == DatagramActivity::Idle {
                inner.reclaim_idle_slots();
            } else if inner.queue.is_empty() && inner.queue.capacity() > 2 * RETAINED_DATAGRAM_SLOTS {
                inner.queue.shrink_to(RETAINED_DATAGRAM_SLOTS);
            }
        }
    }

    /// Consumes the mutex guard by value so every waker clone or drop executes strictly outside the lock.
    #[inline]
    fn poll_empty_or_register<R>(
        mut inner: MutexGuard<'_, DatagramInner<M>>,
        context: &mut Context<'_>,
        registration: &mut Option<NonZeroU64>,
        cloned_waker: &mut Option<Waker>,
    ) -> Option<Poll<Result<R>>> {
        if inner.closed {
            let previous = registration.take().and_then(|id| inner.wakers.remove(&id));
            let stale_clone = cloned_waker.take();
            drop(inner);
            drop(previous);
            drop(stale_clone);
            return Some(Poll::Ready(Err(Error::from(ErrorKind::BrokenPipe))));
        }
        if let Some(id) = *registration
            && inner.wakers.get(&id).is_some_and(|current| current.will_wake(context.waker()))
        {
            let stale_clone = cloned_waker.take();
            drop(inner);
            drop(stale_clone);
            return Some(Poll::Pending);
        }
        let Some(waker) = cloned_waker.take() else {
            drop(inner);
            *cloned_waker = Some(context.waker().clone());
            return None;
        };
        let generation = *registration.get_or_insert_with(|| {
            inner.receive_generation = NonZeroU64::new(inner.receive_generation.get().wrapping_add(1)).unwrap_or(NonZeroU64::MIN);
            inner.receive_generation
        });
        let previous = inner.wakers.insert(generation, waker);
        drop(inner);
        drop(previous);
        Some(Poll::Pending)
    }
}

struct DatagramReceive<'a, M> {
    state: &'a DatagramState<M>,
    registration: Option<NonZeroU64>,
}

impl<M> Future for DatagramReceive<'_, M> {
    type Output = Result<Datagram<M>>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let receive = self.get_mut();
        receive.state.poll_recv(context, &mut receive.registration)
    }
}

impl<M> Drop for DatagramReceive<'_, M> {
    fn drop(&mut self) {
        let Some(registration) = self.registration else { return; };
        let waker = {
            let mut inner = self.state.lock();
            inner.wakers.remove(&registration)
        };
        drop(waker);
    }
}

struct DatagramReceiveBatch<'a, M, T, F> {
    state: &'a DatagramState<M>,
    registration: Option<NonZeroU64>,
    out: &'a mut Vec<T>,
    max: usize,
    map: F,
}

impl<M, T, F> Future for DatagramReceiveBatch<'_, M, T, F>
where
    F: FnMut(Datagram<M>) -> T + Unpin,
{
    type Output = Result<usize>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let receive = self.get_mut();
        receive.state.poll_recv_batch(context, &mut receive.registration, receive.max, receive.out, &mut receive.map)
    }
}

impl<M, T, F> Drop for DatagramReceiveBatch<'_, M, T, F> {
    fn drop(&mut self) {
        let Some(registration) = self.registration else { return; };
        let waker = {
            let mut inner = self.state.lock();
            inner.wakers.remove(&registration)
        };
        drop(waker);
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct UdpIngress {
    pub flow: FlowTuple,
    pub worker: usize,
}

/// Lightweight `Copy` metadata for a captured UDP datagram that avoids per-packet
/// `Arc` clones when replying through `NetstackUdpChannel::reply` or `reply_batch`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpPacketMeta {
    stack_id: u64,
    flow: FlowTuple,
    worker_index: usize,
}

impl UdpPacketMeta {
    fn worker_for(self, routing: &NetifRouting) -> Result<usize> {
        if self.stack_id != routing.stack_id {
            return Err(Error::new(ErrorKind::InvalidInput, "UDP reply metadata belongs to another stack"));
        }
        Ok(self.worker_index)
    }

    /// The destination endpoint on the captured datagram.
    #[must_use] pub const fn local_endpoint(self) -> IpEndpoint { self.flow.local }
    /// The source endpoint on the captured datagram.
    #[must_use] pub const fn remote_endpoint(self) -> IpEndpoint { self.flow.remote }
    /// Index of the ingress worker queue that delivered this datagram.
    #[must_use] pub const fn ingress_queue_index(self) -> usize { self.worker_index }
}

/// Replies to a received datagram using its original destination as the source
/// and its ingress interface as the egress interface.
#[derive(Clone)]
pub struct UdpReply {
    flow: FlowTuple,
    worker: mpsc::UnboundedSender<ShardCommand>,
    worker_index: usize,
    worker_mtus: Arc<Vec<DeviceMtu>>,
    governor: MemoryGovernor,
    fragment_oversized: bool,
}

impl UdpReply {
    /// The destination endpoint on the captured datagram.
    #[must_use] pub const fn local_endpoint(&self) -> IpEndpoint { self.flow.local }
    /// The source endpoint on the captured datagram.
    #[must_use] pub const fn remote_endpoint(&self) -> IpEndpoint { self.flow.remote }

    /// Index of the device that delivered this datagram in the original device vector
    /// passed to `ShardedNetstack::from_devices` or `ShardedNetstack::from_netifs`.
    /// Fragments received on different queues of one netif use the queue that completed reassembly.
    #[must_use] pub const fn ingress_queue_index(&self) -> usize { self.worker_index }

    /// Enqueues a reply to the original sender using the captured destination as its source.
    /// For a multicast or limited broadcast destination, use `ingress_queue_index()` to
    /// select a unicast address on that netif, then call the stack's `send_udp_from`.
    ///
    /// # Errors
    /// Returns an error for unusable addresses, an omitted UDP reply port, an oversized datagram, lack of
    /// memory, or a stopped ingress worker.
    pub fn send(&self, payload: Bytes) -> Result<()> {
        validate_udp_reply(self.flow)?;
        enqueue_udp(
            &self.worker,
            self.worker_mtus[self.worker_index].get(),
            &self.governor,
            self.flow,
            payload,
            self.fragment_oversized,
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DatagramSendContext<'a> {
    pub workers: &'a [mpsc::UnboundedSender<ShardCommand>],
    pub worker_mtus: &'a [DeviceMtu],
    pub governor: &'a MemoryGovernor,
    pub routing: &'a NetifRouting,
    pub fragment_oversized_udp: bool,
}

pub struct NetstackUdpChannel {
    pub(crate) local: IpEndpoint,
    pub(crate) transparent: bool,
    pub(crate) transparent_shard: Option<usize>,
    pub(crate) fragment_oversized_udp: bool,
    pub(crate) state: Arc<DatagramState<UdpIngress>>,
    pub(crate) workers: Arc<Vec<mpsc::UnboundedSender<ShardCommand>>>,
    pub(crate) worker_mtus: Arc<Vec<DeviceMtu>>,
    pub(crate) governor: MemoryGovernor,
    pub(crate) registrations: SharedRegistrations,
    pub(crate) routing: Arc<NetifRouting>,
    pub(crate) worker_indices: Vec<usize>,
}
impl NetstackUdpChannel {
    #[must_use] pub const fn local_endpoint(&self) -> IpEndpoint { self.local }
    #[must_use] pub const fn is_transparent(&self) -> bool { self.transparent }
    /// Returns the shard index when created by `ShardedNetstack::bind_udp_transparent_sharded`.
    #[must_use] pub const fn transparent_shard_index(&self) -> Option<usize> { self.transparent_shard }

    #[inline]
    fn send_context(&self) -> DatagramSendContext<'_> {
        DatagramSendContext {
            workers: &self.workers,
            worker_mtus: &self.worker_mtus,
            governor: &self.governor,
            routing: &self.routing,
            fragment_oversized_udp: self.fragment_oversized_udp,
        }
    }

    fn make_reply(&self, ingress: UdpIngress) -> UdpReply {
        let UdpIngress { flow, worker } = ingress;
        UdpReply {
            flow,
            worker: self.workers[worker].clone(),
            worker_index: worker,
            worker_mtus: Arc::clone(&self.worker_mtus),
            governor: self.governor.clone(),
            fragment_oversized: self.fragment_oversized_udp,
        }
    }

    /// # Errors
    /// Returns `AddrNotAvailable` for an unspecified endpoint or a multicast/broadcast source,
    /// `InvalidInput` on address-family mismatch or MTU/size overflow,
    /// `WouldBlock` when the shared memory budget is exhausted, or
    /// `BrokenPipe` when the selected worker has stopped.
    pub fn send_to(&self, destination: IpEndpoint, payload: Bytes) -> Result<()> {
        send_udp_datagram(self.send_context(), self.local, destination, payload)
    }
    /// Sends a UDP datagram with an explicit source endpoint (e.g. original destination IP in TUN NAT).
    ///
    /// # Errors
    /// Returns `AddrNotAvailable` for an unspecified endpoint or a multicast/broadcast source, `InvalidInput` on address-family mismatch
    /// or MTU/size overflow, `WouldBlock` when the shared memory budget is exhausted, or `BrokenPipe`
    /// when the selected worker has stopped.
    pub fn send_from(&self, source: IpEndpoint, destination: IpEndpoint, payload: Bytes) -> Result<()> {
        send_udp_datagram(self.send_context(), source, destination, payload)
    }

    /// Keep an upper-layer binding alive through the device's accepted prefix.
    /// The owner's destructor must not block, panic or call back into this worker.
    /// This remains queue admission, with no claim of network delivery.
    ///
    /// # Errors
    /// As for `send_from`, including `WouldBlock` if the receipt cannot be charged.
    #[doc(hidden)]
    pub fn send_from_retaining(
        &self,
        source: IpEndpoint,
        destination: IpEndpoint,
        payload: Vec<u8>,
        owner: Arc<dyn Send + Sync>,
    ) -> Result<()> {
        validate_udp_endpoints(source, destination)?;
        let flow = FlowTuple::new(source, destination);
        let context = self.send_context();
        let index = context.routing.live_worker_for_flow(flow, context.workers)?;
        let frame_bytes = udp_charge_bytes(
            context.worker_mtus[index].get(),
            flow,
            payload.len(),
            context.fragment_oversized_udp,
        )?;
        let submission = super::datagram_lifetime::Submission::new(
            context.governor, frame_bytes, payload, owner,
        )?;
        context.workers[index]
            .send(ShardCommand::UdpSendRetained { flow, submission })
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))
    }

    /// Replies to a datagram described by `UdpPacketMeta` using its ingress worker without per-packet `Arc` clones.
    ///
    /// # Errors
    /// Returns `InvalidInput` if `meta` belongs to another stack, refers to an unknown worker, lacks a reply port, or the payload is oversized,
    /// `AddrNotAvailable` for unusable endpoints, `WouldBlock` on budget exhaustion, or `BrokenPipe` if stopped.
    pub fn reply(&self, meta: UdpPacketMeta, payload: Bytes) -> Result<()> {
        validate_udp_reply(meta.flow)?;
        let index = meta.worker_for(&self.routing)?;
        let worker = self.workers.get(index)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "UDP reply metadata worker index out of bounds"))?;
        let mtu = self.worker_mtus[index].get();
        enqueue_udp(worker, mtu, &self.governor, meta.flow, payload, self.fragment_oversized_udp)
    }

    /// Enqueues a batch of replies grouped by ingress worker using one budget charge per worker.
    ///
    /// # Errors
    /// Validates all items upfront and returns an error if any item is invalid, the budget is exhausted,
    /// or a target worker has stopped.
    pub fn reply_batch<I>(&self, packets: I) -> Result<usize>
    where
        I: IntoIterator<Item = (UdpPacketMeta, Bytes)>,
    {
        let context = self.send_context();
        let target_hint = if self.workers.len() <= 1 || !self.transparent || self.transparent_shard.is_some() {
            BatchTargetHint::SingleWorker
        } else {
            BatchTargetHint::SpreadAcrossWorkers
        };
        enqueue_udp_meta_batch(context, target_hint, packets.into_iter().map(|(meta, payload)| {
            let index = meta.worker_for(context.routing)?;
            validate_udp_reply(meta.flow)?;
            Ok((index, meta.flow, payload))
        }))
    }

    /// Enqueues a batch of datagrams from this channel's bound endpoint.
    ///
    /// # Errors
    /// Validates all items upfront and returns an error on invalid endpoints/sizes, budget exhaustion, or stopped workers.
    pub fn send_batch<I>(&self, packets: I) -> Result<usize>
    where
        I: IntoIterator<Item = (IpEndpoint, Bytes)>,
    {
        let local = self.local;
        let context = self.send_context();
        enqueue_udp_meta_batch(context, BatchTargetHint::SingleWorker, packets.into_iter().map(move |(destination, payload)| {
            validate_udp_endpoints(local, destination)?;
            let flow = FlowTuple::new(local, destination);
            let index = context.routing.live_worker_for_flow(flow, context.workers)?;
            Ok((index, flow, payload))
        }))
    }

    /// Enqueues a batch of datagrams with explicit `(source, destination, payload)` tuples.
    ///
    /// # Errors
    /// Validates all items upfront and returns an error on invalid endpoints/sizes, budget exhaustion, or stopped workers.
    pub fn send_from_batch<I>(&self, packets: I) -> Result<usize>
    where
        I: IntoIterator<Item = (IpEndpoint, IpEndpoint, Bytes)>,
    {
        send_udp_datagram_batch(self.send_context(), packets)
    }

    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_from(&self) -> Result<(Bytes, IpEndpoint)> {
        let datagram = self.state.receive().await?;
        Ok((datagram.payload, datagram.metadata.flow.remote))
    }
    /// Receives a UDP datagram together with both source and original destination endpoints `(payload, src, dst)`.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_with_destination(&self) -> Result<(Bytes, IpEndpoint, IpEndpoint)> {
        let datagram = self.state.receive().await?;
        Ok((datagram.payload, datagram.metadata.flow.remote, datagram.metadata.flow.local))
    }

    /// Receives a UDP datagram and lightweight `Copy` ingress metadata for zero-clone replies.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_with_meta(&self) -> Result<(Bytes, UdpPacketMeta)> {
        let datagram = self.state.receive().await?;
        let UdpIngress { flow, worker } = datagram.metadata;
        Ok((datagram.payload, UdpPacketMeta { stack_id: self.routing.stack_id, flow, worker_index: worker }))
    }

    /// Receives a datagram and retains its ingress route for replies, including
    /// transparent destinations which are not assigned to a local interface.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_with_reply(&self) -> Result<(Bytes, UdpReply)> {
        let datagram = self.state.receive().await?;
        let reply = self.make_reply(datagram.metadata);
        Ok((datagram.payload, reply))
    }

    /// Receives up to `max` datagrams into `out` under a single queue lock and budget release.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_batch(&self, out: &mut Vec<(Bytes, IpEndpoint)>, max: usize) -> Result<usize> {
        self.state.receive_batch(out, max, |d| (d.payload, d.metadata.flow.remote)).await
    }

    /// Receives up to `max` `(payload, src, dst)` datagrams into `out` under a single queue lock.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_with_destination_batch(
        &self,
        out: &mut Vec<(Bytes, IpEndpoint, IpEndpoint)>,
        max: usize,
    ) -> Result<usize> {
        self.state.receive_batch(out, max, |d| (d.payload, d.metadata.flow.remote, d.metadata.flow.local)).await
    }

    /// Receives up to `max` `(payload, UdpPacketMeta)` datagrams into `out` under a single queue lock
    /// with zero per-packet `Arc` clones.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_with_meta_batch(&self, out: &mut Vec<(Bytes, UdpPacketMeta)>, max: usize) -> Result<usize> {
        self.state.receive_batch(out, max, |d| {
            let UdpIngress { flow, worker } = d.metadata;
            (d.payload, UdpPacketMeta { stack_id: self.routing.stack_id, flow, worker_index: worker })
        }).await
    }

    /// Receives up to `max` `(payload, UdpReply)` datagrams into `out` under a single queue lock.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after the channel has been unbound.
    pub async fn recv_with_reply_batch(&self, out: &mut Vec<(Bytes, UdpReply)>, max: usize) -> Result<usize> {
        self.state.receive_batch(out, max, |d| (d.payload, self.make_reply(d.metadata))).await
    }
}
impl Drop for NetstackUdpChannel {
    fn drop(&mut self) {
        let mut first_unwind = None;
        super::finish_cleanup(&mut first_unwind, || self.state.close(true));
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if self.transparent {
            for &index in &self.worker_indices {
                let _ = self.workers[index].send(ShardCommand::UdpUnbindTransparent { state: Arc::clone(&self.state) });
            }
            if let Some(shard) = self.transparent_shard {
                let shards = &mut registrations.udp_transparent_shards;
                shards.remove(&shard);
                // This binding can only lose channels until the last one drops.
                if shards.len() <= shards.capacity() / 4 { shards.shrink_to_fit(); }
                if shards.is_empty() {
                    registrations.udp_transparent = false;
                }
            } else {
                registrations.udp_transparent = false;
            }
        } else {
            for &index in &self.worker_indices {
                let _ = self.workers[index].send(ShardCommand::UdpUnbind { endpoint: self.local, state: Arc::clone(&self.state) });
            }
            RegistrationTable::remove_endpoint(&mut registrations.udp, &self.local);
        }
        self.registrations.published_change();
        drop(registrations);
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

#[inline]
pub(crate) fn send_udp_datagram(
    context: DatagramSendContext<'_>,
    source: IpEndpoint,
    destination: IpEndpoint,
    payload: Bytes,
) -> Result<()> {
    validate_udp_endpoints(source, destination)?;
    let flow = FlowTuple::new(source, destination);
    let index = context.routing.live_worker_for_flow(flow, context.workers)?;
    enqueue_udp(
        &context.workers[index],
        context.worker_mtus[index].get(),
        context.governor,
        flow,
        payload,
        context.fragment_oversized_udp,
    )
}

pub(crate) fn send_udp_datagram_batch<I>(context: DatagramSendContext<'_>, packets: I) -> Result<usize>
where
    I: IntoIterator<Item = (IpEndpoint, IpEndpoint, Bytes)>,
{
    let target_hint = if context.workers.len() <= 1 {
        BatchTargetHint::SingleWorker
    } else {
        BatchTargetHint::SpreadAcrossWorkers
    };
    enqueue_udp_meta_batch(context, target_hint, packets.into_iter().map(|(source, destination, payload)| {
        validate_udp_endpoints(source, destination)?;
        let flow = FlowTuple::new(source, destination);
        let index = context.routing.live_worker_for_flow(flow, context.workers)?;
        Ok((index, flow, payload))
    }))
}

fn validate_udp_reply(flow: FlowTuple) -> Result<()> {
    // RFC 768 assigns no reply port when the sender omits its source port.
    if flow.remote.port == 0 {
        return Err(Error::new(ErrorKind::InvalidInput, "UDP sender did not provide a reply port"));
    }
    validate_udp_endpoints(flow.local, flow.remote)
}

#[inline]
fn validate_udp_endpoints(source: IpEndpoint, destination: IpEndpoint) -> Result<()> {
    if source.address.is_unspecified() || source.address.is_multicast_or_limited_broadcast() || destination.address.is_unspecified() {
        return Err(Error::from(ErrorKind::AddrNotAvailable));
    }
    if source.address.version() != destination.address.version() {
        return Err(Error::new(ErrorKind::InvalidInput, "UDP source and destination address families must match"));
    }
    Ok(())
}

// Both supported datagram transports have an eight-byte fixed header.
pub(super) fn validate_datagram_size(source: IpAddress, payload: usize, mtu: Option<u16>) -> Result<()> {
    let (ip_header, max_wire) = match source {
        IpAddress::V4(_) => (20, usize::from(u16::MAX)),
        IpAddress::V6(_) => (40, 40 + usize::from(u16::MAX)),
    };
    let wire_len = payload.saturating_add(ip_header + 8);
    if wire_len > max_wire {
        return Err(Error::new(ErrorKind::InvalidInput, "datagram exceeds IP packet size limit"));
    }
    if mtu.is_some_and(|mtu| wire_len > usize::from(mtu)) {
        return Err(Error::new(ErrorKind::InvalidInput, "datagram exceeds device MTU"));
    }
    Ok(())
}

#[inline]
fn udp_required_charge(source: IpAddress, payload_len: usize, mtu: Option<u16>, fragment_oversized: bool) -> Result<usize> {
    if !fragment_oversized {
        validate_datagram_size(source, payload_len, mtu)?;
        return Ok(payload_len.saturating_add(NetstackShard::DATAGRAM_SEND_OVERHEAD));
    }
    udp_required_charge_fragmented(source, payload_len, mtu)
}

#[cold]
fn udp_required_charge_fragmented(source: IpAddress, payload_len: usize, mtu: Option<u16>) -> Result<usize> {
    if let Some(required) = NetstackShard::udp_send_charge_bytes(source, payload_len, mtu, true) {
        return Ok(required);
    }
    let (ip_header, max_wire) = match source {
        IpAddress::V4(_) => (20, usize::from(u16::MAX)),
        IpAddress::V6(_) => (40, 40 + usize::from(u16::MAX)),
    };
    let wire_len = payload_len.saturating_add(ip_header + 8);
    if wire_len > max_wire {
        Err(Error::new(ErrorKind::InvalidInput, "datagram exceeds IP packet size limit"))
    } else {
        Err(Error::new(ErrorKind::InvalidInput, "datagram exceeds device MTU"))
    }
}

#[inline]
fn enqueue_udp(
    worker: &mpsc::UnboundedSender<ShardCommand>,
    mtu: Option<u16>,
    governor: &MemoryGovernor,
    flow: FlowTuple,
    payload: Bytes,
    fragment_oversized: bool,
) -> Result<()> {
    let bytes = udp_charge_bytes(mtu, flow, payload.len(), fragment_oversized)?;
    let memory = governor.try_charge(bytes).map_err(|_| Error::from(ErrorKind::WouldBlock))?;
    let payload = compact_bytes(payload);
    worker.send(ShardCommand::UdpSend { flow, payload, memory }).map_err(|_| Error::from(ErrorKind::BrokenPipe))
}

fn udp_charge_bytes(
    mtu: Option<u16>,
    flow: FlowTuple,
    len: usize,
    fragment_oversized: bool,
) -> Result<usize> {
    if fragment_oversized {
        let required = udp_required_charge_fragmented(flow.local.address, len, mtu)?;
        Ok(required.max(len.saturating_add(std::mem::size_of::<ShardCommand>())))
    } else {
        validate_datagram_size(flow.local.address, len, mtu)?;
        Ok(datagram_charge_bytes(len))
    }
}

const MAX_BATCH_CHUNK_PACKETS: usize = 64;
const MAX_BATCH_CHUNK_BYTES: usize = 128 * 1024;
const UDP_BATCH_SLOT_BYTES: usize = std::mem::size_of::<(FlowTuple, Bytes)>();
const UDP_BATCH_CMD_BYTES: usize = std::mem::size_of::<ShardCommand>();

#[derive(Clone, Copy, Eq, PartialEq)]
enum BatchTargetHint {
    SingleWorker,
    SpreadAcrossWorkers,
}

pub(crate) struct UdpBatch {
    pub(crate) packets: Vec<(FlowTuple, Bytes)>,
    pub(crate) memory: MemoryCharge,
}

struct BatchBudget {
    charge: MemoryCharge,
    spare: usize,
}

impl BatchBudget {
    #[inline]
    fn chunk_bytes(per_item_est: usize, target_packets: usize) -> usize {
        let per_item = per_item_est.max(1);
        let cap = (MAX_BATCH_CHUNK_BYTES / per_item).max(1);
        let count = target_packets.clamp(1, MAX_BATCH_CHUNK_PACKETS).min(cap);
        per_item.saturating_mul(count)
    }

    #[inline(never)]
    fn new_for_first(
        governor: &MemoryGovernor,
        exact_first: usize,
        per_item_est: usize,
        hint_packets: usize,
        extra_cmds: usize,
    ) -> Result<Self> {
        let chunk = if hint_packets > 1 {
            Self::chunk_bytes(per_item_est, hint_packets)
                .saturating_add(UDP_BATCH_CMD_BYTES.saturating_mul(extra_cmds.saturating_add(1)))
                .max(exact_first)
        } else {
            exact_first
        };
        let (charge, reserved) = if chunk > exact_first {
            if let Ok(charge) = governor.try_charge(chunk) {
                (charge, chunk)
            } else {
                let charge = governor.try_charge(exact_first).map_err(|_| Error::from(ErrorKind::WouldBlock))?;
                (charge, exact_first)
            }
        } else {
            let charge = governor.try_charge(exact_first).map_err(|_| Error::from(ErrorKind::WouldBlock))?;
            (charge, exact_first)
        };
        Ok(Self { charge, spare: reserved - exact_first })
    }

    #[inline]
    fn consume(&mut self, exact: usize, per_item_est: usize, remaining_hint: usize) -> Result<()> {
        if self.spare >= exact {
            self.spare -= exact;
            return Ok(());
        }
        self.grow_and_consume(exact, per_item_est, remaining_hint)
    }

    #[cold]
    #[inline(never)]
    fn grow_and_consume(&mut self, exact: usize, per_item_est: usize, remaining_hint: usize) -> Result<()> {
        let deficit = exact - self.spare;
        let extra = if remaining_hint > 1 {
            Self::chunk_bytes(per_item_est, remaining_hint - 1)
        } else {
            0
        };
        if extra > 0 && self.charge.try_grow(deficit.saturating_add(extra)).is_ok() {
            self.spare = extra;
            return Ok(());
        }
        self.charge.try_grow(deficit).map_err(|_| Error::from(ErrorKind::WouldBlock))?;
        self.spare = 0;
        Ok(())
    }

    #[inline]
    fn take_extra_slots(&mut self, desired_extra_slots: usize) -> usize {
        if desired_extra_slots == 0 || self.spare < UDP_BATCH_SLOT_BYTES {
            return 0;
        }
        let affordable = (self.spare / UDP_BATCH_SLOT_BYTES).min(desired_extra_slots);
        self.spare -= affordable * UDP_BATCH_SLOT_BYTES;
        affordable
    }

    #[inline(never)]
    fn finish_single(mut self) -> MemoryCharge {
        if self.spare > 0 {
            self.charge.shrink(self.spare);
        }
        self.charge
    }
}

struct StagedBucket {
    worker_index: usize,
    packets: Vec<(FlowTuple, Bytes)>,
    charged_slots: usize,
    charged_bytes: usize,
}

impl StagedBucket {
    #[inline(never)]
    fn new(
        worker_index: usize,
        flow: FlowTuple,
        payload: Bytes,
        required: usize,
        desired_slots: usize,
        budget: &mut BatchBudget,
    ) -> Self {
        let extra_slots = budget.take_extra_slots(desired_slots.saturating_sub(1));
        let alloc_slots = 1 + extra_slots;
        let mut packets = Vec::new();
        packets.reserve_exact(alloc_slots);
        packets.push((flow, compact_bytes(payload)));
        let charged_bytes = UDP_BATCH_CMD_BYTES
            .saturating_add(alloc_slots.saturating_mul(UDP_BATCH_SLOT_BYTES))
            .saturating_add(required);
        Self { worker_index, packets, charged_slots: alloc_slots, charged_bytes }
    }

    #[inline]
    fn push(
        &mut self,
        flow: FlowTuple,
        payload: Bytes,
        required: usize,
        remaining_hint: usize,
        budget: &mut BatchBudget,
    ) -> std::result::Result<(), Bytes> {
        if self.packets.len() < self.packets.capacity() && budget.spare >= required {
            budget.spare -= required;
            self.charged_bytes = self.charged_bytes.saturating_add(required);
            self.packets.push((flow, compact_bytes(payload)));
            return Ok(());
        }
        self.push_slow(flow, payload, required, remaining_hint, budget)
    }

    #[cold]
    #[inline(never)]
    fn push_slow(
        &mut self,
        flow: FlowTuple,
        payload: Bytes,
        required: usize,
        remaining_hint: usize,
        budget: &mut BatchBudget,
    ) -> std::result::Result<(), Bytes> {
        let need_slot = self.packets.len() == self.packets.capacity();
        let per_item_est = required.saturating_add(UDP_BATCH_SLOT_BYTES);
        let exact = required.saturating_add(usize::from(need_slot) * UDP_BATCH_SLOT_BYTES);
        if budget.consume(exact, per_item_est, remaining_hint).is_err() {
            return Err(payload);
        }
        let mut grow_slots = usize::from(need_slot);
        if need_slot {
            let target = if remaining_hint > 0 {
                remaining_hint
            } else {
                self.packets.len().max(1)
            };
            let desired_extra = target.clamp(1, MAX_BATCH_CHUNK_PACKETS).saturating_sub(1);
            grow_slots += budget.take_extra_slots(desired_extra);
            self.packets.reserve_exact(grow_slots);
            self.charged_slots = self.charged_slots.saturating_add(grow_slots);
        }
        self.charged_bytes = self
            .charged_bytes
            .saturating_add(required)
            .saturating_add(grow_slots.saturating_mul(UDP_BATCH_SLOT_BYTES));
        self.packets.push((flow, compact_bytes(payload)));
        Ok(())
    }

    #[inline(never)]
    fn trim_slack(&mut self, budget: &mut BatchBudget) {
        if self.packets.capacity() >= self.packets.len().saturating_mul(2).max(2) {
            self.release_unused_slots(budget);
        }
    }

    fn release_unused_slots(&mut self, budget: &mut BatchBudget) {
        if self.charged_slots <= self.packets.len() {
            return;
        }
        self.packets.shrink_to_fit();
        let kept = self.packets.capacity().min(self.charged_slots);
        let freed = self.charged_slots.saturating_sub(kept).saturating_mul(UDP_BATCH_SLOT_BYTES);
        self.charged_slots = kept;
        self.charged_bytes = self.charged_bytes.saturating_sub(freed);
        budget.spare = budget.spare.saturating_add(freed);
    }
}

#[inline]
fn stage_next_datagram(
    first: &mut StagedBucket,
    others: &mut Vec<StagedBucket>,
    budget: &mut BatchBudget,
    item: (usize, FlowTuple, Bytes),
    required: usize,
    remaining_hint: usize,
    workers: usize,
) -> std::result::Result<(), Bytes> {
    let (index, flow, payload) = item;
    if index == first.worker_index {
        return first.push(flow, payload, required, remaining_hint, budget);
    }
    if let Some(bucket) = others.iter_mut().find(|bucket| bucket.worker_index == index) {
        return bucket.push(flow, payload, required, remaining_hint, budget);
    }
    let per_item = required.saturating_add(UDP_BATCH_SLOT_BYTES);
    let exact = UDP_BATCH_CMD_BYTES.saturating_add(per_item);
    if budget.consume(exact, per_item, remaining_hint).is_err() {
        return Err(payload);
    }
    let slots = remaining_hint.div_ceil(workers).clamp(1, MAX_BATCH_CHUNK_PACKETS);
    others.push(StagedBucket::new(index, flow, payload, required, slots, budget));
    Ok(())
}

type PublicationSlot = Arc<Mutex<Option<UdpBatch>>>;

pub(crate) enum UdpCommandBatch {
    Single(UdpBatch),
    Published(PublicationSlot),
}

impl UdpCommandBatch {
    pub(crate) fn into_batch(self) -> Option<UdpBatch> {
        match self {
            Self::Single(batch) => Some(batch),
            Self::Published(slot) => slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take(),
        }
    }
}

fn enqueue_udp_meta_batch(
    context: DatagramSendContext<'_>,
    target_hint: BatchTargetHint,
    packets: impl Iterator<Item = Result<(usize, FlowTuple, Bytes)>>,
) -> Result<usize> {
    let worker_count = context.workers.len().max(1);
    let (lower_hint, upper_hint) = packets.size_hint();
    let mut remaining_hint = if lower_hint > 0 { lower_hint } else { upper_hint.unwrap_or(0) };
    let mut active: Option<(BatchBudget, StagedBucket)> = None;
    let mut others: Vec<StagedBucket> = Vec::new();
    let mut count = 0_usize;

    for item in packets {
        let (index, flow, payload) = item?;
        let Some(mtu) = context.worker_mtus.get(index) else {
            return Err(Error::new(ErrorKind::InvalidInput, "UDP reply metadata worker index out of bounds"));
        };
        let required = udp_required_charge(flow.local.address, payload.len(), mtu.get(), context.fragment_oversized_udp)?;
        let per_item_est = required.saturating_add(UDP_BATCH_SLOT_BYTES);
        match &mut active {
            None => {
                let desired_slots = match target_hint {
                    BatchTargetHint::SingleWorker => remaining_hint.clamp(1, MAX_BATCH_CHUNK_PACKETS),
                    BatchTargetHint::SpreadAcrossWorkers => remaining_hint.div_ceil(worker_count).clamp(1, MAX_BATCH_CHUNK_PACKETS),
                };
                let exact_first = UDP_BATCH_CMD_BYTES.saturating_add(per_item_est);
                let extra_cmds = if target_hint == BatchTargetHint::SpreadAcrossWorkers {
                    worker_count.min(remaining_hint).saturating_sub(1)
                } else {
                    0
                };
                let mut budget = BatchBudget::new_for_first(
                    context.governor, exact_first, per_item_est, remaining_hint, extra_cmds,
                )?;
                let bucket = StagedBucket::new(index, flow, payload, required, desired_slots, &mut budget);
                active = Some((budget, bucket));
            }
            Some((budget, first)) => {
                if let Err(payload) = stage_next_datagram(
                    first, &mut others, budget, (index, flow, payload), required, remaining_hint, worker_count,
                ) {
                    // Forecasts can overestimate both batch length and per-worker demand.
                    // Only recycle capacity after the real allocation has been released.
                    let before = budget.spare;
                    first.release_unused_slots(budget);
                    for bucket in &mut others {
                        bucket.release_unused_slots(budget);
                    }
                    if budget.spare == before {
                        return Err(Error::from(ErrorKind::WouldBlock));
                    }
                    stage_next_datagram(first, &mut others, budget, (index, flow, payload), required, 0, worker_count)
                        .map_err(|_| Error::from(ErrorKind::WouldBlock))?;
                }
            }
        }
        remaining_hint = remaining_hint.saturating_sub(1);
        count += 1;
    }

    let Some((mut budget, mut first_bucket)) = active else { return Ok(0) };
    if others.is_empty() {
        first_bucket.trim_slack(&mut budget);
        let memory = budget.finish_single();
        let batch = UdpBatch { packets: first_bucket.packets, memory };
        context.workers[first_bucket.worker_index]
            .send(ShardCommand::UdpSendBatch(UdpCommandBatch::Single(batch)))
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
    } else {
        first_bucket.trim_slack(&mut budget);
        for bucket in &mut others {
            bucket.trim_slack(&mut budget);
        }
        let mut ready = Vec::with_capacity(others.len() + 1);
        let first_mem = budget.charge.split(first_bucket.charged_bytes)
            .ok_or_else(|| Error::from(ErrorKind::WouldBlock))?;
        ready.push((first_bucket.worker_index, UdpBatch { packets: first_bucket.packets, memory: first_mem }));
        for bucket in others {
            let mem = budget.charge.split(bucket.charged_bytes)
                .ok_or_else(|| Error::from(ErrorKind::WouldBlock))?;
            ready.push((bucket.worker_index, UdpBatch { packets: bucket.packets, memory: mem }));
        }
        // Any remaining spare bytes on `budget.charge` are released cleanly on drop.
        drop(budget);
        publish_udp_batches(context.workers, ready)?;
    }
    Ok(count)
}

#[inline(never)]
fn publish_udp_batches(
    workers: &[mpsc::UnboundedSender<ShardCommand>],
    batches: Vec<(usize, UdpBatch)>,
) -> Result<()> {
    if batches.iter().any(|(index, _)| workers[*index].is_closed()) {
        return Err(Error::from(ErrorKind::BrokenPipe));
    }
    // A token retains only its own target. The last local reference to a
    // discarded token must outlive every gate, since a refund may wake an application task.
    let slots: Vec<PublicationSlot> = batches.iter().map(|_| Arc::new(Mutex::new(None))).collect();
    let mut gates: Vec<_> = slots.iter().map(|slot| {
        slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }).collect();
    for ((worker, _), slot) in batches.iter().zip(&slots) {
        let token = UdpCommandBatch::Published(Arc::clone(slot));
        workers[*worker].send(ShardCommand::UdpSendBatch(token))
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
    }
    for (gate, (_, batch)) in gates.iter_mut().zip(batches) { **gate = Some(batch); }
    drop(gates);
    Ok(())
}

/// Replies to a received ICMP/ICMPv6 message using its captured destination as source
/// and its ingress worker queue as the egress route.
#[derive(Clone)]
pub struct IcmpReply {
    metadata: IcmpMetadata,
    worker: mpsc::UnboundedSender<ShardCommand>,
    worker_index: usize,
    worker_mtus: Arc<Vec<DeviceMtu>>,
    governor: MemoryGovernor,
}

impl IcmpReply {
    #[must_use] pub const fn metadata(&self) -> &IcmpMetadata { &self.metadata }
    /// The remote sender address of the captured ICMP message.
    #[must_use] pub const fn remote_address(&self) -> IpAddress { self.metadata.source.address }
    /// The destination address of the captured ICMP message.
    #[must_use] pub const fn local_address(&self) -> IpAddress { self.metadata.destination.address }
    /// Index of the worker queue that delivered this ICMP message.
    #[must_use] pub const fn ingress_queue_index(&self) -> usize { self.worker_index }

    /// Enqueues an ICMP/ICMPv6 reply from the captured destination back to the original sender.
    ///
    /// # Errors
    /// Returns `AddrNotAvailable` for unusable addresses, `InvalidInput` on size/MTU overflow,
    /// `WouldBlock` on budget exhaustion, or `BrokenPipe` if the ingress worker stopped.
    pub fn send(&self, message_type: u8, code: u8, rest_of_header: [u8; 4], payload: Bytes) -> Result<()> {
        let source = self.metadata.destination.address;
        let destination = self.metadata.source.address;
        self.validate_reply_addresses()?;
        enqueue_icmp(
            &self.worker,
            self.worker_mtus[self.worker_index].get(),
            &self.governor,
            IcmpPacketOut { source, destination, message_type, code, rest_of_header, payload },
        )
    }

    fn validate_reply_addresses(&self) -> Result<()> {
        let peer = self.remote_address();
        if peer.is_multicast_or_limited_broadcast() { return Err(Error::from(ErrorKind::AddrNotAvailable)); }
        validate_icmp_addresses(self.local_address(), peer)
    }

    /// Convenience helper that validates an Echo Request (`ICMPv4` 8/0 or `ICMPv6` 128/0) and
    /// sends the matching Echo Reply with the same identifier/sequence and `body`.
    ///
    /// # Errors
    /// Returns `InvalidInput` if the captured message is not an Echo Request or exceeds MTU,
    /// `AddrNotAvailable` for unusable addresses, `WouldBlock` on budget exhaustion, or `BrokenPipe` if stopped.
    pub fn reply_echo(&self, body: Bytes) -> Result<()> {
        let Some(spec) = build_icmp_echo_reply(
            self.metadata.source.address,
            self.metadata.destination.address,
            self.metadata.message_type,
            self.metadata.code,
            self.metadata.rest_of_header,
            &[],
        ) else {
            self.validate_reply_addresses()?;
            return Err(Error::new(ErrorKind::InvalidInput, "captured ICMP packet is not a valid unicast echo request"));
        };
        self.send(spec.message_type, spec.code, spec.rest_of_header, body)
    }
}

pub(crate) struct IcmpPacketOut {
    pub source: IpAddress,
    pub destination: IpAddress,
    pub message_type: u8,
    pub code: u8,
    pub rest_of_header: [u8; 4],
    pub payload: Bytes,
}

pub(crate) fn send_icmp_datagram(context: DatagramSendContext<'_>, packet: IcmpPacketOut) -> Result<()> {
    validate_icmp_addresses(packet.source, packet.destination)?;
    let flow = FlowTuple::new(IpEndpoint::new(packet.source, 0), IpEndpoint::new(packet.destination, 0));
    let index = context.routing.live_worker_for_flow(flow, context.workers)?;
    enqueue_icmp(&context.workers[index], context.worker_mtus[index].get(), context.governor, packet)
}

fn validate_icmp_addresses(source: IpAddress, destination: IpAddress) -> Result<()> {
    if source.is_unspecified() || source.is_multicast_or_limited_broadcast() || destination.is_unspecified() {
        return Err(Error::from(ErrorKind::AddrNotAvailable));
    }
    if source.version() != destination.version() {
        return Err(Error::new(ErrorKind::InvalidInput, "ICMP source and destination address families must match"));
    }
    Ok(())
}

pub(super) fn validate_icmp_size(source: IpAddress, message_type: u8, code: u8, rest: [u8; 4], body_len: usize, mtu: Option<u16>) -> Result<usize> {
    let extra = weneed_netstack_proto::wire::transport::icmp_send_extra_bytes(source, message_type, rest, body_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ICMPv6 message must end after its checksum"))?;
    let wire_len = weneed_netstack_proto::wire::transport::icmp_send_packet_len(source, message_type, code, rest, body_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ICMP exceeds IP packet size limit"))?;
    if mtu.is_some_and(|mtu| wire_len > usize::from(mtu)) {
        return Err(Error::new(ErrorKind::InvalidInput, "datagram exceeds device MTU"));
    }
    Ok(body_len.saturating_add(extra))
}

fn enqueue_icmp(
    worker: &mpsc::UnboundedSender<ShardCommand>,
    mtu: Option<u16>,
    governor: &MemoryGovernor,
    packet: IcmpPacketOut,
) -> Result<()> {
    let charged = validate_icmp_size(packet.source, packet.message_type, packet.code, packet.rest_of_header, packet.payload.len(), mtu)?;
    let memory = reserve_datagram_send(governor, charged)?;
    let payload = compact_bytes(packet.payload);
    worker.send(ShardCommand::IcmpSend {
        source: packet.source,
        destination: packet.destination,
        message_type: packet.message_type,
        code: packet.code,
        rest_of_header: packet.rest_of_header,
        payload,
        memory,
    }).map_err(|_| Error::from(ErrorKind::BrokenPipe))
}

pub struct NetstackIcmpChannel {
    pub(crate) local: IpAddress,
    pub(crate) transparent: bool,
    pub(crate) state: Arc<DatagramState<IcmpIngress>>,
    pub(crate) workers: Arc<Vec<mpsc::UnboundedSender<ShardCommand>>>,
    pub(crate) worker_mtus: Arc<Vec<DeviceMtu>>,
    pub(crate) governor: MemoryGovernor,
    pub(crate) registrations: SharedRegistrations,
    pub(crate) routing: Arc<NetifRouting>,
    pub(crate) worker_indices: Vec<usize>,
}
impl NetstackIcmpChannel {
    #[must_use] pub const fn is_transparent(&self) -> bool { self.transparent }

    #[inline]
    fn send_context(&self) -> DatagramSendContext<'_> {
        DatagramSendContext {
            workers: &self.workers,
            worker_mtus: &self.worker_mtus,
            governor: &self.governor,
            routing: &self.routing,
            fragment_oversized_udp: false,
        }
    }

    /// # Errors
    /// Returns `AddrNotAvailable` for an unspecified endpoint or a multicast/broadcast source, `InvalidInput` on address-family
    /// mismatch or a size beyond the IP/MTU limit, `WouldBlock` when the shared memory budget is exhausted, or `BrokenPipe` when the
    /// selected worker has stopped.
    pub fn send_to(&self, destination: IpAddress, message_type: u8, code: u8,
        rest_of_header: [u8; 4], payload: Bytes,
    ) -> Result<()> {
        self.send_from(self.local, destination, message_type, code, rest_of_header, payload)
    }

    /// Sends an ICMP/ICMPv6 message from an explicit unicast source address (for TUN ping/reject replies).
    ///
    /// # Errors
    /// Returns `AddrNotAvailable` for unusable addresses, `InvalidInput` on family/size/MTU violations,
    /// `WouldBlock` on budget exhaustion, or `BrokenPipe` when the selected worker has stopped.
    pub fn send_from(&self, source: IpAddress, destination: IpAddress, message_type: u8, code: u8,
        rest_of_header: [u8; 4], payload: Bytes,
    ) -> Result<()> {
        send_icmp_datagram(
            self.send_context(),
            IcmpPacketOut { source, destination, message_type, code, rest_of_header, payload },
        )
    }

    /// # Errors
    /// Returns `BrokenPipe` after shutdown.
    pub async fn recv(&self) -> Result<(IcmpMetadata, Bytes)> {
        let datagram = self.state.receive().await?;
        Ok((datagram.metadata.metadata, datagram.payload))
    }

    /// Receives an ICMP/ICMPv6 message together with an `IcmpReply` bound to its ingress queue.
    ///
    /// # Errors
    /// Returns `BrokenPipe` after shutdown.
    pub async fn recv_with_reply(&self) -> Result<(Bytes, IcmpReply)> {
        let datagram = self.state.receive().await?;
        let IcmpIngress { metadata, worker } = datagram.metadata;
        let reply = IcmpReply {
            metadata,
            worker: self.workers[worker].clone(),
            worker_index: worker,
            worker_mtus: Arc::clone(&self.worker_mtus),
            governor: self.governor.clone(),
        };
        Ok((datagram.payload, reply))
    }
}
impl Drop for NetstackIcmpChannel {
    fn drop(&mut self) {
        let mut first_unwind = None;
        super::finish_cleanup(&mut first_unwind, || self.state.close(true));
        if self.transparent {
            let mut registrations = RegistrationTable::lock(&self.registrations);
            for &index in &self.worker_indices {
                let _ = self.workers[index].send(ShardCommand::IcmpUnbindTransparent { state: Arc::clone(&self.state) });
            }
            registrations.icmp_transparent = false;
        } else {
            for &index in &self.worker_indices {
                let _ = self.workers[index].send(ShardCommand::IcmpUnbind { state: Arc::clone(&self.state) });
            }
        }
        self.registrations.published_change();
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

fn reserve_datagram_send(governor: &MemoryGovernor, payload_len: usize) -> Result<MemoryCharge> {
    governor.try_charge(datagram_charge_bytes(payload_len)).map_err(|_| Error::from(ErrorKind::WouldBlock))
}

fn datagram_charge_bytes(payload_len: usize) -> usize {
    let overhead = std::mem::size_of::<ShardCommand>().max(NetstackShard::DATAGRAM_SEND_OVERHEAD);
    payload_len.saturating_add(overhead)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn zero_datagram_queue_limit_keeps_no_udp_or_icmp_record() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use weneed_netstack_proto::{ShardConfig, fingerprint::TcpFingerprintProfile};
        let mut counts = Vec::new();
        let mut charges = Vec::new();
        for limit in [0, 1] {
            let (left, right) = MemoryPacketDevice::channels(1);
            let mut sender = ShardedNetstack::from_devices(ShardConfig::default(), left).unwrap();
            let config = ShardConfig { max_queued_datagrams: limit, ..ShardConfig::default() };
            let mut receiver = ShardedNetstack::from_devices(config, right).unwrap();
            let from = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 41000);
            let to = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 41001);
            let udp = receiver.bind_udp(to).unwrap();
            let icmp = receiver.bind_icmp(to.address).unwrap();
            let profile = TcpFingerprintProfile::default();
            let listener = receiver.listen(to, profile).unwrap();
            for _ in 0..2 {
                sender.send_udp_from(from, to, Bytes::from_static(b"udp")).unwrap();
                sender.send_icmp_from(from.address, to.address, 0, 0, [0; 4], Bytes::from_static(b"icmp")).unwrap();
            }
            // This handshake traverses the same FIFO memory link behind the four messages.
            let (tx, rx) = tokio::join!(sender.connect(from, to, profile), listener.accept());
            let streams = (tx.unwrap(), rx.unwrap());
            counts.push((udp.state.lock().queue.len(), icmp.state.lock().queue.len()));
            charges.push((udp.state.lock().memory.reserved(), icmp.state.lock().memory.reserved()));
            drop(streams);
            drop(listener);
            drop(udp);
            drop(icmp);
            receiver.shutdown().await;
            sender.shutdown().await;
            assert_eq!(receiver.budget_snapshot().unwrap().0, 0);
            assert_eq!(sender.budget_snapshot().unwrap().0, 0);
        }
        assert_eq!(counts, [(0, 0), (1, 1)]);
        assert_eq!(charges[0], (0, 0));
        assert!(charges[1].0 > 0 && charges[1].1 > 0);
    }

    #[tokio::test(start_paused = true)]
    async fn live_mobile_sockets_release_sparse_slots_on_either_side_of_an_idle_sweep() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use weneed_netstack_proto::ShardConfig;
        let cfg = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut sender = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
        let mut receiver = ShardedNetstack::from_devices(cfg, right).unwrap();
        let from = IpAddress::V4([192,0,2,1]);
        let to = IpAddress::V4([192,0,2,2]);
        let local = IpEndpoint::new(to, 40002);
        let udp = receiver.bind_udp(local).unwrap();
        let icmp = receiver.bind_icmp(to).unwrap();
        for value in 0..192u8 {
            let body = Bytes::copy_from_slice(&[value]);
            sender.send_udp_from(IpEndpoint::new(from, 40001), local, body.clone()).unwrap();
            sender.send_icmp_from(from, to, 0, 0, [0; 4], body).unwrap();
        }
        for _ in 0..1024 {
            if udp.state.lock().queue.len() == 192 && icmp.state.lock().queue.len() == 192 { break; }
            tokio::task::yield_now().await;
        }
        assert_eq!((udp.state.lock().queue.len(), icmp.state.lock().queue.len()), (192, 192));
        let mut seen = Vec::new();
        assert_eq!(udp.recv_batch(&mut seen, 191).await.unwrap(), 191);
        for value in 0..191u8 { assert_eq!(seen[usize::from(value)].0.as_ref(), [value]); }
        tokio::time::advance(Duration::from_millis(300)).await;
        receiver.active_flow_count().await.unwrap();
        assert_eq!(udp.state.lock().queue_activity, DatagramActivity::Idle);
        for value in 0..191u8 { assert_eq!(icmp.recv().await.unwrap().1.as_ref(), [value]); }
        let retained = (udp.state.lock().queue.capacity(), icmp.state.lock().queue.capacity());
        assert_eq!(udp.recv_from().await.unwrap().0.as_ref(), [191]);
        assert_eq!(icmp.recv().await.unwrap().1.as_ref(), [191]);
        sender.send_udp_from(IpEndpoint::new(from,40001), local, Bytes::from_static(b"more")).unwrap();
        assert_eq!(udp.recv_from().await.unwrap().0.as_ref(), b"more");
        receiver.shutdown().await;
        sender.shutdown().await;
        assert_eq!(receiver.budget_snapshot().unwrap().0, 0);
        assert_eq!(retained, (1, 1));
    }

    #[tokio::test]
    async fn closed_datagram_receivers_reclaim_descriptor_capacity_with_one_record_left() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use weneed_netstack_proto::{ShardConfig, budget::NetstackBudgetConfig};
        let cfg = ShardConfig {
            budget: NetstackBudgetConfig::mobile(),
            ..ShardConfig::default()
        };
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut sender = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
        let mut receiver = ShardedNetstack::from_devices(cfg, right).unwrap();
        let from = IpAddress::V4([192, 0, 2, 1]);
        let to = IpAddress::V4([192, 0, 2, 2]);
        let local = IpEndpoint::new(to, 40002);
        let udp = receiver.bind_udp(local).unwrap();
        let icmp = receiver.bind_icmp(to).unwrap();
        for value in 0..192u8 {
            let payload = Bytes::copy_from_slice(&[value]);
            sender
                .send_udp_from(IpEndpoint::new(from, 40001), local, payload.clone())
                .unwrap();
            sender
                .send_icmp_from(from, to, 0, 0, [0; 4], payload)
                .unwrap();
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while udp.state.lock().queue.len() != 192 || icmp.state.lock().queue.len() != 192 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        receiver.shutdown().await;
        sender.shutdown().await;
        let before = (
            udp.state.lock().queue.capacity(),
            icmp.state.lock().queue.capacity(),
        );
        let mut seen = Vec::new();
        assert_eq!(udp.recv_batch(&mut seen, 191).await.unwrap(), 191);
        for value in 0..191u8 {
            assert_eq!(seen[usize::from(value)].0.as_ref(), [value]);
            assert_eq!(icmp.recv().await.unwrap().1.as_ref(), [value]);
        }
        let slots = (
            udp.state.lock().queue.capacity(),
            icmp.state.lock().queue.capacity(),
        );
        let bytes = (
            slots.0 * std::mem::size_of::<Datagram<UdpIngress>>(),
            slots.1 * std::mem::size_of::<Datagram<IcmpIngress>>(),
        );
        println!(
            "UDP/ICMP before_slots={before:?} remaining=(1,1) retained_slots={slots:?} descriptor_bytes={bytes:?} remaining_charge={}",
            receiver.budget_snapshot().unwrap().0
        );
        assert_eq!(udp.recv_from().await.unwrap().0.as_ref(), [191]);
        assert_eq!(icmp.recv().await.unwrap().1.as_ref(), [191]);
        assert_eq!(
            udp.recv_from().await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(icmp.recv().await.unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(receiver.budget_snapshot().unwrap().0, 0);
        assert_eq!(slots, (1, 1));
    }

    use super::*;
    use std::ops::Not;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ObservedPacket {
        payload: [u8; 1],
        state: Arc<DatagramState<IpEndpoint>>,
        released_after_unlock: Arc<AtomicBool>,
    }

    impl AsRef<[u8]> for ObservedPacket {
        fn as_ref(&self) -> &[u8] { &self.payload }
    }

    impl Drop for ObservedPacket {
        fn drop(&mut self) {
            self.released_after_unlock.store(self.state.inner.try_lock().is_ok(), Ordering::Relaxed);
        }
    }

    fn observed_datagram(state: &Arc<DatagramState<IpEndpoint>>, source: IpEndpoint, released_after_unlock: &Arc<AtomicBool>) -> Datagram<IpEndpoint> {
        Datagram::new(source, Bytes::from_owner(ObservedPacket {
            payload: [1], state: Arc::clone(state), released_after_unlock: Arc::clone(released_after_unlock),
        }))
    }

    #[test]
    fn rejected_batch_releases_packet_owners_after_unlocking() {
        let now = Instant::now();
        let source = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 53);
        let mut released_after_unlock = [false; 2];
        for (index, closed) in [true, false].into_iter().enumerate() {
            let governor = MemoryGovernor::new(1024 * 1024);
            let state = Arc::new(DatagramState::new(&governor));
            let mut batch = Vec::new();
            if closed {
                state.close(false);
            } else {
                for _ in 1..MAX_QUEUED_DATAGRAMS {
                    state.push(Datagram::new(source, Bytes::from_static(b"queued")), now);
                }
                batch.push(Datagram::new(source, Bytes::from_static(b"last accepted")));
            }
            let released = Arc::new(AtomicBool::new(false));
            batch.push(observed_datagram(&state, source, &released));
            state.push_batch(&mut batch, now);
            assert!(batch.is_empty());
            released_after_unlock[index] = released.load(Ordering::Relaxed);
            assert_eq!(state.lock().queue.len(), if closed { 0 } else { MAX_QUEUED_DATAGRAMS });
        }
        assert_eq!(released_after_unlock, [true, true]);
    }

    #[test]
    fn packet_owner_drop_stays_unlocked_during_new_enqueue_and_budget_rejection() {
        let arrived = Instant::now();
        let source = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 53);
        let overhead = std::mem::size_of::<Datagram<IpEndpoint>>();
        let mut released_after_unlock = [false; 4];
        for (index, (batch, fits)) in [(false, false), (true, false), (false, true), (true, true)].into_iter().enumerate() {
            let governor = MemoryGovernor::new(overhead + usize::from(fits));
            let state = Arc::new(DatagramState::new(&governor));
            let released = Arc::new(AtomicBool::new(false));
            let datagram = observed_datagram(&state, source, &released);
            if batch {
                let mut packets = vec![datagram];
                if !fits { packets.push(Datagram::new(source, Bytes::new())); }
                state.push_batch(&mut packets, arrived);
                assert!(packets.is_empty());
            } else {
                state.push(datagram, arrived);
            }
            let queue = state.lock();
            assert_eq!(queue.queue.len(), usize::from(fits || batch));
            if let Some(delivered) = queue.queue.front() {
                let expected: &[u8] = if fits { &[1] } else { &[] };
                assert_eq!(delivered.payload.as_ref(), expected);
                assert_eq!(governor.used(), delivered.queued_bytes());
            }
            released_after_unlock[index] = released.load(Ordering::Relaxed);
        }
        assert_eq!(released_after_unlock, [true; 4]);
    }

    #[test]
    fn recompacting_queued_packets_releases_previous_owners_after_unlocking() {
        let now = Instant::now();
        let source = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 53);
        let governor = MemoryGovernor::new(4 * 1024);
        let state = Arc::new(DatagramState::new(&governor));
        let mut context = Context::from_waker(Waker::noop());
        state.push(Datagram::new(source, Bytes::from_static(b"warmup")), now);
        assert!(Pin::new(&mut state.receive()).poll(&mut context).is_ready());
        let mut waiting = state.receive();
        assert!(Pin::new(&mut waiting).poll(&mut context).is_pending());

        let released = Arc::new(AtomicBool::new(false));
        state.push(observed_datagram(&state, source, &released), now);
        for _ in 1..MIN_STALLED_DATAGRAMS {
            state.push(Datagram::new(source, Bytes::from_static(b"queued")), now);
        }
        assert!(!state.lock().compact_payloads);
        state.push(Datagram::new(source, Bytes::from_static(b"new")), now + DATAGRAM_READ_STALL);
        assert!(released.load(Ordering::Relaxed), "the old packet owner observed the queue lock");
        assert!(matches!(Pin::new(&mut waiting).poll(&mut context), Poll::Ready(Ok(datagram))
            if datagram.payload.as_ref() == [1] && datagram.metadata == source));
        assert_eq!(state.lock().queue.len(), MIN_STALLED_DATAGRAMS);
    }

    #[test]
    fn datagram_repoll_retires_the_previous_waker_after_unlocking() {
        struct Probe(Arc<DatagramState<IpEndpoint>>, Arc<AtomicBool>);
        #[allow(clippy::manual_noop_waker)]
        impl std::task::Wake for Probe { fn wake(self: Arc<Self>) {} }
        impl Drop for Probe {
            fn drop(&mut self) { self.1.store(self.0.inner.try_lock().is_ok(), Ordering::Relaxed); }
        }

        let state = Arc::new(DatagramState::new(&MemoryGovernor::new(4096)));
        let retired_unlocked = Arc::new(AtomicBool::new(false));
        let mut receive = state.receive();
        let waker = Waker::from(Arc::new(Probe(Arc::clone(&state), Arc::clone(&retired_unlocked))));
        assert!(Pin::new(&mut receive).poll(&mut Context::from_waker(&waker)).is_pending());
        drop(waker);
        assert!(Pin::new(&mut receive).poll(&mut Context::from_waker(Waker::noop())).is_pending());
        assert!(retired_unlocked.load(Ordering::Relaxed));
    }

    #[test]
    fn queued_udp_and_icmp_do_not_retain_the_callers_pool() {
        struct Pool(Vec<u8>, Arc<AtomicBool>);
        impl AsRef<[u8]> for Pool { fn as_ref(&self) -> &[u8] { &self.0 } }
        impl Drop for Pool { fn drop(&mut self) { self.1.store(true, Ordering::Release); } }

        let governor = MemoryGovernor::new(4096);
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 1234);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 53);
        let (worker, mut commands) = mpsc::unbounded_channel();
        let icmp = NetstackIcmpChannel {
            local: local.address, transparent: false, state: Arc::new(DatagramState::new(&governor)),
            workers: Arc::new(vec![worker.clone()]), worker_mtus: Arc::new(vec![DeviceMtu::new(None)]),
            governor: governor.clone(), registrations: SharedRegistrations::default(),
            routing: Arc::new(NetifRouting::wildcard(1)), worker_indices: vec![0],
        };
        for send_udp in [true, false] {
            let retired = Arc::new(AtomicBool::new(false));
            let payload = Bytes::from_owner(Pool(vec![7; 64 * 1024], Arc::clone(&retired))).slice(1024..1027);
            if send_udp {
                enqueue_udp(&worker, None, &governor, FlowTuple::new(local, remote), payload, false).unwrap();
            } else {
                icmp.send_to(remote.address, 8, 0, [0; 4], payload).unwrap();
            }
            assert!(retired.load(Ordering::Acquire), "the queued three-byte view must release its pool");
            let command = commands.try_recv().unwrap();
            let (ShardCommand::UdpSend { payload, .. } | ShardCommand::IcmpSend { payload, .. }) = &command
                else { panic!("expected outgoing datagram") };
            assert_eq!(payload.as_ref(), &[7; 3]);
            assert!(governor.used() > 0);
            drop(command);
            assert_eq!(governor.used(), 0);
        }
    }

    #[test]
    fn cancelling_a_receive_clears_only_its_own_registration() {
        let governor = MemoryGovernor::new(4 * 1024);
        let state = DatagramState::<IpEndpoint>::new(&governor);
        let mut context = Context::from_waker(Waker::noop());
        let mut older = state.receive();
        let mut current = state.receive();
        assert!(Pin::new(&mut older).poll(&mut context).is_pending());
        assert!(Pin::new(&mut current).poll(&mut context).is_pending());
        drop(older);
        assert!(state.lock().wakers.is_empty().not());
        drop(current);
        assert!(state.lock().wakers.is_empty());
    }

    #[test]
    fn dropping_a_datagram_channel_returns_receive_budget_before_unbinding() {
        let governor = MemoryGovernor::new(4 * 1_024);
        let state = Arc::new(DatagramState::new(&governor));
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 53);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 12_345);
        state.push(Datagram::new(UdpIngress { flow: FlowTuple::new(local, remote), worker: 0 }, Bytes::from_static(b"retained")), Instant::now());
        assert!(governor.used() > 0);
        let (worker, mut commands) = mpsc::unbounded_channel();
        let channel = NetstackUdpChannel {
            local, transparent: false, transparent_shard: None, fragment_oversized_udp: false,
            state: Arc::clone(&state), workers: Arc::new(vec![worker]),
            worker_mtus: Arc::new(vec![DeviceMtu::new(None)]), governor: governor.clone(),
            registrations: SharedRegistrations::default(),
            routing: Arc::new(NetifRouting::wildcard(1)), worker_indices: vec![0],
        };

        drop(channel);
        assert_eq!(governor.used(), 0, "channel drop returns all queued datagram bytes");
        assert!(matches!(commands.try_recv(), Ok(ShardCommand::UdpUnbind { endpoint, state: dropped })
            if endpoint == local && Arc::ptr_eq(&dropped, &state)));
    }

    #[test]
    fn batch_skips_unaffordable_head_when_only_one_queue_slot_is_free() {
        let make = |payload| Datagram::new((), Bytes::from_static(payload));
        let governor = MemoryGovernor::new(make(b"old").queued_bytes() + make(b"next").queued_bytes());
        let state = DatagramState::with_capacity(&governor, 2);
        let now = Instant::now();
        state.push(make(b"old"), now);
        let mut batch = vec![make(b"oversize"), make(b"next"), make(b"late")];
        state.push_batch(&mut batch, now);
        assert!(batch.is_empty());
        let mut context = Context::from_waker(Waker::noop());
        for expected in [b"old".as_slice(), b"next"] {
            assert!(matches!(Pin::new(&mut state.receive()).poll(&mut context),
                Poll::Ready(Ok(datagram)) if datagram.payload.as_ref() == expected));
        }
        assert_eq!(governor.used(), 0);
        assert!(Pin::new(&mut state.receive()).poll(&mut context).is_pending());
    }

    #[test]
    fn batch_delivers_datagrams_that_fit_when_a_larger_one_cannot_be_queued() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 1234),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 53),
        );
        let make_datagram = |payload| Datagram::new(flow.remote, Bytes::from_static(payload));
        let small = make_datagram(b"test");
        let governor = MemoryGovernor::new(small.queued_bytes());
        let state = DatagramState::new(&governor);
        let mut batch = vec![make_datagram(b"oversize"), small, make_datagram(b"late")];
        state.push_batch(&mut batch, Instant::now());
        assert!(batch.is_empty());
        assert_eq!(governor.used(), make_datagram(b"test").queued_bytes());
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(Pin::new(&mut state.receive()).poll(&mut context), Poll::Ready(Ok(datagram))
            if datagram.payload.as_ref() == b"test"));
        assert_eq!(governor.used(), 0);
        assert!(Pin::new(&mut state.receive()).poll(&mut context).is_pending());
    }

    #[test]
    fn receive_queues_share_the_memory_budget() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 1234),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 53),
        );
        let packet = Datagram::new(flow.remote, Bytes::from_static(b"test"));
        let charge = packet.queued_bytes();
        let governor = MemoryGovernor::new(charge * 2);
        let first = DatagramState::new(&governor);
        let second = DatagramState::new(&governor);
        let arrived = Instant::now();
        first.push(packet.clone(), arrived);
        second.push(packet.clone(), arrived);
        first.push(packet.clone(), arrived);
        assert_eq!(governor.used(), charge * 2);

        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(Pin::new(&mut first.receive()).poll(&mut context), Poll::Ready(Ok(_))));
        assert_eq!(governor.used(), charge);
        assert!(Pin::new(&mut first.receive()).poll(&mut context).is_pending());
        second.push(packet, arrived);
        assert_eq!(governor.used(), charge * 2);
        drop(second);
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn stalled_reader_releases_original_payload_storage_in_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct OriginalPacket {
            payload: [u8; 1],
            released: Arc<AtomicUsize>,
        }

        impl AsRef<[u8]> for OriginalPacket {
            fn as_ref(&self) -> &[u8] { &self.payload }
        }

        impl Drop for OriginalPacket {
            fn drop(&mut self) { self.released.fetch_add(1, Ordering::Relaxed); }
        }

        let governor = MemoryGovernor::new(4 * 1024);
        let state = DatagramState::new(&governor);
        let source = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 53);
        let released = Arc::new(AtomicUsize::new(0));
        let mut context = Context::from_waker(Waker::noop());
        state.lock().require_compact_first_batch();
        let start = Instant::now();
        let push = |value, arrived| {
            let original = OriginalPacket { payload: [value], released: Arc::clone(&released) };
            state.push(Datagram::new(source, Bytes::from_owner(original)), arrived);
        };
        let mut first = state.receive();
        assert!(Pin::new(&mut first).poll(&mut context).is_pending());
        push(u8::MAX, start);
        assert_eq!(released.load(Ordering::Relaxed), 1);
        assert!(matches!(Pin::new(&mut first).poll(&mut context), Poll::Ready(Ok(datagram))
            if datagram.payload.as_ref() == [u8::MAX]));
        released.store(0, Ordering::Relaxed);
        let mut waiting = state.receive();
        assert!(Pin::new(&mut waiting).poll(&mut context).is_pending());
        for value in 0..8 { push(value, start); }
        assert_eq!(released.load(Ordering::Relaxed), 0);

        assert!(matches!(Pin::new(&mut waiting).poll(&mut context), Poll::Ready(Ok(datagram)) if datagram.payload.as_ref() == [0]));
        push(8, start + DATAGRAM_READ_STALL);
        assert_eq!(released.load(Ordering::Relaxed), 1);
        push(9, start + 2 * DATAGRAM_READ_STALL);
        assert_eq!(released.load(Ordering::Relaxed), 10);
        for expected in 1..10 {
            assert!(matches!(Pin::new(&mut state.receive()).poll(&mut context), Poll::Ready(Ok(datagram))
                if datagram.payload.as_ref() == [expected] && datagram.metadata == source));
        }
        assert_eq!(governor.used(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_idle_sweep_reclaims_each_kind_of_drained_datagram_binding() {
        for send_witness in [false, true] {
            check_mobile_idle_sweep(send_witness).await;
        }
    }

    async fn check_mobile_idle_sweep(send_witness: bool) {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use weneed_netstack_proto::ShardConfig;

        let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut sender = ShardedNetstack::from_devices(config.clone(), left).unwrap();
        let mut receiver = ShardedNetstack::from_devices(config, right).unwrap();
        let local = IpAddress::V4([192, 0, 2, 80]);
        let peer = IpAddress::V4([192, 0, 2, 90]);
        let any = IpAddress::V4([0; 4]);
        let v6 = IpAddress::V6([0x20; 16]);
        let peer6 = IpAddress::V6([0x21; 16]);
        let exact = receiver.bind_udp(IpEndpoint::new(local, 5300)).unwrap();
        let wildcard = receiver.bind_udp(IpEndpoint::new(any, 5301)).unwrap();
        let fallback = receiver.bind_udp(IpEndpoint::new(any, 0)).unwrap();
        let fallback6 = receiver.bind_udp(IpEndpoint::new(IpAddress::V6([0; 16]), 0)).unwrap();
        let icmp = receiver.bind_icmp(local).unwrap();
        let unread = receiver.bind_icmp(any).unwrap();
        let witness = sender.bind_udp(IpEndpoint::new(peer, 4000)).unwrap();

        for n in 0_u8..96 {
            let data = Bytes::copy_from_slice(&[n]);
            for port in [5300, 5301, 5302] {
                sender.send_udp_from(IpEndpoint::new(peer, 4000), IpEndpoint::new(local, port), data.clone()).unwrap();
            }
            sender.send_udp_from(IpEndpoint::new(peer6, 4000), IpEndpoint::new(v6, 5302), data.clone()).unwrap();
            sender.send_icmp_from(peer, local, 0, 0, [0; 4], data).unwrap();
        }
        // Wait until all bursts have arrived, keeping the queues occupied until then.
        tokio::time::timeout(Duration::from_secs(2), async {
            while unread.state.lock().queue.len() < 96 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }).await.expect("the receiver got all 96 Echo replies");
        for n in 0_u8..96 {
            for binding in [&exact, &wildcard, &fallback, &fallback6] {
                let (body, _) = binding.recv_from().await.unwrap();
                assert_eq!(body.as_ref(), [n]);
            }
            let (_, body) = icmp.recv().await.unwrap();
            assert_eq!(body.as_ref(), [n]);
        }
        let capacities = || [
            exact.state.lock().queue.capacity(), wildcard.state.lock().queue.capacity(),
            fallback.state.lock().queue.capacity(), fallback6.state.lock().queue.capacity(),
            icmp.state.lock().queue.capacity(), unread.state.lock().queue.capacity(),
        ];
        let before = capacities();
        assert!(before.iter().all(|cap| *cap >= 96));
        if send_witness {
            exact.send_to(IpEndpoint::new(peer, 4000), Bytes::from_static(b"sweep")).unwrap();
            assert_eq!(witness.recv_from().await.unwrap().0.as_ref(), b"sweep");
        }
        tokio::time::advance(Duration::from_millis(300)).await;
        receiver.active_flow_count().await.unwrap();
        let after = capacities();
        assert_eq!(&after[..5], &[1; 5], "occupied capacities {before:?}, after idle {after:?}");
        assert_eq!(after[5], before[5]);
        for n in 0_u8..96 {
            assert_eq!(unread.recv().await.unwrap().1.as_ref(), [n]);
        }
        assert!(unread.state.lock().queue.capacity() <= 1, "slow reader drained after the idle sweep");
        receiver.shutdown().await;
        sender.shutdown().await;
        assert_eq!(receiver.budget_snapshot().unwrap().0, 0);
        assert_eq!(sender.budget_snapshot().unwrap().0, 0);
    }

    #[test]
    fn new_mobile_burst_preserves_reuse_and_idle_sweep_preserves_receive_waiters() {
        let governor = MemoryGovernor::new(NetstackBudgetConfig::mobile().max_total_memory_bytes);
        let state = DatagramState::new(&governor);
        let now = Instant::now();
        let make = |n| Datagram::new(n, Bytes::from_static(b"value"));
        let mut first: Vec<_> = (0..96).map(make).collect();
        state.push_batch(&mut first, now);
        state.release_idle_queue();
        let mut cx = Context::from_waker(Waker::noop());
        for n in 0..95 {
            assert!(matches!(Pin::new(&mut state.receive()).poll(&mut cx), Poll::Ready(Ok(d)) if d.metadata == n));
        }
        let mut second: Vec<_> = (96..192).map(make).collect();
        state.push_batch(&mut second, now);
        let busy_capacity = state.lock().queue.capacity();
        for n in 95..192 {
            assert!(matches!(Pin::new(&mut state.receive()).poll(&mut cx), Poll::Ready(Ok(d)) if d.metadata == n));
        }
        assert_eq!(state.lock().queue.capacity(), busy_capacity);
        let mut waiting = state.receive();
        assert!(Pin::new(&mut waiting).poll(&mut cx).is_pending());
        state.release_idle_queue();
        assert!(state.lock().queue.capacity() <= 1);
        assert_eq!(state.lock().wakers.len(), 1);
        drop(waiting);
        assert!(state.lock().wakers.is_empty());
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn a_drained_mobile_datagram_queue_releases_its_extra_slots() {
        let source = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 1_234);
        let packet = Datagram::new(source, Bytes::from_static(b"test"));
        let governor = MemoryGovernor::new(20 * 1024 * 1024);
        let state = DatagramState::new(&governor);
        for _ in 0..512 { state.push(packet.clone(), Instant::now()); }
        assert!(state.lock().queue.capacity() >= 512);

        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..512 {
            assert!(matches!(Pin::new(&mut state.receive()).poll(&mut context), Poll::Ready(Ok(_))));
        }
        assert_eq!(governor.used(), 0);
        assert!(state.lock().queue.capacity() <= 128);
    }

    #[test]
    fn repeated_select_polls_do_not_leak_datagram_wakers() {
        let governor = MemoryGovernor::new(4 * 1_024);
        let state = DatagramState::<FlowTuple>::new(&governor);
        let mut context = Context::from_waker(Waker::noop());
        let mut receive = state.receive();
        for _ in 0..100 {
            assert!(Pin::new(&mut receive).poll(&mut context).is_pending());
        }
        assert_eq!(state.lock().wakers.len(), 1);
        drop(receive);
        assert!(state.lock().wakers.is_empty());
    }

    #[test]
    fn poll_recv_batch_drops_replaced_waker_outside_lock_and_respects_zero_max() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::Wake;

        struct UnlockCheckingWaker {
            state: Arc<DatagramState<u8>>,
            dropped_unlocked: Arc<AtomicBool>,
            wakes: AtomicUsize,
        }
        impl Wake for UnlockCheckingWaker {
            fn wake(self: Arc<Self>) { self.wakes.fetch_add(1, Ordering::Relaxed); }
        }
        impl Drop for UnlockCheckingWaker {
            fn drop(&mut self) {
                if self.state.inner.try_lock().is_ok() {
                    self.dropped_unlocked.store(true, Ordering::Release);
                }
            }
        }

        let governor = MemoryGovernor::new(4 * 1_024);
        let state = Arc::new(DatagramState::<u8>::new(&governor));
        let dropped_unlocked = Arc::new(AtomicBool::new(false));
        let w1 = Waker::from(Arc::new(UnlockCheckingWaker {
            state: Arc::clone(&state),
            dropped_unlocked: Arc::clone(&dropped_unlocked),
            wakes: AtomicUsize::new(0),
        }));
        let mut cx1 = Context::from_waker(&w1);
        let mut out = Vec::new();
        {
            let mut batch_fut = state.receive_batch(&mut out, 4, |d| d.payload);
            assert!(Pin::new(&mut batch_fut).poll(&mut cx1).is_pending());
            // Replace w1 with noop waker so w1 stored inside DatagramState drops during poll.
            drop(w1);
            let mut cx2 = Context::from_waker(Waker::noop());
            assert!(Pin::new(&mut batch_fut).poll(&mut cx2).is_pending());
            assert!(dropped_unlocked.load(Ordering::Acquire), "replaced waker must drop strictly outside mutex");
        }

        // max == 0 returns Ready(Ok(0)) immediately without popping queued packets.
        state.push(Datagram::new(1, Bytes::from_static(b"keep")), Instant::now());
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut zero_fut = state.receive_batch(&mut out, 0, |d| d.payload);
            assert!(matches!(Pin::new(&mut zero_fut).poll(&mut cx), Poll::Ready(Ok(0))));
        }
        assert_eq!(out.len(), 0);
        {
            let mut one_fut = state.receive_batch(&mut out, 4, |d| d.payload);
            assert!(matches!(Pin::new(&mut one_fut).poll(&mut cx), Poll::Ready(Ok(1))));
        }
        assert_eq!(out[0].as_ref(), b"keep");
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn dropping_a_recipient_during_publication_wakes_budget_waiters_after_commit() {
        use std::sync::mpsc as sync;
        use std::task::Wake;

        struct CloseOnWake(Mutex<Option<mpsc::UnboundedReceiver<ShardCommand>>>);
        impl Wake for CloseOnWake {
            fn wake(self: Arc<Self>) { drop(self.0.lock().unwrap().take()); }
        }
        struct Probe {
            begin: sync::Sender<()>,
            finished: Mutex<sync::Receiver<bool>>,
            saw_commit: AtomicBool,
        }
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                self.begin.send(()).unwrap();
                let ready = self.finished.lock().unwrap().recv_timeout(Duration::from_secs(2)).unwrap_or(false);
                self.saw_commit.store(ready, Ordering::Release);
            }
        }

        let (first, mut first_rx) = mpsc::unbounded_channel();
        let dropped = Arc::new(CloseOnWake(Mutex::new(None)));
        assert!(first_rx.poll_recv(&mut Context::from_waker(&Waker::from(Arc::clone(&dropped)))).is_pending());
        *dropped.0.lock().unwrap() = Some(first_rx);
        let (second, mut second_rx) = mpsc::unbounded_channel();
        let (begin, start) = sync::channel();
        let (done, finished) = sync::channel();
        let probe = Arc::new(Probe { begin, finished: Mutex::new(finished), saw_commit: AtomicBool::new(false) });
        let peer = std::thread::spawn(move || {
            start.recv().unwrap();
            let ShardCommand::UdpSendBatch(token) = second_rx.try_recv().unwrap() else { panic!("missing sibling batch") };
            done.send(token.into_batch().is_some()).unwrap();
        });
        let budget = MemoryGovernor::new(128);
        let buckets = (0..2).map(|i| (i, UdpBatch {
            packets: Vec::new(), memory: budget.try_charge(64).unwrap(),
        })).collect();
        let waker = Waker::from(Arc::clone(&probe));
        assert!(budget.poll_release_wait_for(budget.new_waiter_id(), 1, &mut Context::from_waker(&waker)).is_pending());
        publish_udp_batches(&[first, second], buckets).unwrap();
        peer.join().unwrap();
        assert!(probe.saw_commit.load(Ordering::Acquire), "refund callback ran while the surviving worker's gate was held");
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn idle_recipient_does_not_retain_released_sibling_publication_storage() {
        let (workers, mut receivers): (Vec<_>, Vec<_>) = (0..8).map(|_| mpsc::unbounded_channel()).unzip();
        let budget = MemoryGovernor::new(4096);
        let buckets = (0..8).map(|i| (i, UdpBatch {
            packets: Vec::new(), memory: budget.try_charge(32).unwrap(),
        })).collect();
        publish_udp_batches(&workers, buckets).unwrap();
        let last = receivers.last_mut().unwrap().try_recv().unwrap();
        let ShardCommand::UdpSendBatch(UdpCommandBatch::Published(ref token)) = last else { panic!("missing publication") };
        let backing = Arc::downgrade(token);
        drop(last);
        assert!(backing.upgrade().is_none(), "an unpolled sibling kept this target's publication storage alive");
        assert_eq!(budget.used(), 7 * 32);
        drop(receivers);
        assert_eq!(budget.used(), 0);
    }
}

#[cfg(test)]
mod blocked_read_storage_tests {
    use super::*;
    use crate::{MemoryPacketDevice, PacketBatch, PacketDevice, ShardedNetstack};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;
    use weneed_netstack_proto::ShardConfig;

    struct GatedOutput {
        link: MemoryPacketDevice,
        blocked: Arc<AtomicBool>,
        signal: Arc<Notify>,
        attempted: Arc<AtomicBool>,
    }

    impl PacketDevice for GatedOutput {
        fn rx_notifier(&self) -> Option<Arc<Notify>> { self.link.rx_notifier() }
        fn tx_notifier(&self) -> Option<Arc<Notify>> { Some(self.signal.clone()) }
        fn recv_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            self.link.recv_batch(batch)
        }
        fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
            if self.blocked.load(Ordering::Acquire) {
                self.attempted.store(true, Ordering::Release);
                return Err(ErrorKind::WouldBlock.into());
            }
            self.link.send_batch(batch)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn live_receive_queue_reclaims_while_independent_device_output_remains_blocked() {
        let cfg = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let (left, mut right) = MemoryPacketDevice::channels(1);
        let blocked = Arc::new(AtomicBool::new(true));
        let attempted = Arc::new(AtomicBool::new(false));
        let signal = Arc::new(Notify::new());
        let dev = GatedOutput {
            link: right.pop().unwrap(), blocked: blocked.clone(),
            signal: signal.clone(), attempted: attempted.clone(),
        };
        let mut sender = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
        let mut receiver = ShardedNetstack::from_devices(cfg, vec![dev]).unwrap();
        let a = IpEndpoint::new(IpAddress::V4([192,0,2,1]), 47001);
        let b = IpEndpoint::new(IpAddress::V4([192,0,2,2]), 47002);
        let source = sender.bind_udp(a).unwrap();
        let sink = receiver.bind_udp(b).unwrap();
        sink.send_to(a, Bytes::from_static(b"held")).unwrap();
        for _ in 0..4096 {
            if attempted.load(Ordering::Acquire) { break; }
            tokio::task::yield_now().await;
        }
        assert!(attempted.load(Ordering::Acquire));
        for i in 0..192u8 { source.send_to(b, Bytes::copy_from_slice(&[i])).unwrap(); }
        for _ in 0..4096 {
            if sink.state.lock().queue.len() == 192 { break; }
            tokio::task::yield_now().await;
        }
        assert_eq!(sink.state.lock().queue.len(), 192);
        let peak = sink.state.lock().queue.capacity();
        for i in 0..191u8 { assert_eq!(sink.recv_from().await.unwrap().0.as_ref(), &[i]); }
        for _ in 0..6 {
            tokio::time::advance(Duration::from_millis(260)).await;
            receiver.active_flow_count().await.unwrap();
        }
        let observed = sink.state.lock().queue.capacity();
        assert_eq!(sink.recv_from().await.unwrap().0.as_ref(), &[191]);
        blocked.store(false, Ordering::Release);
        signal.notify_one();
        let reply = tokio::time::timeout(Duration::from_secs(2), source.recv_from()).await.unwrap().unwrap();
        assert_eq!((reply.0.as_ref(), reply.1), (b"held".as_ref(), b));
        drop((sink, source));
        receiver.shutdown().await;
        sender.shutdown().await;
        assert_eq!(receiver.budget_snapshot().unwrap().0, 0);
        eprintln!("blocked device RX descriptors {peak}->{observed}; last=191 tx=held final_charge=0");
        assert_eq!(observed, 1, "blocked output retained the receive burst after idle maintenance");
    }
}

#[cfg(test)]
mod compact_control_tests {
    use super::*;
    use weneed_netstack_proto::wire::transport::{icmpv6_control_fields, is_short_icmpv6_control};

    #[test]
    fn compact_control_admission_counts_the_exact_wire_bytes() {
        let src = IpAddress::V6([1; 16]);
        for (kind, bytes) in [(159, &[][..]), (159, &[7, 0]), (159, &[9, 4, 0x80]), (155, &[0, 0]), (155, &[0, 0, 0]), (155, &[0; 4])] {
            let (fields, body) = icmpv6_control_fields(kind, 0, bytes).unwrap();
            assert_eq!(is_short_icmpv6_control(kind, 0, fields, body.len()), bytes.len() < 4);
            let wire = u16::try_from(44 + bytes.len()).unwrap();
            assert!(validate_icmp_size(src, kind, 0, fields, body.len(), Some(wire)).is_ok());
            assert_eq!(validate_icmp_size(src, kind, 0, fields, body.len(), Some(wire - 1)).unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }
}
