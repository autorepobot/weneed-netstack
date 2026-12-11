// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, VecDeque};
use std::io::ErrorKind;
use std::num::NonZeroU64;
use std::sync::{Mutex, MutexGuard};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use bytes::{Bytes, BytesMut};
use weneed_netstack_proto::budget::{MemoryGovernor, MemoryLease, NetstackBudgetConfig};
use weneed_netstack_proto::tcp::{FlowTuple, TcpFlowError};

#[cfg(all(test, panic = "unwind"))]
mod wake_unwind_tests {
    use super::*;
    use std::sync::Arc;
    use std::task::Wake;

    struct Task { calls: Arc<AtomicUsize>, unwind: bool }
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert!(!self.unwind, "custom executor wake unwind");
        }
    }

    fn check_wake_unwind(action: impl FnOnce(Waker, Waker)) {
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let a = Waker::from(Arc::new(Task { calls: first.clone(), unwind: true }));
        let b = Waker::from(Arc::new(Task { calls: second.clone(), unwind: false }));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(a, b)));
        assert!(result.is_err());
        assert_eq!(first.load(Ordering::Acquire), 1);
        assert_eq!(second.load(Ordering::Acquire), 1, "a removed waiter still requires a wake");
    }

    fn stream_wake_unwind(action: impl FnOnce(&StreamState)) {
        let state = StreamState::default();
        check_wake_unwind(|read, write| {
            let mut inner = state.lock();
            inner.read_waker = Some(read);
            state.wait_for_write(&mut inner, WriteWait::Space, &mut Some(write));
            drop(inner);
            action(&state);
        });
        assert!(!state.inner.is_poisoned(), "callbacks must run after releasing the state lock");
    }

    #[test]
    fn stream_connected_wake_unwind_notifies_the_writer() {
        stream_wake_unwind(|state| state.connected(1200));
    }

    #[test]
    fn stream_failure_wake_unwind_notifies_the_writer() {
        stream_wake_unwind(|state| state.failed(ErrorKind::ConnectionReset));
    }

    #[test]
    fn receive_refund_wake_unwind_does_not_strand_the_failed_writer() {
        let governor = MemoryGovernor::new(4096);
        let state = StreamState::new(&governor);
        state.push(Bytes::from_static(b"unread"));
        let held = governor.try_charge(governor.available()).unwrap();
        let refund_calls = Arc::new(AtomicUsize::new(0));
        let writer_calls = Arc::new(AtomicUsize::new(0));
        let refund_waker = Waker::from(Arc::new(Task { calls: refund_calls.clone(), unwind: true }));
        let writer_waker = Waker::from(Arc::new(Task { calls: writer_calls.clone(), unwind: false }));
        let waiter = governor.new_waiter_id();
        assert!(governor.poll_release_wait(waiter, &mut Context::from_waker(&refund_waker)).is_pending());
        state.queue_write(1);
        state.wait_for_write(&mut state.lock(), WriteWait::Flush, &mut Some(writer_waker));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.failed(ErrorKind::ConnectionReset)));
        assert!(result.is_err());
        assert_eq!(refund_calls.load(Ordering::Acquire), 1);
        assert_eq!(writer_calls.load(Ordering::Acquire), 1, "refund callback preceded the already-removed writer");
        assert!(!state.inner.is_poisoned());
        assert_eq!(state.lock().write_error(), Some(ErrorKind::ConnectionReset));
        assert_eq!(governor.used(), held.reserved());
        drop(held);
        assert_eq!(governor.used(), 0);
    }

    fn accept_wake_unwind(action: impl FnOnce(&Arc<AcceptState>)) {
        let state = Arc::new(AcceptState::default());
        check_wake_unwind(|first, second| {
            let mut inner = state.lock();
            inner.wakers.insert(NonZeroU64::MIN, first);
            inner.wakers.insert(NonZeroU64::new(2).unwrap(), second);
            drop(inner);
            action(&state);
        });
        assert!(!state.inner.is_poisoned(), "callbacks must run after releasing the state lock");
    }

    #[test]
    fn accept_close_wake_unwind_notifies_the_remaining_waiters() {
        accept_wake_unwind(|state| state.close());
    }

    #[test]
    fn accept_push_wake_unwind_notifies_the_remaining_waiters() {
        accept_wake_unwind(|state| {
            use weneed_netstack_proto::{IpEndpoint, wire::IpAddress};
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 1234);
            let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 4321);
            let governor = MemoryGovernor::new(4096);
            let stream = Arc::new(StreamState::new(&governor));
            state.push(FlowTuple::new(local, remote), 0, stream, &governor);
        });
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ConsumeBackpressure {
    #[default]
    Open,
    Pending,
    Abandoned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WriteWait {
    Space,
    Flush,
    Shutdown,
}

#[derive(Debug)]
pub(crate) enum ConnectError {
    WorkerStopped,
    Rejected(TcpFlowError),
}

const CONNECT_PENDING: u8 = 0;
const CONNECT_WAITING: u8 = 1;
const CONNECT_INSTALLED: u8 = 2;
const CONNECT_FAILED: u8 = 3;

#[derive(Clone, Copy, Debug)]
enum StreamFailure {
    Both(ErrorKind),
    DrainBeforeStop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadQueueActivity { Active, Idle }

#[derive(Debug)]
pub(crate) struct StreamInner {
    backlog: Option<std::sync::Weak<AcceptState>>,
    pub shutdown_processed: bool,
    pub(super) credit_interest: Option<super::credit_reclaim::CreditInterest>,
    pub incoming: VecDeque<Bytes>,
    pub(crate) read_queue_activity: ReadQueueActivity,
    pub receive_memory: MemoryLease,
    pub checked_out_bytes: usize,
    pub consume_backpressured: ConsumeBackpressure,
    pub peer_closed: bool,
    pub write_closed: bool,
    error: Option<StreamFailure>,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    pub write_wait: WriteWait,
    connect_error: Option<ConnectError>,
}

impl StreamInner {
    pub(crate) fn reclaim_idle_read_queue(&mut self, compact_sparse: bool) {
        let len = self.incoming.len();
        let capacity = self.incoming.capacity();
        if capacity > 1 && (len == 0 || (compact_sparse && len <= capacity / 4)) {
            self.incoming.shrink_to(len.max(1));
        }
    }

    pub(crate) fn mark_peer_closed(&mut self) {
        self.peer_closed = true;
        super::reclaim_finished_queue(&mut self.incoming);
    }

    pub(crate) fn read_is_final(&self) -> bool {
        self.peer_closed || self.error.is_some()
    }

    pub(crate) fn read_error(&self) -> Option<ErrorKind> {
        match self.error {
            Some(StreamFailure::Both(kind)) => Some(kind),
            Some(StreamFailure::DrainBeforeStop) if !self.peer_closed && self.total_receive_bytes() == 0 => Some(ErrorKind::BrokenPipe),
            Some(StreamFailure::DrainBeforeStop) | None => None,
        }
    }

    pub(crate) fn write_error(&self) -> Option<ErrorKind> {
        self.error.map(|failure| match failure {
            StreamFailure::Both(kind) => kind,
            StreamFailure::DrainBeforeStop => ErrorKind::BrokenPipe,
        })
    }

    // Bound the number of Bytes nodes even if each packet contributes just a byte.
    // Return old owners to the caller so arbitrary packet destructors run unlocked.
    pub fn compact_small_chunks(&mut self) -> Option<VecDeque<Bytes>> {
        const TARGET: usize = 1024;
        let byte_count = self.receive_memory.reserved();
        if self.incoming.len() <= 64 + 2 * byte_count.div_ceil(TARGET) { return None; }
        let old = std::mem::take(&mut self.incoming);
        let mut small = BytesMut::new();
        for bytes in &old {
            if bytes.len() >= TARGET {
                if !small.is_empty() { self.incoming.push_back(small.split().freeze()); }
                self.incoming.push_back(bytes.clone());
            } else {
                small.extend_from_slice(bytes);
                if small.len() >= TARGET { self.incoming.push_back(small.split().freeze()); }
            }
        }
        if !small.is_empty() { self.incoming.push_back(small.freeze()); }
        Some(old)
    }

    #[inline]
    pub fn total_receive_bytes(&self) -> usize {
        self.receive_memory.reserved().saturating_add(self.checked_out_bytes)
    }
}

#[derive(Debug)]
pub(crate) struct StreamState {
    pub inner: Mutex<StreamInner>,
    pub compact_read_queue: bool,
    generation: AtomicU64,
    protocol_connected: AtomicBool,
    connect_status: AtomicU8,
    write_segment_hint: AtomicU16,
    receive_capacity_hint: AtomicU32,
    queued_write: AtomicUsize,
    writer_waiting: AtomicBool,
    write_open: AtomicBool,
    detached: AtomicBool,
    close_deferred: AtomicBool,
    in_backlog: AtomicBool,
}
impl StreamState {
    pub(super) fn with_credit_reclaim(mut self, enabled: bool) -> Self {
        self.inner.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).credit_interest = enabled.then(Default::default);
        self
    }

    pub fn new(governor: &MemoryGovernor) -> Self {
        Self {
            inner: Mutex::new(StreamInner {
                backlog: None, shutdown_processed: false, credit_interest: None,
                incoming: VecDeque::new(), read_queue_activity: ReadQueueActivity::Active,
                receive_memory: governor.empty_lease(),
                checked_out_bytes: 0,
                consume_backpressured: ConsumeBackpressure::Open,
                peer_closed: false,
                write_closed: false,
                error: None,
                read_waker: None,
                write_waker: None,
                write_wait: WriteWait::Space,
                connect_error: None,
            }),
            compact_read_queue: governor.limit() <= NetstackBudgetConfig::mobile().max_total_memory_bytes,
            generation: AtomicU64::new(0),
            protocol_connected: AtomicBool::new(false),
            connect_status: AtomicU8::new(CONNECT_PENDING),
            write_segment_hint: AtomicU16::new(0),
            receive_capacity_hint: AtomicU32::new(0),
            queued_write: AtomicUsize::new(0),
            writer_waiting: AtomicBool::new(false),
            write_open: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            close_deferred: AtomicBool::new(false),
            in_backlog: AtomicBool::new(false),
        }
    }

    pub fn new_accepted(governor: &MemoryGovernor, generation: u64, write_segment_hint: u16,
        receive_capacity: usize, backlog: std::sync::Weak<AcceptState>,
    ) -> Self {
        Self {
            inner: Mutex::new(StreamInner {
                backlog: Some(backlog), shutdown_processed: false, credit_interest: None,
                incoming: VecDeque::new(), read_queue_activity: ReadQueueActivity::Active,
                receive_memory: governor.empty_lease(),
                checked_out_bytes: 0,
                consume_backpressured: ConsumeBackpressure::Open,
                peer_closed: false,
                write_closed: false,
                error: None,
                read_waker: None,
                write_waker: None,
                write_wait: WriteWait::Space,
                connect_error: None,
            }),
            compact_read_queue: governor.limit() <= NetstackBudgetConfig::mobile().max_total_memory_bytes,
            generation: AtomicU64::new(generation),
            protocol_connected: AtomicBool::new(true),
            connect_status: AtomicU8::new(CONNECT_INSTALLED),
            write_segment_hint: AtomicU16::new(write_segment_hint),
            receive_capacity_hint: AtomicU32::new(u32::try_from(receive_capacity).unwrap_or(u32::MAX)),
            queued_write: AtomicUsize::new(0),
            writer_waiting: AtomicBool::new(false),
            write_open: AtomicBool::new(true),
            detached: AtomicBool::new(false),
            close_deferred: AtomicBool::new(false),
            in_backlog: AtomicBool::new(true),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, StreamInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(crate) fn finish_connect(&self, result: Result<(), ConnectError>) {
        if result.is_ok() && self.connect_status.load(Ordering::Acquire) == CONNECT_INSTALLED {
            return;
        }
        if result.is_ok()
            && self.connect_status.compare_exchange(CONNECT_PENDING, CONNECT_INSTALLED, Ordering::Release, Ordering::Relaxed).is_ok()
        {
            return;
        }
        let mut inner = self.lock();
        debug_assert!(matches!(self.connect_status.load(Ordering::Relaxed), CONNECT_PENDING | CONNECT_WAITING));
        match result {
            Ok(()) => self.connect_status.store(CONNECT_INSTALLED, Ordering::Release),
            Err(error) => {
                inner.connect_error = Some(error);
                self.connect_status.store(CONNECT_FAILED, Ordering::Release);
            }
        }
        let waker = inner.read_waker.take();
        drop(inner);
        if let Some(waker) = waker { waker.wake(); }
    }

    pub(crate) fn poll_connect(&self, context: &mut Context<'_>) -> Poll<Result<(), ConnectError>> {
        if self.connect_status.load(Ordering::Acquire) == CONNECT_INSTALLED {
            return Poll::Ready(Ok(()));
        }
        // Clone before locking and retire any displaced task after unlocking.
        let waker = context.waker().clone();
        let mut inner = self.lock();
        // After publishing a waiter, completion must take this lock before waking it.
        let status = self.connect_status.compare_exchange(CONNECT_PENDING, CONNECT_WAITING, Ordering::AcqRel, Ordering::Acquire)
            .unwrap_or_else(|status| status);
        match status {
            CONNECT_INSTALLED => Poll::Ready(Ok(())),
            CONNECT_FAILED => Poll::Ready(Err(inner.connect_error.take().unwrap_or(ConnectError::WorkerStopped))),
            _ => {
                let previous = inner.read_waker.replace(waker);
                drop(inner);
                drop(previous);
                Poll::Pending
            }
        }
    }

    pub(crate) fn clear_connect_waiter(&self) {
        let waker = self.lock().read_waker.take();
        drop(waker);
    }
    #[cfg(test)]
    pub fn push(&self, bytes: Bytes) {
        let mut inner = self.lock();
        let reserved = inner.receive_memory.reserved() + bytes.len();
        inner.receive_memory.resize(reserved).expect("test receive lease");
        inner.incoming.push_back(bytes);
        let waker = inner.read_waker.take();
        drop(inner);
        if let Some(waker) = waker { waker.wake(); }
    }
    #[cfg(test)]
    pub fn set_consume_backpressured(&self, value: bool) {
        self.lock().consume_backpressured = if value { ConsumeBackpressure::Pending } else { ConsumeBackpressure::Open };
    }
    pub fn set_generation(&self, generation: u64) { self.generation.store(generation, Ordering::Relaxed); }
    pub fn generation(&self) -> u64 { self.generation.load(Ordering::Relaxed) }

    pub fn connect_is_pending(&self) -> bool {
        !self.protocol_connected.load(Ordering::Acquire)
    }

    pub fn connected(&self, write_segment_hint: u16) {
        let mut inner = self.lock();
        self.protocol_connected.store(true, Ordering::Release);
        self.write_segment_hint.store(write_segment_hint, Ordering::Relaxed);
        self.write_open.store(!inner.write_closed && inner.error.is_none(), Ordering::Release);
        let (read_waker, write_waker) = (inner.read_waker.take(), self.take_write_waker(&mut inner));
        drop(inner);
        super::wake_all(read_waker.into_iter().chain(write_waker));
    }
    pub fn failed(&self, kind: ErrorKind) { self.finish_failure(kind, false, |_| false); }

    pub(crate) fn worker_stopped(&self, device_failed: bool) {
        self.finish_failure(ErrorKind::BrokenPipe, device_failed, |peer_closed| peer_closed || device_failed);
    }

    fn finish_failure(&self, kind: ErrorKind, device_failed: bool, preserve_read: impl FnOnce(bool) -> bool) {
        let mut inner = self.lock();
        self.write_open.store(false, Ordering::Release);
        self.queued_write.store(0, Ordering::SeqCst);
        // A terminal device failure follows the accepted TCP prefix. FIN determines
        // whether a reader sees EOF or BrokenPipe once those bytes have been consumed.
        let keep = inner.error.is_none() && preserve_read(inner.peer_closed);
        inner.error = Some(if keep { StreamFailure::DrainBeforeStop } else { StreamFailure::Both(kind) });
        // A completed but unclaimed connection can have the same readable prefix as an
        // accepted stream. Leave it in the listener queue until accept takes it.
        let deliver_backlog = device_failed && keep && (inner.peer_closed || inner.total_receive_bytes() != 0);
        let backlog = if !deliver_backlog && self.in_backlog.swap(false, Ordering::AcqRel) {
            inner.backlog.take()
        } else {
            None
        };
        if keep { super::reclaim_finished_queue(&mut inner.incoming); }
        let discarded = (!keep).then(|| (std::mem::take(&mut inner.incoming), inner.receive_memory.detach(usize::MAX)));
        let (read_waker, write_waker) = (inner.read_waker.take(), self.take_write_waker(&mut inner));
        drop(inner);
        let wakers = super::WakeOnDrop::new(read_waker.into_iter().chain(write_waker));
        let mut first_unwind = None;
        // Both refunds can wake application tasks. Finish removing the failed
        // backlog entry and notifying its waiters even if either refund unwinds.
        super::finish_cleanup(&mut first_unwind, || drop(discarded));
        super::finish_cleanup(&mut first_unwind, || {
            if let Some(backlog) = backlog.and_then(|listener| listener.upgrade()) {
                backlog.remove_failed(self);
            }
        });
        super::finish_cleanup(&mut first_unwind, || drop(wakers));
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }

    pub fn retire_on_reuse(&self) {
        let mut inner = self.lock();
        if inner.error.is_some() { return; }
        if inner.peer_closed {
            inner.write_closed = true;
            inner.shutdown_processed = true;
            self.write_open.store(false, Ordering::Release);
            self.queued_write.store(0, Ordering::SeqCst);
            let write_waker = self.take_write_waker(&mut inner);
            drop(inner);
            if let Some(waker) = write_waker { waker.wake(); }
            return;
        }
        drop(inner);
        self.failed(ErrorKind::ConnectionReset);
    }

    pub fn write_is_open(&self) -> bool {
        self.write_open.load(Ordering::Acquire)
    }
    pub fn write_segment_hint(&self) -> u16 { self.write_segment_hint.load(Ordering::Relaxed) }
    pub fn set_receive_capacity_hint(&self, capacity: usize) {
        self.receive_capacity_hint.store(u32::try_from(capacity).unwrap_or(u32::MAX), Ordering::Relaxed);
    }
    pub fn receive_capacity_hint(&self) -> u32 { self.receive_capacity_hint.load(Ordering::Relaxed) }

    pub(crate) fn mark_detached(&self) { self.detached.store(true, Ordering::Relaxed); }
    pub(crate) fn is_detached(&self) -> bool { self.detached.load(Ordering::Relaxed) }

    // Only the shard worker updates and consumes the pending FIN.
    pub(crate) fn set_close_deferred(&self, deferred: bool) { self.close_deferred.store(deferred, Ordering::Relaxed); }
    pub(crate) fn close_is_deferred(&self) -> bool { self.close_deferred.load(Ordering::Relaxed) }

    pub fn finish_shutdown(&self) {
        let mut inner = self.lock();
        inner.shutdown_processed = true;
        let waker = self.take_write_waker(&mut inner);
        drop(inner);
        if let Some(waker) = waker { waker.wake(); }
    }

    pub fn claimed(&self) {
        self.in_backlog.store(false, Ordering::Release);
    }

    pub fn close_write_flag(&self) {
        self.write_open.store(false, Ordering::Release);
    }

    pub(crate) fn release_idle_read_storage(&self) {
        let mut inner = self.lock();
        if self.compact_read_queue { inner.read_queue_activity = ReadQueueActivity::Idle; }
        inner.reclaim_idle_read_queue(self.compact_read_queue);
    }
    pub fn abandon_receive(&self) {
        let mut inner = self.lock();
        inner.consume_backpressured = ConsumeBackpressure::Abandoned;
        let queued = std::mem::take(&mut inner.incoming);
        let released = inner.receive_memory.detach(usize::MAX);
        let wakers = (inner.read_waker.take(), self.take_write_waker(&mut inner));
        drop(inner);
        drop(queued);
        drop(released);
        drop(wakers);
    }
    pub fn queued_write(&self) -> usize {
        self.queued_write.load(Ordering::SeqCst)
    }

    pub fn queue_write(&self, amount: usize) {
        self.queued_write.fetch_add(amount, Ordering::Relaxed);
    }

    pub fn wait_for_write(&self, inner: &mut StreamInner, wait: WriteWait, waker: &mut Option<Waker>) {
        let already_waiting = inner.write_waker.is_some();
        inner.write_wait = wait;
        // The caller owns the replacement before locking and drops the previous task after unlocking.
        std::mem::swap(&mut inner.write_waker, waker);
        // The caller rechecks the queue after publishing interest in completion.
        if !already_waiting { self.writer_waiting.store(true, Ordering::SeqCst); }
    }

    pub fn take_write_waker(&self, inner: &mut StreamInner) -> Option<Waker> {
        let waker = inner.write_waker.take();
        if waker.is_some() { self.writer_waiting.store(false, Ordering::SeqCst); }
        waker
    }

    pub fn clear_write_waiter(&self) {
        if self.writer_waiting.load(Ordering::Relaxed) {
            let previous = self.take_write_waker(&mut self.lock());
            drop(previous);
        }
    }

    pub fn write_completed(&self, amount: usize) {
        let _ = self.queued_write.try_update(Ordering::SeqCst, Ordering::SeqCst, |queued| Some(queued.saturating_sub(amount)));
        if !self.writer_waiting.load(Ordering::SeqCst) { return; }
        let mut inner = self.lock();
        if inner.write_wait == WriteWait::Shutdown
            || (inner.write_wait == WriteWait::Flush && self.queued_write() != 0)
        {
            return;
        }
        let waker = self.take_write_waker(&mut inner);
        drop(inner);
        if let Some(waker) = waker { waker.wake(); }
    }
}

#[cfg(test)]
impl Default for StreamState {
    fn default() -> Self {
        Self::new(&MemoryGovernor::new(usize::MAX))
    }
}

#[derive(Debug)]
pub(crate) struct BacklogEntry {
    pub flow: FlowTuple,
    pub shard: usize,
    pub state: std::sync::Arc<StreamState>,
    _memory: weneed_netstack_proto::budget::MemoryCharge,
}

#[derive(Debug)]
pub(crate) struct AcceptInner {
    pub queue: VecDeque<BacklogEntry>,
    pub wakers: BTreeMap<NonZeroU64, Waker>,
    pub closed: bool,
    pub registration_committed: bool,
    pub accept_generation: NonZeroU64,
}
pub(crate) const RETAINED_ACCEPT_SLOTS: usize = 128;

impl AcceptInner {
    pub(crate) fn reclaim_backlog(&mut self) {
        if self.closed {
            super::reclaim_finished_queue(&mut self.queue);
        } else {
            let len = self.queue.len();
            if self.queue.capacity() > RETAINED_ACCEPT_SLOTS && len <= self.queue.capacity() / 4 {
                self.queue.shrink_to(len.max(RETAINED_ACCEPT_SLOTS));
            }
        }
    }
}

impl Default for AcceptInner {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(), wakers: BTreeMap::new(), closed: false, registration_committed: false,
            accept_generation: NonZeroU64::MIN,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct AcceptState {
    pub inner: Mutex<AcceptInner>,
}
impl AcceptState {
    pub fn lock(&self) -> MutexGuard<'_, AcceptInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
    pub fn push(self: &std::sync::Arc<Self>, flow: FlowTuple, shard: usize, state: std::sync::Arc<StreamState>, governor: &MemoryGovernor) -> bool {
        const MAX_BACKLOG: usize = 1024;
        if !state.in_backlog.swap(true, Ordering::AcqRel) {
            state.lock().backlog = Some(std::sync::Arc::downgrade(self));
        }
        let Ok(memory) = governor.try_charge(std::mem::size_of::<BacklogEntry>() + std::mem::size_of::<StreamState>()) else {
            state.claimed();
            return false;
        };
        let mut inner = self.lock();
        if inner.closed || inner.queue.len() >= MAX_BACKLOG {
            drop(inner);
            state.claimed();
            return false;
        }
        inner.queue.push_back(BacklogEntry { flow, shard, state, _memory: memory });
        let wakers = std::mem::take(&mut inner.wakers);
        drop(inner);
        super::wake_all(wakers.into_values());
        true
    }
    fn remove_failed(&self, state: &StreamState) {
        let removed = {
            let mut inner = self.lock();
            let index = inner.queue.iter().position(|entry| std::ptr::eq(entry.state.as_ref(), state));
            let removed = index.and_then(|index| inner.queue.remove(index));
            inner.reclaim_backlog();
            removed
        };
        drop(removed);
    }
    pub fn close(&self) {
        let mut inner = self.lock();
        inner.closed = true;
        inner.reclaim_backlog();
        let wakers = std::mem::take(&mut inner.wakers);
        drop(inner);
        super::wake_all(wakers.into_values());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Wake;

    #[test]
    fn repolling_connect_retires_the_previous_waker_after_unlocking() {
        struct Probe(Arc<StreamState>, Arc<AtomicBool>);
        #[allow(clippy::manual_noop_waker)]
        impl Wake for Probe { fn wake(self: Arc<Self>) {} }
        impl Drop for Probe {
            fn drop(&mut self) { self.1.store(self.0.inner.try_lock().is_ok(), Ordering::Relaxed); }
        }
        let state = Arc::new(StreamState::default());
        let retired_unlocked = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(Probe(Arc::clone(&state), Arc::clone(&retired_unlocked))));
        assert!(state.poll_connect(&mut Context::from_waker(&waker)).is_pending());
        drop(waker);
        assert!(state.poll_connect(&mut Context::from_waker(Waker::noop())).is_pending());
        assert!(retired_unlocked.load(Ordering::Relaxed));
    }

    #[test]
    fn idle_read_storage_compacts_only_a_drained_queue() {
        let state = StreamState::default();
        let mut inner = state.lock();
        inner.incoming.reserve(1_024);
        inner.incoming.push_back(Bytes::from_static(b"pending"));
        let allocated = inner.incoming.capacity();
        drop(inner);
        state.release_idle_read_storage();
        assert_eq!(state.lock().incoming.capacity(), allocated);
        state.lock().incoming.pop_front();
        state.release_idle_read_storage();
        assert_eq!(state.lock().incoming.capacity(), 1);
    }
    #[test]
    fn write_completion_wakes_after_releasing_the_stream_lock() {
        struct CheckLock {
            state: Arc<StreamState>,
            released: AtomicBool,
        }
        impl Wake for CheckLock {
            fn wake(self: Arc<Self>) {
                self.released.store(self.state.inner.try_lock().is_ok(), Ordering::Relaxed);
            }
        }

        let state = Arc::new(StreamState::default());
        let check = Arc::new(CheckLock { state: Arc::clone(&state), released: AtomicBool::new(false) });
        {
            let mut waker = Some(Waker::from(Arc::clone(&check)));
            let mut inner = state.lock();
            state.queue_write(1);
            state.wait_for_write(&mut inner, WriteWait::Space, &mut waker);
        }
        state.write_completed(1);
        assert!(check.released.load(Ordering::Relaxed));
    }

    #[test]
    fn write_completion_without_a_waiter_does_not_take_the_stream_lock() {
        let state = Arc::new(StreamState::default());
        state.queue_write(20);
        let guard = state.lock();
        let (done, finished) = std::sync::mpsc::channel();
        let writer = Arc::clone(&state);
        let join = std::thread::spawn(move || {
            writer.write_completed(20);
            done.send(()).expect("signal completion");
        });
        let result = finished.recv_timeout(std::time::Duration::from_secs(1));
        drop(guard);
        join.join().expect("worker");
        result.expect("write completes while the read lock is held");
        assert_eq!(state.queued_write(), 0);
    }


    #[test]
    fn stopped_worker_preserves_only_a_completed_read_half() {
        for (fin, reset, preserve) in [(true, false, true), (false, false, false), (true, true, false)] {
            let governor = MemoryGovernor::new(128);
            let state = StreamState::new(&governor);
            state.push(Bytes::from_static(b"tail"));
            state.lock().peer_closed = fin;
            let error = if reset {
                state.failed(ErrorKind::ConnectionReset);
                ErrorKind::ConnectionReset
            } else {
                state.worker_stopped(false);
                ErrorKind::BrokenPipe
            };
            let inner = state.lock();
            assert_eq!(inner.write_error(), Some(error));
            assert_eq!(inner.read_error(), (!preserve).then_some(error));
            assert_eq!(governor.used(), if preserve { 4 } else { 0 });
            assert_eq!(inner.incoming.front().map(Bytes::as_ref), preserve.then_some(b"tail".as_slice()));
            drop(inner);
            drop(state);
            assert_eq!(governor.used(), 0);
        }
    }

    #[test]
    fn failed_drops_custom_packet_owners_after_unlocking() {
        struct ReentrantOwner {
            state: Arc<StreamState>,
            payload: [u8; 1],
        }
        impl AsRef<[u8]> for ReentrantOwner {
            fn as_ref(&self) -> &[u8] { &self.payload }
        }
        impl Drop for ReentrantOwner {
            fn drop(&mut self) { drop(self.state.lock()); }
        }

        let state = Arc::new(StreamState::default());
        state.push(Bytes::from_owner(ReentrantOwner { state: Arc::clone(&state), payload: [1] }));
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            state.failed(ErrorKind::BrokenPipe);
            done.send(()).expect("report failed");
        });
        result.recv_timeout(std::time::Duration::from_secs(1)).expect("owner drop reentered the state lock");
    }

    #[test]
    fn reset_before_accept_removes_the_entry_and_releases_its_charge() {
        let governor = MemoryGovernor::new(4096);
        let listener = Arc::new(AcceptState::default());
        let stream = Arc::new(StreamState::new(&governor));
        let local = weneed_netstack_proto::tcp::IpEndpoint::new(
            weneed_netstack_proto::wire::ip::IpAddress::V4([127, 0, 0, 1]), 443);
        let flow = FlowTuple::new(local, local);
        assert!(listener.push(flow, 0, Arc::clone(&stream), &governor));
        assert!(governor.used() > 0);
        stream.failed(ErrorKind::ConnectionReset);
        assert!(listener.lock().queue.is_empty());
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn compact_small_read_nodes_preserves_byte_order_and_charge() {
        let governor = MemoryGovernor::new(2048);
        let stream = StreamState::new(&governor);
        for byte in 0..=255_u8 { stream.push(Bytes::copy_from_slice(&[byte])); }
        let mut guard = stream.lock();
        let retired = guard.compact_small_chunks().expect("small nodes coalesced");
        assert_eq!(guard.incoming.len(), 1);
        assert!(guard.incoming[0].iter().copied().eq(0..=255_u8));
        assert_eq!(guard.receive_memory.reserved(), 256);
        drop(guard);
        drop(retired);
    }
}

#[cfg(test)]
mod backlog_refund_unwind_tests {
    use super::*;
    use std::sync::Arc;
    use std::task::Wake;

    struct RefundWake {
        count: Arc<AtomicUsize>,
        unwind: bool,
    }
    impl Wake for RefundWake {
        fn wake(self: Arc<Self>) {
            self.count.fetch_add(1, Ordering::Relaxed);
            assert!(!self.unwind, "deterministic backlog refund callback unwind");
        }
    }

    fn scenario(unwind: bool) {
        let governor = MemoryGovernor::new(4096);
        let listener = Arc::new(AcceptState::default());
        let state = Arc::new(StreamState::new(&governor));
        let local = weneed_netstack_proto::IpEndpoint::new(
            weneed_netstack_proto::wire::IpAddress::V4([192, 0, 2, 1]), 443);
        let remote = weneed_netstack_proto::IpEndpoint::new(
            weneed_netstack_proto::wire::IpAddress::V4([192, 0, 2, 2]), 40001);
        assert!(listener.push(FlowTuple::new(local, remote), 0, Arc::clone(&state), &governor));
        let backlog_charge = governor.used();
        state.push(Bytes::from_static(b"received prefix"));
        let held = governor.try_charge(governor.available()).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(RefundWake { count: Arc::clone(&calls), unwind }));
        let waiter = governor.new_waiter_id();
        assert!(governor.poll_release_wait_for(waiter, 1, &mut Context::from_waker(&waker)).is_pending());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.failed(ErrorKind::ConnectionReset)));
        assert_eq!(result.is_err(), unwind);
        let after_reset = listener.lock().queue.len();
        let charged_after_reset = governor.used();
        let in_backlog_after_reset = state.in_backlog.load(Ordering::Acquire);
        state.worker_stopped(false);
        let after_worker_stop = listener.lock().queue.len();
        let charged_after_stop = governor.used();
        let error = state.lock().read_error();
        // Simulate the public accept path's pop and claimed transition to measure
        // the bounded lifetime of the retained charge rather than call it a leak.
        let popped = listener.lock().queue.pop_front();
        let stale_accept = popped.as_ref().map(|entry| entry.state.lock().read_error());
        if let Some(entry) = &popped { entry.state.claimed(); }
        drop(popped);
        let charged_after_pop = governor.used();
        println!("unwind={unwind} wake_calls={} backlog_charge={backlog_charge} held={} after_reset={after_reset} charged_after_reset={charged_after_reset} in_backlog_after_reset={in_backlog_after_reset} after_worker_stop={after_worker_stop} charged_after_stop={charged_after_stop} error={error:?} stale_accept={stale_accept:?} charged_after_pop={charged_after_pop}", calls.load(Ordering::Acquire), held.reserved());
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(charged_after_pop, held.reserved());
        assert_eq!(after_reset, 0, "failed unaccepted stream must leave the listener queue even when a refund callback unwinds");
        assert_eq!(after_worker_stop, 0);
        assert_eq!(charged_after_stop, held.reserved());
    }

    #[test]
    fn no_unwind_removes_failed_unaccepted_stream() { scenario(false); }

    #[cfg(panic = "unwind")]
    #[test]
    fn refund_unwind_must_remove_failed_unaccepted_stream() { scenario(true); }

    #[cfg(panic = "unwind")]
    struct OrderedWake {
        id: u8,
        unwind: bool,
        order: Arc<Mutex<Vec<u8>>>,
        next_refund: Option<(MemoryGovernor, std::num::NonZeroU64, usize, Waker)>,
    }

    #[cfg(panic = "unwind")]
    impl Wake for OrderedWake {
        fn wake(self: Arc<Self>) {
            self.order.lock().unwrap().push(self.id);
            if let Some((governor, waiter, minimum, waker)) = &self.next_refund {
                assert!(governor.poll_release_wait_for(*waiter, *minimum,
                    &mut Context::from_waker(waker)).is_pending());
            }
            if self.unwind { std::panic::panic_any(self.id); }
        }
    }

    #[cfg(panic = "unwind")]
    fn ordered_cleanup_case(lengths: &[usize], victim: usize, unwind_mask: u8) {
        use weneed_netstack_proto::{IpEndpoint, wire::IpAddress};
        let governor = MemoryGovernor::new(128 * 1024);
        let listener = Arc::new(AcceptState::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
        let mut states = Vec::new();
        for (index, &length) in lengths.iter().enumerate() {
            let state = Arc::new(StreamState::new(&governor));
            let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 40001 + u16::try_from(index).unwrap());
            assert!(listener.push(FlowTuple::new(local, remote), 0, Arc::clone(&state), &governor));
            state.push(Bytes::from(vec![0x71; length]));
            states.push(state);
        }
        let backlog_charge = (governor.used() - lengths.iter().sum::<usize>()) / lengths.len();
        let held = governor.try_charge(governor.available()).unwrap();
        let before = governor.used();
        let order = Arc::new(Mutex::new(Vec::new()));
        let make_waker = |id: u8| Waker::from(Arc::new(OrderedWake {
            id, unwind: unwind_mask & (1 << (id - 1)) != 0,
            order: Arc::clone(&order), next_refund: None,
        }));
        let second_waiter = governor.new_waiter_id();
        // The first refund installs a waiter that only the backlog refund can satisfy.
        let first = Waker::from(Arc::new(OrderedWake {
            id: 1, unwind: unwind_mask & 1 != 0, order: Arc::clone(&order),
            next_refund: Some((governor.clone(), second_waiter, lengths[victim] + 1, make_waker(2))),
        }));
        let first_waiter = governor.new_waiter_id();
        assert!(governor.poll_release_wait_for(first_waiter, 1, &mut Context::from_waker(&first)).is_pending());
        {
            let mut inner = states[victim].lock();
            inner.read_waker = Some(make_waker(3));
            inner.write_waker = Some(make_waker(4));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            states[victim].failed(ErrorKind::ConnectionReset);
        }));
        let propagated = result.err().map(|payload| *payload.downcast::<u8>().unwrap());
        let observed_order = order.lock().unwrap().clone();
        let remaining = listener.lock().queue.iter().map(|entry| entry.flow.remote.port).collect::<Vec<_>>();
        let used = governor.used();
        let no_locks_poisoned = !states[victim].inner.is_poisoned() && !listener.inner.is_poisoned();
        let removed_flag = !states[victim].in_backlog.load(Ordering::Acquire);
        // Retire all fixture owners before checking the captured observations,
        // including the original version's retained entry and rearmed waiter.
        governor.cancel_release_wait(second_waiter);
        let entries = std::mem::take(&mut listener.lock().queue);
        drop(entries);
        drop(states);
        drop(held);
        assert_eq!(governor.used(), 0);
        assert_eq!(observed_order, vec![1, 2, 3, 4]);
        assert_eq!(propagated, (1_u8..=4).find(|id| unwind_mask & (1 << (id - 1)) != 0));
        let expected = (0..lengths.len()).filter(|&index| index != victim)
            .map(|index| 40001 + u16::try_from(index).unwrap()).collect::<Vec<_>>();
        assert_eq!(remaining, expected);
        assert_eq!(used, before - lengths[victim] - backlog_charge);
        assert!(removed_flag && no_locks_poisoned);
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn failure_cleanup_finishes_both_refunds_and_waiters_before_propagating_first_unwind() {
        for mask in 0..16 { ordered_cleanup_case(&[3, 17, 33, 1], 1, mask); }
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn seeded_failure_cleanup_matches_backlog_credit_and_callback_order() {
        let mut random = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4438_4153_u64, |value| {
            u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
        });
        let mut next = || {
            random = random.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut value = random;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^ (value >> 31)
        };
        for _ in 0..32 {
            let count = usize::try_from(next() % 7 + 2).unwrap();
            let lengths = (0..count).map(|_| usize::try_from(next() % 512 + 1).unwrap()).collect::<Vec<_>>();
            let victim = usize::try_from(next() % u64::try_from(count).unwrap()).unwrap();
            let mask = u8::try_from(next() & 15).unwrap() | 1;
            ordered_cleanup_case(&lengths, victim, mask);
        }
    }
}
