// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io::{Error, ErrorKind, IoSlice, Result};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use weneed_netstack_proto::budget::{MemoryCharge, MemoryGovernor, MemoryPressure};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint};
use super::sharded::{RegistrationTable, ShardCommand, SharedRegistrations};
use super::stream_state::{AcceptState, ConsumeBackpressure, ReadQueueActivity, StreamState, WriteWait};

pub(crate) const STREAM_READ_BUFFER_BYTES: usize = 256 * 1024;
pub(crate) const STREAM_WRITE_BUFFER_BYTES: usize = 256 * 1024;
const CONSUME_NOTIFY_THRESHOLD: u32 = 32 * 1024;
const RETAINED_STREAM_READ_SLOTS: usize = 64;
const MAX_BULK_WRITE_TAIL_BYTES: usize = 64;
// One MPSC slot, a pending chunk and the separately allocated Bytes owner.
pub(crate) const WRITE_COMMAND_OVERHEAD: usize = std::mem::size_of::<ShardCommand>()
    + std::mem::size_of::<Bytes>() + 4 * std::mem::size_of::<usize>();

fn align_write_amount(amount: usize, segment_size: usize) -> usize {
    if segment_size == 0 || amount < segment_size { return amount; }
    let tail = amount % segment_size;
    if tail <= MAX_BULK_WRITE_TAIL_BYTES { amount - tail } else { amount }
}

pub struct NetstackTcpStream {
    pub(crate) flow: FlowTuple,
    pub(crate) generation: u64,
    pub(crate) state: Arc<StreamState>,
    pub(crate) commands: mpsc::UnboundedSender<ShardCommand>,
    pub(crate) governor: MemoryGovernor,
    pub(crate) memory_wait: Option<NonZeroU64>,
    pub(crate) max_queued_write: u32,
    pub(crate) bulk_write_limit: u32,
    pub(crate) shutdown: bool,
    pub(crate) consumed_since_notify: u32,
    pub(crate) read_backpressured: bool,
    pub(crate) peer_eof: bool,
}
impl NetstackTcpStream {
    #[must_use] pub const fn flow(&self) -> FlowTuple { self.flow }
    #[must_use] pub const fn local_endpoint(&self) -> IpEndpoint { self.flow.local }
    #[must_use] pub const fn remote_endpoint(&self) -> IpEndpoint { self.flow.remote }
    #[must_use] pub fn local_addr(&self) -> std::net::SocketAddr { self.flow.local.into() }
    #[must_use] pub fn remote_addr(&self) -> std::net::SocketAddr { self.flow.remote.into() }
    fn flush_consume(&mut self) {
        if self.consumed_since_notify == 0 { return; }
        let _ = self.commands.send(ShardCommand::Consume { flow: self.flow, generation: self.generation });
        self.consumed_since_notify = 0;
    }

    fn write_queue_limit(&mut self, length: usize) -> usize {
        let configured = usize::try_from(self.max_queued_write).unwrap_or(usize::MAX);
        if length <= configured { return configured; }
        if self.bulk_write_limit != 0 {
            return usize::try_from(self.bulk_write_limit).unwrap_or(configured);
        }
        // The connection publishes the negotiated hint before opening the writer.
        if !self.state.write_is_open() { return configured; }
        let aligned = align_write_amount(configured, usize::from(self.state.write_segment_hint()));
        self.bulk_write_limit = u32::try_from(aligned).unwrap_or(self.max_queued_write);
        aligned
    }

    fn poll_write_memory(&mut self, mut amount: usize, context: &mut Context<'_>) -> Poll<Result<(MemoryCharge, usize)>> {
        debug_assert!(amount > 0);
        if self.governor.limit() <= WRITE_COMMAND_OVERHEAD {
            return Poll::Ready(Err(Error::new(ErrorKind::OutOfMemory, "budget cannot hold a TCP write command")));
        }
        loop {
            if let Ok(memory) = self.governor.try_charge(amount.saturating_add(WRITE_COMMAND_OVERHEAD)) {
                self.cancel_memory_wait();
                return Poll::Ready(Ok((memory, amount)));
            }
            let available = self.governor.available().saturating_sub(WRITE_COMMAND_OVERHEAD);
            if available != 0 {
                amount = available.min(amount);
                continue;
            }
            let id = self.memory_wait.unwrap_or_else(|| self.governor.new_waiter_id());
            let (ready, inserted) = self.governor.poll_release_wait_for_with_registration(id, WRITE_COMMAND_OVERHEAD + 1, context);
            if ready.is_pending() {
                self.memory_wait = Some(id);
                if inserted { self.set_credit_interest(true); }
                return Poll::Pending;
            }
        }
    }

    fn cancel_memory_wait(&mut self) {
        if let Some(id) = self.memory_wait.take() {
            // Retiring the last executor task can run a custom destructor. Publish
            // the withdrawn demand before that callback can interrupt cancellation.
            self.set_credit_interest(false);
            self.governor.cancel_release_wait(id);
        }
    }

    fn set_credit_interest(&self, waiting: bool) {
        let notify = self.state.lock().credit_interest.as_mut().is_some_and(|interest| interest.set(waiting));
        if notify {
            let _ = self.commands.send(ShardCommand::UpdateWriteCredit(Arc::clone(&self.state)));
        }
    }

    #[inline]
    fn poll_buffered_write(&mut self, context: &mut Context<'_>, length: usize,
        make_bytes: impl FnOnce(usize) -> Bytes,
    ) -> Poll<Result<usize>> {
        if length == 0 {
            self.cancel_memory_wait();
            self.state.clear_write_waiter();
            return Poll::Ready(Ok(0));
        }
        let max_queued_write = self.write_queue_limit(length);
        let mut amount = length.min(max_queued_write.saturating_sub(self.state.queued_write()));
        if amount == 0 || !self.state.write_is_open() {
            // Clone outside the lock so custom Waker::clone implementations cannot reenter it.
            let mut waker = Some(context.waker().clone());
            let mut completed_registration = None;
            let mut inner = self.state.lock();
            if let Some(kind) = inner.write_error() {
                drop(inner);
                drop(waker);
                self.cancel_memory_wait();
                return Poll::Ready(Err(Error::from(kind)));
            }
            if inner.write_closed {
                drop(inner);
                drop(waker);
                self.cancel_memory_wait();
                return Poll::Ready(Err(Error::from(ErrorKind::BrokenPipe)));
            }
            if max_queued_write == 0 {
                drop(inner);
                drop(waker);
                self.cancel_memory_wait();
                return Poll::Ready(Err(Error::new(ErrorKind::OutOfMemory, "zero per-flow TCP write budget")));
            }
            let write_open = self.state.write_is_open();
            let mut available = if amount == 0 || !write_open { 0 } else {
                max_queued_write.saturating_sub(self.state.queued_write())
            };
            if available == 0 {
                self.state.wait_for_write(&mut inner, WriteWait::Space, &mut waker);
                if !write_open {
                    drop(inner);
                    drop(waker);
                    self.cancel_memory_wait();
                    return Poll::Pending;
                }
                available = max_queued_write.saturating_sub(self.state.queued_write());
                if available == 0 {
                    drop(inner);
                    drop(waker);
                    self.cancel_memory_wait();
                    return Poll::Pending;
                }
                completed_registration = self.state.take_write_waker(&mut inner);
                drop(inner);
                drop(waker);
                drop(completed_registration);
                amount = length.min(available);
            } else {
                amount = length.min(available);
                drop(inner);
                drop(waker);
                drop(completed_registration);
            }
        }
        let (memory, amount) = match self.poll_write_memory(amount, context) {
            Poll::Ready(Ok(charged)) => charged,
            Poll::Ready(Err(error)) => {
                self.cancel_memory_wait();
                return Poll::Ready(Err(error));
            }
            Poll::Pending => {
                let mut waker = Some(context.waker().clone());
                let mut inner = self.state.lock();
                if let Some(kind) = inner.write_error() {
                    drop(inner);
                    self.cancel_memory_wait();
                    return Poll::Ready(Err(Error::from(kind)));
                }
                if inner.write_closed {
                    drop(inner);
                    self.cancel_memory_wait();
                    return Poll::Ready(Err(Error::from(ErrorKind::BrokenPipe)));
                }
                self.state.wait_for_write(&mut inner, WriteWait::Space, &mut waker);
                return Poll::Pending;
            }
        };
        // A ready write supersedes a cancelled flush or a credit wait from another task.
        self.state.clear_write_waiter();
        self.state.queue_write(amount);
        let data = make_bytes(amount);
        if self.commands.send(ShardCommand::Send { flow: self.flow, generation: self.generation, data, memory }).is_err() {
            self.state.write_completed(amount);
            return Poll::Ready(Err(Error::from(ErrorKind::BrokenPipe)));
        }
        Poll::Ready(Ok(amount))
    }
}
impl AsyncRead for NetstackTcpStream {
    #[allow(
        clippy::too_many_lines,
        reason = "Keep queue checkout, copying outside the state lock, and reservation return together. Swap the waker under the lock and clone or drop it outside the lock."
    )]
    fn poll_read(self: Pin<&mut Self>, context: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        let mut cloned_waker = None;
        loop {
            let mut inner = this.state.lock();
            if let Some(kind) = inner.read_error() {
                drop(inner);
                drop(cloned_waker);
                return Poll::Ready(Err(Error::from(kind)));
            }
            if !inner.incoming.is_empty() && buffer.remaining() > 0 {
                let reserved = inner.receive_memory.reserved();
                let backpressured = inner.total_receive_bytes() >= STREAM_READ_BUFFER_BYTES
                    || inner.consume_backpressured == ConsumeBackpressure::Pending;
                let amount = buffer.remaining();
                let mut incoming = std::mem::take(&mut inner.incoming);
                let mut checked_out = inner.receive_memory.detach(usize::MAX);
                // The old queue is checked out by this read; keep it accounted for in `checked_out_bytes`
                // so concurrent pumping and Consume notifications observe the true staged occupancy.
                inner.checked_out_bytes = inner.checked_out_bytes.saturating_add(reserved);
                drop(inner);
                drop(cloned_waker);
                let mut consumed = 0;
                if reserved <= amount && incoming.len() > 1 {
                    let filled = buffer.filled().len();
                    if let Some(mut destination) = buffer.initialized_mut().get_mut(filled..filled + reserved) {
                        for bytes in incoming.drain(..) {
                            let (part, remaining) = destination.split_at_mut(bytes.len());
                            part.copy_from_slice(&bytes);
                            destination = remaining;
                        }
                        consumed = reserved - destination.len();
                        buffer.advance(consumed);
                    } else {
                        for bytes in incoming.drain(..) {
                            buffer.put_slice(&bytes);
                            consumed += bytes.len();
                        }
                    }
                } else {
                    while consumed < amount {
                        let Some(front) = incoming.front_mut() else { break };
                        let take = (amount - consumed).min(front.len());
                        buffer.put_slice(&front[..take]);
                        consumed += take;
                        if take == front.len() {
                            incoming.pop_front();
                        } else {
                            // A short unread tail may outlive the worker. Reallocate only when
                            // it crosses a power-of-two size boundary, so byte-at-a-time
                            // reads copy a geometrically decreasing amount over the chunk's life.
                            let remaining = front.len() - take;
                            if (front.len() - 1).leading_zeros() == (remaining - 1).leading_zeros() {
                                front.advance(take);
                            } else {
                                *front = Bytes::copy_from_slice(&front[take..]);
                            }
                        }
                    }
                }
                let mut inner = this.state.lock();
                let discard = inner.read_error().is_some() || inner.consume_backpressured == ConsumeBackpressure::Abandoned;
                inner.checked_out_bytes = inner.checked_out_bytes.saturating_sub(reserved);
                if discard {
                    // Stream failed or abandoned while bytes were checked out: discard any unconsumed tail
                    // outside the lock and release the full checked-out reservation.
                    drop(inner);
                    drop(incoming);
                    drop(checked_out);
                    return Poll::Ready(Ok(()));
                }
                // Return only the old unread charge; arrivals during copy stay behind it in order.
                let returned = checked_out.transfer_to(&mut inner.receive_memory, reserved - consumed);
                debug_assert!(returned);
                incoming.append(&mut inner.incoming);
                inner.incoming = incoming;
                let queue_empty = inner.incoming.is_empty();
                let budget_backpressured = queue_empty && inner.receive_memory.pressure() == MemoryPressure::Full;
                if inner.read_is_final() {
                    super::reclaim_finished_queue(&mut inner.incoming);
                } else if inner.read_queue_activity == ReadQueueActivity::Idle {
                    // A slow read can return its queue after the worker's last idle sweep.
                    inner.reclaim_idle_read_queue(true);
                } else if queue_empty && inner.incoming.capacity() > 2 * RETAINED_STREAM_READ_SLOTS && this.state.compact_read_queue {
                    inner.incoming.shrink_to(RETAINED_STREAM_READ_SLOTS);
                }
                this.consumed_since_notify = this.consumed_since_notify.saturating_add(u32::try_from(consumed).unwrap_or(u32::MAX));
                this.read_backpressured |= backpressured || budget_backpressured;
                let small_window_cap = this.state.receive_capacity_hint();
                let notify_threshold = if small_window_cap != 0 && small_window_cap < CONSUME_NOTIFY_THRESHOLD {
                    (small_window_cap / 2).max(1)
                } else {
                    CONSUME_NOTIFY_THRESHOLD
                };
                let flush = this.consumed_since_notify >= notify_threshold
                    || (queue_empty && this.read_backpressured);
                if flush && queue_empty {
                    this.read_backpressured = false;
                    inner.consume_backpressured = ConsumeBackpressure::Open;
                }
                drop(inner);
                drop(checked_out);
                if flush { this.flush_consume(); }
                return Poll::Ready(Ok(()));
            }
            if inner.peer_closed {
                this.peer_eof = inner.incoming.is_empty();
                inner.consume_backpressured = ConsumeBackpressure::Open;
                drop(inner);
                drop(cloned_waker);
                this.flush_consume();
                this.read_backpressured = false;
                return Poll::Ready(Ok(()));
            }
            if buffer.remaining() == 0 {
                let previous = inner.read_waker.take();
                drop(inner);
                drop(previous);
                drop(cloned_waker);
                return Poll::Ready(Ok(()));
            }
            let previous = if inner.read_waker.as_ref().is_some_and(|current| current.will_wake(context.waker())) {
                None
            } else if let Some(waker) = cloned_waker.take() {
                inner.read_waker.replace(waker)
            } else {
                drop(inner);
                cloned_waker = Some(context.waker().clone());
                continue;
            };
            drop(inner);
            drop(previous);
            drop(cloned_waker);
            this.flush_consume();
            return Poll::Pending;
        }
    }
}
impl AsyncWrite for NetstackTcpStream {
    fn poll_write(self: Pin<&mut Self>, context: &mut Context<'_>, buffer: &[u8]) -> Poll<Result<usize>> {
        self.get_mut().poll_buffered_write(context, buffer.len(), |amount| Bytes::copy_from_slice(&buffer[..amount]))
    }
    fn is_write_vectored(&self) -> bool { true }
    fn poll_write_vectored(self: Pin<&mut Self>, context: &mut Context<'_>, buffers: &[IoSlice<'_>]) -> Poll<Result<usize>> {
        let length = buffers.iter().fold(0_usize, |sum, buffer| sum.saturating_add(buffer.len()));
        self.get_mut().poll_buffered_write(context, length, |amount| {
            let mut data = BytesMut::with_capacity(amount);
            for buffer in buffers {
                let count = (amount - data.len()).min(buffer.len());
                data.extend_from_slice(&buffer[..count]);
                if data.len() == amount { break; }
            }
            debug_assert_eq!(data.len(), amount);
            data.freeze()
        })
    }
    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        // A flush supersedes any cancelled write waiting on global credit.
        this.cancel_memory_wait();
        // Single-writer stream: queued_write can only decrease concurrently, so pre-cloning
        // only when nonzero avoids cloning on the Ready path and never clones under the lock.
        let mut waker = (this.state.queued_write() != 0).then(|| context.waker().clone());
        let mut inner = this.state.lock();
        if let Some(kind) = inner.write_error() {
            drop(inner);
            drop(waker);
            return Poll::Ready(Err(Error::from(kind)));
        }
        if this.state.queued_write() == 0 {
            let previous = this.state.take_write_waker(&mut inner);
            drop(inner);
            drop(previous);
            drop(waker);
            return Poll::Ready(Ok(()));
        }
        this.state.wait_for_write(&mut inner, WriteWait::Flush, &mut waker);
        if this.state.queued_write() != 0 {
            drop(inner);
            drop(waker);
            return Poll::Pending;
        }
        let write_waker = this.state.take_write_waker(&mut inner);
        drop(inner);
        drop(waker);
        drop(write_waker);
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        this.cancel_memory_wait();
        let mut just_closed = if this.shutdown {
            false
        } else {
            if !this.state.write_is_open() {
                let inner = this.state.lock();
                if let Some(error) = inner.write_error() { return Poll::Ready(Err(Error::from(error))); }
                if inner.shutdown_processed {
                    this.shutdown = true;
                    return Poll::Ready(Ok(()));
                }
            }
            this.commands.send(ShardCommand::Close { flow: this.flow, generation: this.generation })
                .map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
            this.shutdown = true;
            true
        };
        // Pre-clone outside the lock on first submit (expected to pend); on subsequent polls
        // only clone if still pending and the registered waker changed.
        let mut waker = just_closed.then(|| context.waker().clone());
        loop {
            let mut inner = this.state.lock();
            if just_closed {
                inner.write_closed = true;
                this.state.close_write_flag();
                just_closed = false;
            }
            if let Some(error) = inner.write_error() {
                drop(inner);
                drop(waker);
                return Poll::Ready(Err(Error::from(error)));
            }
            if inner.shutdown_processed {
                drop(inner);
                drop(waker);
                return Poll::Ready(Ok(()));
            }
            if waker.is_none() {
                if inner.write_wait == WriteWait::Shutdown
                    && inner.write_waker.as_ref().is_some_and(|current| current.will_wake(context.waker()))
                {
                    drop(inner);
                    return Poll::Pending;
                }
                drop(inner);
                waker = Some(context.waker().clone());
                continue;
            }
            this.state.wait_for_write(&mut inner, WriteWait::Shutdown, &mut waker);
            drop(inner);
            drop(waker);
            return Poll::Pending;
        }
    }
}
impl Drop for NetstackTcpStream {
    fn drop(&mut self) {
        let mut first_unwind = None;
        super::finish_cleanup(&mut first_unwind, || self.cancel_memory_wait());
        let consume = self.consumed_since_notify != 0;
        let _ = self.commands.send(ShardCommand::Detach {
            flow: self.flow, generation: self.generation, graceful: self.shutdown, discard_receive: !self.peer_eof, consume,
        });
        self.consumed_since_notify = 0;
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

pub struct NetstackTcpListener {
    pub(crate) endpoint: IpEndpoint,
    pub(crate) transparent: bool,
    pub(crate) profile: TcpFingerprintProfile,
    pub(crate) state: Arc<AcceptState>,
    pub(crate) workers: Arc<Vec<mpsc::UnboundedSender<ShardCommand>>>,
    pub(crate) max_queued_write: u32,
    pub(crate) governor: MemoryGovernor,
    pub(crate) registrations: SharedRegistrations,
    pub(crate) worker_indices: Vec<usize>,
}
impl NetstackTcpListener {
    #[must_use] pub const fn local_endpoint(&self) -> IpEndpoint { self.endpoint }
    #[must_use] pub const fn is_transparent(&self) -> bool { self.transparent }
    #[must_use] pub const fn profile(&self) -> &TcpFingerprintProfile { &self.profile }
    /// Takes the next completed connection. If a device stops, a queued connection
    /// with received data or a peer FIN can still be accepted and read.
    ///
    /// # Errors
    /// Returns `BrokenPipe` once the listener has closed and the backlog is empty.
    #[must_use]
    pub fn accept(&self) -> NetstackTcpAccept<'_> {
        NetstackTcpAccept { listener: self, registration: None }
    }
}

pub struct NetstackTcpAccept<'a> {
    listener: &'a NetstackTcpListener,
    registration: Option<NonZeroU64>,
}
impl Future for NetstackTcpAccept<'_> {
    type Output = Result<NetstackTcpStream>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut cloned_waker = None;
        loop {
            let mut inner = this.listener.state.lock();
            if let Some(entry) = inner.queue.pop_front() {
                let previous = this.registration.take().and_then(|id| inner.wakers.remove(&id));
                inner.reclaim_backlog();
                drop(inner);
                drop(previous);
                drop(cloned_waker);
                let commands = this.listener.workers[entry.shard].clone();
                let (flow, state) = (entry.flow, entry.state);
                state.claimed();
                return Poll::Ready(Ok(NetstackTcpStream {
                    flow, generation: state.generation(), state, commands, governor: this.listener.governor.clone(), memory_wait: None,
                    max_queued_write: this.listener.max_queued_write, shutdown: false,
                    bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
                }));
            }
            if inner.closed {
                let previous = this.registration.take().and_then(|id| inner.wakers.remove(&id));
                drop(inner);
                drop(previous);
                drop(cloned_waker);
                return Poll::Ready(Err(Error::from(ErrorKind::BrokenPipe)));
            }
            if let Some(id) = this.registration
                && inner.wakers.get(&id).is_some_and(|current| current.will_wake(context.waker()))
            {
                drop(inner);
                drop(cloned_waker);
                return Poll::Pending;
            }
            let Some(waker) = cloned_waker.take() else {
                drop(inner);
                cloned_waker = Some(context.waker().clone());
                continue;
            };
            let generation = *this.registration.get_or_insert_with(|| {
                inner.accept_generation = NonZeroU64::new(inner.accept_generation.get().wrapping_add(1)).unwrap_or(NonZeroU64::MIN);
                inner.accept_generation
            });
            let previous = inner.wakers.insert(generation, waker);
            drop(inner);
            drop(previous);
            return Poll::Pending;
        }
    }
}
impl Drop for NetstackTcpAccept<'_> {
    fn drop(&mut self) {
        let Some(registration) = self.registration else { return; };
        let waker = {
            let mut inner = self.listener.state.lock();
            inner.wakers.remove(&registration)
        };
        drop(waker);
    }
}

impl Drop for NetstackTcpListener {
    fn drop(&mut self) {
        let mut first_unwind = None;
        super::finish_cleanup(&mut first_unwind, || self.state.close());
        let unaccepted = std::mem::take(&mut self.state.lock().queue);
        for entry in unaccepted {
            super::finish_cleanup(&mut first_unwind, || {
                // Capture the whole entry so its backlog credit is also refunded
                // inside this cleanup action, even after moving its stream state.
                let entry = entry;
                let _ = self.workers[entry.shard].send(ShardCommand::CloseUnclaimed { flow: entry.flow, state: entry.state });
            });
        }
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if self.transparent {
            for &index in &self.worker_indices {
                let _ = self.workers[index].send(ShardCommand::UnlistenTransparent { state: Arc::clone(&self.state) });
            }
            registrations.tcp_transparent = false;
        } else {
            for &index in &self.worker_indices {
                let _ = self.workers[index].send(ShardCommand::Unlisten { endpoint: self.endpoint, state: Arc::clone(&self.state) });
            }
            RegistrationTable::remove_endpoint(&mut registrations.tcp, &self.endpoint);
        }
        self.registrations.published_change();
        drop(registrations);
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn publishing_a_late_fin_reclaims_descriptors_before_any_further_read() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use weneed_netstack_proto::{ShardConfig, budget::NetstackBudgetConfig};
        let mut observed = Vec::new();
        for remaining in [0, 1] {
            let cfg = ShardConfig {
                budget: NetstackBudgetConfig {
                    per_flow_initial_rx_bytes: 256 * 1024,
                    per_flow_initial_tx_bytes: 256 * 1024,
                    ..NetstackBudgetConfig::mobile()
                },
                ..ShardConfig::default()
            };
            let (left, right) = MemoryPacketDevice::channels(1);
            let mut client = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
            let mut server = ShardedNetstack::from_devices(cfg, right).unwrap();
            let from = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 40001);
            let to = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
            let profile = TcpFingerprintProfile::default();
            let listener = server.listen(to, profile).unwrap();
            let (tx, rx) = tokio::join!(client.connect(from, to, profile), listener.accept());
            let (mut tx, mut rx) = (tx.unwrap(), rx.unwrap());
            let data = vec![0x57; 192 * 1024];
            tx.write_all(&data).await.unwrap();
            tokio::time::timeout(Duration::from_secs(4), async {
                while rx.state.lock().receive_memory.reserved() != data.len() {
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            let peak = rx.state.lock().incoming.capacity();
            assert!(peak > 80);
            let mut prefix = vec![0; data.len() - remaining];
            rx.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix, data[..prefix.len()]);
            let open_slots = rx.state.lock().incoming.capacity();
            tx.shutdown().await.unwrap();
            tokio::time::timeout(Duration::from_secs(4), async {
                while !rx.state.lock().peer_closed {
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            let final_slots = rx.state.lock().incoming.capacity();
            let queue_bytes = rx.state.lock().receive_memory.reserved();
            println!("remaining={remaining} peak_slots={peak} open_slots={open_slots} fin_slots={final_slots} charged={queue_bytes}");
            assert_eq!(queue_bytes, remaining);
            let mut suffix = Vec::new();
            rx.read_to_end(&mut suffix).await.unwrap();
            assert_eq!(suffix, data[data.len()-remaining..]);
            assert_eq!(rx.state.lock().receive_memory.reserved(), 0);
            server.shutdown().await;
            client.shutdown().await;
            observed.push(final_slots);
        }
        assert_eq!(observed, [0, 1]);
    }

    #[test]
    fn checked_out_receive_descriptors_are_compacted_when_the_worker_stops_during_copy() {
        struct LastOwner {
            state: Arc<StreamState>,
            byte: [u8; 1],
        }
        impl AsRef<[u8]> for LastOwner {
            fn as_ref(&self) -> &[u8] { &self.byte }
        }
        impl Drop for LastOwner {
            fn drop(&mut self) { self.state.worker_stopped(true); }
        }

        for remaining in [0, 1] {
            let governor = MemoryGovernor::new(4096);
            let state = Arc::new(StreamState::new(&governor));
            state.push(Bytes::from_owner(LastOwner { state: Arc::clone(&state), byte: [0x22] }));
            for _ in 1..192 { state.push(Bytes::from_static(b"x")); }
            let peak = state.lock().incoming.capacity();
            assert!(peak >= 192);
            let flow = FlowTuple::new(
                IpEndpoint::new(IpAddress::V4([192,0,2,1]), 40001),
                IpEndpoint::new(IpAddress::V4([192,0,2,2]), 443),
            );
            let (commands, _receiver) = mpsc::unbounded_channel();
            let mut stream = NetstackTcpStream {
                flow, state, generation: 0, commands, governor: governor.clone(), memory_wait: None,
                max_queued_write: 1024, shutdown: false,
                bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
            };
            let mut context = Context::from_waker(std::task::Waker::noop());
            let mut prefix = vec![0; 192-remaining];
            let mut read = ReadBuf::new(&mut prefix);
            assert!(matches!(Pin::new(&mut stream).poll_read(&mut context, &mut read), Poll::Ready(Ok(()))));
            assert_eq!(prefix[0], 0x22);
            assert!(prefix[1..].iter().all(|&b| b == b'x'));
            let (slots, charged, checked_out) = {
                let q = stream.state.lock();
                (q.incoming.capacity(), q.receive_memory.reserved(), q.checked_out_bytes)
            };
            println!("worker_stop_during_copy remaining={remaining} peak_slots={peak} terminal_slots={slots} charged={charged} checked_out={checked_out}");
            assert_eq!((slots, charged, checked_out), (remaining, remaining, 0));
            let mut tail = [0; 1];
            if remaining > 0 {
                let mut read = ReadBuf::new(&mut tail);
                assert!(matches!(Pin::new(&mut stream).poll_read(&mut context, &mut read), Poll::Ready(Ok(()))));
                assert_eq!(&tail, b"x");
            }
            let mut read = ReadBuf::new(&mut tail);
            assert!(matches!(Pin::new(&mut stream).poll_read(&mut context, &mut read), Poll::Ready(Err(e)) if e.kind()==ErrorKind::BrokenPipe));
            assert_eq!(governor.used(), 0);
        }
    }



    #[tokio::test(start_paused = true)]
    async fn idle_open_reader_reclaims_sparse_descriptors_with_one_unread_byte() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use weneed_netstack_proto::{ShardConfig, budget::NetstackBudgetConfig};
        let cfg = ShardConfig {
            budget: NetstackBudgetConfig {
                per_flow_initial_rx_bytes: 256 * 1024, per_flow_initial_tx_bytes: 256 * 1024,
                ..NetstackBudgetConfig::mobile()
            }, ..ShardConfig::default()
        };
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut client = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
        let mut server = ShardedNetstack::from_devices(cfg, right).unwrap();
        let from = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 40001);
        let to = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        let listener = server.listen(to, profile).unwrap();
        let (tx, rx) = tokio::join!(client.connect(from, to, profile), listener.accept());
        let (mut tx, mut rx) = (tx.unwrap(), rx.unwrap());
        let payload = vec![0x47; 192 * 1024];
        tx.write_all(&payload).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while rx.state.lock().receive_memory.reserved() != payload.len() {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        let peak = rx.state.lock().incoming.capacity();
        assert!(peak >= 128);
        let mut head = vec![0; payload.len()-1];
        rx.read_exact(&mut head).await.unwrap();
        assert_eq!(head, &payload[..head.len()]);
        // Leave the connection open while its real worker performs idle maintenance.
        tx.flush().await.unwrap();
        for _ in 0..6 {
            tokio::time::advance(Duration::from_millis(260)).await;
            server.active_flow_count().await.unwrap();
        }
        let (slots, charge, len, final_read) = {
            let q = rx.state.lock();
            (q.incoming.capacity(), q.receive_memory.reserved(), q.incoming.len(), q.read_is_final())
        };
        assert_eq!((charge, len, final_read), (1, 1, false));
        tx.write_all(b"new").await.unwrap();
        let mut suffix = [0; 4];
        rx.read_exact(&mut suffix).await.unwrap();
        assert_eq!(suffix, [0x47,b'n',b'e',b'w']);
        drop((rx, tx, listener));
        client.shutdown().await;
        server.shutdown().await;
        assert_eq!(server.budget_snapshot().unwrap().0, 0);
        eprintln!("open reader: peak={peak} slots={slots} charge={charge} suffix={suffix:?}");
        assert!(slots <= 64, "idle open queue retained {slots} slots for one byte after peak {peak}");
    }

    #[tokio::test]
    async fn a_slow_reader_releases_empty_descriptor_slots_after_peer_fin() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use weneed_netstack_proto::{ShardConfig, budget::NetstackBudgetConfig};
        let cfg = ShardConfig {
            budget: NetstackBudgetConfig {
                per_flow_initial_rx_bytes: 256 * 1024,
                per_flow_initial_tx_bytes: 256 * 1024,
                ..NetstackBudgetConfig::mobile()
            },
            ..ShardConfig::default()
        };
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut client = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
        let mut server = ShardedNetstack::from_devices(cfg, right).unwrap();
        let from = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 40001);
        let to = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        let listener = server.listen(to, profile).unwrap();
        let (tx, rx) = tokio::join!(client.connect(from, to, profile), listener.accept());
        let (mut tx, mut rx) = (tx.unwrap(), rx.unwrap());
        let data = (0..192 * 1024)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect::<Vec<_>>();
        tx.write_all(&data).await.unwrap();
        tx.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(4), async {
            while !rx.state.lock().peer_closed {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(listener);
        server.shutdown().await;
        client.shutdown().await;
        drop(tx);
        let (before, capacity) = {
            let q = rx.state.lock();
            (q.incoming.len(), q.incoming.capacity())
        };
        let mut head = vec![0; data.len() - 1];
        rx.read_exact(&mut head).await.unwrap();
        assert_eq!(head, data[..data.len() - 1]);
        let (after, retained) = {
            let q = rx.state.lock();
            (q.incoming.len(), q.incoming.capacity())
        };
        let charge = server.budget_snapshot().unwrap().0;
        println!(
            "chunks={before} initial_slots={capacity} remaining_chunks={after} retained_slots={retained} charged={charge} descriptor_bytes={}",
            retained * std::mem::size_of::<Bytes>()
        );
        assert!(before > 80);
        assert_eq!((after, charge), (1, 1));
        let mut last = [0; 1];
        rx.read_exact(&mut last).await.unwrap();
        assert_eq!(last[0], data[data.len() - 1]);
        assert_eq!(rx.read(&mut last).await.unwrap(), 0);
        assert_eq!(server.budget_snapshot().unwrap().0, 0);
        assert!(retained <= 4);
    }

    use super::*;
    use crate::stream_state::RETAINED_ACCEPT_SLOTS;
    use weneed_netstack_proto::wire::ip::IpAddress;

    #[tokio::test]
    async fn listener_reclaims_a_backlog_drained_by_clients_before_accept() {
        use crate::{MemoryPacketDevice, ShardedNetstack};
        use weneed_netstack_proto::ShardConfig;
        use tokio::time::{Duration, timeout};

        let (left, right) = MemoryPacketDevice::channels(1);
        let client = ShardedNetstack::from_devices(ShardConfig::default(), left).unwrap();
        let server = ShardedNetstack::from_devices(ShardConfig::default(), right).unwrap();
        let service = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let peer = IpAddress::V4([192, 0, 2, 1]);
        let listener = server.listen(service, TcpFingerprintProfile::default()).unwrap();
        let mut clients = Vec::new();
        for port in 30000..30300 {
            clients.push(client.connect(IpEndpoint::new(peer, port), service, TcpFingerprintProfile::default()).await.unwrap());
        }
        timeout(Duration::from_secs(5), async {
            while listener.state.lock().queue.len() != 300 { tokio::task::yield_now().await; }
        }).await.unwrap();
        let before = listener.state.lock().queue.capacity();
        assert!(before > 256);
        drop(clients);
        timeout(Duration::from_secs(5), async {
            while !listener.state.lock().queue.is_empty() { tokio::task::yield_now().await; }
        }).await.unwrap();
        let after = listener.state.lock().queue.capacity();
        assert!(after <= RETAINED_ACCEPT_SLOTS, "listener retained {after} of {before} slots after all clients left");
        let next = IpEndpoint::new(peer, 30301);
        let _client = client.connect(next, service, TcpFingerprintProfile::default()).await.unwrap();
        let accepted = timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        assert_eq!(accepted.remote_endpoint(), next);
    }

    #[tokio::test]
    async fn sparse_open_and_finished_accept_queues_release_unused_descriptors() {
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
        let remote = IpAddress::V4([198, 51, 100, 2]);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let listener = NetstackTcpListener { endpoint: local, transparent: false,
            profile: TcpFingerprintProfile::default(), state: Arc::new(AcceptState::default()),
            workers: Arc::new(vec![commands]), max_queued_write: 64 * 1024,
            governor: MemoryGovernor::new(1024 * 1024),
            registrations: SharedRegistrations::default(), worker_indices: vec![0] };
        let owner = crate::sharded::RegistrationOwner::Tcp(listener.state.clone());
        for port in 12_000..13_024 {
            let flow = FlowTuple::new(local, IpEndpoint::new(remote, port));
            assert!(listener.state.push(flow, 0, Arc::new(StreamState::default()), &listener.governor));
        }
        let full = listener.state.lock().queue.capacity();
        for port in 12_000..13_023 {
            assert_eq!(listener.accept().await.unwrap().remote_endpoint().port, port);
        }
        let open_tail = listener.state.lock().queue.capacity();
        drop(owner);
        let finished_tail = listener.state.lock().queue.capacity();
        assert_eq!(listener.accept().await.unwrap().remote_endpoint().port, 13_023);
        let finished_empty = listener.state.lock().queue.capacity();
        assert_eq!(listener.accept().await.err().unwrap().kind(), ErrorKind::BrokenPipe);
        assert_eq!(listener.governor.used(), 0);
        assert_eq!((full, open_tail, finished_tail, finished_empty), (1024, RETAINED_ACCEPT_SLOTS, 1, 0));
    }

    #[tokio::test]
    async fn draining_a_large_accept_backlog_reclaims_its_extra_slots() {
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
        let remote = IpAddress::V4([198, 51, 100, 2]);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let listener = NetstackTcpListener {
            endpoint: local,
            transparent: false,
            profile: TcpFingerprintProfile::default(),
            state: Arc::new(AcceptState::default()),
            workers: Arc::new(vec![commands]),
            max_queued_write: 256 * 1024,
            governor: MemoryGovernor::new(usize::MAX),
            registrations: SharedRegistrations::default(),
            worker_indices: vec![0],
        };
        for port in 12_000..13_024 {
            let flow = FlowTuple::new(local, IpEndpoint::new(remote, port));
            assert!(listener.state.push(flow, 0, Arc::new(StreamState::default()), &listener.governor));
        }
        assert!(listener.state.lock().queue.capacity() >= 1024);
        for port in 12_000..13_024 {
            let stream = listener.accept().await.expect("accept the queued stream");
            assert_eq!(stream.remote_endpoint().port, port);
        }
        let backlog = listener.state.lock();
        assert!(backlog.queue.is_empty());
        assert!(backlog.queue.capacity() <= RETAINED_ACCEPT_SLOTS);
    }

    #[tokio::test]
    async fn retired_stream_releases_the_backing_of_a_consumed_tcp_prefix() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use weneed_netstack_proto::{ShardConfig, budget::NetstackBudgetConfig};
        use crate::{MemoryPacketDevice, ShardedNetstack};

        let mut observations = Vec::new();
        for step in [1, 1_023] {
            let cfg = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
            let (left, right) = MemoryPacketDevice::channels(1);
            let mut client = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
            let mut server = ShardedNetstack::from_devices(cfg, right).unwrap();
            let peer = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 32100);
            let profile = TcpFingerprintProfile::default();
            let listener = server.listen(peer, profile).unwrap();
            let (sender, receiver) = tokio::join!(client.connect(local, peer, profile), listener.accept());
            let (mut sender, mut receiver) = (sender.unwrap(), receiver.unwrap());
            let payload = (0..1_024).map(|i| u8::try_from(i % 251).unwrap()).collect::<Vec<_>>();
            sender.write_all(&payload).await.unwrap();
            sender.shutdown().await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while !receiver.state.lock().peer_closed { tokio::task::yield_now().await; }
            }).await.unwrap();
            drop(listener);
            server.shutdown().await;
            client.shutdown().await;
            drop(sender);

            let mut last_end = {
                let inner = receiver.state.lock();
                let front = inner.incoming.front().unwrap();
                front.as_ptr().addr() + front.len()
            };
            let mut reallocations = 0;
            let mut consumed = vec![0; 1_023];
            for part in consumed.chunks_mut(step) {
                receiver.read_exact(part).await.unwrap();
                let inner = receiver.state.lock();
                let front = inner.incoming.front().unwrap();
                let new_end = front.as_ptr().addr() + front.len();
                reallocations += usize::from(new_end != last_end);
                last_end = new_end;
            }
            assert_eq!(consumed, payload[..1_023]);
            assert_eq!(server.budget_snapshot().unwrap().0, 1);
            let retained = {
                let mut inner = receiver.state.lock();
                assert_eq!(inner.incoming.len(), 1);
                let remaining = inner.incoming.pop_front().unwrap();
                assert_eq!(remaining.len(), 1);
                assert!(remaining.is_unique());
                let allocation = Vec::<u8>::from(remaining);
                let retained = allocation.capacity();
                inner.incoming.push_front(Bytes::from(allocation));
                retained
            };
            println!("read_step={step} visible=1 charged=1 backing={retained} compactions={reallocations}");
            observations.push((retained, reallocations));
            let mut final_byte = [0; 1];
            receiver.read_exact(&mut final_byte).await.unwrap();
            assert_eq!(final_byte[0], payload[1_023]);
            assert_eq!(receiver.read(&mut final_byte).await.unwrap(), 0);
            assert_eq!(server.budget_snapshot().unwrap().0, 0);
        }
        assert!(observations.iter().all(|&(bytes, copies)| bytes == 1 && copies <= 10), "{observations:?}");
    }

    #[test]
    fn batched_read_preserves_prefilled_bytes() {
        use std::mem::MaybeUninit;
        use weneed_netstack_proto::budget::MemoryGovernor;

        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_350),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let mut context = Context::from_waker(std::task::Waker::noop());
        for initialized in [false, true] {
            let governor = MemoryGovernor::new(64 * 1_024);
            let state = Arc::new(StreamState::new(&governor));
            state.connected(0);
            state.push(Bytes::from_static(b"ab"));
            state.push(Bytes::from_static(b"cd"));
            let (commands, _receiver) = mpsc::unbounded_channel();
            let mut stream = NetstackTcpStream {
                flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 1_024, shutdown: false,
                bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
            };
            let mut initialized_bytes = [0_u8; 8];
            let mut uninitialized_bytes = [MaybeUninit::uninit(); 8];
            let mut buffer = if initialized {
                ReadBuf::new(&mut initialized_bytes)
            } else {
                ReadBuf::uninit(&mut uninitialized_bytes)
            };
            buffer.put_slice(b"pre");
            assert!(matches!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer), Poll::Ready(Ok(()))));
            assert_eq!(buffer.filled(), b"preabcd");
            assert_eq!(governor.used(), 0);
        }
    }

    #[test]
    fn bulk_write_waits_when_the_queue_only_has_a_tiny_remainder() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_350),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let governor = weneed_netstack_proto::budget::MemoryGovernor::new(64 * 1_024);
        let state = Arc::new(StreamState::new(&governor));
        state.connected(1_460);
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 10_240, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let payload = vec![0x5a; 32 * 1_024];
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, &payload), Poll::Ready(Ok(10_220))));
        let Ok(ShardCommand::Send { data, .. }) = receiver.try_recv() else { panic!("missing aligned write") };
        assert_eq!(data.len(), 10_220);
        assert!(Pin::new(&mut stream).poll_write(&mut context, &payload[10_220..]).is_pending());
        assert!(receiver.try_recv().is_err());
        stream.state.write_completed(10_220);
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, &payload[10_220..]), Poll::Ready(Ok(10_220))));
        assert_eq!(align_write_amount(10_240, 1_200), 10_240);
    }

    #[test]
    fn writable_stream_stops_accepting_bytes_after_shutdown_or_failure() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_350),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let mut context = Context::from_waker(std::task::Waker::noop());
        for failure in [None, Some(ErrorKind::ConnectionReset)] {
            let state = Arc::new(StreamState::default());
            state.connected(0);
            let (commands, mut receiver) = mpsc::unbounded_channel();
            let mut stream = NetstackTcpStream {
                flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 1_024, shutdown: false,
                bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
            };
            let expected = if let Some(kind) = failure {
                stream.state.failed(kind);
                kind
            } else {
                assert!(Pin::new(&mut stream).poll_shutdown(&mut context).is_pending());
                stream.state.finish_shutdown();
                assert!(matches!(Pin::new(&mut stream).poll_shutdown(&mut context), Poll::Ready(Ok(()))));
                assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Close { flow: current, .. }) if current == flow));
                ErrorKind::BrokenPipe
            };
            assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, b"data"),
                Poll::Ready(Err(error)) if error.kind() == expected));
            assert_eq!(stream.state.queued_write(), 0);
            assert!(matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        }
    }

    #[test]
    fn zero_flow_transmit_budget_fails_nonempty_writes_without_waiting() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_350),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let state = Arc::new(StreamState::default());
        state.connected(0);
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None,
            max_queued_write: 0, shutdown: false, bulk_write_limit: 0, consumed_since_notify: 0,
            read_backpressured: false, peer_eof: false,
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, b""), Poll::Ready(Ok(0))));
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::OutOfMemory));
        assert!(matches!(Pin::new(&mut stream).poll_write_vectored(&mut cx, &[IoSlice::new(b"x")]),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::OutOfMemory));
        assert!(receiver.try_recv().is_err());
        assert_eq!(stream.governor.used(), 0);
    }

    #[test]
    fn vectored_writes_admit_one_ordered_prefix_across_slices() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_350),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let state = Arc::new(StreamState::default());
        state.connected(0);
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 7, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let mut context = Context::from_waker(std::task::Waker::noop());
        let slices = [IoSlice::new(b""), IoSlice::new(b"abc"), IoSlice::new(b"defghi"), IoSlice::new(b"j")];

        assert!(stream.is_write_vectored());
        assert!(matches!(Pin::new(&mut stream).poll_write_vectored(&mut context, &slices), Poll::Ready(Ok(7))));
        assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Send { flow: current, data, .. })
            if current == flow && data.as_ref() == b"abcdefg"));
        assert_eq!(stream.state.queued_write(), 7);
        assert!(Pin::new(&mut stream).poll_write_vectored(&mut context, &slices).is_pending());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn flush_waits_for_all_queued_writes_and_can_be_replaced() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};

        #[derive(Default)]
        struct WakeCount(AtomicUsize);
        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }

        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_349),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let state = Arc::new(StreamState::default());
        state.connected(0);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 12, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut context = Context::from_waker(&waker);

        stream.state.queue_write(12);
        assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
        stream.state.write_completed(5);
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        stream.state.write_completed(7);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(matches!(Pin::new(&mut stream).poll_flush(&mut context), Poll::Ready(Ok(()))));

        stream.state.queue_write(12);
        assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
        assert!(Pin::new(&mut stream).poll_write(&mut context, b"next").is_pending());
        stream.state.write_completed(5);
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn reader_flushes_consumed_bytes_before_waiting_for_more() {
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_348),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let state = Arc::new(StreamState::default());
        let (commands, mut receiver) = mpsc::unbounded_channel();
        state.push(Bytes::from_static(b"tail"));
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 256 * 1024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let mut context = Context::from_waker(std::task::Waker::noop());
        let mut output = [0_u8; 8];
        let mut buffer = ReadBuf::new(&mut output);
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
        assert_eq!(buffer.filled(), b"tail");
        assert!(receiver.try_recv().is_err());
        buffer.clear();
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_pending());
        assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Consume { flow: current, .. }) if current == flow));
        assert_eq!(stream.consumed_since_notify, 0);
    }

    #[test]
    fn thirty_two_mib_read_sends_at_most_one_consume_per_32_kib() {
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12345);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let state = Arc::new(StreamState::default());
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let chunk = Bytes::from(vec![0x5a; 8 * 1024]);
        for _ in 0..4_096 { state.push(chunk.clone()); }
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 256 * 1024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut output = vec![0_u8; 8 * 1024];
        for _ in 0..4_096 {
            let mut buffer = ReadBuf::new(&mut output);
            assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
            assert_eq!(buffer.filled().len(), 8 * 1024);
            buffer.clear();
        }
        let mut consumes = 0;
        while let Ok(command) = receiver.try_recv() {
            if matches!(command, ShardCommand::Consume { flow: current, .. } if current == flow) { consumes += 1; }
        }
        assert_eq!(consumes, 1_024);
        assert_eq!(stream.consumed_since_notify, 0);
        assert_eq!(stream.state.lock().receive_memory.reserved(), 0);
    }

    #[test]
    fn backpressured_empty_queue_flushes_subthreshold_tail() {
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12346);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let state = Arc::new(StreamState::default());
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let chunk = Bytes::from(vec![0x6b; 8 * 1024]);
        for _ in 0..33 { state.push(chunk.clone()); }
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 256 * 1024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut output = vec![0_u8; 8 * 1024];
        for _ in 0..33 {
            let mut buffer = ReadBuf::new(&mut output);
            assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
            buffer.clear();
        }
        let mut consumes = 0;
        while let Ok(command) = receiver.try_recv() {
            if matches!(command, ShardCommand::Consume { flow: current, .. } if current == flow) { consumes += 1; }
        }
        assert_eq!(consumes, 9, "eight thresholds plus the backpressured tail");
        assert_eq!(stream.consumed_since_notify, 0);
        assert!(!stream.read_backpressured);
    }

    #[test]
    fn protocol_backpressure_flushes_even_below_async_capacity() {
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12347);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let state = Arc::new(StreamState::default());
        let (commands, mut receiver) = mpsc::unbounded_channel();
        state.push(Bytes::from(vec![0x7c; 8 * 1024]));
        state.set_consume_backpressured(true);
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None, max_queued_write: 256 * 1024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut output = vec![0_u8; 8 * 1024];
        let mut buffer = ReadBuf::new(&mut output);
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
        assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Consume { flow: current, .. }) if current == flow));
        assert!(!stream.read_backpressured);
        assert_eq!(stream.state.lock().consume_backpressured, ConsumeBackpressure::Open);
    }

    #[test]
    fn read_drops_custom_packet_owners_after_unlocking() {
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

        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let state = Arc::new(StreamState::default());
        state.push(Bytes::from_owner(ReentrantOwner { state: Arc::clone(&state), payload: [0x5a] }));
        let (commands, _receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: MemoryGovernor::new(usize::MAX), memory_wait: None,
            max_queued_write: 1_024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let waker = std::task::Waker::noop();
            let mut context = Context::from_waker(waker);
            let mut output = [0; 1];
            let mut buffer = ReadBuf::new(&mut output);
            assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
            assert_eq!(buffer.filled(), &[0x5a]);
            done.send(()).expect("report read");
        });
        result.recv_timeout(std::time::Duration::from_secs(1)).expect("owner drop reentered the state lock");
    }


    #[test]
    fn read_preserves_bytes_and_charges_arriving_while_unlocked() {
        struct ArrivingOwner {
            state: Arc<StreamState>,
            payload: [u8; 1],
        }
        impl AsRef<[u8]> for ArrivingOwner {
            fn as_ref(&self) -> &[u8] { &self.payload }
        }
        impl Drop for ArrivingOwner {
            fn drop(&mut self) {
                self.state.push(Bytes::from_static(b"c"));
                self.state.push(Bytes::from_static(b"d"));
            }
        }

        let governor = MemoryGovernor::new(16);
        let state = Arc::new(StreamState::new(&governor));
        state.push(Bytes::from_owner(ArrivingOwner { state: Arc::clone(&state), payload: *b"a" }));
        state.push(Bytes::from_static(b"b"));
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: governor.clone(), memory_wait: None,
            max_queued_write: 1_024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut output = [0; 4];
        let mut buffer = ReadBuf::new(&mut output);
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
        assert_eq!(buffer.filled(), b"ab");
        assert_eq!(stream.state.lock().receive_memory.reserved(), 2);
        assert_eq!(governor.used(), 2);

        let mut buffer = ReadBuf::new(&mut output);
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
        assert_eq!(buffer.filled(), b"cd");
        assert_eq!(stream.state.lock().receive_memory.reserved(), 0);
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn read_does_not_double_release_when_failure_races_unlocked_copy() {
        struct FailOwner {
            state: Arc<StreamState>,
            payload: [u8; 1],
        }
        impl AsRef<[u8]> for FailOwner {
            fn as_ref(&self) -> &[u8] { &self.payload }
        }
        impl Drop for FailOwner {
            fn drop(&mut self) { self.state.failed(ErrorKind::BrokenPipe); }
        }

        let governor = MemoryGovernor::new(16);
        let state = Arc::new(StreamState::new(&governor));
        state.push(Bytes::from_owner(FailOwner { state: Arc::clone(&state), payload: *b"a" }));
        state.push(Bytes::from_static(b"b"));
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: governor.clone(), memory_wait: None,
            max_queued_write: 1_024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut output = [0; 2];
        let mut buffer = ReadBuf::new(&mut output);
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
        assert_eq!(buffer.filled(), b"ab");
        assert_eq!(stream.state.lock().receive_memory.reserved(), 0);
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn repeated_select_polls_do_not_leak_accept_wakers() {
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let listener = NetstackTcpListener {
            endpoint: local,
            transparent: false,
            profile: TcpFingerprintProfile::default(),
            state: Arc::new(AcceptState::default()),
            workers: Arc::new(vec![commands]),
            max_queued_write: 256 * 1024,
            governor: MemoryGovernor::new(usize::MAX),
            registrations: SharedRegistrations::default(),
            worker_indices: vec![0],
        };
        let mut context = Context::from_waker(std::task::Waker::noop());
        let mut accept = listener.accept();
        for _ in 0..100 {
            assert!(Pin::new(&mut accept).poll(&mut context).is_pending());
        }
        assert_eq!(listener.state.lock().wakers.len(), 1);
        drop(accept);
        assert!(listener.state.lock().wakers.is_empty());
    }

    #[test]
    fn checked_out_bytes_track_occupancy_and_partial_read_failure_does_not_leak_lease() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct InspectAndFailOwner {
            state: Arc<StreamState>,
            observed_total: Arc<AtomicUsize>,
            fail_on_drop: bool,
            payload: [u8; 4],
        }
        impl AsRef<[u8]> for InspectAndFailOwner {
            fn as_ref(&self) -> &[u8] { &self.payload }
        }
        impl Drop for InspectAndFailOwner {
            fn drop(&mut self) {
                self.observed_total.store(self.state.lock().total_receive_bytes(), Ordering::Relaxed);
                if self.fail_on_drop {
                    self.state.failed(ErrorKind::BrokenPipe);
                }
            }
        }

        let governor = MemoryGovernor::new(64);
        let state = Arc::new(StreamState::new(&governor));
        let observed = Arc::new(AtomicUsize::new(0));
        state.push(Bytes::from_owner(InspectAndFailOwner {
            state: Arc::clone(&state), observed_total: Arc::clone(&observed),
            fail_on_drop: true, payload: *b"abcd",
        }));
        state.push(Bytes::from_static(b"efgh"));
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_000);
        let remote = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
        let flow = FlowTuple::new(local, remote);
        let (commands, _receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: governor.clone(), memory_wait: None,
            max_queued_write: 1_024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let mut context = Context::from_waker(std::task::Waker::noop());
        // Read only 4 bytes out of 8; dropping the first chunk observes full 8-byte checked-out total
        // and triggers concurrent `failed()`, leaving 4 unread bytes in local `incoming`.
        let mut output = [0_u8; 4];
        let mut buffer = ReadBuf::new(&mut output);
        assert!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer).is_ready());
        assert_eq!(buffer.filled(), b"abcd");
        assert_eq!(observed.load(Ordering::Relaxed), 8, "total_receive_bytes must include checked_out_bytes");
        assert_eq!(stream.state.lock().checked_out_bytes, 0);
        assert_eq!(stream.state.lock().receive_memory.reserved(), 0);
        assert_eq!(governor.used(), 0, "unconsumed tail must be released when stream fails mid-read");
        // Next poll_read surfaces the failure.
        buffer.clear();
        assert!(matches!(Pin::new(&mut stream).poll_read(&mut context, &mut buffer),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::BrokenPipe));
    }

    #[test]
    fn ready_normal_write_retires_displaced_task() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};
        #[derive(Default)]
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }
        let mut results = Vec::new();
        for credit_wait in [false, true] {
            let governor = MemoryGovernor::new(4096);
            let state = Arc::new(StreamState::new(&governor));
            state.connected(0);
            let ep = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
            let (commands, mut received) = mpsc::unbounded_channel();
            let mut stream = NetstackTcpStream {
                flow: FlowTuple::new(ep, ep), generation: 0, state, commands,
                governor: governor.clone(), memory_wait: None, max_queued_write: 128, bulk_write_limit: 0,
                shutdown: false, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
            };
            let mut current = Context::from_waker(Waker::noop());
            let retired = Arc::new(Counter::default());
            {
                let previous = Waker::from(Arc::clone(&retired));
                let mut cx = Context::from_waker(&previous);
                if credit_wait {
                    let held = governor.try_charge(governor.available()).unwrap();
                    assert!(Pin::new(&mut stream).poll_write(&mut cx, b"a").is_pending());
                    drop(held);
                } else {
                    assert!(matches!(Pin::new(&mut stream).poll_write(&mut current, b"a"), Poll::Ready(Ok(1))));
                    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
                }
            }
            let prior_notifications = retired.0.load(Ordering::Relaxed);
            assert!(matches!(Pin::new(&mut stream).poll_write(&mut current, b"b"), Poll::Ready(Ok(1))));
            let held = Arc::strong_count(&retired) - 1;
            while let Ok(ShardCommand::Send { data, .. }) = received.try_recv() {
                stream.state.write_completed(data.len());
            }
            results.push((held, retired.0.load(Ordering::Relaxed) - prior_notifications));
            assert_eq!(governor.used(), 0);
        }
        assert_eq!(results, [(0, 0), (0, 0)], "cancelled flush and cancelled credit wait");
    }

    #[test]
    fn empty_read_retires_displaced_task_and_keeps_following_data() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};
        #[derive(Default)]
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }
        let governor = MemoryGovernor::new(4096);
        let state = Arc::new(StreamState::new(&governor));
        state.connected(0);
        let ep = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
        let (commands, _received) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow: FlowTuple::new(ep, ep), generation: 0, state, commands,
            governor: governor.clone(), memory_wait: None, max_queued_write: 128, bulk_write_limit: 0,
            shutdown: false, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let mut bytes = [0_u8; 1];
        let mut buffer = ReadBuf::new(&mut bytes);
        let retired = Arc::new(Counter::default());
        {
            let previous = Waker::from(Arc::clone(&retired));
            assert!(Pin::new(&mut stream).poll_read(&mut Context::from_waker(&previous), &mut buffer).is_pending());
        }
        let mut current = Context::from_waker(Waker::noop());
        assert!(matches!(Pin::new(&mut stream).poll_read(&mut current, &mut ReadBuf::new(&mut [])), Poll::Ready(Ok(()))));
        let held = Arc::strong_count(&retired) - 1;
        stream.state.push(Bytes::from_static(b"x"));
        assert_eq!((held, retired.0.load(Ordering::Relaxed)), (0, 0));
        assert!(matches!(Pin::new(&mut stream).poll_read(&mut current, &mut buffer), Poll::Ready(Ok(()))));
        assert_eq!(buffer.filled(), b"x");
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn replacing_a_credit_blocked_write_retires_the_previous_task() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};
        use tokio::io::AsyncWriteExt;

        #[derive(Default)]
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }

        for operation in ["empty flush", "pending flush", "zero write"] {
            let governor = MemoryGovernor::new(WRITE_COMMAND_OVERHEAD + 16);
            let state = Arc::new(StreamState::new(&governor));
            state.connected(0);
            let endpoint = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 443);
            let (commands, mut received) = mpsc::unbounded_channel();
            let mut stream = NetstackTcpStream {
                flow: FlowTuple::new(endpoint, endpoint), state, generation: 0, commands,
                governor: governor.clone(), memory_wait: None, max_queued_write: 128,
                bulk_write_limit: 0, shutdown: false, consumed_since_notify: 0,
                read_backpressured: false, peer_eof: false,
            };
            let active = Arc::new(Counter::default());
            let current = Waker::from(Arc::clone(&active));
            let mut cx = Context::from_waker(&current);
            let queued = if operation == "pending flush" {
                assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, b"a"), Poll::Ready(Ok(1))));
                Some(received.try_recv().unwrap())
            } else { None };
            let held = governor.try_charge(governor.available()).unwrap();
            let retired = Arc::new(Counter::default());
            {
                let waker = Waker::from(Arc::clone(&retired));
                let mut abandoned = std::pin::pin!(stream.write(b"b"));
                assert!(abandoned.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            }
            if operation == "zero write" {
                assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, b""), Poll::Ready(Ok(0))));
            } else {
                let flush = Pin::new(&mut stream).poll_flush(&mut cx);
                if queued.is_some() { assert!(flush.is_pending()); } else { assert!(matches!(flush, Poll::Ready(Ok(())))); }
            }
            let retained = Arc::strong_count(&retired) - 1;
            drop(held);
            let spurious = retired.0.load(Ordering::Relaxed);
            assert_eq!((retained, spurious), (0, 0), "{operation} kept a cancelled writer");
            if queued.is_some() {
                assert_eq!(active.0.load(Ordering::Relaxed), 0);
                stream.state.write_completed(1);
                assert_eq!(active.0.load(Ordering::Relaxed), 1);
                assert!(matches!(Pin::new(&mut stream).poll_flush(&mut cx), Poll::Ready(Ok(()))));
            }
            drop(queued);
            assert_eq!(governor.used(), 0);
            assert!(received.try_recv().is_err());
        }
    }

    #[test]
    fn write_waiting_for_memory_wakes_and_cleans_up_when_stream_fails() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};

        #[derive(Default)]
        struct WakeCount(AtomicUsize);
        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }

        let governor = MemoryGovernor::new(WRITE_COMMAND_OVERHEAD + 16);
        let _exhaust = governor.try_reserve(governor.limit()).expect("exhaust governor");
        let state = Arc::new(StreamState::new(&governor));
        state.connected(0);
        let flow = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 12_355),
            IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
        );
        let (commands, _receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow, state, generation: 0, commands, governor: governor.clone(), memory_wait: None,
            max_queued_write: 1_024, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let wake_counter = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wake_counter));
        let mut context = Context::from_waker(&waker);
        assert!(Pin::new(&mut stream).poll_write(&mut context, b"hello").is_pending());
        assert!(stream.memory_wait.is_some());

        // Stream fails while memory is still 0 available -> writer MUST wake immediately.
        stream.state.failed(ErrorKind::ConnectionReset);
        assert_eq!(wake_counter.0.load(Ordering::Relaxed), 1);
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, b"hello"),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::ConnectionReset));
        assert!(stream.memory_wait.is_none(), "memory wait registration must be cancelled on failure");
    }
    #[test]
    fn shutdown_waits_for_staged_writes_and_reports_a_later_error() {
        let governor = MemoryGovernor::new(4096);
        let state = Arc::new(StreamState::new(&governor));
        state.connected(0);
        let endpoint = IpEndpoint::new(IpAddress::V4([127, 0, 0, 1]), 443);
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow: FlowTuple::new(endpoint, endpoint), generation: 0, state: Arc::clone(&state),
            commands, governor: governor.clone(), memory_wait: None, max_queued_write: 64, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, b"x"), Poll::Ready(Ok(1))));
        let send = receiver.try_recv().expect("queued write");
        assert_eq!(governor.used(), 1 + WRITE_COMMAND_OVERHEAD);
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Close { .. })));
        state.write_completed(1);
        drop(send);
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(receiver.try_recv().is_err());
        state.failed(ErrorKind::ConnectionReset);
        assert!(matches!(Pin::new(&mut stream).poll_shutdown(&mut cx), Poll::Ready(Err(e)) if e.kind() == ErrorKind::ConnectionReset));
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn shutdown_wakes_on_finish_shutdown_and_ignores_intermediate_write_completion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};
        struct CountWaker(AtomicUsize);
        impl Wake for CountWaker { fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); } }

        let governor = MemoryGovernor::new(4096);
        let state = Arc::new(StreamState::new(&governor));
        state.connected(0);
        let endpoint = IpEndpoint::new(IpAddress::V4([127, 0, 0, 1]), 443);
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let mut stream = NetstackTcpStream {
            flow: FlowTuple::new(endpoint, endpoint), generation: 0, state: Arc::clone(&state),
            commands, governor: governor.clone(), memory_wait: None, max_queued_write: 64, shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        };
        let count = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(Pin::new(&mut stream).poll_write(&mut cx, b"x"), Poll::Ready(Ok(1))));
        let _send = receiver.try_recv().expect("queued write");
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Close { .. })));
        state.write_completed(1);
        assert_eq!(count.0.load(Ordering::Relaxed), 0, "write_completed must not spuriously wake Shutdown");
        state.finish_shutdown();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(matches!(Pin::new(&mut stream).poll_shutdown(&mut cx), Poll::Ready(Ok(()))));
    }
}

#[cfg(test)]
mod blocked_reader_wakeup_tests {
    use bytes::Bytes;
    use std::io::ErrorKind;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_netstack_proto::{IpEndpoint, budget::NetstackBudgetConfig, wire::ip::IpAddress};
    use crate::{MemoryPacketDevice, PacketBatch, PacketDevice, ShardedNetstack};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;
    use weneed_netstack_proto::{ShardConfig, fingerprint::TcpFingerprintProfile};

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

    async fn observe_sleeping_reader(paced: bool) -> usize {
        let cfg = ShardConfig {
            budget: NetstackBudgetConfig {
                per_flow_initial_rx_bytes: 256 * 1024,
                per_flow_initial_tx_bytes: 256 * 1024,
                ..NetstackBudgetConfig::mobile()
            },
            ..ShardConfig::default()
        };
        let (left, mut right) = MemoryPacketDevice::channels(1);
        let blocked = Arc::new(AtomicBool::new(false));
        let attempted = Arc::new(AtomicBool::new(false));
        let signal = Arc::new(Notify::new());
        let dev = GatedOutput {
            link: right.pop().unwrap(), blocked: blocked.clone(),
            signal: signal.clone(), attempted: attempted.clone(),
        };
        let mut client = ShardedNetstack::from_devices(cfg.clone(), left).unwrap();
        let mut server = ShardedNetstack::from_devices(cfg, vec![dev]).unwrap();
        let from = IpEndpoint::new(IpAddress::V4([192,0,2,1]), 40001);
        let to = IpEndpoint::new(IpAddress::V4([192,0,2,2]), 443);
        let a = client.bind_udp(from).unwrap();
        let b = server.bind_udp(to).unwrap();
        let listener = server.listen(to, TcpFingerprintProfile::default()).unwrap();
        let (tx, rx) = tokio::join!(client.connect(from, to, TcpFingerprintProfile::default()), listener.accept());
        let (mut tx, mut rx) = (tx.unwrap(), rx.unwrap());
        let size = if paced { 80 * 128 } else { 192 * 1024 };
        let payload: Vec<u8> = (0_u8..=250).cycle().take(size).collect();
        if paced {
            for (i, part) in payload.as_chunks::<128>().0.iter().enumerate() {
                tx.write_all(part).await.unwrap();
                for _ in 0..100 {
                    tokio::time::advance(Duration::from_millis(50)).await;
                    if rx.state.lock().receive_memory.reserved() == (i + 1) * 128 { break; }
                    server.active_flow_count().await.unwrap();
                }
                assert_eq!(rx.state.lock().receive_memory.reserved(), (i + 1) * 128);
            }
        } else {
            tx.write_all(&payload).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while rx.state.lock().receive_memory.reserved() != payload.len() {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        let peak = rx.state.lock().incoming.capacity();
        assert!(peak >= 128);
        blocked.store(true, Ordering::Release);
        b.send_to(from, Bytes::from_static(b"held")).unwrap();
        while !attempted.load(Ordering::Acquire) { tokio::task::yield_now().await; }
        for _ in 0..6 {
            tokio::time::advance(Duration::from_millis(260)).await;
            server.active_flow_count().await.unwrap();
        }
        // The worker has already completed idle maintenance by the time this reader resumes.
        let mut head = vec![0; payload.len() - 1];
        rx.read_exact(&mut head).await.unwrap();
        assert_eq!(head.as_slice(), &payload[..head.len()]);
        for _ in 0..6 {
            tokio::time::advance(Duration::from_millis(260)).await;
            server.active_flow_count().await.unwrap();
        }
        let (slots, charge) = {
            let q = rx.state.lock();
            (q.incoming.capacity(), q.receive_memory.reserved())
        };
        assert_eq!(charge, 1);
        blocked.store(false, Ordering::Release);
        signal.notify_waiters();
        assert_eq!(a.recv_from().await.unwrap().0.as_ref(), b"held");
        tx.write_all(b"+").await.unwrap();
        let mut suffix = [0; 2];
        rx.read_exact(&mut suffix).await.unwrap();
        assert_eq!(suffix, [*payload.last().unwrap(), b'+']);
        drop((a,b,tx,rx,listener));
        client.shutdown().await;
        server.shutdown().await;
        assert_eq!(server.budget_snapshot().unwrap().0, 0);
        eprintln!("tcp_reader_peak={peak} idle_slots={slots} unread={charge} suffix={suffix:?} held=ok final_charge=0");
        slots
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_device_preserves_a_sleeping_tcp_reader_without_retaining_its_burst_descriptors() {
        let bulk = observe_sleeping_reader(false).await;
        let paced = observe_sleeping_reader(true).await;
        assert_eq!([bulk, paced], [1, 1], "blocked device retained sparse TCP reader");
    }
}
