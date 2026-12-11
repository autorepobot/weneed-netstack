// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetstackBudgetConfig {
    pub max_total_memory_bytes: usize,
    /// Initial TCP receive reservation, capped by `per_flow_max_rx_bytes`.
    pub per_flow_initial_rx_bytes: usize,
    /// Initial TCP send reservation, capped by `per_flow_max_tx_bytes`.
    pub per_flow_initial_tx_bytes: usize,
    pub per_flow_max_rx_bytes: usize,
    pub per_flow_max_tx_bytes: usize,
    pub max_tcp_flows: usize,
    pub max_half_open_syn: usize,
    pub max_time_wait_flows: usize,
    pub max_ooo_segments_per_flow: usize,
    pub max_ooo_bytes_global: usize,
    /// Maximum incomplete IP datagrams across shards using the same governor.
    pub max_ip_frag_entries: usize,
    /// Maximum fragment payload bytes across shards using the same governor.
    pub max_ip_frag_bytes_global: usize,
    pub max_sack_blocks_tracked: usize,
    /// A zero delay emits an immediate ACK. Positive delays are capped at 499 milliseconds.
    pub delayed_ack_ms: u64,
}

impl NetstackBudgetConfig {
    /// Longest delay in integer milliseconds below the RFC 9293 section 3.8.6.3 limit.
    pub const MAX_DELAYED_ACK_MS: u64 = 499;

    pub(crate) fn initial_tcp_buffers(&self) -> (usize, usize) {
        (self.per_flow_initial_rx_bytes.min(self.per_flow_max_rx_bytes),
         self.per_flow_initial_tx_bytes.min(self.per_flow_max_tx_bytes))
    }

    #[must_use]
    pub const fn mobile() -> Self {
        Self {
            max_total_memory_bytes: 20 * 1024 * 1024,
            per_flow_initial_rx_bytes: 8 * 1024,
            per_flow_initial_tx_bytes: 4 * 1024,
            per_flow_max_rx_bytes: 256 * 1024,
            per_flow_max_tx_bytes: 256 * 1024,
            max_tcp_flows: 2_048,
            max_half_open_syn: 256,
            max_time_wait_flows: 2_048,
            max_ooo_segments_per_flow: 64,
            max_ooo_bytes_global: 4 * 1024 * 1024,
            max_ip_frag_entries: 128,
            max_ip_frag_bytes_global: 1024 * 1024,
            max_sack_blocks_tracked: 32,
            delayed_ack_ms: 40,
        }
    }

    #[must_use]
    pub const fn desktop_server() -> Self {
        Self {
            max_total_memory_bytes: 256 * 1024 * 1024,
            per_flow_initial_rx_bytes: 16 * 1024,
            per_flow_initial_tx_bytes: 16 * 1024,
            per_flow_max_rx_bytes: 2 * 1024 * 1024,
            per_flow_max_tx_bytes: 2 * 1024 * 1024,
            max_tcp_flows: 65_536,
            max_half_open_syn: 4_096,
            max_time_wait_flows: 32_768,
            max_ooo_segments_per_flow: 256,
            max_ooo_bytes_global: 32 * 1024 * 1024,
            max_ip_frag_entries: 1_024,
            max_ip_frag_bytes_global: 8 * 1024 * 1024,
            max_sack_blocks_tracked: 64,
            delayed_ack_ms: 40,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryPressure {
    Normal,
    Elevated,
    Critical,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetExceeded {
    pub requested: usize,
    pub available: usize,
}

impl Display for BudgetExceeded {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "memory budget exceeded: requested {}, available {}", self.requested, self.available)
    }
}

impl Error for BudgetExceeded {}

#[derive(Debug)]
struct GovernorInner {
    limit: usize,
    aggregate: Option<Arc<AggregateUsage>>,
    elevated_at: usize,
    critical_at: usize,
    used: AtomicUsize,
    high_watermark: AtomicUsize,
    ooo_used: AtomicUsize,
    fragment_bytes: AtomicUsize,
    fragment_entries: AtomicUsize,
    waiting_for_release: AtomicBool,
    next_release_waiter: AtomicU64,
    release_waiters: Mutex<ReleaseWaiters>,
}

/// Tracks combined usage and high watermark across partitioned pools without
/// lock or CAS-loop contention on the hot path.
#[derive(Debug, Default)]
struct AggregateUsage {
    used: AtomicUsize,
    peak: AtomicUsize,
}

impl AggregateUsage {
    fn new(_limit: usize) -> Self {
        Self::default()
    }

    fn add(&self, bytes: usize) {
        let next = self.used.fetch_add(bytes, Ordering::AcqRel).saturating_add(bytes);
        if next > self.peak.load(Ordering::Relaxed) {
            self.peak.fetch_max(next, Ordering::AcqRel);
        }
    }

    fn release(&self, bytes: usize) {
        let old = self.used.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(old >= bytes);
    }

    fn snapshot(&self) -> (usize, usize) {
        let used = self.used.load(Ordering::Acquire);
        let observed = self.peak.load(Ordering::Acquire);
        let peak = if used > observed {
            self.peak.fetch_max(used, Ordering::AcqRel).max(used)
        } else {
            observed
        };
        (used, peak)
    }
}

const INLINE_RELEASE_WAITERS: usize = 4;

#[derive(Debug)]
struct ReleaseWaiter {
    id: NonZeroU64,
    waker: Waker,
}

#[derive(Debug, Default)]
struct ReleaseWaiters {
    inline: [Option<ReleaseWaiter>; INLINE_RELEASE_WAITERS],
    overflow: Vec<ReleaseWaiter>,
}

impl ReleaseWaiters {
    fn register(&mut self, id: NonZeroU64, waker: Waker) -> Option<Waker> {
        if let Some(registered) = self.inline.iter_mut().flatten().chain(self.overflow.iter_mut())
            .find(|registered| registered.id == id)
        {
            return Some(std::mem::replace(&mut registered.waker, waker));
        }
        // The inline slots form a filled prefix and precede any overflow.
        for slot in &mut self.inline {
            if slot.is_none() {
                *slot = Some(ReleaseWaiter { id, waker });
                return None;
            }
        }
        self.overflow.push(ReleaseWaiter { id, waker });
        None
    }

    fn remove(&mut self, id: NonZeroU64) -> Option<ReleaseWaiter> {
        let slot = self.inline.iter().position(|slot| {
            slot.as_ref().is_some_and(|registered| registered.id == id)
        });
        let removed = if slot == Some(0) {
            let removed = self.inline[0].take();
            // As before, the most recent waiter replaces the first slot.
            self.inline[0] = self.overflow.pop()
                .or_else(|| self.inline[1..].iter_mut().rev().find_map(Option::take));
            removed
        } else if let Some(index) = slot {
            let removed = self.inline[index].take();
            self.inline[index..].rotate_left(1);
            self.inline[INLINE_RELEASE_WAITERS - 1] =
                (!self.overflow.is_empty()).then(|| self.overflow.remove(0));
            removed
        } else {
            let index = self.overflow.iter().position(|registered| registered.id == id)?;
            Some(self.overflow.remove(index))
        };
        // A cancelled burst may leave no waiters, so a later refund may never
        // take this vector. Drop sparse overflow storage on the cancellation path.
        let live = self.overflow.len();
        if self.overflow.capacity() > 32 && live <= self.overflow.capacity() / 4 {
            self.overflow.shrink_to(live.saturating_mul(2).max(16));
        }
        removed
    }

    fn is_empty(&self) -> bool {
        self.inline[0].is_none()
    }

    fn wake_all(self) {
        // A custom executor may unwind in wake(). Notify the other registered
        // tasks before propagating that callback's original unwind.
        let mut first_unwind = None;
        for waiter in self.inline.into_iter().flatten().chain(self.overflow) {
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waiter.waker.wake()))
                && first_unwind.is_none()
            {
                first_unwind = Some(payload);
            }
        }
        // An outer unwind may already be dropping a charge. Preserve that
        // exception instead of initiating a second unwind from its destructor.
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

#[derive(Clone, Debug)]
pub struct MemoryGovernor {
    inner: Arc<GovernorInner>,
}

impl MemoryGovernor {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self::with_aggregate(limit, None)
    }

    /// Splits the total capacity into ordinary and handoff pools. Reservations
    /// and release waiters remain local to each pool.
    #[must_use]
    pub fn partition(total: usize, handoff: usize) -> (Self, Self) {
        let handoff = handoff.min(total);
        let aggregate = Arc::new(AggregateUsage::new(total));
        (Self::with_aggregate(total - handoff, Some(Arc::clone(&aggregate))),
         Self::with_aggregate(handoff, Some(aggregate)))
    }

    fn with_aggregate(limit: usize, aggregate: Option<Arc<AggregateUsage>>) -> Self {
        Self {
            inner: Arc::new(GovernorInner {
                limit,
                aggregate,
                elevated_at: limit - limit / 4,
                critical_at: limit - limit / 10,
                used: AtomicUsize::new(0),
                high_watermark: AtomicUsize::new(0),
                ooo_used: AtomicUsize::new(0),
                fragment_bytes: AtomicUsize::new(0),
                fragment_entries: AtomicUsize::new(0),
                waiting_for_release: AtomicBool::new(false),
                next_release_waiter: AtomicU64::new(1),
                release_waiters: Mutex::new(ReleaseWaiters::default()),
            }),
        }
    }

    #[must_use]
    pub fn limit(&self) -> usize {
        self.inner.limit
    }

    #[must_use]
    pub fn used(&self) -> usize {
        self.inner.used.load(Ordering::Acquire)
    }

    /// Returns current usage and the historical peak for the whole partitioned
    /// budget, or this pool's usage and peak for a stand-alone governor.
    #[must_use]
    pub fn combined_usage(&self) -> (usize, usize) {
        self.inner.aggregate.as_deref().map_or_else(|| self.pool_usage(), AggregateUsage::snapshot)
    }

    /// Samples just this pool and ensures that every observed usage is reflected in its peak.
    pub(crate) fn pool_usage(&self) -> (usize, usize) {
        let used = self.used();
        let observed = self.high_watermark();
        let peak = if used > observed {
            self.inner.high_watermark.fetch_max(used, Ordering::AcqRel).max(used)
        } else {
            observed
        };
        (used, peak)
    }

    #[must_use]
    pub fn available(&self) -> usize {
        self.limit().saturating_sub(self.used())
    }

    /// Returns a cancellable wait for some budget to become available.
    #[must_use]
    pub fn wait_for_release(&self) -> WaitForRelease<'_> {
        WaitForRelease { governor: self, id: None, registered: false }
    }

    #[doc(hidden)]
    #[must_use]
    pub fn new_waiter_id(&self) -> NonZeroU64 {
        loop {
            if let Some(id) = NonZeroU64::new(self.inner.next_release_waiter.fetch_add(1, Ordering::Relaxed)) {
                return id;
            }
            // Zero is reserved. Claim another number after the sequence wraps.
        }
    }

    /// Registers or refreshes a waiter and removes it if budget is already available.
    #[doc(hidden)]
    pub fn poll_release_wait(&self, id: NonZeroU64, context: &mut Context<'_>) -> Poll<()> {
        self.poll_release_wait_for(id, 1, context)
    }

    /// Waits for a minimum available credit, rechecking after waker registration.
    #[doc(hidden)]
    pub fn poll_release_wait_for(&self, id: NonZeroU64, minimum: usize, context: &mut Context<'_>) -> Poll<()> {
        self.poll_release_wait_for_with_registration(id, minimum, context).0
    }

    /// Reports whether a pending call installed a new waiter slot. A refund removes the
    /// old slot before waking it, even when another writer takes the credit first.
    #[doc(hidden)]
    pub fn poll_release_wait_for_with_registration(&self, id: NonZeroU64, minimum: usize, context: &mut Context<'_>) -> (Poll<()>, bool) {
        if self.available() >= minimum {
            self.cancel_release_wait(id);
            return (Poll::Ready(()), false);
        }
        let waker = context.waker().clone();
        let mut waiters = self.inner.release_waiters.lock().unwrap_or_else(PoisonError::into_inner);
        let replaced = waiters.register(id, waker);
        let inserted = replaced.is_none();
        self.inner.waiting_for_release.store(true, Ordering::SeqCst);
        // Recheck after registration so a concurrent release cannot miss this waiter.
        let ready = self.limit().saturating_sub(self.inner.used.load(Ordering::SeqCst)) >= minimum;
        let removed = if ready { waiters.remove(id) } else { None };
        self.inner.waiting_for_release.store(!waiters.is_empty(), Ordering::SeqCst);
        drop(waiters);
        drop(replaced);
        drop(removed);
        if ready { (Poll::Ready(()), false) } else { (Poll::Pending, inserted) }
    }

    /// Removes a waiter without waking it. Unknown/already-woken IDs are harmless.
    #[doc(hidden)]
    pub fn cancel_release_wait(&self, id: NonZeroU64) {
        let removed = {
            let mut waiters = self.inner.release_waiters.lock().unwrap_or_else(PoisonError::into_inner);
            let removed = waiters.remove(id);
            self.inner.waiting_for_release.store(!waiters.is_empty(), Ordering::SeqCst);
            removed
        };
        drop(removed);
    }


    #[must_use]
    pub fn high_watermark(&self) -> usize {
        self.inner.high_watermark.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn ooo_used(&self) -> usize {
        self.inner.ooo_used.load(Ordering::Acquire)
    }

    fn try_reserve_ooo(&self, additional: usize, limit: usize) -> bool {
        let mut current = self.inner.ooo_used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(additional) else { return false };
            if next > limit { return false; }
            match self.inner.ooo_used.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release_ooo(&self, amount: usize) {
        if amount == 0 { return; }
        let previous = self.inner.ooo_used.fetch_sub(amount, Ordering::AcqRel);
        debug_assert!(previous >= amount);
    }

    #[must_use]
    pub fn pressure(&self) -> MemoryPressure {
        let used = self.used();
        if used >= self.limit() {
            MemoryPressure::Full
        } else if used >= self.inner.critical_at {
            MemoryPressure::Critical
        } else if used >= self.inner.elevated_at {
            MemoryPressure::Elevated
        } else {
            MemoryPressure::Normal
        }
    }

    /// # Errors
    /// Returns `BudgetExceeded` without changing usage when the hard cap would be crossed.
    pub fn try_reserve(&self, bytes: usize) -> Result<MemoryLease, BudgetExceeded> {
        self.try_reserve_with_headroom(bytes, 0)
    }

    pub(crate) fn try_reserve_with_headroom(&self, bytes: usize, headroom: usize) -> Result<MemoryLease, BudgetExceeded> {
        let reserved = self.change(0, bytes, false, headroom)?;
        let mut lease = self.empty_lease();
        lease.reserved = reserved;
        Ok(lease)
    }

    /// Reserves an ordinary byte charge that can be transferred to a lease.
    ///
    /// # Errors
    /// Returns `BudgetExceeded` without changing usage if the charge would cross the limit.
    pub fn try_charge(&self, bytes: usize) -> Result<MemoryCharge, BudgetExceeded> {
        let reserved = self.change(0, bytes, false, 0)?;
        Ok(MemoryCharge { governor: self.clone(), reserved })
    }

    /// Creates a lease with no memory reserved.
    #[must_use]
    pub fn empty_lease(&self) -> MemoryLease {
        MemoryLease {
            governor: self.clone(),
            reserved: 0,
            ooo_reserved: 0,
            released: false,
        }
    }

    fn change(&self, old: usize, new: usize, allow_partial: bool, headroom: usize) -> Result<usize, BudgetExceeded> {
        if new <= old {
            self.release(old - new);
            return Ok(new);
        }
        let growth = new - old;
        let mut current = self.inner.used.load(Ordering::Acquire);
        loop {
            let available = self.limit().saturating_sub(headroom).saturating_sub(current);
            let admitted = if growth <= available {
                growth
            } else if allow_partial && available != 0 {
                available
            } else {
                return Err(BudgetExceeded { requested: new, available });
            };
            let next = current + admitted;
            match self.inner.used.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if next > self.inner.high_watermark.load(Ordering::Relaxed) {
                        self.inner.high_watermark.fetch_max(next, Ordering::AcqRel);
                    }
                    if let Some(aggregate) = &self.inner.aggregate { aggregate.add(admitted); }
                    return Ok(old + admitted);
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 { return; }
        // Retire from the aggregate before making the bytes available again.
        if let Some(aggregate) = &self.inner.aggregate { aggregate.release(bytes); }
        let previous = self.inner.used.fetch_sub(bytes, Ordering::SeqCst);
        debug_assert!(previous >= bytes);
        if self.inner.waiting_for_release.load(Ordering::SeqCst) {
            let waiters = {
                let mut waiters = self.inner.release_waiters.lock().unwrap_or_else(PoisonError::into_inner);
                self.inner.waiting_for_release.store(false, Ordering::SeqCst);
                std::mem::take(&mut *waiters)
            };
            waiters.wake_all();
        }
    }

    pub(crate) fn charge_fragment(&self, bytes: usize, byte_limit: usize, entry_limit: usize) -> Option<FragmentCharge> {
        if !try_add_bounded(&self.inner.fragment_entries, 1, entry_limit) { return None; }
        let mut charge = FragmentCharge { governor: self.clone(), bytes: 0 };
        charge.grow(bytes, byte_limit).then_some(charge)
    }
}

fn try_add_bounded(counter: &AtomicUsize, amount: usize, limit: usize) -> bool {
    counter.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        current.checked_add(amount).filter(|&value| value <= limit)
    }).is_ok()
}

/// Owns one incomplete datagram and its payload credits in both the shared
/// fragment pool and the ordinary memory pool.
#[derive(Debug)]
pub(crate) struct FragmentCharge {
    governor: MemoryGovernor,
    bytes: usize,
}

impl FragmentCharge {
    pub(crate) fn grow(&mut self, bytes: usize, limit: usize) -> bool {
        if !try_add_bounded(&self.governor.inner.fragment_bytes, bytes, limit) { return false; }
        if self.governor.change(0, bytes, false, 0).is_ok() {
            self.bytes += bytes;
            true
        } else {
            self.governor.inner.fragment_bytes.fetch_sub(bytes, Ordering::AcqRel);
            false
        }
    }
}

impl Drop for FragmentCharge {
    fn drop(&mut self) {
        self.governor.inner.fragment_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        self.governor.inner.fragment_entries.fetch_sub(1, Ordering::AcqRel);
        self.governor.release(self.bytes);
    }
}


/// A wait whose registration is removed when the future is cancelled.
#[derive(Debug)]
pub struct WaitForRelease<'a> {
    governor: &'a MemoryGovernor,
    id: Option<NonZeroU64>,
    registered: bool,
}
impl Future for WaitForRelease<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let id = if let Some(id) = self.id { id } else { let id = self.governor.new_waiter_id(); self.id = Some(id); id };
        let ready = self.governor.poll_release_wait(id, context);
        if ready.is_ready() {
            self.id = None;
            self.registered = false;
        } else {
            self.registered = true;
        }
        ready
    }
}
impl Drop for WaitForRelease<'_> {
    fn drop(&mut self) {
        if !self.registered { return; }
        self.registered = false;
        if let Some(id) = self.id.take() {
            self.governor.cancel_release_wait(id);
        }
    }
}


#[derive(Debug)]
pub struct MemoryCharge {
    governor: MemoryGovernor,
    reserved: usize,
}

impl MemoryCharge {
    #[must_use]
    pub const fn reserved(&self) -> usize { self.reserved }

    /// Reserves additional ordinary bytes for this existing charge.
    ///
    /// # Errors
    /// Returns `BudgetExceeded` without changing the charge if the bytes are unavailable.
    #[doc(hidden)]
    pub fn try_grow(&mut self, additional: usize) -> Result<(), BudgetExceeded> {
        let admitted = self.governor.change(0, additional, false, 0)?;
        // Both terms are included in the same governor's bounded used count.
        self.reserved += admitted;
        Ok(())
    }

    /// Releases up to `bytes` of ordinary reserved bytes back to the governor.
    #[doc(hidden)]
    #[inline]
    pub fn shrink(&mut self, bytes: usize) {
        let released = bytes.min(self.reserved);
        if released > 0 {
            self.reserved -= released;
            self.governor.release(released);
        }
    }

    /// Splits `bytes` off this charge into an independent `MemoryCharge` on the same governor
    /// without touching the governor's atomic counters.
    #[doc(hidden)]
    #[inline]
    pub fn split(&mut self, bytes: usize) -> Option<Self> {
        if bytes > self.reserved {
            return None;
        }
        self.reserved -= bytes;
        Some(Self { governor: self.governor.clone(), reserved: bytes })
    }

    /// Transfers the full charge to a live lease with the same governor.
    ///
    /// # Errors
    /// Returns the original charge when the lease is released or uses a different governor.
    pub fn transfer_to(mut self, lease: &mut MemoryLease) -> Result<(), Self> {
        if lease.released || !Arc::ptr_eq(&self.governor.inner, &lease.governor.inner) {
            return Err(self);
        }
        lease.reserved += std::mem::take(&mut self.reserved);
        Ok(())
    }

    /// Moves part of this charge to a live lease with the same governor.
    pub fn transfer_partial(&mut self, lease: &mut MemoryLease, bytes: usize) -> bool {
        if lease.released || !Arc::ptr_eq(&self.governor.inner, &lease.governor.inner) || bytes > self.reserved {
            return false;
        }
        self.reserved -= bytes;
        lease.reserved += bytes;
        true
    }
}

impl Drop for MemoryCharge {
    fn drop(&mut self) {
        self.governor.release(self.reserved);
    }
}

#[derive(Debug)]
pub struct MemoryLease {
    governor: MemoryGovernor,
    reserved: usize,
    ooo_reserved: usize,
    released: bool,
}

impl MemoryLease {
    #[must_use]
    pub const fn reserved(&self) -> usize {
        self.reserved
    }

    /// Moves up to the requested number of ordinary reserved bytes to another
    /// lease. Dropping the returned lease can wake waiters, so callers may
    /// release it after unlocking. Out-of-order reservations stay here.
    #[must_use]
    pub fn detach(&mut self, up_to: usize) -> Self {
        let amount = up_to.min(self.reserved.saturating_sub(self.ooo_reserved));
        let mut detached = self.governor.empty_lease();
        self.reserved -= amount;
        detached.reserved = amount;
        detached
    }

    #[doc(hidden)]
    #[must_use]
    pub fn governor(&self) -> MemoryGovernor {
        self.governor.clone()
    }

    /// Moves an existing charge between live leases of the same governor.
    /// Returns false without changing either lease if the charge cannot be moved.
    pub fn transfer_to(&mut self, destination: &mut Self, bytes: usize) -> bool {
        if self.released || destination.released
            || !Arc::ptr_eq(&self.governor.inner, &destination.governor.inner)
            || bytes > self.reserved.saturating_sub(self.ooo_reserved)
        {
            return false;
        }
        self.reserved -= bytes;
        destination.reserved += bytes;
        true
    }

    /// Shrinks the lease to `new_size`, releasing excess memory back to the governor.
    /// Does nothing if the lease is already released or `new_size >= self.reserved()`.
    pub fn shrink_to(&mut self, new_size: usize) {
        if self.released || new_size >= self.reserved {
            return;
        }
        let released = self.reserved - new_size;
        self.release_ooo(self.ooo_reserved.saturating_sub(new_size));
        self.reserved = new_size;
        self.governor.release(released);
    }

    /// Releases all reserved memory while keeping the lease active for future growth.
    pub fn clear(&mut self) {
        self.shrink_to(0);
    }

    /// # Errors
    /// Returns `BudgetExceeded` and preserves the old reservation when growth is rejected.
    pub fn resize(&mut self, new_size: usize) -> Result<(), BudgetExceeded> {
        self.resize_with_budget(new_size, false).map(|_| ())
    }

    pub(crate) fn resize_with_budget(&mut self, new_size: usize, allow_partial: bool) -> Result<usize, BudgetExceeded> {
        self.resize_inner(new_size, allow_partial, 0)
    }

    pub(crate) fn resize_with_headroom(&mut self, new_size: usize, headroom: usize) -> Result<(), BudgetExceeded> {
        self.resize_inner(new_size, false, headroom).map(|_| ())
    }

    fn resize_inner(&mut self, new_size: usize, allow_partial: bool, headroom: usize) -> Result<usize, BudgetExceeded> {
        if self.released {
            return Err(BudgetExceeded { requested: new_size, available: 0 });
        }
        if new_size <= self.reserved {
            self.shrink_to(new_size);
            return Ok(new_size);
        }
        self.reserved = self.governor.change(self.reserved, new_size, allow_partial, headroom)?;
        Ok(self.reserved)
    }

    #[must_use]
    pub fn pressure(&self) -> MemoryPressure {
        self.governor.pressure()
    }

    pub fn try_grow_ooo(&mut self, additional: usize, limit: usize) -> bool {
        if self.released || additional > self.reserved.saturating_sub(self.ooo_reserved) { return false; }
        if self.governor.try_reserve_ooo(additional, limit) {
            self.ooo_reserved += additional;
            true
        } else {
            false
        }
    }

    pub fn release_ooo(&mut self, amount: usize) {
        let released = amount.min(self.ooo_reserved);
        self.ooo_reserved = self.ooo_reserved.saturating_sub(released);
        self.governor.release_ooo(released);
    }

    pub fn release(&mut self) {
        if !self.released {
            self.release_ooo(self.ooo_reserved);
            self.released = true;
            let reserved = std::mem::take(&mut self.reserved);
            self.governor.release(reserved);
        }
    }
}

impl Drop for MemoryLease {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Wake;

    #[test]
    fn shard_snapshot_reports_only_its_pool_and_persists_a_visible_reservation_peak() {
        use crate::engine::{NetstackShard, ShardConfig};
        let (pool, handoff) = MemoryGovernor::partition(100, 40);
        let _handoff = handoff.try_charge(23).unwrap();
        let shard = NetstackShard::with_governor(ShardConfig::default(), pool.clone());
        let observer = shard.metrics();
        let external = pool.try_charge(7).unwrap();
        // A concurrent writer has published its successful used CAS but has not
        // yet advanced the high watermark or the aggregate (see change()).
        pool.inner.used.fetch_add(12, Ordering::AcqRel);
        let direct = shard.metrics_snapshot();
        pool.inner.used.fetch_sub(12, Ordering::AcqRel);
        let late = observer.snapshot();
        assert_eq!((direct.memory_used, direct.memory_peak), (19, 19));
        assert_eq!((late.memory_used, late.memory_peak), (7, 19));
        drop(external);
    }

    #[test]
    fn partition_tracks_the_simultaneous_peak_across_owned_charges() {
        let (protocol, handoff) = MemoryGovernor::partition(100, 30);
        assert_eq!((protocol.limit(), handoff.limit()), (70, 30));
        let mut left = protocol.try_reserve(70).unwrap();
        assert!(protocol.try_charge(1).is_err());
        left.clear();
        let right = handoff.try_charge(30).unwrap();
        assert!(handoff.try_charge(1).is_err());
        assert_eq!(protocol.combined_usage(), (30, 70));
        assert_eq!(handoff.combined_usage(), (30, 70));
        let mut right_lease = handoff.empty_lease();
        right.transfer_to(&mut right_lease).unwrap();
        left.resize_with_headroom(55, 15).unwrap();
        assert_eq!(protocol.combined_usage(), (85, 85));
        let partial = left.detach(20);
        assert_eq!(handoff.combined_usage(), (85, 85));
        right_lease.shrink_to(0);
        drop(partial);
        assert_eq!(handoff.combined_usage(), (35, 85));
        assert_eq!(left.resize_with_budget(80, true).unwrap(), 70);
        assert_eq!(protocol.combined_usage(), (70, 85));
        left.release();
        drop(left);
        assert_eq!(protocol.combined_usage(), (0, 85));
        assert_eq!((protocol.high_watermark(), handoff.high_watermark()), (70, 30));

        let (empty, full) = MemoryGovernor::partition(10, usize::MAX);
        assert_eq!((empty.limit(), full.limit()), (0, 10));
        let standalone = MemoryGovernor::new(10);
        drop(standalone.try_charge(6).unwrap());
        assert_eq!(standalone.combined_usage(), (0, 6));
    }

    #[test]
    fn partitioned_concurrent_reservations_publish_one_peak() {
        let (protocol, handoff) = MemoryGovernor::partition(512, 128);
        let barrier = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            for pool in [&protocol, &handoff] {
                let barrier = &barrier;
                scope.spawn(move || {
                    let lease = pool.try_reserve(pool.limit());
                    barrier.wait();
                    barrier.wait();
                    assert!(lease.is_ok());
                    drop(lease);
                });
            }
            barrier.wait();
            let from_protocol = protocol.combined_usage();
            let from_handoff = handoff.combined_usage();
            barrier.wait();
            assert_eq!(from_protocol, (512, 512));
            assert_eq!(from_handoff, (512, 512));
        });
        assert_eq!(protocol.combined_usage(), (0, 512));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn partition_preserves_full_width_accounting() {
        let large = u32::MAX as usize + 32;
        let (protocol, handoff) = MemoryGovernor::partition(large + 9, 9);
        let left = protocol.try_charge(large).unwrap();
        let right = handoff.try_charge(9).unwrap();
        assert_eq!(protocol.combined_usage(), (large + 9, large + 9));
        drop(left);
        assert_eq!(handoff.combined_usage(), (9, large + 9));
        drop(right);
        assert_eq!(protocol.combined_usage(), (0, large + 9));
    }

    #[test]
    fn detached_ordinary_credit_can_be_returned_and_released_independently() {
        let governor = MemoryGovernor::new(80);
        let mut lease = governor.try_reserve_with_headroom(60, 20).unwrap();
        assert!(lease.resize_with_headroom(61, 20).is_err());
        assert!(governor.try_reserve_with_headroom(1, 20).is_err());
        assert!(lease.try_grow_ooo(10, 40));
        let mut detached = lease.detach(usize::MAX);
        assert_eq!((lease.reserved(), detached.reserved(), governor.used()), (10, 50, 60));
        assert!(detached.transfer_to(&mut lease, 12));
        drop(detached);
        assert_eq!((governor.used(), governor.ooo_used()), (22, 10));
        drop(lease);
        assert_eq!((governor.used(), governor.ooo_used()), (0, 0));
    }

    #[test]
    fn waiter_only_becomes_ready_at_its_requested_credit() {
        let governor = MemoryGovernor::new(16);
        let mut lease = governor.try_reserve(15).unwrap();
        let id = governor.new_waiter_id();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(governor.poll_release_wait_for(id, 8, &mut cx).is_pending());
        lease.shrink_to(12);
        assert!(governor.poll_release_wait_for(id, 8, &mut cx).is_pending());
        lease.shrink_to(8);
        assert!(governor.poll_release_wait_for(id, 8, &mut cx).is_ready());
        assert!(!governor.inner.waiting_for_release.load(Ordering::Relaxed));
    }

    #[test]
    fn transferring_an_ordinary_charge_preserves_governor_usage() {
        let governor = MemoryGovernor::new(64);
        let other = MemoryGovernor::new(64);
        let mut peer = other.empty_lease();
        let charge = governor.try_charge(32).expect("reserve the charge");
        let charge = charge.transfer_to(&mut peer).expect_err("reject another governor");
        assert_eq!(charge.reserved(), 32);
        assert_eq!(peer.reserved(), 0);

        let mut retired = governor.empty_lease();
        retired.release();
        let charge = charge.transfer_to(&mut retired).expect_err("reject a retired lease");
        let mut lease = governor.try_reserve(16).expect("lease the existing bytes");
        charge.transfer_to(&mut lease).expect("merge into the live lease");
        assert_eq!(lease.reserved(), 48);
        assert_eq!(governor.used(), 48);
        drop(lease);
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn a_refund_reopens_the_waiter_slot_but_repolling_and_changing_wakers_do_not() {
        struct Task(AtomicUsize);
        impl Wake for Task {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }
        let governor = MemoryGovernor::new(256);
        let held = governor.try_reserve(255).unwrap();
        let byte = governor.try_reserve(1).unwrap();
        let id = governor.new_waiter_id();
        let first = Arc::new(Task(AtomicUsize::new(0)));
        let second = Arc::new(Task(AtomicUsize::new(0)));
        let a = Waker::from(Arc::clone(&first));
        let b = Waker::from(Arc::clone(&second));
        let poll = |task| governor.poll_release_wait_for_with_registration(id, 8, &mut Context::from_waker(task));
        assert_eq!(poll(&a), (Poll::Pending, true));
        assert_eq!(poll(&a), (Poll::Pending, false));
        assert_eq!(poll(&b), (Poll::Pending, false));
        drop(byte);
        assert_eq!(first.0.load(Ordering::Relaxed), 0);
        assert_eq!(second.0.load(Ordering::Relaxed), 1);
        assert_eq!(poll(&b), (Poll::Pending, true));
        drop(held);
        assert_eq!(poll(&b), (Poll::Ready(()), false));
    }

    #[test]
    fn release_waiters_preserve_wake_order_across_inline_slots_and_overflow() {
        struct Worker {
            index: usize,
            wake_order: Arc<Mutex<Vec<usize>>>,
        }
        impl Wake for Worker {
            fn wake(self: Arc<Self>) { self.wake_order.lock().unwrap().push(self.index); }
        }

        let order = Arc::new(Mutex::new(Vec::new()));
        let wakers = (0..7).map(|index| Waker::from(Arc::new(Worker {
            index,
            wake_order: Arc::clone(&order),
        }))).collect::<Vec<_>>();
        let mut waiters = ReleaseWaiters::default();
        assert!(waiters.is_empty());
        let id = |index: usize| NonZeroU64::new(index as u64 + 1).expect("nonzero id");
        for (index, waker) in wakers.iter().enumerate() { drop(waiters.register(id(index), waker.clone())); }
        waiters.remove(id(0));
        waiters.remove(id(2));
        waiters.remove(id(4));
        drop(waiters.register(id(2), wakers[2].clone()));
        waiters.remove(id(6));
        waiters.remove(id(1));
        drop(waiters.register(id(6), wakers[6].clone()));
        drop(waiters.register(id(6), wakers[6].clone()));
        waiters.wake_all();
        assert_eq!(*order.lock().unwrap(), [2, 3, 5, 6]);
    }

    #[test]
    fn cancelling_release_waits_removes_only_their_own_registrations() {
        let governor = MemoryGovernor::new(1);
        let _lease = governor.try_reserve(1).expect("fill the pool");
        let mut older = Box::pin(governor.wait_for_release());
        let mut current = Box::pin(governor.wait_for_release());
        let mut context = Context::from_waker(Waker::noop());
        assert!(older.as_mut().poll(&mut context).is_pending());
        assert!(current.as_mut().poll(&mut context).is_pending());
        drop(older);
        assert!(!governor.inner.release_waiters.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
        drop(current);
        assert!(governor.inner.release_waiters.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
        assert!(!governor.inner.waiting_for_release.load(Ordering::Relaxed));
    }

    #[test]
    fn cancelled_release_wait_drops_its_waker() {
        struct Observed(AtomicUsize);
        impl Wake for Observed {
            fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
        }
        let governor = MemoryGovernor::new(1);
        let _lease = governor.try_reserve(1).expect("fill the pool");
        let observed = Arc::new(Observed(AtomicUsize::new(0)));
        let weak = Arc::downgrade(&observed);
        let waker = Waker::from(observed);
        let mut context = Context::from_waker(&waker);
        let mut wait = Box::pin(governor.wait_for_release());
        assert!(wait.as_mut().poll(&mut context).is_pending());
        drop(wait);
        drop(waker);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn refreshing_a_waiter_drops_the_old_task_outside_the_governor_lock() {
        struct Task {
            governor: MemoryGovernor,
            unlocked: Arc<AtomicBool>,
        }
        #[allow(clippy::manual_noop_waker)]
        impl Wake for Task {
            fn wake(self: Arc<Self>) {}
        }
        impl Drop for Task {
            fn drop(&mut self) {
                self.unlocked.store(self.governor.inner.release_waiters.try_lock().is_ok(), Ordering::Relaxed);
            }
        }
        let governor = MemoryGovernor::new(1);
        let full = governor.try_charge(1).unwrap();
        let unlocked = Arc::new(AtomicBool::new(false));
        let id = governor.new_waiter_id();
        {
            let old = Waker::from(Arc::new(Task { governor: governor.clone(), unlocked: Arc::clone(&unlocked) }));
            assert!(governor.poll_release_wait(id, &mut Context::from_waker(&old)).is_pending());
        }
        assert!(governor.poll_release_wait(id, &mut Context::from_waker(Waker::noop())).is_pending());
        assert!(unlocked.load(Ordering::Relaxed));
        drop(full);
    }

    #[test]
    fn release_frees_ooo_reservation_and_infallible_shrink_reduces_usage() {
        let governor = MemoryGovernor::new(16 * 1_024);
        let mut lease = governor.try_reserve(4_096).expect("reserve");
        assert!(lease.try_grow_ooo(2_048, 4_096));
        assert_eq!(governor.used(), 4_096);
        assert_eq!(governor.ooo_used(), 2_048);

        lease.shrink_to(1_024);
        assert_eq!(lease.reserved(), 1_024);
        assert_eq!(governor.used(), 1_024);
        assert_eq!(governor.ooo_used(), 1_024);
        assert!(!lease.try_grow_ooo(1, 4_096));
        lease.resize(512).unwrap();
        assert_eq!(governor.ooo_used(), 512);

        lease.release();
        assert_eq!(governor.used(), 0);
        assert_eq!(governor.ooo_used(), 0);
        assert!(!lease.try_grow_ooo(16, 4_096));

        let mut second = governor.try_reserve(512).expect("second reserve");
        assert!(second.try_grow_ooo(512, 512));
        second.clear();
        assert_eq!(second.reserved(), 0);
        assert_eq!(governor.used(), 0);
        assert_eq!(governor.ooo_used(), 0);
        assert!(!second.try_grow_ooo(1, 512));
    }

    #[test]
    fn memory_charge_partial_transfer_and_partition_peak_stay_consistent() {
        let (main, handoff) = MemoryGovernor::partition(4096, 1024);
        let mut lease = main.empty_lease();
        let mut charge = main.try_charge(600).expect("charge");
        assert!(charge.transfer_partial(&mut lease, 400));
        assert_eq!(lease.reserved(), 400);
        assert_eq!(charge.reserved(), 200);
        assert_eq!(main.used(), 600);
        let other = handoff.try_charge(300).expect("handoff");
        assert_eq!(main.combined_usage(), (900, 900));
        assert!(!charge.transfer_partial(&mut handoff.empty_lease(), 100));
        drop(charge);
        drop(other);
        assert_eq!(main.combined_usage(), (400, 900));
        drop(lease);
        assert_eq!(main.combined_usage(), (0, 900));
    }

    #[test]
    fn aggregate_snapshot_persists_observed_peak_before_subsequent_release() {
        let usage = AggregateUsage::new(4096);
        usage.add(10);
        assert_eq!(usage.snapshot(), (10, 10));
        // Simulate a thread that incremented `used` but was preempted before updating `peak`.
        usage.used.fetch_add(20, Ordering::AcqRel);
        assert_eq!(usage.snapshot(), (30, 30));
        usage.release(10);
        assert_eq!(usage.snapshot(), (20, 30), "observed peak must remain monotonic after release");
        usage.peak.fetch_max(30, Ordering::AcqRel);
        assert_eq!(usage.snapshot(), (20, 30));
    }

    #[test]
    fn memory_charge_shrink_and_split_preserve_exact_accounting() {
        let governor = MemoryGovernor::new(4096);
        let mut charge = governor.try_charge(1000).expect("charge");
        assert!(charge.split(1001).is_none());
        let part = charge.split(400).expect("split");
        assert_eq!(charge.reserved(), 600);
        assert_eq!(part.reserved(), 400);
        assert_eq!(governor.used(), 1000);
        charge.shrink(250);
        assert_eq!(charge.reserved(), 350);
        assert_eq!(governor.used(), 750);
        drop(part);
        assert_eq!(governor.used(), 350);
        charge.shrink(10_000);
        assert_eq!(charge.reserved(), 0);
        assert_eq!(governor.used(), 0);
    }
}

#[cfg(all(test, panic = "unwind"))]
mod release_unwind_tests {
    use super::*;
    use std::task::Wake;

    struct Observer { unwind: bool, calls: AtomicUsize }
    impl Wake for Observer {
        fn wake(self: Arc<Self>) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.unwind { std::panic::resume_unwind(Box::new("external executor unwind")); }
        }
    }

    #[test]
    fn dropping_a_lease_during_unwind_preserves_the_outer_exception() {
        let pool = MemoryGovernor::new(64);
        let observers = [true, false].map(|unwind| Arc::new(Observer { unwind, calls: AtomicUsize::new(0) }));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lease = pool.try_reserve(64).unwrap();
            for observer in &observers {
                let waker = Waker::from(Arc::clone(observer));
                assert!(pool.poll_release_wait(pool.new_waiter_id(), &mut Context::from_waker(&waker)).is_pending());
            }
            std::panic::resume_unwind(Box::new("outer"));
        }));
        let payload = result.unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"outer"));
        assert!(observers.iter().all(|o| o.calls.load(Ordering::Relaxed) == 1));
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn callback_unwind_preserves_lease_accounting_and_sibling_notifications() {
        let (pool, _) = MemoryGovernor::partition(64, 0);
        let mut lease = pool.try_reserve(64).unwrap();
        let observers: Vec<_> = (0..7).map(|i| Arc::new(Observer {
            unwind: i == 0, calls: AtomicUsize::new(0),
        })).collect();
        for observer in &observers {
            let waker = Waker::from(Arc::clone(observer));
            assert!(pool.poll_release_wait(pool.new_waiter_id(), &mut Context::from_waker(&waker)).is_pending());
        }
        let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lease.release()));
        let reserved = lease.reserved();
        let counts = observers.iter().map(|o| o.calls.load(Ordering::Relaxed)).collect::<Vec<_>>();
        // Keep the old, inconsistent lease from refunding a second time during a failed assertion.
        if reserved > 0 { std::mem::forget(lease); } else { drop(lease); }
        assert!(error.is_err());
        assert_eq!((reserved, counts), (0, vec![1; 7]));
        assert_eq!(pool.combined_usage(), (0, 64));
        assert!(pool.try_reserve(64).is_ok());
    }
}

#[cfg(test)]
mod cancelled_burst_storage {
    use super::*;

    #[test]
    fn cancelling_a_waiter_burst_reclaims_the_registry_with_or_without_one_live_waiter() {
        for keep in [0, 1] {
            let governor = MemoryGovernor::new(1);
            let lease = governor.try_reserve(1).unwrap();
            let mut ctx = Context::from_waker(Waker::noop());
            let ids: Vec<_> = (0..1024).map(|_| {
                let id = governor.new_waiter_id();
                assert!(governor.poll_release_wait(id, &mut ctx).is_pending());
                id
            }).collect();
            for &id in ids.iter().skip(keep).rev() { governor.cancel_release_wait(id); }
            {
                let guard = governor.inner.release_waiters.lock().unwrap();
                assert_eq!(guard.inline.iter().flatten().count() + guard.overflow.len(), keep);
                assert!(guard.overflow.capacity() <= 32, "retained waiter slots: {}", guard.overflow.capacity());
            }
            drop(lease);
            if keep != 0 { assert!(governor.poll_release_wait(ids[0], &mut ctx).is_ready()); }
            assert_eq!(governor.used(), 0);
        }
    }
}

// Only the initial atomic value is seeded. Registration, cancellation and wakes
// are driven by public wait_for_release futures and independent application wakers.
#[cfg(test)]
mod consecutive_waiters_at_wrap {
    use super::MemoryGovernor;
    use std::future::Future;
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }
    fn check(cancel_first: bool) {
        let pool = MemoryGovernor::new(1);
        let capacity = pool.try_reserve(1).unwrap();
        pool.inner.next_release_waiter.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(pool.new_waiter_id().get(),u64::MAX);
        let a=Arc::new(Count::default());
        let b=Arc::new(Count::default());
        let wa=Waker::from(a.clone());
        let wb=Waker::from(b.clone());
        let mut first=Box::pin(pool.wait_for_release());
        let mut second=Box::pin(pool.wait_for_release());
        assert!(first.as_mut().poll(&mut Context::from_waker(&wa)).is_pending());
        assert!(second.as_mut().poll(&mut Context::from_waker(&wb)).is_pending());
        if cancel_first {drop(first);}
        drop(capacity);
        let counts=(a.0.load(Ordering::Relaxed),b.0.load(Ordering::Relaxed));
        println!("seed=MAX cancel_first={cancel_first} wake_counts={counts:?}");
        assert_eq!(counts,(usize::from(!cancel_first),1));
        assert!(second.as_mut().poll(&mut Context::from_waker(&wb)).is_ready());
    }
    #[test] fn both_waiters_receive_refund_after_id_rollover() {check(false);}
    #[test] fn cancelling_first_wrapped_wait_does_not_cancel_its_successor() {check(true);}
}
