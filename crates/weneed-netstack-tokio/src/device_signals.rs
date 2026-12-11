// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Route a physical device's single readiness permit to all its interested queue workers.
use std::sync::{Arc, Mutex, PoisonError};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use tokio::sync::{Notify, mpsc};
use super::sharded::ShardCommand;

pub(super) const READ: usize = 0;
pub(super) const WRITE: usize = 1;
pub(super) const MTU: usize = 2;

struct Member {
    sender: mpsc::WeakUnboundedSender<ShardCommand>,
    // The registering worker holds a strong reference until it removes the address.
    sources: [AtomicUsize; 3],
    shared: AtomicU8,
    pending: Arc<AtomicU8>,
}

pub(super) struct Registry {
    // Serialize membership updates. Physical readiness delivery only reads member interests.
    updating: Mutex<()>,
    members: Vec<Member>,
}

impl Registry {
    pub(super) fn for_queues(workers: &[mpsc::UnboundedSender<ShardCommand>]) -> Option<Arc<Self>> {
        (workers.len() > 1).then(|| Arc::new(Self {
            updating: Mutex::new(()),
            members: workers.iter().map(|tx| Member {
                sender: tx.downgrade(), sources: std::array::from_fn(|_| AtomicUsize::new(0)),
                shared: AtomicU8::new(0), pending: Arc::new(AtomicU8::new(0)),
            }).collect(),
        }))
    }

    fn set(&self, queue: usize, slot: usize, source: usize) {
        let _guard = self.updating.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.members[queue].sources[slot].swap(source, Ordering::AcqRel);
        self.members[queue].shared.fetch_and(!(1 << slot), Ordering::Relaxed);
        for address in [old, source].into_iter().filter(|&a| a != 0) {
            let shared = self.members.iter().filter(|member| member.interests(address) != 0).take(2).count() == 2;
            for member in &self.members {
                let mask = member.interests(address);
                if mask != 0 {
                    if shared { member.shared.fetch_or(mask, Ordering::Release); }
                    else { member.shared.fetch_and(!mask, Ordering::Release); }
                }
            }
        }
    }
}

impl Member {
    fn interests(&self, source: usize) -> u8 {
        u8::from(self.sources[READ].load(Ordering::Acquire) == source)
            | (u8::from(self.sources[WRITE].load(Ordering::Acquire) == source) << WRITE)
            | (u8::from(self.sources[MTU].load(Ordering::Acquire) == source) << MTU)
    }
}

pub(super) struct Subscription {
    registry: Option<Arc<Registry>>,
    queue: usize,
    sources: [Option<Arc<Notify>>; 3],
}

impl Subscription {
    pub(super) fn new(registry: Option<Arc<Registry>>, queue: usize) -> Self {
        Self { registry, queue, sources: [None, None, None] }
    }

    /// A newly installed source needs one I/O recheck: another queue could have taken
    /// its retained permit, or the previous handle could have received the last edge.
    pub(super) fn register(&mut self, slot: usize, source: Option<&Arc<Notify>>) -> bool {
        let old = self.sources[slot].as_ref().map(Arc::as_ptr);
        if old == source.map(Arc::as_ptr) { return false; }
        if let Some(registry) = &self.registry {
            registry.set(self.queue, slot, source.map_or(0, |s| Arc::as_ptr(s).addr()));
        }
        self.sources[slot] = source.cloned();
        source.is_some()
    }

    pub(super) fn shared_mtu(&self) -> bool {
        self.registry.as_ref().is_some_and(|registry|
            registry.members[self.queue].shared.load(Ordering::Acquire) & (1 << MTU) != 0)
    }

    pub(super) fn register_initial_mtu(&mut self, source: Option<&Arc<Notify>>) -> bool {
        // The initial size was sampled during construction. Check a private
        // permit before the first command can emit using the earlier size.
        // A shared queue must recheck even if a peer consumed the permit.
        self.register(MTU, source)
            && (self.registry.is_some() || source.is_some_and(|signal| std::pin::pin!(signal.notified()).enable()))
    }

    pub(super) fn register_io(&mut self, rx: Option<&Arc<Notify>>, tx: Option<&Arc<Notify>>,
        mtu: Option<&Arc<Notify>>) -> u8 {
        let new_rx = self.register(READ, rx);
        let mut check_tx = self.register(WRITE, tx);
        let new_mtu = mtu.is_some_and(|mtu| {
            let also_tx = tx.is_some_and(|tx| Arc::ptr_eq(tx, mtu));
            let aliases = (new_rx && rx.is_some_and(|rx| Arc::ptr_eq(rx, mtu))) || (check_tx && also_tx);
            if !aliases || self.registry.is_some() { return aliases; }
            // A private queue owns this permit. Consuming it must service every
            // matching interest, including TX registered before RX moved here.
            let ready = std::pin::pin!(mtu.notified()).enable();
            check_tx |= ready && also_tx;
            ready
        });
        u8::from(new_rx) | (u8::from(check_tx) << WRITE) | (u8::from(new_mtu) << MTU)
    }

    pub(super) fn forward(&self, source: &Notify) {
        let Some(registry) = &self.registry else { return };
        let shared = registry.members[self.queue].shared.load(Ordering::Acquire);
        if shared == 0 || !self.sources.iter().enumerate().any(|(i, s)| shared & (1 << i) != 0
            && s.as_deref().is_some_and(|s| std::ptr::eq(s, source))) { return; }
        let address = std::ptr::from_ref(source).addr();
        for (i, member) in registry.members.iter().enumerate() {
            if i == self.queue { continue; }
            let flags = member.interests(address);
            if flags == 0 { continue; }
            if member.pending.fetch_or(flags, Ordering::AcqRel) == 0
                && let Some(sender) = member.sender.upgrade() {
                let _ = sender.send(ShardCommand::DeviceReady(Arc::clone(&member.pending)));
            }
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        for slot in [READ, WRITE, MTU] { self.register(slot, None); }
    }
}
