// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wake the owners of unused mobile TCP reservations when a write or receive window needs credit.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::mpsc;
use weneed_netstack_proto::budget::MemoryPressure;
use weneed_netstack_proto::NetstackShard;
use super::sharded::ShardCommand;
use super::tcp_stream::WRITE_COMMAND_OVERHEAD;

/// The writer and its worker serialize these flags with the existing stream mutex.
#[derive(Debug, Default)]
pub(super) struct CreditInterest {
    waiting: bool,
    update_queued: bool,
    reported: bool,
}

impl CreditInterest {
    pub(super) fn set(&mut self, waiting: bool) -> bool {
        self.waiting = waiting;
        !std::mem::replace(&mut self.update_queued, true)
    }

    pub(super) fn take_update(&mut self) -> (bool, bool) {
        self.update_queued = false;
        let previous = std::mem::replace(&mut self.reported, self.waiting);
        (previous, self.waiting)
    }
}

pub(super) struct CreditPool {
    writers: AtomicUsize,
    window_workers: AtomicUsize,
    workers: Arc<Vec<mpsc::WeakUnboundedSender<ShardCommand>>>,
    queued: Vec<AtomicBool>,
}

impl CreditPool {
    pub(super) fn new(workers: Arc<Vec<mpsc::WeakUnboundedSender<ShardCommand>>>) -> Arc<Self> {
        let queued = (0..workers.len()).map(|_| AtomicBool::new(false)).collect();
        Arc::new(Self { writers: AtomicUsize::new(0), window_workers: AtomicUsize::new(0), workers, queued })
    }

    fn wake_workers(&self) {
        for (worker, queued) in self.workers.iter().zip(&self.queued) {
            if !queued.swap(true, Ordering::AcqRel) && let Some(tx) = worker.upgrade() {
                let _ = tx.send(ShardCommand::ReclaimWriteCredit);
            }
        }
    }
}

pub(super) struct WorkerCredit {
    pool: Arc<CreditPool>,
    local_writers: usize,
    waiting_for_window: bool,
    watching: bool,
    pub(super) deadline: Option<u64>,
}

impl WorkerCredit {
    pub(super) fn new(pool: Arc<CreditPool>) -> Self {
        Self { pool, local_writers: 0, waiting_for_window: false, watching: false, deadline: None }
    }

    pub(super) fn update(&mut self, (reported, waiting): (bool, bool)) {
        if waiting {
            if !reported {
                self.local_writers += 1;
                self.pool.writers.fetch_add(1, Ordering::AcqRel);
            }
            // A refund removed the old governor slot but another writer may have
            // taken it. A fresh slot requests a scan even if other waits persist.
            self.pool.wake_workers();
        } else if reported {
            self.local_writers -= 1;
            self.pool.writers.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(super) fn notified(&mut self, worker: usize, now: u64) {
        self.pool.queued[worker].store(false, Ordering::Release);
        self.watching = true;
        self.deadline = Some(now);
    }

    fn update_window_wait(&mut self, waiting: bool) {
        if self.waiting_for_window == waiting { return; }
        self.waiting_for_window = waiting;
        if waiting {
            self.pool.window_workers.fetch_add(1, Ordering::AcqRel);
            self.pool.wake_workers();
        } else {
            self.pool.window_workers.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(super) fn service(&mut self, shard: &mut NetstackShard, blocked: bool, progress: bool, now: u64) {
        self.update_window_wait(!blocked && shard.has_memory_blocked_windows());
        if !self.watching { return; }
        let window_waiting = self.pool.window_workers.load(Ordering::Acquire) != 0;
        if !window_waiting && self.pool.writers.load(Ordering::Acquire) == 0 {
            self.watching = false;
            self.deadline = None;
            return;
        }
        // A window was actually closed at the hard limit. A transient refund may be
        // taken before its owner runs, so only that owner can withdraw its demand.
        if !window_waiting && (shard.governor().available() > WRITE_COMMAND_OVERHEAD
            || shard.governor().pressure() == MemoryPressure::Normal) {
            self.deadline = None;
            return;
        }
        // A later ACK or device write can make a previously busy flow an eligible donor.
        // Arm one check after activity, without periodically waking a silent queue.
        if progress && self.deadline.is_none() {
            self.deadline = Some(now.saturating_add(super::sharded::PACKET_STORAGE_IDLE_MS));
        }
        if self.deadline.is_some_and(|deadline| deadline <= now) {
            self.deadline = None;
            shard.release_idle_tcp_reservations();
        }
    }
}

impl Drop for WorkerCredit {
    fn drop(&mut self) {
        if self.waiting_for_window { self.pool.window_workers.fetch_sub(1, Ordering::AcqRel); }
        if self.local_writers != 0 { self.pool.writers.fetch_sub(self.local_writers, Ordering::AcqRel); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receive_window_registers_once_and_worker_exit_removes_it() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let pool = CreditPool::new(Arc::new(vec![tx.downgrade()]));
        let mut owner = WorkerCredit::new(pool.clone());
        owner.update_window_wait(true);
        assert!(matches!(rx.try_recv(), Ok(ShardCommand::ReclaimWriteCredit)));
        owner.notified(0, 0);
        for _ in 0..64 { owner.update_window_wait(true); }
        assert_eq!(pool.window_workers.load(Ordering::Acquire), 1);
        assert!(rx.try_recv().is_err());

        owner.update_window_wait(false);
        assert_eq!(pool.window_workers.load(Ordering::Acquire), 0);
        owner.update_window_wait(true);
        assert!(matches!(rx.try_recv(), Ok(ShardCommand::ReclaimWriteCredit)));
        drop(owner);
        assert_eq!(pool.window_workers.load(Ordering::Acquire), 0);
    }

    #[test]
    fn repeated_interest_is_bounded_and_owner_exit_withdraws_its_waiters() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (other_tx, mut other_rx) = mpsc::unbounded_channel();
        let pool = CreditPool::new(Arc::new(vec![tx.downgrade(), other_tx.downgrade()]));
        let mut owner = WorkerCredit::new(pool.clone());
        let mut interest = CreditInterest::default();

        assert!(interest.set(true));
        for _ in 0..64 {
            assert!(!interest.set(false));
            assert!(!interest.set(true));
        }
        owner.update(interest.take_update());
        assert_eq!(pool.writers.load(Ordering::Acquire), 1);
        assert!(interest.set(true)); // a genuine refund was taken by another writer
        owner.update(interest.take_update());
        for channel in [&mut rx, &mut other_rx] {
            assert!(matches!(channel.try_recv(), Ok(ShardCommand::ReclaimWriteCredit)));
            assert!(channel.try_recv().is_err());
        }
        assert!(interest.set(false));
        owner.update(interest.take_update());
        assert_eq!(pool.writers.load(Ordering::Acquire), 0);
        assert!(interest.set(true));
        owner.update(interest.take_update());
        drop(owner);
        assert_eq!(pool.writers.load(Ordering::Acquire), 0);
    }
}
