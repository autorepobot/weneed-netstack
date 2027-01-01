#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]
//! Multi-shard Tokio adapter for the deterministic Weneed network stack.

// A finished receive queue cannot gain new entries. Shrink geometrically,
// so a long-lived tail owns storage proportional to its remaining records.
fn reclaim_finished_queue<T>(queue: &mut std::collections::VecDeque<T>) {
    let len = queue.len();
    if len < queue.capacity() && (len <= 1 || len <= queue.capacity() / 4) {
        queue.shrink_to_fit();
    }
}

// Refunds and custom executor callbacks may unwind. Finish each independent
// cleanup action before resuming the first unwind, without replacing an outer one.
fn finish_cleanup(first_unwind: &mut Option<Box<dyn std::any::Any + Send>>, cleanup: impl FnOnce()) {
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup))
        && first_unwind.is_none()
    {
        *first_unwind = Some(payload);
    }
}

// The caller has already removed these registrations and committed its state.
// A custom executor's unwind must not leave any remaining task without a wake.
fn wake_all(wakers: impl IntoIterator<Item = std::task::Waker>) {
    let mut wakers = wakers.into_iter();
    let Some(first) = wakers.next() else { return };
    let second = wakers.next();
    if second.is_none() && !std::thread::panicking() {
        first.wake();
        return;
    }
    let mut first_unwind = None;
    for waker in std::iter::once(first).chain(second).chain(wakers) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()))
            && first_unwind.is_none()
        {
            first_unwind = Some(payload);
        }
    }
    // Closing a registration owner can run during another callback's unwind.
    if let Some(payload) = first_unwind && !std::thread::panicking() {
        std::panic::resume_unwind(payload);
    }
}

// Keep removed registrations alive through refunds that can themselves wake
// application tasks. Cleanup runs unlocked, even if one of those callbacks unwinds.
struct WakeOnDrop<I: Iterator<Item = std::task::Waker>>(Option<I>);

impl<I: Iterator<Item = std::task::Waker>> WakeOnDrop<I> {
    fn new(wakers: I) -> Self { Self(Some(wakers)) }
}

impl<I: Iterator<Item = std::task::Waker>> Drop for WakeOnDrop<I> {
    fn drop(&mut self) {
        if let Some(wakers) = self.0.take() { wake_all(wakers); }
    }
}

#[cfg(all(test, panic = "unwind"))]
mod wake_all_tests {
    use std::sync::{Arc, Mutex};
    use std::task::{Wake, Waker};

    struct Task { id: u8, unwind: bool, order: Arc<Mutex<Vec<u8>>> }
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.order.lock().unwrap().push(self.id);
            if self.unwind { std::panic::panic_any(self.id); }
        }
    }

    fn waker(id: u8, unwind: bool, order: &Arc<Mutex<Vec<u8>>>) -> Waker {
        Waker::from(Arc::new(Task { id, unwind, order: order.clone() }))
    }

    #[test]
    fn preserves_wake_order_and_propagates_the_first_unwind() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let callbacks = [waker(1, true, &order), waker(2, false, &order), waker(3, true, &order), waker(4, false, &order)];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| super::wake_all(callbacks)));
        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 1);
        assert_eq!(*order.lock().unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn one_callback_propagates_its_original_unwind() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let callback = waker(1, true, &order);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| super::wake_all([callback])));
        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 1);
        assert_eq!(*order.lock().unwrap(), vec![1]);
    }

    #[test]
    fn cleanup_notifies_all_tasks_without_replacing_an_outer_unwind() {
        for count in [1, 2] {
            let order = Arc::new(Mutex::new(Vec::new()));
            let mut callbacks = vec![waker(1, true, &order)];
            if count == 2 { callbacks.push(waker(2, false, &order)); }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _cleanup = super::WakeOnDrop::new(callbacks.into_iter());
                std::panic::panic_any(9_u8);
            }));
            assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 9);
            assert_eq!(*order.lock().unwrap(), (1..=count).collect::<Vec<_>>());
        }
    }
}

mod credit_reclaim;
mod datagram;
mod datagram_lifetime;
mod device;
mod device_signals;
mod ingress;
mod sharded;
mod stream_state;
mod tcp_stream;

#[cfg(all(test, panic = "unwind"))]
mod cleanup_unwind_tests;

pub use datagram::{IcmpMetadata, IcmpReply, NetstackIcmpChannel, NetstackUdpChannel, UdpPacketMeta, UdpReply};
pub use device::{MemoryPacketDevice, OffloadMeta, Packet, PacketBatch, PacketDevice, PacketParts, PacketPartsBatch};
pub use sharded::{NetifDevice, NetifId, ShardedNetstack};
pub use tcp_stream::{NetstackTcpAccept, NetstackTcpListener, NetstackTcpStream};
pub use weneed_netstack_proto::wire::{
    IcmpReplySpec, IcmpUnreachableKind, build_icmp_echo_reply, build_icmp_unreachable_reply,
};
