// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A cancelled active open must retire even if its executor task destructor unwinds.
#![cfg(panic = "unwind")]

use std::future::Future;
use std::io::Result;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::task::{Context, Wake, Waker};
use weneed_netstack_proto::{ShardConfig, fingerprint::TcpFingerprintProfile, tcp::IpEndpoint, wire::IpAddress};
use weneed_netstack_tokio::{PacketBatch, PacketDevice, ShardedNetstack};

struct Sink;
impl PacketDevice for Sink {
    fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let sent = batch.len();
        batch.clear();
        Ok(sent)
    }
}

struct RetiredTask(Arc<AtomicUsize>);
impl Wake for RetiredTask {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
}
impl Drop for RetiredTask {
    fn drop(&mut self) { std::panic::panic_any(73_u8); }
}

#[tokio::test]
async fn cancelled_connect_retires_after_the_registered_waker_destructor_unwinds() {
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![Sink]).unwrap();
    let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 40000);
    let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
    let calls = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(RetiredTask(Arc::clone(&calls))));
    let mut connect = Box::pin(stack.connect(local, remote, TcpFingerprintProfile::default()));
    assert!(connect.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    drop(waker);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(connect)));
    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
    let flows = stack.active_flow_count().await.unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 0, "the cancelled task must not be awakened");
    stack.shutdown().await;
    assert_eq!(flows, 0, "cancelled connect left an unclaimed SYN flow in the worker");
    assert_eq!(stack.budget_snapshot().unwrap().0, 0);
}
