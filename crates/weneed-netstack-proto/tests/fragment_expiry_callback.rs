#![cfg(panic = "unwind")]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use weneed_netstack_proto::budget::MemoryGovernor;
use weneed_netstack_proto::wire::ip::{write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::write_udp;
use weneed_netstack_proto::wire::{FragmentReassemblyConfig, IpAddress};
use weneed_netstack_proto::{NetstackShard, ShardConfig, ShardEvent};

struct WaitAgain {
    governor: MemoryGovernor,
    calls: AtomicUsize,
    unwind: bool,
}

impl Wake for WaitAgain {
    fn wake(self: Arc<Self>) {
        if self.calls.fetch_add(1, Ordering::Relaxed) != 0 {
            if self.unwind { std::panic::resume_unwind(Box::new("executor callback")); }
            return;
        }
        let waker = Waker::from(Arc::clone(&self));
        assert!(self.governor.poll_release_wait_for(
            self.governor.new_waiter_id(), self.governor.limit(), &mut Context::from_waker(&waker),
        ).is_pending());
    }
}

fn check_expiration(ipv6: bool, unwind: bool) {
    let governor = MemoryGovernor::new(1024);
    let config = ShardConfig {
        fragment: FragmentReassemblyConfig {
            timeout_ms: 10, max_entries: 2, max_total_bytes: 16, ..FragmentReassemblyConfig::default()
        },
        ..ShardConfig::default()
    };
    let mut receiver = NetstackShard::with_governor(config, governor.clone());
    let (source, destination) = if ipv6 {
        (IpAddress::V6([0x21; 16]), IpAddress::V6([0x22; 16]))
    } else {
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]))
    };
    let udp = write_udp(source, destination, 40123, 54321, b"UDP data").unwrap();
    let fragment = |id, offset, more, part: &[u8]| match (source, destination) {
        (IpAddress::V4(src), IpAddress::V4(dst)) => {
            write_ipv4_fragment(src, dst, id, 17, offset, more, part).unwrap()
        }
        (IpAddress::V6(src), IpAddress::V6(dst)) => {
            write_ipv6_fragment(src, dst, u32::from(id), 17, offset, more, part).unwrap()
        }
        _ => unreachable!(),
    };
    for id in [1, 2] { receiver.handle_packet(&fragment(id, 0, true, &udp[..8]), 0); }
    assert_eq!(governor.used(), 16);
    let callback = Arc::new(WaitAgain { governor: governor.clone(), calls: AtomicUsize::new(0), unwind });
    let waker = Waker::from(Arc::clone(&callback));
    assert!(governor.poll_release_wait_for(
        governor.new_waiter_id(), governor.limit(), &mut Context::from_waker(&waker),
    ).is_pending());
    let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| receiver.advance_time(10)));
    if unwind {
        assert_eq!(error.unwrap_err().downcast_ref::<&str>(), Some(&"executor callback"));
    } else {
        assert!(error.is_ok());
    }
    assert_eq!(callback.calls.load(Ordering::Relaxed), 2);
    receiver.advance_time(11);
    assert_eq!(governor.used(), 0);
    assert_eq!(receiver.next_timer_deadline(), None);
    receiver.handle_packet(&fragment(3, 0, true, &udp[..8]), 11);
    receiver.handle_packet(&fragment(3, 8, false, &udp[8..]), 11);
    let Some(ShardEvent::Udp { flow, payload }) = receiver.poll_event() else {
        panic!("expiration must restore enough fragment credit to deliver the next complete UDP datagram");
    };
    assert_eq!((flow.remote.address, flow.local.address), (source, destination));
    assert_eq!((flow.remote.port, flow.local.port), (40123, 54321));
    assert_eq!(payload.as_ref(), b"UDP data");
    assert!(receiver.poll_event().is_none());
    assert_eq!(governor.used(), 0);
    assert_eq!(receiver.next_timer_deadline(), None);
}

#[test]
fn ipv4_fragment_expiration_commits_accounting_before_refund_callbacks() { check_expiration(false, true); }

#[test]
fn ipv6_fragment_expiration_commits_accounting_before_refund_callbacks() { check_expiration(true, true); }

#[test]
fn ipv4_fragment_expiration_restores_credit_with_normal_refund_callbacks() { check_expiration(false, false); }

#[test]
fn ipv6_fragment_expiration_restores_credit_with_normal_refund_callbacks() { check_expiration(true, false); }
