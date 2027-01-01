// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ensure a pending receipt consumes bounded credit and follows the exact emitted prefix.
use super::*;

fn unit() -> usize {
    std::mem::size_of::<Delivery>()
}

#[test]
fn partial_prefix_and_wrap_retire_only_complete_datagrams() {
    let budget = MemoryGovernor::new(unit() * 3);
    let mut pending = Deliveries::default();
    let first = Arc::new(1_u8);
    let last = Arc::new(2_u8);
    let first_lifetime = Arc::downgrade(&first);
    let last_lifetime = Arc::downgrade(&last);
    pending.record(
        Delivery::reserve(&budget, first.clone()).expect("first"),
        u64::MAX - 3,
        u64::MAX - 1,
    );
    pending.record(
        Delivery::reserve(&budget, first).expect("same source"),
        u64::MAX - 1,
        1,
    );
    assert_eq!(budget.used(), unit(), "one owner spans adjacent sends");
    pending.record(
        Delivery::reserve(&budget, last).expect("second source"),
        4,
        5,
    );
    pending.release_through(0);
    assert!(first_lifetime.upgrade().is_some());
    assert!(last_lifetime.upgrade().is_some());
    pending.release_through(1);
    assert!(first_lifetime.upgrade().is_none());
    assert!(last_lifetime.upgrade().is_some());
    assert_eq!(budget.used(), unit());
    pending.release_through(4);
    assert!(last_lifetime.upgrade().is_some());
    pending.release_through(5);
    assert_eq!(budget.used(), 0);
    assert!(last_lifetime.upgrade().is_none());
    pending.release_idle_storage();
    assert_eq!(pending.pending.capacity(), 0);
}

#[test]
fn failed_encode_exhaustion_and_shutdown_each_release_exactly_once() {
    let budget = MemoryGovernor::new(unit());
    let mut pending = Deliveries::default();
    let source = Arc::new(());
    let receipt = Delivery::reserve(&budget, source.clone()).expect("admitted");
    let refused = Delivery::reserve(&budget, source.clone());
    assert!(matches!(refused, Err(error) if error.kind() == ErrorKind::WouldBlock));
    pending.record(receipt, 2, 2);
    assert_eq!(Arc::strong_count(&source), 1);
    assert_eq!(budget.used(), 0);
    pending.record(
        Delivery::reserve(&budget, source.clone()).expect("reused"),
        2,
        6,
    );
    pending.release_through(5);
    assert_eq!(Arc::strong_count(&source), 2);
    drop(pending);
    assert_eq!(Arc::strong_count(&source), 1);
    assert_eq!(budget.used(), 0);
}

#[test]
fn distinct_owners_keep_distinct_receipts_even_with_equal_payload_values() {
    let budget = MemoryGovernor::new(unit() * 3);
    let first = Arc::new(4_u16);
    let second = Arc::new(4_u16);
    let mut pending = Deliveries::default();
    for (step, owner) in [
        (1_u64, first.clone()),
        (2, second.clone()),
        (3, first.clone()),
    ] {
        pending.record(
            Delivery::reserve(&budget, owner).expect("receipt"),
            step - 1,
            step,
        );
    }
    assert_eq!(budget.used(), unit() * 3);
    pending.release_through(2);
    assert_eq!(Arc::strong_count(&first), 2);
    assert_eq!(Arc::strong_count(&second), 1);
    pending.release_through(3);
    assert_eq!(Arc::strong_count(&first), 1);
    assert_eq!(budget.used(), 0);
    eprintln!(
        "receipt_bytes={} command_bytes={}",
        unit(),
        std::mem::size_of::<crate::sharded::ShardCommand>()
    );
}

#[tokio::test]
async fn invalid_closed_and_delivered_datagrams_release_their_owners() {
    use crate::{MemoryPacketDevice, ShardedNetstack};
    use weneed_netstack_proto::{ShardConfig, tcp::IpEndpoint, wire::ip::IpAddress};
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (left, right) = MemoryPacketDevice::channels(1);
        let mut sender =
            ShardedNetstack::from_devices(ShardConfig::default(), left).expect("sender");
        let mut receiver =
            ShardedNetstack::from_devices(ShardConfig::default(), right).expect("recipient");
        let from = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 41000);
        let to = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 41001);
        let output = sender.bind_udp_transparent().expect("transparent sender");
        let input = receiver.bind_udp(to).expect("UDP recipient");
        let owner = Arc::new(7_u8);
        let invalid = IpEndpoint::new(IpAddress::V4([0; 4]), 0);
        let baseline = sender.budget_snapshot().expect("sender budget").0;
        assert_eq!(
            output
                .send_from_retaining(invalid, to, Vec::new(), owner.clone())
                .expect_err("unusable source")
                .kind(),
            ErrorKind::AddrNotAvailable
        );
        assert_eq!(Arc::strong_count(&owner), 1);
        assert_eq!(sender.budget_snapshot().expect("returned").0, baseline);
        output
            .send_from_retaining(from, to, b"payload".to_vec(), owner.clone())
            .expect("valid submission");
        let (bytes, source) = input.recv_from().await.expect("delivery");
        assert_eq!(source, from);
        assert_eq!(&bytes[..], b"payload");
        drop(bytes);
        while Arc::strong_count(&owner) > 1 {
            tokio::task::yield_now().await;
        }
        drop(input);
        receiver.shutdown().await;
        sender.shutdown().await;
        assert_eq!(
            output
                .send_from_retaining(from, to, Vec::new(), owner.clone())
                .expect_err("stopped worker")
                .kind(),
            ErrorKind::BrokenPipe
        );
        drop(output);
        assert_eq!(Arc::strong_count(&owner), 1);
        assert_eq!(sender.budget_snapshot().expect("retired sender").0, 0);
        assert_eq!(receiver.budget_snapshot().expect("retired recipient").0, 0);
    })
    .await
    .expect("bounded retained datagram receipt");
}

#[test]
fn the_compact_submission_prepays_only_one_receipt_and_compacts_spare_capacity() {
    let owner = Arc::new(());
    let mut body = Vec::with_capacity(4096);
    body.extend_from_slice(b"abc");
    let frame = 144;
    let budget = MemoryGovernor::new(frame + unit());
    let over = Submission::new(&budget, frame + 1, vec![], owner.clone());
    assert!(matches!(over, Err(error) if error.kind() == ErrorKind::WouldBlock));
    assert_eq!(budget.used(), 0);
    let pending = Submission::new(&budget, frame, body, owner.clone()).expect("exact budget");
    assert_eq!(budget.used(), frame + unit());
    let (bytes, charge, receipt) = pending.split().expect("intact prepaid record");
    assert_eq!(&*bytes, b"abc");
    assert_eq!(Vec::from(bytes).capacity(), 3);
    assert_eq!(charge.reserved(), frame);
    drop(charge);
    assert_eq!(budget.used(), unit());
    assert_eq!(Arc::strong_count(&owner), 2);
    drop(receipt);
    assert_eq!(Arc::strong_count(&owner), 1);
    assert_eq!(budget.used(), 0);
}
