// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::MemoryPacketDevice;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

fn endpoint(last: u8, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V4([192, 0, 2, last]), port)
}

#[tokio::test]
async fn reply_metadata_is_scoped_to_the_stack_that_captured_it() {
    let (left, right) = MemoryPacketDevice::channels(1);
    let mut first = ShardedNetstack::from_devices(ShardConfig::default(), left).unwrap();
    let mut peer = ShardedNetstack::from_devices(ShardConfig::default(), right).unwrap();
    let capture = first.bind_udp_transparent().unwrap();
    let peer_ep = endpoint(2, 43210);
    let local_ep = endpoint(1, 5353);
    let client = peer.bind_udp(peer_ep).unwrap();
    client.send_to(local_ep, Bytes::from_static(b"query")).unwrap();
    let (_, meta) = capture.recv_with_meta().await.unwrap();
    assert_eq!(meta.ingress_queue_index(), 0);
    let same_stack = first.bind_udp(endpoint(1, 44000)).unwrap();
    same_stack.reply_batch([(meta, Bytes::from_static(b"answer"))]).unwrap();
    assert_eq!(client.recv_with_destination().await.unwrap(), (Bytes::from_static(b"answer"), local_ep, peer_ep));
    drop((same_stack, capture));
    first.shutdown().await;

    let (new_device, _opposite) = MemoryPacketDevice::channels(1);
    let mut next = ShardedNetstack::from_devices(ShardConfig::default(), new_device).unwrap();
    let new_channel = next.bind_udp_transparent().unwrap();
    assert_eq!(new_channel.reply(meta, Bytes::new()).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(new_channel.reply_batch([(meta, Bytes::new())]).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(next.governor.used(), 0);
    next.shutdown().await;
    peer.shutdown().await;
}

#[test]
fn limited_send_budget_stops_polling_a_lazy_batch_and_releases_staging() {
    let (worker, mut queued) = mpsc::unbounded_channel();
    let workers = [worker];
    let governor = MemoryGovernor::new(2048);
    let mtus = [DeviceMtu::new(None)];
    let routing = NetifRouting::wildcard(1);
    let context = DatagramSendContext { workers: &workers, worker_mtus: &mtus, governor: &governor,
        routing: &routing, fragment_oversized_udp: false };
    let count = AtomicUsize::new(0);
    let requests = (0..128).map(|_| {
        count.fetch_add(1, Ordering::Relaxed);
        (endpoint(1, 12345), endpoint(2, 53), Bytes::from(vec![0; 512]))
    });
    assert_eq!(send_udp_datagram_batch(context, requests).unwrap_err().kind(), ErrorKind::WouldBlock);
    assert!(count.load(Ordering::Relaxed) <= 4, "batch was exhausted before consulting the governor");
    assert_eq!(governor.used(), 0);
    assert!(queued.try_recv().is_err());
}

struct CloseReceiver(Mutex<mpsc::UnboundedReceiver<ShardCommand>>);
impl Wake for CloseReceiver {
    fn wake(self: Arc<Self>) { self.0.lock().unwrap().close(); }
}

#[tokio::test]
async fn a_late_worker_close_never_publishes_a_udp_batch_prefix() {
    let (devices, mut peers) = MemoryPacketDevice::channels(1);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let (first, mut first_rx) = mpsc::unbounded_channel();
    let (second, second_rx) = mpsc::unbounded_channel();
    let closer = Waker::from(Arc::new(CloseReceiver(Mutex::new(second_rx))));
    assert!(first_rx.poll_recv(&mut Context::from_waker(&closer)).is_pending());
    let workers = [first, second];
    let worker_mtus = [DeviceMtu::new(None), DeviceMtu::new(None)];
    let routing = NetifRouting::wildcard(2);
    let context = DatagramSendContext { workers: &workers, worker_mtus: &worker_mtus, governor: &stack.governor,
        routing: &routing, fragment_oversized_udp: false };
    let local = endpoint(1, 12345);
    let requests = (0..2).map(|index| {
        let remote = (1024..u16::MAX).map(|p| endpoint(2, p))
            .find(|&ep| worker_index(FlowTuple::new(local, ep), 2) == index).unwrap();
        (local, remote, Bytes::from_static(b"batch"))
    });
    assert_eq!(send_udp_datagram_batch(context, requests).unwrap_err().kind(), ErrorKind::BrokenPipe);
    let usage_at_return = stack.governor.used();
    // Deliver any earlier submitted mailbox entry to a real worker on the same governor.
    if let Ok(pending) = first_rx.try_recv() { assert!(stack.workers[0].send(pending).is_ok()); }
    stack.active_flow_count().await.unwrap();
    stack.active_flow_count().await.unwrap();
    let mut wire = PacketBatch::with_capacity(4);
    assert_eq!(peers[0].recv_batch(&mut wire).unwrap(), 0, "failed batch emitted a prefix");
    assert_eq!(usage_at_return, 0);
    stack.shutdown().await;
}

#[tokio::test]
async fn a_known_stopped_sibling_leaves_no_registration_commands() {
    let (devices, _peers) = MemoryPacketDevice::channels(2);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let (first, first_rx) = mpsc::unbounded_channel();
    let (second, second_rx) = mpsc::unbounded_channel();
    drop(second_rx);
    let active = std::mem::replace(&mut stack.workers, Arc::new(vec![first, second]));
    let wildcard = IpEndpoint::new(IpAddress::V4([0; 4]), 53);
    let mut queued = Vec::new();
    for _ in 0..2 {
        for operation in 0..7 {
            let error = match operation {
                0 => stack.bind_udp_transparent_sharded().err(),
                1 => stack.bind_udp_transparent().err(),
                2 => stack.bind_udp(wildcard).err(),
                3 => stack.bind_icmp_transparent().err(),
                4 => stack.bind_icmp(wildcard.address).err(),
                5 => stack.listen_transparent(TcpFingerprintProfile::default()).err(),
                _ => stack.listen(wildcard, TcpFingerprintProfile::default()).err(),
            };
            assert_eq!(error.unwrap().kind(), ErrorKind::BrokenPipe);
            queued.push(first_rx.len());
        }
    }
    assert_eq!(queued, [0; 14], "failed retries added entries to the first mailbox");
    stack.workers = active;
    stack.shutdown().await;
}

#[tokio::test]
async fn failed_transparent_shard_bind_never_commits_a_provisional_queue() {
    let (devices, _peers) = MemoryPacketDevice::channels(2);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let (first, mut first_rx) = mpsc::unbounded_channel();
    let (second, second_rx) = mpsc::unbounded_channel();
    let closer = Waker::from(Arc::new(CloseReceiver(Mutex::new(second_rx))));
    assert!(first_rx.poll_recv(&mut Context::from_waker(&closer)).is_pending());
    let active = std::mem::replace(&mut stack.workers, Arc::new(vec![first, second]));
    let result = stack.bind_udp_transparent_sharded();
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::BrokenPipe));
    let ShardCommand::UdpBindTransparent { state, .. } = first_rx.try_recv().unwrap() else {
        panic!("expected a provisional transparent registration")
    };
    assert!(!state.lock().registration_committed);
    drop(state);
    stack.workers = active;
    let channels = stack.bind_udp_transparent_sharded().unwrap();
    assert_eq!(channels.len(), 2);
    let mut channels = channels;
    drop(channels.pop());
    assert!(matches!(stack.bind_udp_transparent(), Err(e) if e.kind() == ErrorKind::AddrInUse));
    drop(channels);
    assert!(stack.bind_udp_transparent().is_ok());
    stack.shutdown().await;
}

#[test]
fn a_stopped_udp_worker_releases_its_bucket_with_an_unpolled_sibling() {
    let (first, first_rx) = mpsc::unbounded_channel();
    let (second, second_rx) = mpsc::unbounded_channel();
    let workers = [first, second];
    let mtus = [DeviceMtu::new(None), DeviceMtu::new(None)];
    let routing = NetifRouting::wildcard(2);
    let governor = MemoryGovernor::new(64 * 1024);
    let context = DatagramSendContext { workers: &workers, worker_mtus: &mtus, governor: &governor,
        routing: &routing, fragment_oversized_udp: false };
    let local = endpoint(1, 12345);
    let requests = (0..2).map(|index| {
        let remote = (1024..u16::MAX).map(|p| endpoint(2, p))
            .find(|&ep| worker_index(FlowTuple::new(local, ep), 2) == index).unwrap();
        (local, remote, Bytes::from_static(b"app"))
    });
    assert_eq!(send_udp_datagram_batch(context, requests).unwrap(), 2);
    let both = governor.used();
    assert!(both > 0);
    drop(second_rx);
    assert_eq!(governor.used(), both / 2);
    drop(first_rx);
    assert_eq!(governor.used(), 0);
}

#[test]
fn chunked_batch_refunds_spare_credit_on_variable_sizes_and_short_iterator() {
    struct OverHintIter<I> {
        inner: I,
        claimed: usize,
    }
    impl<I: Iterator> Iterator for OverHintIter<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> { self.inner.next() }
        fn size_hint(&self) -> (usize, Option<usize>) { (self.claimed, Some(self.claimed)) }
    }

    let (worker, mut rx) = mpsc::unbounded_channel();
    let workers = [worker];
    let mtus = [DeviceMtu::new(None)];
    let routing = NetifRouting::wildcard(1);
    let governor = MemoryGovernor::new(1 << 20);
    let context = DatagramSendContext {
        workers: &workers, worker_mtus: &mtus, governor: &governor, routing: &routing, fragment_oversized_udp: false,
    };
    let items = vec![
        (endpoint(1, 12345), endpoint(2, 53), Bytes::from(vec![0xaa; 1000])),
        (endpoint(1, 12345), endpoint(2, 53), Bytes::from(vec![0xbb; 16])),
    ];
    let iter = OverHintIter { inner: items.into_iter(), claimed: 32 };
    assert_eq!(send_udp_datagram_batch(context, iter).unwrap(), 2);
    let used_after_send = governor.used();
    let max_expected = std::mem::size_of::<ShardCommand>()
        + 2 * std::mem::size_of::<(FlowTuple, Bytes)>()
        + (1000 + NetstackShard::DATAGRAM_SEND_OVERHEAD)
        + (16 + NetstackShard::DATAGRAM_SEND_OVERHEAD);
    assert!(
        used_after_send <= max_expected,
        "spare payload credit was not refunded: used={used_after_send}, max_expected={max_expected}"
    );
    drop(rx.try_recv().unwrap());
    assert_eq!(governor.used(), 0);
}

#[test]
fn published_batch_handles_six_workers_with_independent_release_and_late_close() {
    let mut senders = Vec::new();
    let mut receivers = Vec::new();
    for _ in 0..6 {
        let (tx, rx) = mpsc::unbounded_channel();
        senders.push(tx);
        receivers.push(rx);
    }
    let mtus: Vec<_> = (0..6).map(|_| DeviceMtu::new(None)).collect();
    let routing = NetifRouting::wildcard(6);
    let governor = MemoryGovernor::new(128 * 1024);
    let context = DatagramSendContext {
        workers: &senders, worker_mtus: &mtus, governor: &governor, routing: &routing, fragment_oversized_udp: false,
    };
    let local = endpoint(1, 20000);
    let requests = (0..6).map(|target| {
        let remote = (1024..u16::MAX).map(|p| endpoint(2, p))
            .find(|&ep| worker_index(FlowTuple::new(local, ep), 6) == target).unwrap();
        (local, remote, Bytes::from_static(b"six-shard"))
    });
    assert_eq!(send_udp_datagram_batch(context, requests).unwrap(), 6);
    let total = governor.used();
    assert!(total > 0);
    let per_worker = total / 6;
    assert_eq!(per_worker * 6, total);
    // Drop receiver 5 without polling 0..5 -> its bucket frees immediately.
    drop(receivers.pop());
    assert_eq!(governor.used(), per_worker * 5);
    // Poll receiver 0 cleanly -> consumes its batch and frees its bucket without double-locking.
    let ShardCommand::UdpSendBatch(cmd) = receivers[0].try_recv().unwrap() else { panic!("expected batch") };
    let batch = cmd.into_batch().unwrap();
    assert_eq!(batch.packets.len(), 1);
    drop(batch);
    assert_eq!(governor.used(), per_worker * 4);
    drop(receivers);
    assert_eq!(governor.used(), 0);
}

struct DropReceiver(Mutex<Option<mpsc::UnboundedReceiver<ShardCommand>>>);
impl Wake for DropReceiver {
    fn wake(self: Arc<Self>) { drop(self.0.lock().unwrap().take()); }
}

#[test]
fn synchronous_receiver_drop_inside_waker_does_not_deadlock_or_leak() {
    let (first, mut first_rx) = mpsc::unbounded_channel();
    let (second, second_rx) = mpsc::unbounded_channel();
    let dropper = Arc::new(DropReceiver(Mutex::new(None)));
    let waker = Waker::from(Arc::clone(&dropper));
    assert!(first_rx.poll_recv(&mut Context::from_waker(&waker)).is_pending());
    *dropper.0.lock().unwrap() = Some(first_rx);
    let workers = [first, second];
    let mtus = [DeviceMtu::new(None), DeviceMtu::new(None)];
    let routing = NetifRouting::wildcard(2);
    let governor = MemoryGovernor::new(64 * 1024);
    let context = DatagramSendContext {
        workers: &workers, worker_mtus: &mtus, governor: &governor, routing: &routing, fragment_oversized_udp: false,
    };
    let local = endpoint(1, 21000);
    let requests = (0..2).map(|target| {
        let remote = (1024..u16::MAX).map(|p| endpoint(2, p))
            .find(|&ep| worker_index(FlowTuple::new(local, ep), 2) == target).unwrap();
        (local, remote, Bytes::from_static(b"sync-drop"))
    });
    assert_eq!(send_udp_datagram_batch(context, requests).unwrap(), 2);
    // Worker 0's receiver was dropped synchronously during wake; only worker 1's bucket remains charged.
    let remaining = governor.used();
    assert!(remaining > 0);
    drop(second_rx);
    assert_eq!(governor.used(), 0);
}

#[test]
fn a_filtered_but_exactly_affordable_udp_batch_is_admitted() {
    let (worker, mut receiver) = mpsc::unbounded_channel();
    let workers = [worker];
    let mtus = [DeviceMtu::new(Some(1500))];
    let routing = NetifRouting::wildcard(1);
    let small = (endpoint(1, 12345), endpoint(2, 53), Bytes::from_static(b"q"));
    let big = (small.0, small.1, Bytes::from(vec![7; 1200]));
    let frame = |length| NetstackShard::udp_send_charge_bytes(small.0.address, length, Some(1500), false).unwrap();
    let limit = std::mem::size_of::<ShardCommand>() + 2 * std::mem::size_of::<(FlowTuple, Bytes)>()
        + frame(small.2.len()) + frame(big.2.len());
    let budget = MemoryGovernor::new(limit);
    let context = || DatagramSendContext {
        workers: &workers, worker_mtus: &mtus, governor: &budget, routing: &routing, fragment_oversized_udp: false,
    };
    let expected = (small.2.clone(), big.2.clone());
    let mut consume = || {
        let ShardCommand::UdpSendBatch(command) = receiver.try_recv().unwrap() else { panic!("expected batch") };
        let bucket = command.into_batch().unwrap();
        assert_eq!(bucket.packets.len(), 2);
        assert_eq!((&bucket.packets[0].1, &bucket.packets[1].1), (&expected.0, &expected.1));
        assert_eq!(budget.used(), limit);
        drop(bucket);
        assert_eq!(budget.used(), 0);
    };
    assert_eq!(send_udp_datagram_batch(context(), [small.clone(), big.clone()]).unwrap(), 2);
    consume();
    let filtered = [Some(small), None, Some(big), None].into_iter().flatten();
    assert_eq!(filtered.size_hint(), (0, Some(4)));
    assert_eq!(send_udp_datagram_batch(context(), filtered).unwrap(), 2);
    consume();
}

#[test]
fn exactly_sized_batch_fits_unevenly_distributed_routes() {
    let mut workers = Vec::new();
    let mut receivers = Vec::new();
    for _ in 0..2 {
        let (tx, rx) = mpsc::unbounded_channel();
        workers.push(tx);
        receivers.push(rx);
    }
    let mtus = [DeviceMtu::new(Some(1500)), DeviceMtu::new(Some(1500))];
    let routing = NetifRouting::wildcard(2);
    let local = endpoint(1, 12345);
    let required = NetstackShard::udp_send_charge_bytes(local.address, 32, Some(1500), false).unwrap();
    let limit = 2 * std::mem::size_of::<ShardCommand>() + 4 * (std::mem::size_of::<(FlowTuple, Bytes)>() + required);
    let budget = MemoryGovernor::new(limit);
    let context = || DatagramSendContext {
        workers: &workers, worker_mtus: &mtus, governor: &budget, routing: &routing, fragment_oversized_udp: false,
    };
    let packets = [0, 1, 1, 1].map(|target| {
        let remote = (1024..u16::MAX).map(|port| endpoint(2, port))
            .find(|&ep| worker_index(FlowTuple::new(local, ep), 2) == target).unwrap();
        (local, remote, Bytes::from(vec![0x71; 32]))
    });
    let mut drain = || {
        assert_eq!(budget.used(), limit);
        for (rx, expected) in receivers.iter_mut().zip([1, 3]) {
            let ShardCommand::UdpSendBatch(command) = rx.try_recv().unwrap() else { panic!("expected batch") };
            assert_eq!(command.into_batch().unwrap().packets.len(), expected);
        }
        assert_eq!(budget.used(), 0);
    };
    let mut source = packets.clone().into_iter();
    let unhinted = std::iter::from_fn(|| source.next());
    assert_eq!(send_udp_datagram_batch(context(), unhinted).unwrap(), 4);
    drain();
    assert_eq!(send_udp_datagram_batch(context(), packets).unwrap(), 4);
    drain();
}
