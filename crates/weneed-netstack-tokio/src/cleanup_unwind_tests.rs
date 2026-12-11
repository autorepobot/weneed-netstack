// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Regression probes for callback unwinds during public-handle cleanup.
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::task::{Context, Wake, Waker};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use weneed_netstack_proto::budget::MemoryGovernor;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint};
use weneed_netstack_proto::wire::IpAddress;
use crate::datagram::{Datagram, DatagramState, IcmpIngress, IcmpMetadata, UdpIngress};
use crate::device::DeviceMtu;
use crate::sharded::{NetifRouting, RegistrationTable, SharedRegistrations, ShardCommand};
use crate::stream_state::{AcceptState, StreamState};
use crate::{NetstackIcmpChannel, NetstackTcpListener, NetstackTcpStream, NetstackUdpChannel};

struct RefundTask(Arc<AtomicUsize>);
impl Wake for RefundTask {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
        std::panic::panic_any(73_u8);
    }
}

fn endpoints() -> (IpEndpoint, IpEndpoint) {
    (IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 5300),
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 40000))
}

fn arm_refund(governor: &MemoryGovernor) -> (weneed_netstack_proto::budget::MemoryCharge, Arc<AtomicUsize>) {
    let held = governor.try_charge(governor.available()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(RefundTask(Arc::clone(&calls))));
    assert!(governor.poll_release_wait(governor.new_waiter_id(), &mut Context::from_waker(&waker)).is_pending());
    (held, calls)
}

fn caught_refund(action: impl FnOnce(), calls: &AtomicUsize, outer: bool) {
    struct Cleanup<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Drop for Cleanup<F> {
        fn drop(&mut self) { self.0.take().unwrap()(); }
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let cleanup = Cleanup(Some(action));
        if outer { std::panic::panic_any(41_u8); }
        drop(cleanup);
    }));
    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), if outer { 41 } else { 73 });
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn udp_drop_unregisters_all_binding_modes_after_receive_refund_unwinds() {
    for (mode, outer) in (0..3).flat_map(|mode| [false, true].map(|outer| (mode, outer))) {
        let governor = MemoryGovernor::new(4096);
        let (local, remote) = endpoints();
        let state = Arc::new(DatagramState::with_capacity(&governor, 8));
        state.push(Datagram::new(UdpIngress { flow: FlowTuple::new(local, remote), worker: 0 }, Bytes::from_static(b"held")), Instant::now());
        let registrations = SharedRegistrations::default();
        {
            let mut entries = RegistrationTable::lock(&registrations);
            if mode == 0 { entries.udp.insert(local); }
            else { entries.udp_transparent = true; }
            if mode == 2 { entries.udp_transparent_shards.insert(0); }
        }
        let (worker, mut commands) = mpsc::unbounded_channel();
        let channel = NetstackUdpChannel {
            local, transparent: mode != 0, transparent_shard: (mode == 2).then_some(0),
            fragment_oversized_udp: false, state, workers: Arc::new(vec![worker]),
            worker_mtus: Arc::new(vec![DeviceMtu::new(None)]), governor: governor.clone(),
            registrations: Arc::clone(&registrations), routing: Arc::new(NetifRouting::wildcard(1)), worker_indices: vec![0],
        };
        let (held, calls) = arm_refund(&governor);
        caught_refund(|| drop(channel), &calls, outer);
        let entries = RegistrationTable::lock(&registrations);
        assert!(!entries.udp.contains(&local), "UDP endpoint leaked after refund unwind");
        assert!(!entries.udp_transparent, "transparent UDP registration leaked after refund unwind");
        assert!(entries.udp_transparent_shards.is_empty());
        drop(entries);
        let command = commands.try_recv().expect("worker unbind must still be published");
        assert!(matches!((mode, command), (0, ShardCommand::UdpUnbind { .. }) | (1 | 2, ShardCommand::UdpUnbindTransparent { .. })));
        drop(held);
        assert_eq!(governor.used(), 0);
    }
}

#[test]
fn icmp_drop_unregisters_after_receive_refund_unwinds() {
    for (transparent, outer) in [false, true].into_iter().flat_map(|transparent| [false, true].map(|outer| (transparent, outer))) {
        let governor = MemoryGovernor::new(4096);
        let (local, remote) = endpoints();
        let state = Arc::new(DatagramState::with_capacity(&governor, 8));
        let metadata = IcmpMetadata { source: remote, destination: local, message_type: 8,
            code: 0, rest_of_header: [0; 4], ttl: 64 };
        state.push(Datagram::new(IcmpIngress { metadata, worker: 0 }, Bytes::from_static(b"held")), Instant::now());
        let registrations = SharedRegistrations::default();
        RegistrationTable::lock(&registrations).icmp_transparent = transparent;
        let (worker, mut commands) = mpsc::unbounded_channel();
        let channel = NetstackIcmpChannel {
            local: local.address, transparent, state, workers: Arc::new(vec![worker]),
            worker_mtus: Arc::new(vec![DeviceMtu::new(None)]), governor: governor.clone(),
            registrations: Arc::clone(&registrations), routing: Arc::new(NetifRouting::wildcard(1)), worker_indices: vec![0],
        };
        let (held, calls) = arm_refund(&governor);
        caught_refund(|| drop(channel), &calls, outer);
        assert!(!RegistrationTable::lock(&registrations).icmp_transparent);
        let command = commands.try_recv().expect("worker ICMP unbind must still be published");
        assert!(matches!((transparent, command), (false, ShardCommand::IcmpUnbind { .. }) | (true, ShardCommand::IcmpUnbindTransparent { .. })));
        drop(held);
        assert_eq!(governor.used(), 0);
    }
}

#[test]
fn listener_drop_closes_entire_backlog_and_unregisters_after_refund_unwinds() {
    for (transparent, outer) in [false, true].into_iter().flat_map(|transparent| [false, true].map(|outer| (transparent, outer))) {
        let governor = MemoryGovernor::new(4096);
        let (local, remote) = endpoints();
        let state = Arc::new(AcceptState::default());
        for port in 40000..40002 {
            let flow = FlowTuple::new(local, IpEndpoint::new(remote.address, port));
            assert!(state.push(flow, 0, Arc::new(StreamState::new(&governor)), &governor));
        }
        let registrations = SharedRegistrations::default();
        {
            let mut entries = RegistrationTable::lock(&registrations);
            if transparent { entries.tcp_transparent = true; }
            else { entries.tcp.insert(local); }
        }
        let (worker, mut commands) = mpsc::unbounded_channel();
        let listener = NetstackTcpListener {
            endpoint: local, transparent, profile: TcpFingerprintProfile::default(), state,
            workers: Arc::new(vec![worker]), max_queued_write: 1024, governor: governor.clone(),
            registrations: Arc::clone(&registrations), worker_indices: vec![0],
        };
        let (held, calls) = arm_refund(&governor);
        caught_refund(|| drop(listener), &calls, outer);
        let mut closed = 0;
        let mut unbound = false;
        while let Ok(command) = commands.try_recv() {
            match command {
                ShardCommand::CloseUnclaimed { .. } => closed += 1,
                ShardCommand::Unlisten { .. } | ShardCommand::UnlistenTransparent { .. } => unbound = true,
                _ => panic!("unexpected cleanup command"),
            }
        }
        assert_eq!(closed, 2, "each unaccepted TCP flow must receive CloseUnclaimed");
        assert!(unbound);
        let entries = RegistrationTable::lock(&registrations);
        assert!(!entries.tcp.contains(&local));
        assert!(!entries.tcp_transparent);
        drop(entries);
        drop(held);
        assert_eq!(governor.used(), 0);
    }
}

struct RetiredTask(Arc<AtomicUsize>);
impl Wake for RetiredTask {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
}
impl Drop for RetiredTask {
    fn drop(&mut self) { std::panic::panic_any(73_u8); }
}

#[test]
fn stream_drop_detaches_and_withdraws_credit_after_waiter_destructor_unwinds() {
    let governor = MemoryGovernor::new(4096);
    let held = governor.try_charge(governor.limit()).unwrap();
    let (local, remote) = endpoints();
    let state = Arc::new(StreamState::new(&governor).with_credit_reclaim(true));
    let interest = state.lock().credit_interest.as_mut().unwrap().set(true);
    assert!(interest);
    assert_eq!(state.lock().credit_interest.as_mut().unwrap().take_update(), (false, true));
    let id = governor.new_waiter_id();
    let calls = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(RetiredTask(calls.clone())));
    assert!(governor.poll_release_wait(id, &mut Context::from_waker(&waker)).is_pending());
    drop(waker);
    let (commands, mut receiver) = mpsc::unbounded_channel();
    let stream = NetstackTcpStream {
        flow: FlowTuple::new(local, remote), generation: 123, state: Arc::clone(&state),
        commands, governor: governor.clone(), memory_wait: Some(id), max_queued_write: 1024,
        bulk_write_limit: 0, shutdown: false, consumed_since_notify: 3,
        read_backpressured: false, peer_eof: false,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(stream)));
    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert!(matches!(receiver.try_recv(), Ok(ShardCommand::UpdateWriteCredit(_))));
    assert!(matches!(receiver.try_recv(), Ok(ShardCommand::Detach { generation: 123, consume: true, .. })));
    assert_eq!(state.lock().credit_interest.as_mut().unwrap().take_update(), (true, false));
    drop(held);
    assert_eq!(governor.used(), 0);
}

struct ModelTask {
    calls: Arc<AtomicUsize>,
    unwind: bool,
}
impl Wake for ModelTask {
    fn wake(self: Arc<Self>) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert!(!self.unwind, "seeded cleanup callback");
    }
}

struct Random(u64);
impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((value ^ (value >> 31)) % u64::try_from(bound).unwrap()).unwrap()
    }
}

fn seeded_handle(kind: usize, ports: &[u16], governor: &MemoryGovernor,
    registrations: &SharedRegistrations, worker: mpsc::UnboundedSender<ShardCommand>,
) -> Box<dyn FnOnce()> {
    let (local, remote) = endpoints();
    let workers = Arc::new(vec![worker]);
    let worker_mtus = Arc::new(vec![DeviceMtu::new(None)]);
    let routing = Arc::new(NetifRouting::wildcard(1));
    if kind <= 2 {
        let state = Arc::new(DatagramState::with_capacity(governor, ports.len()));
        for &port in ports {
            let ingress = UdpIngress { flow: FlowTuple::new(local, IpEndpoint::new(remote.address, port)), worker: 0 };
            state.push(Datagram::new(ingress, Bytes::from(vec![1; usize::from(port % 257)])), Instant::now());
        }
        {
            let mut entries = RegistrationTable::lock(registrations);
            if kind == 0 { entries.udp.insert(local); }
            else { entries.udp_transparent = true; }
            if kind == 2 { entries.udp_transparent_shards.insert(0); }
        }
        let channel = NetstackUdpChannel {
            local, transparent: kind != 0, transparent_shard: (kind == 2).then_some(0),
            fragment_oversized_udp: false, state, workers, worker_mtus, governor: governor.clone(),
            registrations: registrations.clone(), routing, worker_indices: vec![0],
        };
        Box::new(move || drop(channel))
    } else if kind <= 4 {
        let state = Arc::new(DatagramState::with_capacity(governor, ports.len()));
        for &port in ports {
            let metadata = IcmpMetadata { source: remote, destination: local, message_type: 8,
                code: 0, rest_of_header: [0; 4], ttl: 64 };
            state.push(Datagram::new(IcmpIngress { metadata, worker: 0 }, Bytes::from(vec![2; usize::from(port % 257)])), Instant::now());
        }
        RegistrationTable::lock(registrations).icmp_transparent = kind == 4;
        let channel = NetstackIcmpChannel {
            local: local.address, transparent: kind == 4, state, workers, worker_mtus, governor: governor.clone(),
            registrations: registrations.clone(), routing, worker_indices: vec![0],
        };
        Box::new(move || drop(channel))
    } else {
        let state = Arc::new(AcceptState::default());
        for &port in ports {
            let flow = FlowTuple::new(local, IpEndpoint::new(remote.address, port));
            assert!(state.push(flow, 0, Arc::new(StreamState::new(governor)), governor));
        }
        {
            let mut entries = RegistrationTable::lock(registrations);
            if kind == 6 { entries.tcp_transparent = true; }
            else { entries.tcp.insert(local); }
        }
        let listener = NetstackTcpListener {
            endpoint: local, transparent: kind == 6, profile: TcpFingerprintProfile::default(), state,
            workers, max_queued_write: 1024, governor: governor.clone(),
            registrations: registrations.clone(), worker_indices: vec![0],
        };
        Box::new(move || drop(listener))
    }
}

#[test]
fn seeded_handle_cleanup_model() {
    let seed = std::env::var("AUDIT_SEED").map_or(0xb685_d4ce_bf71_0392, |text| {
        text.strip_prefix("0x").map_or_else(|| text.parse().unwrap(), |hex| u64::from_str_radix(hex, 16).unwrap())
    });
    let mut random = Random(seed ^ 0x5ff3_acbd_72d9_0061);
    let mut modes = (0..7).collect::<Vec<_>>();
    for index in (1..modes.len()).rev() { modes.swap(index, random.below(index + 1)); }
    for kind in modes {
        let governor = MemoryGovernor::new(65536);
        let registrations = SharedRegistrations::default();
        let depth = 1 + random.below(24);
        let mut ports = (0..depth).map(|index| 40000 + u16::try_from(index).unwrap()).collect::<Vec<_>>();
        for index in (1..depth).rev() { ports.swap(index, random.below(index + 1)); }
        let (worker, mut commands) = mpsc::unbounded_channel();
        let cleanup = seeded_handle(kind, &ports, &governor, &registrations, worker);
        let held = governor.try_charge(governor.available()).unwrap();
        let waiter_count = 1 + random.below(12);
        let mut expected_panic = false;
        let mut observers = Vec::new();
        for _ in 0..waiter_count {
            let calls = Arc::new(AtomicUsize::new(0));
            let unwind = random.below(3) == 0;
            let cancel = random.below(4) == 0;
            let waker = Waker::from(Arc::new(ModelTask { calls: calls.clone(), unwind }));
            let id = governor.new_waiter_id();
            assert!(governor.poll_release_wait(id, &mut Context::from_waker(&waker)).is_pending());
            if cancel { governor.cancel_release_wait(id); }
            expected_panic |= unwind && !cancel;
            observers.push((calls, cancel));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup));
        assert_eq!(result.is_err(), expected_panic, "seed={seed} mode={kind}");
        for (calls, cancelled) in observers {
            assert_eq!(calls.load(Ordering::Relaxed), usize::from(!cancelled), "seed={seed} mode={kind}");
        }
        let mut closed = Vec::new();
        let mut unbinds = 0;
        while let Ok(command) = commands.try_recv() {
            match command {
                ShardCommand::CloseUnclaimed { flow, .. } => closed.push(flow.remote.port),
                ShardCommand::UdpUnbind { .. } | ShardCommand::UdpUnbindTransparent { .. }
                | ShardCommand::IcmpUnbind { .. } | ShardCommand::IcmpUnbindTransparent { .. }
                | ShardCommand::Unlisten { .. } | ShardCommand::UnlistenTransparent { .. } => unbinds += 1,
                _ => panic!("unexpected seeded cleanup command"),
            }
        }
        assert_eq!(unbinds, 1, "seed={seed} mode={kind}");
        if kind >= 5 { assert_eq!(closed, ports, "backlog cancellation must preserve FIFO"); }
        else { assert_eq!(closed, [] as [u16; 0]); }
        let entries = RegistrationTable::lock(&registrations);
        assert!(entries.tcp.is_empty() && entries.udp.is_empty() && entries.udp_transparent_shards.is_empty());
        assert!(!entries.tcp_transparent && !entries.udp_transparent && !entries.icmp_transparent);
        drop(entries);
        drop(held);
        assert_eq!(governor.used(), 0, "seed={seed} mode={kind}");
    }
}
