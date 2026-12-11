#![cfg(panic = "unwind")]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::future::Future;
use std::io::ErrorKind;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::task::{Context, Poll, Wake, Waker};
use weneed_netstack_proto::{IpEndpoint, ShardConfig, fingerprint::TcpFingerprintProfile, wire::IpAddress};
use weneed_netstack_tokio::{MemoryPacketDevice, ShardedNetstack};

struct ClosingWake {
    calls: Arc<AtomicUsize>,
    unwind: bool,
}
impl Wake for ClosingWake {
    fn wake(self: Arc<Self>) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        assert!(!self.unwind, "deterministic registration close callback unwind");
    }
}

async fn scenario(unwind: bool) {
    let (devices, _peers) = MemoryPacketDevice::channels(1);
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
    let channels = (12001..12005).map(|port| stack.bind_udp(
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port)).unwrap()).collect::<Vec<_>>();
    // This public FIFO query proves every bind command was installed by the worker.
    assert_eq!(stack.active_flow_count().await.unwrap(), 0);
    let calls = Arc::new(AtomicUsize::new(0));
    let callback = Waker::from(Arc::new(ClosingWake { calls: Arc::clone(&calls), unwind }));
    let mut receives = channels.iter().map(|channel| Box::pin(channel.recv_from())).collect::<Vec<_>>();
    for receive in &mut receives {
        assert!(receive.as_mut().poll(&mut Context::from_waker(&callback)).is_pending());
    }
    stack.shutdown().await;
    let closed = receives.iter_mut().map(|receive| {
        match receive.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Err(error)) => error.kind() == ErrorKind::BrokenPipe,
            Poll::Pending => false,
            Poll::Ready(Ok(_)) => panic!("software test sends no datagrams"),
        }
    }).collect::<Vec<_>>();
    let wake_calls = calls.load(Ordering::Acquire);
    let queue_count = channels.len();
    println!("unwind={unwind} registered={queue_count} closed={closed:?} wake_calls={wake_calls}");
    drop(receives);
    drop(channels);
    assert_eq!(closed, vec![true; queue_count], "every published receive registration must terminate when the only worker exits");
    assert_eq!(wake_calls, queue_count);
}

#[tokio::test]
async fn normal_shutdown_closes_all_public_udp_receivers() { scenario(false).await; }

#[tokio::test]
async fn callback_unwind_must_close_all_public_udp_receivers() { scenario(true).await; }

enum Registration {
    Tcp(weneed_netstack_tokio::NetstackTcpListener),
    Udp(weneed_netstack_tokio::NetstackUdpChannel),
    Icmp(weneed_netstack_tokio::NetstackIcmpChannel),
}

type Receive<'a> = std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + 'a>>;

impl Registration {
    fn receive(&self) -> Receive<'_> {
        match self {
            Self::Tcp(listener) => Box::pin(async { listener.accept().await.map(|_| ()) }),
            Self::Udp(channel) => Box::pin(async { channel.recv_from().await.map(|_| ()) }),
            Self::Icmp(channel) => Box::pin(async { channel.recv().await.map(|_| ()) }),
        }
    }
}

#[tokio::test]
async fn seeded_registration_shutdown_finishes_live_waiters_after_cancellation() {
    let mut random = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4438_4153_u64, |value| {
        u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
    });
    let mut next = || {
        random = random.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = random;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    };
    for case in 0..8 {
        let workers = usize::try_from(next() % 3 + 1).unwrap();
        let count = usize::try_from(next() % 10 + 3).unwrap();
        let (devices, _peers) = MemoryPacketDevice::channels(workers);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
        let mut registrations = Vec::new();
        let family_v6 = next() & 1 != 0;
        let rotation = usize::try_from(next() % 3).unwrap();
        for index in 0..count {
            let suffix = u8::try_from(index + 1).unwrap();
            let address = if family_v6 {
                let mut bytes = [0_u8; 16];
                bytes[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
                bytes[15] = suffix;
                IpAddress::V6(bytes)
            } else { IpAddress::V4([192, 0, 2, suffix]) };
            let endpoint = IpEndpoint::new(address, 12001 + u16::try_from(index).unwrap());
            registrations.push(match (index + rotation) % 3 {
                0 => Registration::Tcp(stack.listen(endpoint, TcpFingerprintProfile::default()).unwrap()),
                1 => Registration::Udp(stack.bind_udp(endpoint).unwrap()),
                _ => Registration::Icmp(stack.bind_icmp(address).unwrap()),
            });
        }
        assert_eq!(stack.active_flow_count().await.unwrap(), 0);
        let cancelled_calls = Arc::new(AtomicUsize::new(0));
        let cancelled = Waker::from(Arc::new(ClosingWake { calls: Arc::clone(&cancelled_calls), unwind: false }));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut receives = Vec::new();
        for registration in &registrations {
            if next() & 1 != 0 {
                let mut old = registration.receive();
                assert!(old.as_mut().poll(&mut Context::from_waker(&cancelled)).is_pending());
                drop(old);
            }
            let waker = Waker::from(Arc::new(ClosingWake {
                calls: Arc::clone(&calls), unwind: case == 0 || next() & 1 != 0,
            }));
            let mut receive = registration.receive();
            assert!(receive.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            receives.push(receive);
        }
        stack.shutdown().await;
        let closed = receives.iter_mut().map(|receive| matches!(
            receive.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::BrokenPipe
        )).collect::<Vec<_>>();
        drop(receives);
        drop(registrations);
        assert_eq!(closed, vec![true; count], "case={case} workers={workers}");
        assert_eq!(calls.load(Ordering::Acquire), count);
        assert_eq!(cancelled_calls.load(Ordering::Acquire), 0);
    }
}
