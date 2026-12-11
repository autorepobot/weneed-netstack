#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use bytes::Bytes;
use std::io::Result;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use weneed_netstack_proto::{IpEndpoint, ShardConfig, wire::IpAddress};
use weneed_netstack_tokio::{NetifDevice, NetifId, PacketBatch, PacketDevice, ShardedNetstack};

struct Queue {
    limit: Arc<AtomicU16>,
    change: Arc<Notify>,
    read: Arc<Notify>,
    armed: Arc<Notify>,
    sizes: Arc<Mutex<Vec<usize>>>,
    samples: Arc<AtomicUsize>,
}
impl PacketDevice for Queue {
    fn mtu(&self) -> Option<u16> {
        self.samples.fetch_add(1, Ordering::Relaxed);
        Some(self.limit.load(Ordering::Acquire))
    }
    fn mtu_notifier(&self) -> Option<Arc<Notify>> {
        Some(self.change.clone())
    }
    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        self.armed.notify_one();
        Some(self.read.clone())
    }
    fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> {
        Ok(0)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let count = batch.len();
        self.sizes
            .lock()
            .unwrap()
            .extend(batch.drain().map(|packet| packet.bytes.len()));
        Ok(count)
    }
}

fn address(ipv6: bool, id: u8) -> IpAddress {
    if ipv6 {
        let mut bytes = [0; 16];
        bytes[0] = 0x20;
        bytes[1] = 1;
        bytes[15] = id;
        IpAddress::V6(bytes)
    } else {
        IpAddress::V4([192, 0, 2, id])
    }
}

#[tokio::test]
async fn separate_command_queues_observe_one_physical_mtu_edge_before_large_batch_handoff() {
    let mut observations = Vec::new();
    for trial in 0..12 {
        observations.extend(observe(trial).await);
    }
    assert!(
        observations
            .iter()
            .all(|(actual, expected)| actual == expected),
        "{observations:?}"
    );
}

async fn observe(trial: usize) -> [(usize, usize); 2] {
    let same_netif = trial.is_multiple_of(2);
    let v6 = trial & 2 != 0;
    let reduced = match trial / 4 {
        0 => [true, true],
        1 => [true, false],
        _ => [false, false],
    };
    let limits = [
        Arc::new(AtomicU16::new(1500)),
        Arc::new(AtomicU16::new(1500)),
    ];
    let change = Arc::new(Notify::new());
    let armed = [Arc::new(Notify::new()), Arc::new(Notify::new())];
    let samples = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    let sizes = [
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    ];
    let local = [address(v6, 1), address(v6, 2)];
    let dst = IpEndpoint::new(address(v6, 9), 50000);
    let devices = (0..2)
        .map(|i| {
            let group = if same_netif {
                1
            } else {
                u64::try_from(i + 1).unwrap()
            };
            NetifDevice::new(
                NetifId(group),
                vec![local[i]],
                Queue {
                    limit: limits[i].clone(),
                    change: change.clone(),
                    read: Arc::new(Notify::new()),
                    armed: armed[i].clone(),
                    sizes: sizes[i].clone(),
                    samples: samples[i].clone(),
                },
            )
        })
        .collect();
    let mut stack = ShardedNetstack::from_netifs(
        ShardConfig {
            fragment_oversized_udp: false,
            ..ShardConfig::default()
        },
        devices,
    )
    .unwrap();
    stack.active_flow_count().await.unwrap();
    for a in &armed {
        tokio::time::timeout(std::time::Duration::from_secs(2), a.notified())
            .await
            .unwrap();
    }
    let large = Bytes::from(vec![42; 1400]);
    let flow = |i: u16| IpEndpoint::new(local[usize::from(i % 2)], 48000 + i);
    assert_eq!(
        stack
            .send_udp_from_batch((0..256).map(|i| (flow(i), dst, large.clone())))
            .unwrap(),
        256
    );
    for (limit, changed) in limits.iter().zip(reduced) {
        if changed {
            limit.store(1280, Ordering::Release);
        }
    }
    if reduced.into_iter().any(|x| x) {
        change.notify_one();
    }
    assert_eq!(
        stack
            .send_udp_from_batch((0..256).map(|i| (flow(i), dst, Bytes::from_static(b"next"))))
            .unwrap(),
        256
    );
    stack.active_flow_count().await.unwrap();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    stack.shutdown().await;
    let counts = measured_lengths(&sizes, v6);
    assert_eq!(counts[0].0 + counts[1].0, 256);
    for counter in &samples {
        assert!(
            counter.load(Ordering::Relaxed) < 32,
            "do not resample for every frame in the batch"
        );
    }
    println!(
        "trial={trial} same_netif={same_netif} ipv6={v6} reduced={reduced:?} short_large={counts:?}"
    );
    std::array::from_fn(|i| (counts[i].1, if reduced[i] { 0 } else { counts[i].0 }))
}

fn measured_lengths(sizes: &[Arc<Mutex<Vec<usize>>>; 2], v6: bool) -> [(usize, usize); 2] {
    let short_size = if v6 { 52 } else { 32 };
    std::array::from_fn(|i| {
        let sent = sizes[i].lock().unwrap();
        let small = sent.iter().filter(|&&len| len == short_size).count();
        let large = sent.iter().filter(|&&len| len == short_size + 1396).count();
        assert!(small > 0);
        assert_eq!(small + large, sent.len());
        (small, large)
    })
}
