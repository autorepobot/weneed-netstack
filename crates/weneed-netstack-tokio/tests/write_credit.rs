#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Duration;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_netstack_proto::{IpEndpoint, ShardConfig, budget::NetstackBudgetConfig, fingerprint::TcpFingerprintProfile};
use weneed_netstack_proto::wire::{IpAddress, ip::write_ipv4_fragment, transport::write_udp};
use weneed_netstack_tokio::{MemoryPacketDevice, NetifDevice, NetifId, Packet, PacketBatch, PacketDevice, ShardedNetstack};

fn address(host: u8) -> IpAddress { IpAddress::V4([192, 0, 2, host]) }

async fn settle() {
    for _ in 0..16 { tokio::task::yield_now().await; }
}

fn queue_udp(device: &mut MemoryPacketDevice, size: usize, id: u16) {
    let data = write_udp(address(203), address(13), 55001, 55002, &vec![7; size]).unwrap();
    let wire = write_ipv4_fragment([192, 0, 2, 203], [192, 0, 2, 13], id, 17, 0, false, &data).unwrap();
    let mut batch = PacketBatch::with_capacity(1);
    assert!(batch.push(Packet::new(Bytes::from(wire))));
    assert_eq!(device.send_batch(&mut batch).unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn half_closed_writer_can_use_idle_credit_from_a_different_interface() {
    const LIMIT: usize = 65_536;
    let config = ShardConfig { budget: NetstackBudgetConfig {
        max_total_memory_bytes: LIMIT, ..NetstackBudgetConfig::mobile()
    }, ..ShardConfig::default() };
    let (mut far, near) = MemoryPacketDevice::channels(3);
    let mut udp_device = far.pop().unwrap();
    let devices = |list: Vec<MemoryPacketDevice>, base: u8| list.into_iter().zip(base..).map(|(dev, host)| {
        NetifDevice::new(NetifId(u64::from(host)), vec![address(host)], dev)
    }).collect();
    let mut client = ShardedNetstack::from_netifs(config, devices(near, 11)).unwrap();
    let mut peer = ShardedNetstack::from_netifs(ShardConfig::default(), devices(far, 201)).unwrap();
    let udp = client.bind_udp(IpEndpoint::new(address(13), 55002)).unwrap();
    let mut flows = Vec::new();
    for host in [11, 12] {
        let local = IpEndpoint::new(address(host), 42422);
        let remote = IpEndpoint::new(address(host + 190), 443);
        let listener = peer.listen(remote, TcpFingerprintProfile::default()).unwrap();
        let (stream, accepted) = tokio::join!(client.connect(local, remote, TcpFingerprintProfile::default()), listener.accept());
        flows.push((stream.unwrap(), accepted.unwrap()));
    }
    let (mut writer, mut reader) = flows.pop().unwrap();
    reader.shutdown().await.unwrap();
    assert_eq!(writer.read(&mut [0; 1]).await.unwrap(), 0); // CLOSE-WAIT cannot donate its own reservation.
    settle().await;
    tokio::time::advance(Duration::from_millis(350)).await;
    settle().await;
    tokio::time::advance(Duration::from_secs(7)).await;
    settle().await;
    let base = client.budget_snapshot().unwrap().0;
    queue_udp(&mut udp_device, 100, 1);
    settle().await;
    let overhead = client.budget_snapshot().unwrap().0 - base - 100;
    let tail = LIMIT - base - 100 - 2 * overhead - 64;
    queue_udp(&mut udp_device, tail, 2);
    settle().await;
    assert_eq!(LIMIT - client.budget_snapshot().unwrap().0, 64);
    tokio::time::timeout(Duration::from_secs(3), writer.write_all(b"q")).await.unwrap().unwrap();
    let mut received = [0];
    reader.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"q");
    for expected in [100, tail] {
        let (bytes, _) = udp.recv_from().await.unwrap();
        assert_eq!(bytes.len(), expected);
        assert!(bytes.iter().all(|&b| b == 7));
    }
    drop((flows, writer, reader, udp));
    client.shutdown().await;
    peer.shutdown().await;
    assert_eq!(client.budget_snapshot().unwrap().0, 0);
}
