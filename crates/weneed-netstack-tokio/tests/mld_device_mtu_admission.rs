// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify `ICMPv6` transport admission at the actual device MTU.
use bytes::Bytes;
use std::{io, sync::Arc, time::Duration};
use tokio::sync::Notify;
use weneed_netstack_proto::{ShardConfig, wire::ip::IpAddress};
use weneed_netstack_tokio::{MemoryPacketDevice, PacketBatch, PacketDevice, ShardedNetstack};

struct Capped {
    device: MemoryPacketDevice,
    mtu: u16,
}
impl PacketDevice for Capped {
    fn mtu(&self) -> Option<u16> { Some(self.mtu) }
    fn rx_notifier(&self) -> Option<Arc<Notify>> { self.device.rx_notifier() }
    fn recv_batch(&mut self, frames: &mut PacketBatch) -> io::Result<usize> { self.device.recv_batch(frames) }
    fn send_batch(&mut self, frames: &mut PacketBatch) -> io::Result<usize> { self.device.send_batch(frames) }
}

fn records(source_counts: &[u8]) -> Vec<u8> {
    let mut records = Vec::new();
    for (index, &count) in source_counts.iter().enumerate() {
        let group = u16::try_from(index + 1).unwrap();
        records.extend_from_slice(&[4, 0, 0, count]);
        records.extend_from_slice(&std::net::Ipv6Addr::new(0xff02,0,0,0,0,0,1,group).octets());
        for n in 1..=count {
            records.extend_from_slice(&std::net::Ipv6Addr::new(0x2001,0xdb8,0,0,0,0,0,u16::from(n)).octets());
        }
    }
    records
}

#[tokio::test(flavor = "current_thread")]
async fn mld_admission_includes_the_router_alert_at_the_device_mtu() {
    let (device, mut peers) = MemoryPacketDevice::channels(1);
    let mut peer = peers.pop().unwrap();
    let ready = peer.rx_notifier().unwrap();
    let dev = Capped { device: device.into_iter().next().unwrap(), mtu: 1280 };
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![dev]).unwrap();
    let src = IpAddress::V6(std::net::Ipv6Addr::new(0xfe80,0,0,0,0,0,0,1).octets());
    let dst = IpAddress::V6(std::net::Ipv6Addr::new(0xff02,0,0,0,0,0,0,0x16).octets());
    // 2 groups and 74 IPv6 sources fill a 1,280-byte report. 3 groups and
    // 73 sources form a 1,284-byte report; both have zero auxiliary words.
    let record = records(&[37, 37]);
    let larger = records(&[25, 24, 24]);
    assert_eq!((record.len(), larger.len()), (1224, 1228));
    let too_large = stack.send_icmp_from(src, dst, 143, 0, [0,0,0,3], larger.into());
    println!("1284-byte MLD Report admission at MTU 1280: {too_large:?}");
    assert_eq!(too_large.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    stack.send_icmp_from(src, dst, 143, 0, [0,0,0,2], Bytes::from(record)).unwrap();
    let mut out = PacketBatch::with_capacity(2);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if peer.recv_batch(&mut out).unwrap() != 0 { break; }
            ready.notified().await;
        }
    }).await.unwrap();
    let wire = out.pop().unwrap().bytes;
    assert_eq!((wire.len(), wire[6], wire[7]), (1280, 0, 1));
    assert_eq!(&wire[40..46], &[58,0,5,2,0,0]);
    assert!(out.is_empty());
    stack.shutdown().await;
}
