// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic audit cases. `AUDIT_SEED` selects data, lengths, queues and batch boundaries.
#![forbid(unsafe_code)]

use bytes::Bytes;
use std::future::Future;
use std::io::{ErrorKind, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, write_ip_packet};
use weneed_netstack_proto::wire::transport::{write_icmp, write_udp};
use weneed_netstack_proto::{IpEndpoint, ShardConfig};
use weneed_netstack_tokio::{Packet, PacketBatch, PacketDevice, PacketPartsBatch, ShardedNetstack};

struct Random(u64);

impl Random {
    fn new() -> Self {
        let seed = std::env::var("AUDIT_SEED").map_or(0x984b_53fe_7da2_610d, |text| {
            text.strip_prefix("0x").map_or_else(|| text.parse().unwrap(), |hex| u64::from_str_radix(hex, 16).unwrap())
        });
        Self(seed ^ 0x0675_9764_aa95_2f39)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(limit).unwrap()).unwrap()
    }

    fn bytes(&mut self, length: usize) -> Bytes {
        Bytes::from((0..length).map(|_| self.next().to_le_bytes()[0]).collect::<Vec<_>>())
    }
}

struct Signals {
    mtu: AtomicU16,
    changed: Arc<Notify>,
    readable: Arc<Notify>,
}

struct Device {
    signals: Arc<Signals>,
    incoming: mpsc::UnboundedReceiver<Packet>,
    outgoing: mpsc::UnboundedSender<Bytes>,
    prefix: usize,
    scatter: bool,
}

impl PacketDevice for Device {
    fn mtu(&self) -> Option<u16> { Some(self.signals.mtu.load(Ordering::Acquire)) }
    fn mtu_notifier(&self) -> Option<Arc<Notify>> { Some(self.signals.changed.clone()) }
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(self.signals.readable.clone()) }
    fn supports_send_parts(&self) -> bool { self.scatter }

    fn recv_batch(&mut self, output: &mut PacketBatch) -> Result<usize> {
        let mut count = 0;
        while output.remaining_capacity() != 0 {
            let Ok(packet) = self.incoming.try_recv() else { break };
            assert!(output.push(packet));
            count += 1;
        }
        Ok(count)
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let mut count = 0;
        while count < self.prefix {
            let Some(packet) = batch.pop() else { break };
            self.outgoing.send(packet.bytes).map_err(|_| ErrorKind::BrokenPipe)?;
            count += 1;
        }
        Ok(count)
    }

    fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
        let mut count = 0;
        while count < self.prefix {
            let Some(packet) = batch.pop() else { break };
            self.outgoing.send(packet.into_packet().bytes).map_err(|_| ErrorKind::BrokenPipe)?;
            count += 1;
        }
        Ok(count)
    }
}

fn device(random: &mut Random) -> (Device, Arc<Signals>, mpsc::UnboundedSender<Packet>, mpsc::UnboundedReceiver<Bytes>) {
    let signals = Arc::new(Signals { mtu: AtomicU16::new(1500), changed: Arc::new(Notify::new()), readable: Arc::new(Notify::new()) });
    let (input, incoming) = mpsc::unbounded_channel();
    let (outgoing, output) = mpsc::unbounded_channel();
    (Device { signals: signals.clone(), incoming, outgoing, prefix: 1 + random.below(7), scatter: random.below(2) != 0 }, signals, input, output)
}

fn endpoints(ipv6: bool, random: &mut Random) -> (IpEndpoint, IpEndpoint) {
    let pair = if ipv6 {
        let mut local = [0_u8; 16];
        local[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        local[15] = 1;
        let mut remote = local;
        remote[15] = 2;
        (IpAddress::V6(local), IpAddress::V6(remote))
    } else {
        (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]))
    };
    (IpEndpoint::new(pair.0, 10_000 + u16::try_from(random.below(20_000)).unwrap()),
     IpEndpoint::new(pair.1, 40_000 + u16::try_from(random.below(20_000)).unwrap()))
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]));
    }
    while sum > u32::from(u16::MAX) { sum = (sum & 0xffff) + (sum >> 16); }
    !u16::try_from(sum).unwrap()
}

fn verify_udp(local: IpEndpoint, remote: IpEndpoint, packet: &[u8], payload: &[u8]) {
    assert_eq!(&packet[..2], &local.port.to_be_bytes());
    assert_eq!(&packet[2..4], &remote.port.to_be_bytes());
    assert_eq!(usize::from(u16::from_be_bytes([packet[4], packet[5]])), packet.len());
    assert_eq!(&packet[8..], payload);
    let mut covered = Vec::new();
    match (local.address, remote.address) {
        (IpAddress::V4(source), IpAddress::V4(destination)) => {
            covered.extend_from_slice(&source);
            covered.extend_from_slice(&destination);
            covered.extend_from_slice(&[0, 17]);
            covered.extend_from_slice(&u16::try_from(packet.len()).unwrap().to_be_bytes());
        }
        (IpAddress::V6(source), IpAddress::V6(destination)) => {
            covered.extend_from_slice(&source);
            covered.extend_from_slice(&destination);
            covered.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
            covered.extend_from_slice(&[0, 0, 0, 17]);
        }
        _ => unreachable!(),
    }
    covered.extend_from_slice(packet);
    assert_eq!(checksum(&covered), 0);
}

fn verify_ip_addresses(local: IpAddress, remote: IpAddress, raw: &[u8]) {
    match (local, remote) {
        (IpAddress::V4(source), IpAddress::V4(destination)) => {
            assert_eq!(&raw[12..16], &source);
            assert_eq!(&raw[16..20], &destination);
        }
        (IpAddress::V6(source), IpAddress::V6(destination)) => {
            assert_eq!(&raw[8..24], &source);
            assert_eq!(&raw[24..40], &destination);
        }
        _ => unreachable!(),
    }
}

fn verify_icmp_checksum(local: IpAddress, remote: IpAddress, packet: &[u8]) {
    let mut covered = Vec::new();
    if let (IpAddress::V6(source), IpAddress::V6(destination)) = (local, remote) {
        covered.extend_from_slice(&source);
        covered.extend_from_slice(&destination);
        covered.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
        covered.extend_from_slice(&[0, 0, 0, 58]);
    }
    covered.extend_from_slice(packet);
    assert_eq!(checksum(&covered), 0);
}

async fn next_packet(output: &mut mpsc::UnboundedReceiver<Bytes>) -> Bytes {
    tokio::time::timeout(Duration::from_secs(5), output.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn seeded_queued_udp_fragments_and_icmp_obey_the_new_mtu() {
    let mut random = Random::new();
    for ipv6 in [false, true] {
        let (device, signals, _input, mut output) = device(&mut random);
        let config = ShardConfig { fragment_oversized_udp: true, ..ShardConfig::default() };
        let mut stack = ShardedNetstack::from_devices(config, vec![device]).unwrap();
        let (local, remote) = endpoints(ipv6, &mut random);
        let size = 1320 + random.below(100);
        let payload = random.bytes(size);
        stack.send_udp_from(local, remote, payload.clone()).unwrap();
        let reply_type = if ipv6 { 129 } else { 0 };
        stack.send_icmp_from(local.address, remote.address, reply_type, 0, [1, 2, 3, 4], payload.clone()).unwrap();
        let marker_size = 9 + random.below(25);
        let marker = random.bytes(marker_size);
        stack.send_icmp_from(local.address, remote.address, reply_type, 0, [5, 6, 7, 8], marker.clone()).unwrap();
        let mtu = if ipv6 { 1280 } else { 256 + u16::try_from(random.below(800)).unwrap() };
        signals.mtu.store(mtu, Ordering::Release);
        signals.changed.notify_one();
        eprintln!("UDP MTU input: ipv6={ipv6}, mtu={mtu}, payload={}, datagram={}", payload.len(), payload.len() + 8);

        let mut reassembled = Vec::new();
        let mut identification = None;
        let mut fragments = 0;
        loop {
            let raw = next_packet(&mut output).await;
            assert!(raw.len() <= usize::from(mtu), "MTU {mtu}, wire length {}", raw.len());
            verify_ip_addresses(local.address, remote.address, &raw);
            let (protocol, header_len) = if ipv6 {
                assert_eq!(raw[0] >> 4, 6);
                assert_eq!(usize::from(u16::from_be_bytes([raw[4], raw[5]])) + 40, raw.len());
                (raw[6], 40)
            } else {
                assert_eq!(raw[0], 0x45);
                assert_eq!(usize::from(u16::from_be_bytes([raw[2], raw[3]])), raw.len());
                assert_eq!(checksum(&raw[..20]), 0);
                (raw[9], 20)
            };
            if protocol == if ipv6 { 58 } else { 1 } {
                assert_eq!(&raw[header_len..header_len + 8], &[reply_type, 0, raw[header_len + 2], raw[header_len + 3], 5, 6, 7, 8]);
                assert_eq!(&raw[header_len + 8..], marker.as_ref());
                verify_icmp_checksum(local.address, remote.address, &raw[header_len..]);
                eprintln!("ICMP marker: ipv6={ipv6}, wire={}, payload={}, checksum=ok", raw.len(), marker.len());
                break;
            }
            let (offset, more, id, fragment) = if ipv6 {
                assert_eq!(protocol, 44);
                assert_eq!(raw[40], 17);
                let flags = u16::from_be_bytes([raw[42], raw[43]]);
                (usize::from(flags & 0xfff8), flags & 1 != 0, raw[44..48].to_vec(), &raw[48..])
            } else {
                assert_eq!(protocol, 17);
                let flags = u16::from_be_bytes([raw[6], raw[7]]);
                (usize::from(flags & 0x1fff) * 8, flags & 0x2000 != 0, raw[4..6].to_vec(), &raw[20..])
            };
            if let Some(first) = &identification { assert_eq!(&id, first); }
            else { identification = Some(id); }
            assert_eq!(offset, reassembled.len());
            assert_eq!(more, offset + fragment.len() < payload.len() + 8);
            if more { assert_eq!(fragment.len() % 8, 0); }
            eprintln!("UDP fragment: ipv6={ipv6}, wire={}, offset={offset}, bytes={}, more={more}", raw.len(), fragment.len());
            reassembled.extend_from_slice(fragment);
            fragments += 1;
        }
        verify_udp(local, remote, &reassembled, &payload);
        eprintln!("UDP reassembly: ipv6={ipv6}, bytes={}, payload={}, byte_identity=ok, checksum=ok", reassembled.len(), payload.len());
        let headroom = if ipv6 { 48 } else { 20 };
        let capacity = usize::from(mtu) - headroom;
        let nonfinal_bytes = capacity / 8 * 8;
        let mut remaining = payload.len() + 8;
        let mut expected = 1;
        // Only nonfinal payloads require eight-byte alignment. The final payload
        // can occupy every remaining byte up to the complete fragment capacity.
        while remaining > capacity {
            remaining -= nonfinal_bytes;
            expected += 1;
        }
        eprintln!("UDP count oracle: ipv6={ipv6}, capacity={capacity}, nonfinal={nonfinal_bytes}, final={remaining}, expected={expected}, observed={fragments}");
        assert_eq!(fragments, expected);
        assert!(output.try_recv().is_err());
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}

#[derive(Default)]
struct CountWake(AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
}

fn encapsulate(local: IpEndpoint, remote: IpEndpoint, protocol: u8, payload: &[u8]) -> Packet {
    Packet::new(Bytes::from(write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol, hop_limit: 43,
        traffic_class: 0, identification: 7, dont_fragment: false, flow_label: 0,
    }, payload).unwrap()))
}

#[tokio::test]
async fn seeded_cancelled_receivers_preserve_new_waiters_payloads_and_credit() {
    let mut random = Random::new();
    for ipv6 in [false, true] {
        let (device, signals, input, mut output) = device(&mut random);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![device]).unwrap();
        let (local, remote) = endpoints(ipv6, &mut random);
        let udp = stack.bind_udp(local).unwrap();
        let icmp = stack.bind_icmp(local.address).unwrap();
        let cancelled = Arc::new(CountWake::default());
        let cancelled_waker = Waker::from(cancelled.clone());
        for _ in 0..=random.below(96) {
            let mut read_udp = std::pin::pin!(udp.recv_from());
            let mut read_icmp = std::pin::pin!(icmp.recv());
            assert!(read_udp.as_mut().poll(&mut Context::from_waker(&cancelled_waker)).is_pending());
            assert!(read_icmp.as_mut().poll(&mut Context::from_waker(&cancelled_waker)).is_pending());
        }
        let awake = Arc::new(CountWake::default());
        let active_waker = Waker::from(awake.clone());
        let mut read_udp = Box::pin(udp.recv_with_reply());
        let mut read_icmp = Box::pin(icmp.recv_with_reply());
        assert!(read_udp.as_mut().poll(&mut Context::from_waker(&active_waker)).is_pending());
        assert!(read_icmp.as_mut().poll(&mut Context::from_waker(&active_waker)).is_pending());
        let udp_size = random.below(1100);
        let udp_payload = random.bytes(udp_size);
        let icmp_size = random.below(1100);
        let icmp_payload = random.bytes(icmp_size);
        let request = if ipv6 { 128 } else { 8 };
        let fields = random.next().to_be_bytes()[..4].try_into().unwrap();
        let wire_udp = write_udp(remote.address, local.address, remote.port, local.port, &udp_payload).unwrap();
        let wire_icmp = write_icmp(remote.address, local.address, request, 0, fields, &icmp_payload).unwrap();
        input.send(encapsulate(local, remote, 17, &wire_udp)).unwrap();
        input.send(encapsulate(local, remote, if ipv6 { 58 } else { 1 }, &wire_icmp)).unwrap();
        signals.readable.notify_one();
        // This barrier also lets both datagrams deliver before replacing their custom wakers.
        tokio::time::timeout(Duration::from_secs(5), async {
            while awake.0.load(Ordering::Acquire) < 2 { tokio::task::yield_now().await; }
        }).await.unwrap();
        let (received, reply) = tokio::time::timeout(Duration::from_secs(5), read_udp).await.unwrap().unwrap();
        assert_eq!(received, udp_payload);
        assert_eq!((reply.local_endpoint(), reply.remote_endpoint(), reply.ingress_queue_index()), (local, remote, 0));
        let (received, echo) = tokio::time::timeout(Duration::from_secs(5), read_icmp).await.unwrap().unwrap();
        assert_eq!(received, icmp_payload);
        assert_eq!((echo.local_address(), echo.remote_address(), echo.ingress_queue_index()), (local.address, remote.address, 0));
        assert_eq!(cancelled.0.load(Ordering::Acquire), 0);
        reply.send(udp_payload.clone()).unwrap();
        echo.reply_echo(icmp_payload.clone()).unwrap();
        let raw_udp = next_packet(&mut output).await;
        let header = if ipv6 { 40 } else { 20 };
        verify_udp(local, remote, &raw_udp[header..], &udp_payload);
        let raw_icmp = next_packet(&mut output).await;
        assert_eq!(raw_icmp[header], if ipv6 { 129 } else { 0 });
        assert_eq!(&raw_icmp[header + 4..header + 8], &fields);
        assert_eq!(&raw_icmp[header + 8..], icmp_payload.as_ref());
        drop(udp);
        drop(icmp);
        stack.shutdown().await;
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }
}
