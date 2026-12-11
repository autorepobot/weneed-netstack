// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Replayable public-API lifecycle model. `AUDIT_SEED` selects queue and cancellation schedules.
#![forbid(unsafe_code)]

use bytes::Bytes;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{ErrorKind, Result};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};
use std::time::Duration;
use tokio::sync::Notify;
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, write_ip_packet};
use weneed_netstack_proto::wire::transport::{write_icmp, write_udp};
use weneed_netstack_proto::{IpEndpoint, ShardConfig};
use weneed_netstack_tokio::{
    IcmpReply, NetifDevice, NetifId, NetstackIcmpChannel, NetstackUdpChannel, Packet, PacketBatch,
    PacketDevice, PacketPartsBatch, ShardedNetstack, UdpPacketMeta, UdpReply,
};

const DEFAULT_SEED: u64 = 0x756d_8b39_0a4c_e261;

struct Random(u64);

impl Random {
    fn new() -> Self {
        let seed = std::env::var("AUDIT_SEED").map_or(DEFAULT_SEED, |text| {
            text.strip_prefix("0x").map_or_else(|| text.parse().unwrap(), |hex| u64::from_str_radix(hex, 16).unwrap())
        });
        Self(seed ^ 0x9be4_03fc_2a87_d650)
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

    fn payload(&mut self, epoch: usize, kind: u8, queue: usize) -> Bytes {
        let mut bytes = vec![u8::try_from(epoch).unwrap(), kind, u8::try_from(queue).unwrap()];
        let len = 3 + self.below(93);
        while bytes.len() < len { bytes.push(self.next().to_le_bytes()[0]); }
        Bytes::from(bytes)
    }
}

struct Control {
    ready: Arc<Notify>,
    progress: Notify,
    incoming: Vec<Mutex<VecDeque<Packet>>>,
    output: Mutex<Vec<(usize, Bytes)>>,
    received: Vec<AtomicUsize>,
    failed: Vec<AtomicBool>,
    dropped: Vec<AtomicBool>,
}

impl Control {
    fn new(queues: usize) -> Arc<Self> {
        Arc::new(Self {
            ready: Arc::new(Notify::new()), progress: Notify::new(),
            incoming: (0..queues).map(|_| Mutex::new(VecDeque::new())).collect(),
            output: Mutex::new(Vec::new()),
            received: (0..queues).map(|_| AtomicUsize::new(0)).collect(),
            failed: (0..queues).map(|_| AtomicBool::new(false)).collect(),
            dropped: (0..queues).map(|_| AtomicBool::new(false)).collect(),
        })
    }

    fn inject(&self, queue: usize, packet: Packet) {
        self.incoming[queue].lock().unwrap().push_back(packet);
        // One physical edge must reach every queue sharing this source.
        self.ready.notify_one();
    }

    async fn wait_for(&self, condition: impl Fn() -> bool) {
        // All callers use start_paused. This is virtual protocol time, not a VM-speed deadline.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let notification = self.progress.notified();
                tokio::pin!(notification);
                notification.as_mut().enable();
                if condition() { return; }
                notification.await;
            }
        }).await.expect("model transition did not finish within virtual time");
    }

    async fn received_through(&self, target: &[usize]) {
        self.wait_for(|| self.received.iter().zip(target).all(|(actual, &wanted)| actual.load(Ordering::Acquire) >= wanted)).await;
    }

    async fn take_output(&self, count: usize) -> Vec<(usize, Bytes)> {
        self.wait_for(|| self.output.lock().unwrap().len() >= count).await;
        let frames = std::mem::take(&mut *self.output.lock().unwrap());
        assert_eq!(frames.len(), count, "duplicate or unsolicited output");
        frames
    }
}

struct Device {
    control: Arc<Control>,
    queue: usize,
    prefix: usize,
    scatter: bool,
}

impl Device {
    fn emit(&self, packet: Packet) {
        self.control.output.lock().unwrap().push((self.queue, packet.bytes));
        self.control.progress.notify_one();
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.control.dropped[self.queue].store(true, Ordering::Release);
        self.control.progress.notify_one();
    }
}

impl PacketDevice for Device {
    fn mtu(&self) -> Option<u16> { Some(1280) }
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(self.control.ready.clone()) }
    fn supports_send_parts(&self) -> bool { self.scatter }

    fn recv_batch(&mut self, output: &mut PacketBatch) -> Result<usize> {
        if self.control.failed[self.queue].load(Ordering::Acquire) { return Err(ErrorKind::BrokenPipe.into()); }
        let mut incoming = self.control.incoming[self.queue].lock().unwrap();
        let mut received = 0;
        while output.remaining_capacity() != 0 {
            let Some(packet) = incoming.pop_front() else { break };
            assert!(output.push(packet));
            received += 1;
        }
        if received != 0 {
            self.control.received[self.queue].fetch_add(received, Ordering::AcqRel);
            self.control.progress.notify_one();
        }
        Ok(received)
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
        let mut accepted = 0;
        while accepted < self.prefix {
            let Some(packet) = batch.pop() else { break };
            self.emit(packet);
            accepted += 1;
        }
        Ok(accepted)
    }

    fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
        let mut accepted = 0;
        while accepted < self.prefix {
            let Some(packet) = batch.pop() else { break };
            self.emit(packet.into_packet());
            accepted += 1;
        }
        Ok(accepted)
    }
}

#[derive(Default)]
struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
}

fn address(ipv6: bool, host: u8) -> IpAddress {
    if ipv6 {
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        bytes[15] = host;
        IpAddress::V6(bytes)
    } else {
        IpAddress::V4([192, 0, 2, host])
    }
}

fn endpoints(ipv6: bool, queue: usize) -> (IpEndpoint, IpEndpoint) {
    let q = u8::try_from(queue).unwrap();
    // Captured destinations deliberately differ from the netif's assigned addresses.
    (IpEndpoint::new(address(ipv6, 80 + q), 20_000 + u16::from(q)),
     IpEndpoint::new(address(ipv6, 160 + q), 40_000 + u16::from(q)))
}

fn packet(ipv6: bool, queue: usize, icmp: bool, payload: &Bytes) -> Packet {
    let (local, remote) = endpoints(ipv6, queue);
    let protocol = if icmp { if ipv6 { 58 } else { 1 } } else { 17 };
    let transport = if icmp {
        write_icmp(remote.address, local.address, if ipv6 { 128 } else { 8 }, 0, [7, 9, 3, u8::try_from(queue).unwrap()], payload).unwrap()
    } else {
        write_udp(remote.address, local.address, remote.port, local.port, payload).unwrap()
    };
    Packet::new(Bytes::from(write_ip_packet(&IpHeader {
        source: remote.address, destination: local.address, protocol, hop_limit: 43,
        traffic_class: 0, identification: 17, dont_fragment: false, flow_label: 0,
    }, &transport).unwrap()))
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]));
    }
    while sum > u32::from(u16::MAX) { sum = (sum & 0xffff) + (sum >> 16); }
    !u16::try_from(sum).unwrap()
}

fn verify_outputs(ipv6: bool, packets: Vec<(usize, Bytes)>, mut expected: BTreeMap<Vec<u8>, (usize, bool)>) {
    for (queue, raw) in packets {
        let ip_len = if ipv6 { 40 } else { 20 };
        assert!(raw.len() >= ip_len + 8);
        let payload = &raw[ip_len + 8..];
        let (wanted_queue, icmp) = expected.remove(payload).expect("unknown or duplicate payload");
        assert_eq!(queue, wanted_queue, "reply changed its retained ingress queue");
        let (local, remote) = endpoints(ipv6, queue);
        let protocol = if icmp { if ipv6 { 58 } else { 1 } } else { 17 };
        let mut covered = Vec::new();
        match (local.address, remote.address) {
            (IpAddress::V4(source), IpAddress::V4(destination)) => {
                assert_eq!(raw[0], 0x45);
                assert_eq!(usize::from(u16::from_be_bytes([raw[2], raw[3]])), raw.len());
                assert_eq!(&raw[12..16], &source);
                assert_eq!(&raw[16..20], &destination);
                assert_eq!(raw[9], protocol);
                assert_eq!(checksum(&raw[..20]), 0);
                if !icmp {
                    covered.extend_from_slice(&source);
                    covered.extend_from_slice(&destination);
                    covered.extend_from_slice(&[0, protocol]);
                    covered.extend_from_slice(&u16::try_from(raw.len() - ip_len).unwrap().to_be_bytes());
                }
            }
            (IpAddress::V6(source), IpAddress::V6(destination)) => {
                assert_eq!(raw[0] >> 4, 6);
                assert_eq!(usize::from(u16::from_be_bytes([raw[4], raw[5]])) + 40, raw.len());
                assert_eq!(&raw[8..24], &source);
                assert_eq!(&raw[24..40], &destination);
                assert_eq!(raw[6], protocol);
                covered.extend_from_slice(&source);
                covered.extend_from_slice(&destination);
                covered.extend_from_slice(&u32::try_from(raw.len() - ip_len).unwrap().to_be_bytes());
                covered.extend_from_slice(&[0, 0, 0, protocol]);
            }
            _ => unreachable!(),
        }
        let transport = &raw[ip_len..];
        if icmp {
            assert_eq!(transport[0], if ipv6 { 129 } else { 0 });
            assert_eq!(transport[1], 0);
            assert_eq!(&transport[4..8], &[7, 9, 3, u8::try_from(queue).unwrap()]);
        } else {
            assert_eq!(&transport[..2], &local.port.to_be_bytes());
            assert_eq!(&transport[2..4], &remote.port.to_be_bytes());
            assert_eq!(usize::from(u16::from_be_bytes([transport[4], transport[5]])), transport.len());
        }
        covered.extend_from_slice(transport);
        assert_eq!(checksum(&covered), 0, "independent scalar transport checksum");
    }
    assert!(expected.is_empty(), "an admitted reply was lost");
}

struct Bindings {
    udp: NetstackUdpChannel,
    icmp: NetstackIcmpChannel,
}

#[derive(Default)]
struct Captured {
    meta: Vec<(UdpPacketMeta, Bytes)>,
    udp: Vec<(UdpReply, Bytes)>,
    icmp: Vec<(IcmpReply, Bytes)>,
    expected: BTreeMap<Vec<u8>, (usize, bool)>,
}

struct Model {
    stack: ShardedNetstack,
    control: Arc<Control>,
    ipv6: bool,
    received: Vec<usize>,
    cancelled: Arc<CountWake>,
}

impl Model {
    fn new(ipv6: bool, random: &mut Random) -> Self {
        let queues = 2 + random.below(3);
        let control = Control::new(queues);
        let devices = (0..queues).map(|queue| NetifDevice::new(
            NetifId(u64::try_from(queue / 2).unwrap()),
            vec![address(ipv6, 10 + u8::try_from(queue / 2).unwrap())],
            Device { control: control.clone(), queue, prefix: 1 + random.below(3), scatter: random.below(2) != 0 },
        )).collect();
        let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
        Self {
            stack: ShardedNetstack::from_netifs(config, devices).unwrap(), control, ipv6,
            received: vec![0; queues], cancelled: Arc::new(CountWake::default()),
        }
    }

    fn bind(&self) -> Bindings {
        Bindings {
            udp: self.stack.bind_udp_transparent().unwrap(),
            icmp: self.stack.bind_icmp_transparent().unwrap(),
        }
    }

    async fn capture(&mut self, bindings: &Bindings, random: &mut Random, epoch: usize) -> Captured {
        let queues = self.received.len();
        let cancelled_waker = Waker::from(self.cancelled.clone());
        for _ in 0..=random.below(17) {
            let mut pending_udp = std::pin::pin!(bindings.udp.recv_with_meta());
            let mut pending_icmp = std::pin::pin!(bindings.icmp.recv());
            assert!(pending_udp.as_mut().poll(&mut Context::from_waker(&cancelled_waker)).is_pending());
            assert!(pending_icmp.as_mut().poll(&mut Context::from_waker(&cancelled_waker)).is_pending());
        }
        let mut metadata = BTreeMap::new();
        for (queue, count) in self.received.iter_mut().enumerate() {
            let body = random.payload(epoch, 0x11, queue);
            metadata.insert(body.to_vec(), queue);
            self.control.inject(queue, packet(self.ipv6, queue, false, &body));
            *count += 1;
        }
        self.control.received_through(&self.received).await;
        let mut captured = Captured::default();
        for _ in 0..queues {
            let (body, meta) = bindings.udp.recv_with_meta().await.unwrap();
            let queue = metadata.remove(body.as_ref()).unwrap();
            assert_eq!(meta.ingress_queue_index(), queue);
            assert_eq!((meta.local_endpoint(), meta.remote_endpoint()), endpoints(self.ipv6, queue));
            captured.expected.insert(body.to_vec(), (queue, false));
            captured.meta.push((meta, body));
        }
        assert!(metadata.is_empty());
        let mut udp_bodies = BTreeMap::new();
        let mut icmp_bodies = BTreeMap::new();
        for (queue, count) in self.received.iter_mut().enumerate() {
            let udp_body = random.payload(epoch, 0x12, queue);
            let icmp_body = random.payload(epoch, 0x13, queue);
            udp_bodies.insert(udp_body.to_vec(), queue);
            icmp_bodies.insert(icmp_body.to_vec(), queue);
            self.control.inject(queue, packet(self.ipv6, queue, false, &udp_body));
            self.control.inject(queue, packet(self.ipv6, queue, true, &icmp_body));
            *count += 2;
        }
        self.control.received_through(&self.received).await;
        for _ in 0..queues {
            let (body, reply) = bindings.udp.recv_with_reply().await.unwrap();
            let queue = udp_bodies.remove(body.as_ref()).unwrap();
            assert_eq!(reply.ingress_queue_index(), queue);
            assert_eq!((reply.local_endpoint(), reply.remote_endpoint()), endpoints(self.ipv6, queue));
            captured.expected.insert(body.to_vec(), (queue, false));
            captured.udp.push((reply, body));
            let (body, reply) = bindings.icmp.recv_with_reply().await.unwrap();
            let queue = icmp_bodies.remove(body.as_ref()).unwrap();
            assert_eq!(reply.ingress_queue_index(), queue);
            assert_eq!(reply.metadata().ttl, 43);
            captured.expected.insert(body.to_vec(), (queue, true));
            captured.icmp.push((reply, body));
        }
        assert!(udp_bodies.is_empty() && icmp_bodies.is_empty());
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0, "dequeue must return all receive credit");
        captured
    }

    async fn rebind(&mut self, old: Bindings, random: &mut Random, epoch: usize) -> Bindings {
        // Discard a later unread generation, then rebind before workers process the unbinds.
        for (queue, count) in self.received.iter_mut().enumerate() {
            for is_icmp in [false, true] {
                let body = random.payload(epoch, 0x20, queue);
                self.control.inject(queue, packet(self.ipv6, queue, is_icmp, &body));
                *count += 1;
            }
        }
        self.control.received_through(&self.received).await;
        assert!(self.stack.budget_snapshot().unwrap().0 > 0);
        drop(old);
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0, "channel Drop must refund unread records immediately");
        self.bind()
    }

    async fn verify_new_binding(&mut self, bindings: &Bindings, random: &mut Random, epoch: usize) {
        // A published bind must take effect before the next device batch is dispatched.
        for (queue, count) in self.received.iter_mut().enumerate() {
            let body = random.payload(epoch, 0x30, queue);
            self.control.inject(queue, packet(self.ipv6, queue, false, &body));
            *count += 1;
        }
        self.control.received_through(&self.received).await;
        let mut seen = vec![false; self.received.len()];
        for _ in 0..self.received.len() {
            let (body, meta) = bindings.udp.recv_with_meta().await.unwrap();
            assert_eq!(&body[..2], &[u8::try_from(epoch).unwrap(), 0x30]);
            let queue = usize::from(body[2]);
            assert!(!std::mem::replace(&mut seen[queue], true));
            assert_eq!(meta.ingress_queue_index(), queue);
        }
        assert!(seen.into_iter().all(|seen| seen));
        assert_eq!(self.cancelled.0.load(Ordering::Acquire), 0);
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0);
    }

    async fn reply_across_rebind(&self, bindings: &Bindings, captured: &Captured) {
        let queues = self.received.len();
        assert_eq!(bindings.udp.reply_batch(captured.meta.clone()).unwrap(), queues);
        for (reply, body) in &captured.udp { reply.send(body.clone()).unwrap(); }
        for (reply, body) in &captured.icmp { reply.reply_echo(body.clone()).unwrap(); }
        assert!(self.stack.budget_snapshot().unwrap().0 > 0, "queued replies must retain send credit");
        verify_outputs(self.ipv6, self.control.take_output(3 * queues).await, captured.expected.clone());
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0);
    }

    async fn retire_queue(&mut self, bindings: &Bindings, captured: &Captured, random: &mut Random) {
        let queues = self.received.len();
        let retired = random.below(queues);
        let live = (retired + 1) % queues;
        self.control.failed[retired].store(true, Ordering::Release);
        self.control.ready.notify_one();
        self.control.wait_for(|| self.control.dropped[retired].load(Ordering::Acquire)).await;
        let retired_meta = captured.meta.iter().find(|(meta, _)| meta.ingress_queue_index() == retired).unwrap().0;
        let live_meta = captured.meta.iter().find(|(meta, _)| meta.ingress_queue_index() == live).unwrap().0;
        let error = bindings.udp.reply_batch([
            (live_meta, Bytes::from_static(b"must-not-be-partially-published")),
            (retired_meta, Bytes::from_static(b"retired-target")),
        ]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        assert!(self.control.output.lock().unwrap().is_empty());
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0, "failed batch must refund every target");
        let mut expected = BTreeMap::new();
        for (reply, _) in &captured.udp {
            let queue = reply.ingress_queue_index();
            let body = random.payload(250, 0x41, queue);
            if queue == retired {
                assert_eq!(reply.send(body).unwrap_err().kind(), ErrorKind::BrokenPipe);
            } else {
                expected.insert(body.to_vec(), (queue, false));
                reply.send(body).unwrap();
            }
        }
        for (reply, _) in &captured.icmp {
            let queue = reply.ingress_queue_index();
            let body = random.payload(250, 0x42, queue);
            if queue == retired {
                assert_eq!(reply.reply_echo(body).unwrap_err().kind(), ErrorKind::BrokenPipe);
            } else {
                expected.insert(body.to_vec(), (queue, true));
                reply.reply_echo(body).unwrap();
            }
        }
        verify_outputs(self.ipv6, self.control.take_output(2 * (queues - 1)).await, expected);
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0);
        let marker = random.payload(251, 0x50, live);
        self.control.inject(live, packet(self.ipv6, live, false, &marker));
        self.received[live] += 1;
        self.control.received_through(&self.received).await;
        let (body, meta) = bindings.udp.recv_with_meta().await.unwrap();
        assert_eq!(body, marker, "a sibling's retirement must keep the shared binding alive");
        assert_eq!(meta.ingress_queue_index(), live);
    }

    async fn cancel_and_resume_shutdown(&mut self, bindings: Bindings, captured: Captured) {
        let stopped = Arc::new(CountWake::default());
        let stopped_waker = Waker::from(stopped.clone());
        let mut read_udp = Box::pin(bindings.udp.recv_from());
        let mut read_icmp = Box::pin(bindings.icmp.recv());
        assert!(read_udp.as_mut().poll(&mut Context::from_waker(&stopped_waker)).is_pending());
        assert!(read_icmp.as_mut().poll(&mut Context::from_waker(&stopped_waker)).is_pending());
        {
            let mut stopping = std::pin::pin!(self.stack.shutdown());
            assert!(stopping.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        }
        self.stack.shutdown().await;
        assert_eq!(read_udp.await.unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(read_icmp.await.unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(stopped.0.load(Ordering::Acquire), 2);
        assert!(self.control.dropped.iter().all(|dropped| dropped.load(Ordering::Acquire)));
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0);
        assert_eq!(self.cancelled.0.load(Ordering::Acquire), 0);
        for (reply, _) in captured.udp {
            assert_eq!(reply.send(Bytes::new()).unwrap_err().kind(), ErrorKind::BrokenPipe);
        }
        for (reply, _) in captured.icmp {
            assert_eq!(reply.reply_echo(Bytes::new()).unwrap_err().kind(), ErrorKind::BrokenPipe);
        }
        assert_eq!(self.stack.budget_snapshot().unwrap().0, 0, "closed send handles cannot retain failed-send credit");
    }
}

#[tokio::test(start_paused = true)]
async fn seeded_rebinding_retains_reply_routes_and_retires_only_closed_queue_credit() {
    let mut random = Random::new();
    for ipv6 in [false, true] {
        let mut model = Model::new(ipv6, &mut random);
        let mut bindings = model.bind();
        let mut captured = Captured::default();
        for epoch in 0..2 + random.below(4) {
            captured = model.capture(&bindings, &mut random, epoch).await;
            bindings = model.rebind(bindings, &mut random, epoch).await;
            model.reply_across_rebind(&bindings, &captured).await;
            model.verify_new_binding(&bindings, &mut random, epoch).await;
        }
        model.retire_queue(&bindings, &captured, &mut random).await;
        model.cancel_and_resume_shutdown(bindings, captured).await;
    }
}
