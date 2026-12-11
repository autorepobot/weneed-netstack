#![allow(dead_code, clippy::cast_possible_truncation)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use bytes::Bytes;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum};
use weneed_netstack_proto::wire::ip::IpAddress;

#[derive(Clone, Copy, Debug)]
#[derive(Default)]
pub struct DevilLinkConfig {
    pub rtt_ms: u64,
    pub loss_percent: u32,
    pub reorder_percent: u32,
    pub duplicate_percent: u32,
}

#[derive(Debug)]
struct ScheduledPacket {
    deliver_at: u64,
    id: u64,
    bytes: Bytes,
}
impl PartialEq for ScheduledPacket { fn eq(&self, other: &Self) -> bool { self.deliver_at == other.deliver_at && self.id == other.id } }
impl Eq for ScheduledPacket {}
impl PartialOrd for ScheduledPacket { fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) } }
impl Ord for ScheduledPacket {
    fn cmp(&self, other: &Self) -> Ordering {
        other.deliver_at.cmp(&self.deliver_at).then_with(|| other.id.cmp(&self.id))
    }
}

#[derive(Debug)]
pub struct DevilLink {
    config: DevilLinkConfig,
    queue: BinaryHeap<ScheduledPacket>,
    rng: u64,
    next_id: u64,
    burst_remaining: usize,
    drop_next: usize,
    pub dropped: u64,
    pub duplicated: u64,
}
impl DevilLink {
    pub fn new(config: DevilLinkConfig, seed: u64) -> Self {
        Self { config, queue: BinaryHeap::new(), rng: seed, next_id: 0, burst_remaining: 0, drop_next: 0, dropped: 0, duplicated: 0 }
    }
    pub fn start_burst(&mut self, packets: usize) { self.burst_remaining = packets; }
    pub fn drop_next(&mut self, packets: usize) { self.drop_next = packets; }
    pub fn pending(&self) -> usize { self.queue.len() }
    fn random(&mut self) -> u32 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 32) as u32
    }
    fn send(&mut self, bytes: Bytes, now: u64) {
        let roll = self.random() % 100;
        if self.drop_next > 0 || self.burst_remaining > 0 || roll < self.config.loss_percent {
            if self.drop_next > 0 { self.drop_next -= 1; }
            if self.burst_remaining > 0 { self.burst_remaining -= 1; }
            if roll < self.config.loss_percent && self.config.loss_percent > 0 && self.burst_remaining == 0 {
                self.burst_remaining = 0;
            }
            self.dropped += 1;
            return;
        }
        let one_way = self.config.rtt_ms / 2;
        let jitter = if self.random() % 100 < self.config.reorder_percent {
            u64::from(self.random()) % (self.config.rtt_ms.saturating_add(1)).max(2)
        } else { 0 };
        let deliver_at = now.saturating_add(one_way).saturating_add(jitter);
        let id = self.next_id;
        self.next_id += 1;
        self.queue.push(ScheduledPacket { deliver_at, id, bytes: bytes.clone() });
        if self.random() % 100 < self.config.duplicate_percent {
            self.next_id += 1;
            self.queue.push(ScheduledPacket { deliver_at: deliver_at.saturating_add(1), id: self.next_id, bytes });
            self.duplicated += 1;
        }
    }
    fn deliver(&mut self, now: u64) -> Option<Bytes> {
        if self.queue.peek().is_some_and(|packet| packet.deliver_at <= now) {
            self.queue.pop().map(|packet| packet.bytes)
        } else { None }
    }
}

pub struct SimWorld {
    pub a: NetstackShard,
    pub b: NetstackShard,
    pub flow_a: FlowTuple,
    pub flow_b: FlowTuple,
    pub link_ab: DevilLink,
    pub link_ba: DevilLink,
    pub events_a: Vec<ShardEvent>,
    pub events_b: Vec<ShardEvent>,
    pub wire_ab: Vec<Bytes>,
    pub wire_ba: Vec<Bytes>,
    pub now: u64,
}

impl SimWorld {
    pub fn connect(config: ShardConfig) -> Self {
        Self::connect_with_isn(config, SeqNum(1000), TcpFingerprintProfile::default())
    }
    pub fn connect_profiles(config: ShardConfig, client: TcpFingerprintProfile, server: TcpFingerprintProfile) -> Self {
        let link = DevilLinkConfig::default();
        let mut a = NetstackShard::new(config.clone());
        let mut b = NetstackShard::new(config);
        let local_a = endpoint([10, 0, 0, 1], 12345);
        let local_b = endpoint([10, 0, 0, 2], 443);
        b.listen(local_b, server);
        let flow_a = a.connect_with_isn(local_a, local_b, client, SeqNum(1000), 0).expect("test connect");
        let flow_b = flow_a.reversed();
        let mut world = Self {
            a, b, flow_a, flow_b, link_ab: DevilLink::new(link, 0x1234_5678_9abc_def0),
            link_ba: DevilLink::new(link, 0xfedc_ba98_7654_3210), events_a: Vec::new(), events_b: Vec::new(),
            wire_ab: Vec::new(), wire_ba: Vec::new(), now: 0,
        };
        world.run_for(20);
        world
    }

    pub fn connect_with_isn(config: ShardConfig, isn: SeqNum, profile: TcpFingerprintProfile) -> Self {
        let link = DevilLinkConfig::default();
        Self::connect_with_link(config, isn, profile, link, link)
    }
    pub fn connect_with_link(config: ShardConfig, isn: SeqNum, profile: TcpFingerprintProfile,
        link_ab: DevilLinkConfig, link_ba: DevilLinkConfig,
    ) -> Self {
        let mut a = NetstackShard::new(config.clone());
        let mut b = NetstackShard::new(config);
        let local_a = endpoint([10, 0, 0, 1], 12345);
        let local_b = endpoint([10, 0, 0, 2], 443);
        b.listen(local_b, profile);
        let flow_a = a.connect_with_isn(local_a, local_b, profile, isn, 0).expect("test connect");
        let flow_b = flow_a.reversed();
        let mut world = Self {
            a, b, flow_a, flow_b, link_ab: DevilLink::new(link_ab, 0x1234_5678_9abc_def0),
            link_ba: DevilLink::new(link_ba, 0xfedc_ba98_7654_3210), events_a: Vec::new(), events_b: Vec::new(), wire_ab: Vec::new(), wire_ba: Vec::new(), now: 0,
        };
        let handshake_time = 20_u64.saturating_add(2_u64.saturating_mul(link_ab.rtt_ms.saturating_add(link_ba.rtt_ms)));
        world.run_for(handshake_time);
        while world.now < 60_000
            && (world.a.flow_state(&world.flow_a) != Some(weneed_netstack_proto::tcp::TcpState::Established)
                || world.b.flow_state(&world.flow_b) != Some(weneed_netstack_proto::tcp::TcpState::Established))
        {
            world.run_for(5);
        }
        world
    }
    pub fn run_for(&mut self, milliseconds: u64) {
        let target = self.now.saturating_add(milliseconds);
        self.run_until(target);
    }
    pub fn run_until(&mut self, target: u64) {
        while self.now < target {
            self.now += 1;
            self.a.advance_time(self.now);
            self.b.advance_time(self.now);
            self.pump();
        }
    }
    pub fn pump(&mut self) {
        loop {
            let mut changed = false;
            while let Some(packet) = self.a.poll_outbound() {
                self.wire_ab.push(packet.clone());
                self.link_ab.send(packet, self.now);
                changed = true;
            }
            while let Some(packet) = self.b.poll_outbound() {
                self.wire_ba.push(packet.clone());
                self.link_ba.send(packet, self.now);
                changed = true;
            }
            while let Some(packet) = self.link_ab.deliver(self.now) {
                self.b.handle_packet(&packet, self.now);
                changed = true;
            }
            while let Some(packet) = self.link_ba.deliver(self.now) {
                self.a.handle_packet(&packet, self.now);
                changed = true;
            }
            while let Some(event) = self.a.poll_event() { self.events_a.push(event); changed = true; }
            while let Some(event) = self.b.poll_event() { self.events_b.push(event); changed = true; }
            if !changed { break; }
        }
    }
    pub fn send_a(&mut self, bytes: Bytes) {
        self.a.send(&self.flow_a, bytes, self.now).expect("test send");
        self.pump();
    }
    pub fn read_b(&mut self, output: &mut Vec<u8>) {
        while let Some(bytes) = self.b.read(&self.flow_b, 65_536, self.now) {
            output.extend_from_slice(&bytes);
        }
        self.pump();
    }
    pub fn read_a(&mut self, output: &mut Vec<u8>) {
        while let Some(bytes) = self.a.read(&self.flow_a, 65_536, self.now) {
            output.extend_from_slice(&bytes);
        }
        self.pump();
    }
}

pub fn endpoint(octets: [u8; 4], port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::V4(octets), port)
}

pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|index| ((index.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8).collect()
}






