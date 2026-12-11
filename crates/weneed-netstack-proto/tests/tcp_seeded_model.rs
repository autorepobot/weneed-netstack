// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic protocol checks. `AUDIT_SEED` selects inputs; byte/state oracles
//! are independent of the implementation's SACK, retransmission and timer state.
use bytes::Bytes;
use std::collections::BTreeMap;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::sack::{SackScoreboard, SeqRange};
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpEvent, TcpFlow, TcpFlowError, TcpState, TcpTransmit};
use weneed_netstack_proto::timer::{HierarchicalTimerWheel, TimerId};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::TcpSegment;

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
    fn below(&mut self, ceiling: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(ceiling).expect("small bound")).expect("bounded value")
    }
    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

fn audit_seed() -> u64 {
    std::env::var("AUDIT_SEED").map_or(0xdec9_2026_aaba_a301, |raw| {
        let raw = raw.trim();
        raw.strip_prefix("0x").map_or_else(
            || raw.parse().expect("AUDIT_SEED must be u64"),
            |hex| u64::from_str_radix(hex, 16).expect("AUDIT_SEED must be hex u64"),
        )
    })
}

fn as_segment(transmit: &TcpTransmit, sender: FlowTuple) -> TcpSegment<'_> {
    TcpSegment {
        source_port: sender.local.port,
        destination_port: sender.remote.port,
        sequence: transmit.sequence.0,
        acknowledgment: transmit.acknowledgment.0,
        flags: transmit.flags,
        window: transmit.window,
        urgent_pointer: 0,
        options: transmit.options.as_slice(),
        payload: &transmit.payload,
    }
}

fn take_output(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut packets = Vec::new();
    flow.drain_transmits_into(&mut packets);
    packets
}

fn deliver(flow: &mut TcpFlow, packet: &TcpTransmit, sender: FlowTuple, now: u64) {
    let result = flow.on_segment(&as_segment(packet, sender), now);
    assert!(result.is_ok() || result == Err(TcpFlowError::InvalidPacket), "unexpected receive result: {result:?}");
}

fn established_pair(algorithm: CongestionAlgorithm, ipv6: bool, random: &mut Random)
    -> ([TcpFlow; 2], [MemoryGovernor; 2])
{
    let addresses = if ipv6 {
        [IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])]
    } else {
        [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])]
    };
    let tuple = FlowTuple { local: IpEndpoint::new(addresses[0], 40_001), remote: IpEndpoint::new(addresses[1], 443) };
    let budget = NetstackBudgetConfig {
        per_flow_max_rx_bytes: 4_096,
        per_flow_max_tx_bytes: 128 * 1_024,
        delayed_ack_ms: u64::try_from(random.below(20)).expect("delay"),
        ..NetstackBudgetConfig::mobile()
    };
    let profile = TcpFingerprintProfile {
        initial_window: 4_096,
        timestamps_enabled: random.below(2) == 0,
        sack_permitted: random.below(2) == 0,
        ..TcpFingerprintProfile::default()
    };
    let governors = [MemoryGovernor::new(budget.max_total_memory_bytes), MemoryGovernor::new(budget.max_total_memory_bytes)];
    let initial = SeqNum(u32::MAX - u32::try_from(random.below(8_192)).expect("sequence offset"));
    let mut a = TcpFlow::new_active(tuple, profile, initial, budget, &governors[0], algorithm, 1).expect("active open");
    let syn = take_output(&mut a).pop().expect("SYN");
    let passive_initial = SeqNum(u32::MAX - u32::try_from(random.below(8_192)).expect("sequence offset"));
    let mut b = TcpFlow::new_passive(tuple.reversed(), profile, passive_initial, budget, &governors[1], algorithm,
        &as_segment(&syn, tuple), 2).expect("passive open");
    for packet in take_output(&mut b) { deliver(&mut a, &packet, tuple.reversed(), 3); }
    for packet in take_output(&mut a) { deliver(&mut b, &packet, tuple, 4); }
    assert_eq!(a.state(), TcpState::Established);
    assert_eq!(b.state(), TcpState::Established);
    ([a, b], governors)
}

struct Pending {
    at: u64,
    sender: usize,
    packet: TcpTransmit,
}

struct Network {
    pending: Vec<Pending>,
    random: Random,
    path_mtu: usize,
    fixed_header: usize,
    dropped: [bool; 2],
    feedback: [bool; 2],
    duplicate_count: usize,
}
impl Network {
    fn collect(&mut self, flows: &mut [TcpFlow; 2], now: u64) {
        for (sender, flow) in flows.iter_mut().enumerate() {
            for packet in take_output(flow) {
                let packet_len = self.fixed_header + packet.options.len() + packet.payload.len();
                if packet_len > self.path_mtu {
                    self.feedback[sender] |= flow.on_quoted_packet_too_big(self.path_mtu, packet.sequence, packet_len);
                    continue;
                }
                if !packet.payload.is_empty() && !self.dropped[sender] {
                    self.dropped[sender] = true;
                    continue;
                }
                // The finite impairment phase ends before the application resumes
                // reading, so a persistent stall has an explicit liveness oracle.
                if now < 1_000 && self.random.below(100) < 3 { continue; }
                let delay = 2 + u64::try_from(self.random.below(15)).expect("delay");
                if self.random.below(8) == 0 {
                    self.pending.push(Pending { at: now + delay + 3, sender, packet: packet.clone() });
                    self.duplicate_count += 1;
                }
                self.pending.push(Pending { at: now + delay, sender, packet });
            }
        }
    }
    fn tick(&mut self, flows: &mut [TcpFlow; 2], now: u64) {
        for flow in flows.iter_mut() {
            if flow.next_deadline().is_some_and(|deadline| deadline <= now) { flow.on_timer(now); }
        }
        self.collect(flows, now);
        let mut index = 0;
        while index < self.pending.len() {
            if self.pending[index].at > now { index += 1; continue; }
            let delivery = self.pending.swap_remove(index);
            let tuple = flows[delivery.sender].tuple();
            deliver(&mut flows[1 - delivery.sender], &delivery.packet, tuple, now);
        }
        self.collect(flows, now);
    }
}

fn transfer_case(seed: u64, algorithm: CongestionAlgorithm, ipv6: bool) {
    eprintln!("starting TCP seed={seed:x} algorithm={algorithm:?} ipv6={ipv6}");
    let mut random = Random(seed);
    let (mut flows, governors) = established_pair(algorithm, ipv6, &mut random);
    let lengths = [12_289 + random.below(16_384), 12_291 + random.below(16_384)];
    let expected = [random.bytes(lengths[0]), random.bytes(lengths[1])];
    let mut network = Network {
        pending: Vec::new(), random,
        path_mtu: if ipv6 { 1_280 + usize::try_from(seed % 128).expect("MTU offset") }
            else { 576 + usize::try_from(seed % 512).expect("MTU offset") },
        fixed_header: if ipv6 { 60 } else { 40 },
        dropped: [false; 2], feedback: [false; 2], duplicate_count: 0,
    };
    for (side, flow) in flows.iter_mut().enumerate() {
        let data = &expected[side];
        let mut offset = 0;
        while offset < data.len() {
            let chunk = (1_024 + network.random.below(6_144)).min(data.len() - offset);
            flow.queue_send(Bytes::copy_from_slice(&data[offset..offset + chunk])).expect("bounded write");
            offset += chunk;
        }
        // Both FINs are queued while payload is outstanding; delivery must remain
        // byte exact even when a FIN/ACK races the other side's delayed read.
        flow.close(10).expect("half close");
    }
    let mut received = [Vec::new(), Vec::new()];
    let read_resume = 1_100 + network.random.below(500);
    let mut complete = false;
    for now in 11..=120_000_u64 {
        assert!(network.pending.len() < 10_000, "packet queue did not stay bounded at {now}: {} / {}", flows[0].diagnostic(), flows[1].diagnostic());
        if now.is_multiple_of(5_000) {
            eprintln!("TCP now={now} pending={} read={}/{}: {} / {}", network.pending.len(), received[0].len(), received[1].len(), flows[0].diagnostic(), flows[1].diagnostic());
        }
        network.tick(&mut flows, now);
        for (side, flow) in flows.iter_mut().enumerate() {
            let mut events = Vec::new();
            flow.drain_events_into(&mut events);
            assert!(!events.contains(&TcpEvent::Reset), "seed={seed:x} algorithm={algorithm:?} ipv6={ipv6} reset at {now}: {}", flow.diagnostic());
            if now >= u64::try_from(read_resume).expect("read resume") && network.random.below(4) == 0
                && let Some(bytes) = flow.read(1 + network.random.below(4_096))
            {
                received[side].extend_from_slice(&bytes);
                flow.on_app_read(now);
                assert!(expected[1 - side].starts_with(&received[side]),
                    "seed={seed:x} algorithm={algorithm:?} ipv6={ipv6} wrong bytes side={side} at {now}");
            }
            assert!(governors[side].used() <= governors[side].limit());
        }
        let bytes_done = received[0] == expected[1] && received[1] == expected[0];
        let states_done = flows.iter().all(|flow| matches!(flow.state(), TcpState::Closed | TcpState::TimeWait));
        if bytes_done && states_done { complete = true; break; }
    }
    assert!(complete, "seed={seed:x} algorithm={algorithm:?} ipv6={ipv6} stalled: {} / {}", flows[0].diagnostic(), flows[1].diagnostic());
    eprintln!("completed TCP seed={seed:x} algorithm={algorithm:?} ipv6={ipv6}");
    assert_eq!(network.feedback, [true; 2], "each sender must exercise dynamic MTU reduction");
    assert_eq!(network.dropped, [true; 2], "each direction must exercise loss recovery");
    assert!(network.duplicate_count > 0);
    drop(flows);
    for governor in governors {
        assert_eq!(governor.used(), 0);
        assert_eq!(governor.ooo_used(), 0);
    }
}

#[test]
fn seeded_bidirectional_tcp_loss_reorder_mtu_wrap_fin() {
    let seed = audit_seed();
    for (index, algorithm) in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr, CongestionAlgorithm::LocalNoControl].into_iter().enumerate() {
        for ipv6 in [false, true] {
            let case_seed = seed ^ (u64::try_from(index).expect("algorithm index") << 32) ^ (u64::from(ipv6) << 48);
            transfer_case(case_seed, algorithm, ipv6);
        }
    }
}

#[test]
fn seeded_sack_matches_independent_byte_coverage_across_wrap() {
    let mut random = Random(audit_seed() ^ 0x5341_434b);
    for _ in 0..8 {
        let base = SeqNum(u32::MAX - u32::try_from(random.below(256)).expect("offset"));
        let mut scoreboard = SackScoreboard::new(64);
        let mut expected = [false; 256];
        for _ in 0..96 {
            let left = random.below(255);
            let right = left + 1 + random.below(256 - left);
            scoreboard.insert(SeqRange { left: base.advance(left), right: base.advance(right) });
            expected[left..right].fill(true);
            let from = random.below(256);
            let to = from + random.below(257 - from);
            assert_eq!(scoreboard.bytes_between(base.advance(from), base.advance(to)),
                expected[from..to].iter().filter(|&&covered| covered).count());
            for (offset, &covered) in expected.iter().enumerate() {
                assert_eq!(scoreboard.contains(base.advance(offset)), covered);
            }
        }
        let acknowledged = random.below(256);
        scoreboard.remove_acked(base.advance(acknowledged));
        expected[..acknowledged].fill(false);
        assert_eq!(scoreboard.bytes_between(base, base.advance(256)), expected.iter().filter(|&&covered| covered).count());
    }
}

#[test]
fn seeded_timer_wheel_matches_absolute_deadline_model() {
    let seed = audit_seed();
    for start in [0, (1_u64 << 32) - 1_024, u64::MAX - 1_000_000] {
        let mut random = Random(seed ^ start);
        let mut wheel = HierarchicalTimerWheel::new(start);
        let mut model = BTreeMap::<u64, (u64, u64)>::new();
        let mut now = start;
        for step in 0..256_u64 {
            match random.below(3) {
                0 => {
                    let delay = 1 + random.next() % 65_537;
                    let deadline = now + delay;
                    let id = wheel.schedule_at(deadline, step).expect("bounded deadline");
                    model.insert(id.0, (deadline, step));
                }
                1 if !model.is_empty() => {
                    let ordinal = random.below(model.len());
                    let id = *model.keys().nth(ordinal).expect("selected live timer");
                    let (_, value) = model.remove(&id).expect("live model timer");
                    assert_eq!(wheel.cancel(TimerId(id)), Some(value));
                    assert_eq!(wheel.cancel(TimerId(id)), None);
                }
                _ => {
                    now += random.next() % 1_024;
                    let mut actual = wheel.advance_to(now).into_iter().map(|(id, value)| (id.0, value)).collect::<Vec<_>>();
                    let mut expected = Vec::new();
                    model.retain(|&id, entry| {
                        let (deadline, value) = *entry;
                        if deadline <= now { expected.push((id, value)); false } else { true }
                    });
                    actual.sort_unstable();
                    expected.sort_unstable();
                    assert_eq!(actual, expected);
                }
            }
            assert_eq!(wheel.len(), model.len());
            assert_eq!(wheel.next_deadline(), model.values().map(|&(deadline, _)| deadline).min());
        }
        let mut actual = wheel.advance_to(now + 65_537).into_iter().map(|(id, value)| (id.0, value)).collect::<Vec<_>>();
        let expected = model.into_iter().map(|(id, (_, value))| (id, value)).collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        assert!(wheel.is_empty());
    }
}
