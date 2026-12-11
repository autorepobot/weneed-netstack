// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Second audit: byte evidence across sender recovery and independent Karn rules.
//! `AUDIT_SEED` selects packet boundaries, ACK/SACK intervals and timing.
use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(limit).expect("small limit")).expect("bounded random")
    }
}

fn audit_seed() -> u64 {
    std::env::var("AUDIT_SEED").map_or(0xdec9_2026_7274_6370, |raw| {
        let raw = raw.trim();
        raw.strip_prefix("0x").map_or_else(
            || raw.parse().expect("AUDIT_SEED must fit u64"),
            |hex| u64::from_str_radix(hex, 16).expect("AUDIT_SEED must fit hexadecimal u64"),
        )
    })
}

fn low_timestamp(now: u64) -> u32 {
    u32::try_from(now & u64::from(u32::MAX)).expect("low timestamp bits")
}

fn take(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut packets = Vec::new();
    flow.drain_transmits_into(&mut packets);
    packets
}

fn timestamp_option(value: u32, echo: u32) -> Vec<u8> {
    let mut options = vec![1, 1, 8, 10];
    options.extend_from_slice(&value.to_be_bytes());
    options.extend_from_slice(&echo.to_be_bytes());
    options
}

fn reply(flow: &mut TcpFlow, acknowledgment: SeqNum, flags: TcpFlags, options: &[u8], now: u64) {
    let tuple = flow.tuple();
    let segment = TcpSegment {
        source_port: tuple.remote.port,
        destination_port: tuple.local.port,
        sequence: flow.next_acknowledgment().0,
        acknowledgment: acknowledgment.0,
        flags,
        window: u16::MAX,
        urgent_pointer: 0,
        options,
        payload: &[],
    };
    flow.on_segment(&segment, now).expect("valid modeled peer acknowledgment");
}

fn connected(algorithm: CongestionAlgorithm, ipv6: bool, timestamps: bool, sack: bool,
    random: &mut Random, opened_at: u64,
) -> (TcpFlow, MemoryGovernor) {
    let addresses = if ipv6 {
        [IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])]
    } else {
        [IpAddress::V4([192, 0, 2, 11]), IpAddress::V4([192, 0, 2, 12])]
    };
    let tuple = FlowTuple::new(IpEndpoint::new(addresses[0], 32_001), IpEndpoint::new(addresses[1], 443));
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let profile = TcpFingerprintProfile {
        timestamps_enabled: timestamps, sack_permitted: sack, window_scale: None,
        ..TcpFingerprintProfile::default()
    };
    let initial = SeqNum(u32::MAX - u32::try_from(1 + random.below(2_048)).expect("sequence offset"));
    let mut flow = TcpFlow::new_active(tuple, profile, initial, budget, &governor, algorithm, opened_at)
        .expect("active open");
    let syn = take(&mut flow).pop().expect("initial SYN");
    let mut options = vec![2, 4, 5, 180];
    if sack { options.extend_from_slice(&[4, 2, 1, 1]); }
    if timestamps { options.extend_from_slice(&timestamp_option(low_timestamp(opened_at + 20), low_timestamp(opened_at))); }
    let syn_ack = TcpSegment {
        source_port: tuple.remote.port, destination_port: tuple.local.port,
        sequence: u32::MAX - 37, acknowledgment: syn.sequence.advance(1).0,
        flags: TcpFlags::SYN.union(TcpFlags::ACK), window: u16::MAX, urgent_pointer: 0,
        options: &options, payload: &[],
    };
    flow.on_segment(&syn_ack, opened_at + 30).expect("SYN-ACK");
    assert_eq!(flow.state(), TcpState::Established);
    assert_eq!(flow.srtt_ms(), Some(30));
    take(&mut flow);
    (flow, governor)
}

fn check_output(flow: &mut TcpFlow, base: SeqNum, bytes: &[u8], mtu: usize, ipv6: bool) -> usize {
    let mut count = 0;
    for packet in take(flow) {
        let header = if ipv6 { 60 } else { 40 };
        assert!(header + packet.options.len() + packet.payload.len() <= mtu,
            "emitted packet exceeds active MTU {mtu}: {}", flow.diagnostic());
        if packet.payload.is_empty() { continue; }
        let offset = usize::try_from(base.distance_to(packet.sequence).expect("payload within the original flight"))
            .expect("small flight offset");
        assert_eq!(packet.payload.as_ref(), &bytes[offset..offset + packet.payload.len()],
            "resegmentation changed original bytes");
        count += 1;
    }
    count
}

fn sack_options(base: SeqNum, intervals: &[(usize, usize)]) -> Vec<u8> {
    if intervals.is_empty() { return Vec::new(); }
    let mut options = vec![5, u8::try_from(2 + intervals.len() * 8).expect("SACK option length")];
    for &(left, right) in intervals {
        options.extend_from_slice(&base.advance(left).0.to_be_bytes());
        options.extend_from_slice(&base.advance(right).0.to_be_bytes());
    }
    while !options.len().is_multiple_of(4) { options.push(1); }
    options
}

fn force_timeout(flow: &mut TcpFlow, base: SeqNum, bytes: &[u8], mtu: usize, ipv6: bool, now: &mut u64) -> usize {
    let mut sent = 0;
    // The first expiry can send one TLP. A second expiry then reaches RTO with
    // no intervening RTT sample, so its SACK-confirmation table is reset.
    for _ in 0..2 {
        *now = flow.rto_deadline().expect("outstanding data retains a timer");
        flow.on_timer(*now);
        sent += check_output(flow, base, bytes, mtu, ipv6);
        assert_eq!(flow.state(), TcpState::Established);
    }
    assert!(flow.is_recovering(), "RTO must enter recovery");
    sent
}

fn ack_evidence_case(seed: u64, algorithm: CongestionAlgorithm, ipv6: bool) {
    let mut random = Random(seed);
    let (mut flow, governor) = connected(algorithm, ipv6, false, true, &mut random, 10);
    let fixed_charge = governor.used();
    let cell = 64 + random.below(64);
    let bytes: Vec<u8> = (0..48 * cell).map(|_| random.next().to_le_bytes()[0]).collect();
    let base = flow.next_sequence();
    flow.queue_send(Bytes::copy_from_slice(&bytes)).expect("bounded original flight");
    let mut now = 60;
    flow.pump(now);
    assert_eq!(flow.next_sequence(), base.advance(bytes.len()), "entire model flight must be sent");
    assert!(check_output(&mut flow, base, &bytes, 1_500, ipv6) >= 3);
    let mtu = if ipv6 { 1_280 + random.below(80) } else { 400 + random.below(500) };
    assert!(flow.on_quoted_packet_too_big(mtu, base, 1_500));
    let mut credited = vec![false; bytes.len()];
    let mut cumulative = 0;
    let mut repairs = 0;
    for step in 0_usize..64 {
        if step.is_multiple_of(8) {
            repairs += force_timeout(&mut flow, base, &bytes, mtu, ipv6, &mut now);
        }
        if step % 8 == 7 { cumulative += cell; }
        let first = cumulative / cell + 1 + random.below(46 - cumulative / cell);
        let last = (first + 1 + random.below(3)).min(48);
        let left = first * cell + random.below(cell / 2);
        let right = (last * cell).min(bytes.len());
        let mut intervals = vec![(left, right)];
        // A below-ACK DSACK is duplicate evidence only; it must not change the
        // amount of payload delivered or the memory retained until cumulative ACK.
        if cumulative != 0 && step % 3 == 0 { intervals.insert(0, (cumulative - cell, cumulative)); }
        let options = sack_options(base, &intervals);
        credited[..cumulative].fill(true);
        credited[left..right].fill(true);
        now += 1 + u64::try_from(random.below(4)).expect("short ACK interval");
        for _ in 0..2 {
            reply(&mut flow, base.advance(cumulative), TcpFlags::ACK, &options, now);
            assert_eq!(flow.delivered_bytes(), u64::try_from(credited.iter().filter(|&&bit| bit).count()).expect("credited bytes"),
                "seed={seed:x} step={step} algorithm={algorithm:?} ipv6={ipv6}: {}", flow.diagnostic());
            assert_eq!(governor.used(), fixed_charge + bytes.len() - cumulative,
                "SACK never releases bytes which can still be reneged");
            repairs += check_output(&mut flow, base, &bytes, mtu, ipv6);
        }
    }
    now += 5;
    reply(&mut flow, base.advance(bytes.len()), TcpFlags::ACK, &[], now);
    assert_eq!(flow.delivered_bytes(), u64::try_from(bytes.len()).expect("flight length"));
    assert_eq!(governor.used(), fixed_charge);
    check_output(&mut flow, base, &bytes, mtu, ipv6);
    assert!(repairs >= 8, "model must actually exercise resegmented retransmissions");
    flow.close(now + 1).expect("FIN after repaired data");
    let fin = take(&mut flow).into_iter().find(|packet| packet.flags.contains(TcpFlags::FIN)).expect("FIN sent");
    reply(&mut flow, fin.sequence.advance(1), TcpFlags::FIN.union(TcpFlags::ACK), &[], now + 10);
    assert_eq!(flow.state(), TcpState::TimeWait);
    assert_eq!(flow.delivered_bytes(), u64::try_from(bytes.len()).expect("FIN is not payload"));
    drop(flow);
    assert_eq!(governor.used(), 0);
    assert_eq!(governor.ooo_used(), 0);
}

#[test]
fn seeded_partial_sack_credit_survives_rto_pmtu_and_duplicate_evidence() {
    let seed = audit_seed();
    for (index, algorithm) in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr].into_iter().enumerate() {
        for ipv6 in [false, true] {
            ack_evidence_case(seed ^ (u64::try_from(index).expect("algorithm") << 32) ^ (u64::from(ipv6) << 48), algorithm, ipv6);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Echo {
    Absent,
    Original,
    Repair,
    Unrelated,
}

fn karn_case(seed: u64, algorithm: CongestionAlgorithm, ipv6: bool, echo: Echo) {
    let mut random = Random(seed);
    let opened = u64::from(u32::MAX) - u64::try_from(100 + random.below(80)).expect("timestamp wrap offset");
    let timestamps = !matches!(echo, Echo::Absent);
    let (mut flow, governor) = connected(algorithm, ipv6, timestamps, false, &mut random, opened);
    let start = flow.next_sequence();
    let first_sent = opened + 60;
    let length = 2 * (flow.effective_mss() - usize::from(timestamps) * 12);
    let payload: Vec<u8> = (0..length).map(|_| random.next().to_le_bytes()[0]).collect();
    flow.queue_send(Bytes::copy_from_slice(&payload)).expect("two original segments");
    flow.pump(first_sent);
    assert_eq!(check_output(&mut flow, start, &payload, 1_500, ipv6), 2);
    let end = flow.next_sequence();
    let mtu = if ipv6 { 1_280 } else { 600 + random.below(300) };
    assert!(flow.on_quoted_packet_too_big(mtu, start, 1_500));
    let repaired_at = first_sent + 20;
    for tick in repaired_at - 2..=repaired_at {
        let options = if timestamps { timestamp_option(low_timestamp(tick), low_timestamp(first_sent)) } else { Vec::new() };
        reply(&mut flow, start, TcpFlags::ACK, &options, tick);
    }
    assert_eq!(check_output(&mut flow, start, &payload, mtu, ipv6), 1,
        "three duplicate ACKs repair only the first current-MTU slice");
    assert_eq!(flow.srtt_ms(), Some(30));
    let acknowledged_at = repaired_at + 5 + u64::try_from(random.below(25)).expect("repair RTT");
    let echo_value = match echo {
        Echo::Absent => None,
        Echo::Original => Some(low_timestamp(first_sent)),
        Echo::Repair => Some(low_timestamp(repaired_at)),
        Echo::Unrelated => Some(low_timestamp(first_sent - 1)),
    };
    let options = echo_value.map_or_else(Vec::new, |value| timestamp_option(low_timestamp(acknowledged_at), value));
    reply(&mut flow, end, TcpFlags::ACK, &options, acknowledged_at);
    let raw_rtt = match echo {
        Echo::Original => Some(acknowledged_at - first_sent),
        Echo::Repair => Some(acknowledged_at - repaired_at),
        Echo::Absent | Echo::Unrelated => None,
    };
    let expected_q8 = raw_rtt.map_or(30 * 256, |sample| (7 * 30 * 256 + sample * 256) / 8);
    assert_eq!(flow.srtt_ms(), Some((expected_q8 + 128) / 256),
        "seed={seed:x} algorithm={algorithm:?} ipv6={ipv6} echo={echo:?}: Karn/echo evidence was not respected");
    assert_eq!(flow.delivered_bytes(), u64::try_from(length).expect("two packets"));
    check_output(&mut flow, start, &payload, mtu, ipv6);

    // Ambiguous delivery must not poison future timing: one fresh flight provides
    // a known long RTT, independent of the previous retransmission's timestamps.
    let fresh_at = acknowledged_at + 50;
    let fresh_start = flow.next_sequence();
    let fresh = vec![0xa7; 1 + random.below(32)];
    flow.queue_send(Bytes::copy_from_slice(&fresh)).expect("fresh post-recovery write");
    flow.pump(fresh_at);
    assert_eq!(check_output(&mut flow, fresh_start, &fresh, mtu, ipv6), 1);
    let fresh_rtt = 120 + u64::try_from(random.below(80)).expect("fresh RTT");
    let fresh_ack_at = fresh_at + fresh_rtt;
    assert!(fresh_ack_at > u64::from(u32::MAX), "every timing case crosses the timestamp wrap");
    let options = if timestamps { timestamp_option(low_timestamp(fresh_ack_at), low_timestamp(fresh_at)) } else { Vec::new() };
    let fresh_end = flow.next_sequence();
    reply(&mut flow, fresh_end, TcpFlags::ACK, &options, fresh_ack_at);
    let expected_q8 = (7 * expected_q8 + fresh_rtt * 256) / 8;
    assert_eq!(flow.srtt_ms(), Some((expected_q8 + 128) / 256), "a fresh flight restores the RTT clock");
    assert_eq!(flow.delivered_bytes(), u64::try_from(length + fresh.len()).expect("all bytes delivered once"));
    drop(flow);
    assert_eq!(governor.used(), 0);
}

#[test]
fn seeded_karn_echo_and_fresh_rtt_survive_partial_mtu_repair() {
    let seed = audit_seed() ^ 0x4b41_524e;
    for (index, algorithm) in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr].into_iter().enumerate() {
        for ipv6 in [false, true] {
            for (number, echo) in [Echo::Absent, Echo::Original, Echo::Repair, Echo::Unrelated].into_iter().enumerate() {
                let case = seed ^ (u64::try_from(index).expect("algorithm") << 32)
                    ^ (u64::from(ipv6) << 48) ^ u64::try_from(number).expect("echo case");
                karn_case(case, algorithm, ipv6, echo);
            }
        }
    }
}
