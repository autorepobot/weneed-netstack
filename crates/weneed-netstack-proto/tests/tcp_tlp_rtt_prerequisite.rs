// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Public-interface checks for the RTT prerequisite in RFC 8985 section 7.3.
//! These fixtures exchange no operating-system network traffic.
use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::recovery::RackTlp;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut output = Vec::new();
    flow.drain_transmits_into(&mut output);
    output
}

fn acknowledge(flow: &mut TcpFlow, flags: TcpFlags, at: u64) {
    let packet = TcpSegment {
        source_port: 443, destination_port: 40000,
        sequence: if flags.contains(TcpFlags::SYN) { 9000 } else { flow.next_acknowledgment().0 },
        acknowledgment: flow.next_sequence().0,
        flags, window: 65535, urgent_pointer: 0, options: &[], payload: &[],
    };
    flow.on_segment(&packet, at).expect("valid peer acknowledgment");
}

#[derive(Clone, Copy)]
struct Scenario {
    algorithm: CongestionAlgorithm,
    ipv6: bool,
    passive: bool,
    local_isn: u32,
    remote_isn: u32,
    start: u64,
    handshake_rtt: u64,
}

impl Default for Scenario {
    fn default() -> Self {
        Self { algorithm: CongestionAlgorithm::Cubic, ipv6: false, passive: false,
            local_isn: u32::MAX - 4, remote_isn: 9000, start: 0, handshake_rtt: 20 }
    }
}

fn connect(retry_syn: bool, scenario: Scenario) -> (TcpFlow, MemoryGovernor, u64) {
    let budget = NetstackBudgetConfig::mobile();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let (local, remote) = if scenario.ipv6 {
        (IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()),
         IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes()))
    } else {
        (IpAddress::V4([10, 0, 0, 1]), IpAddress::V4([10, 0, 0, 2]))
    };
    let tuple = FlowTuple::new(
        IpEndpoint::new(local, 40000), IpEndpoint::new(remote, 443),
    );
    let profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };
    let syn = TcpSegment { source_port: 443, destination_port: 40000, sequence: scenario.remote_isn,
        acknowledgment: 0, flags: TcpFlags::SYN, window: 65535, urgent_pointer: 0, options: &[], payload: &[] };
    let mut flow = if scenario.passive {
        TcpFlow::new_passive(tuple, profile, SeqNum(scenario.local_isn), budget, &governor,
            scenario.algorithm, &syn, scenario.start).expect("passive open")
    } else {
        TcpFlow::new_active(tuple, profile, SeqNum(scenario.local_isn), budget, &governor,
            scenario.algorithm, scenario.start).expect("active open")
    };
    assert_eq!(drain(&mut flow).len(), 1);
    let connected_at = if retry_syn {
        let timeout = flow.rto_deadline().expect("SYN retransmission timer");
        flow.on_timer(timeout);
        assert_eq!(drain(&mut flow).len(), 1);
        timeout + scenario.handshake_rtt
    } else { scenario.start + scenario.handshake_rtt };
    let final_ack = TcpSegment { source_port: 443, destination_port: 40000,
        sequence: if scenario.passive { scenario.remote_isn.wrapping_add(1) } else { scenario.remote_isn },
        acknowledgment: flow.next_sequence().0,
        flags: if scenario.passive { TcpFlags::ACK } else { TcpFlags::SYN.union(TcpFlags::ACK) },
        window: 65535, urgent_pointer: 0, options: &[], payload: &[] };
    flow.on_segment(&final_ack, connected_at).expect("finish handshake");
    assert_eq!(flow.state(), TcpState::Established);
    drain(&mut flow);
    (flow, governor, connected_at)
}

#[test]
fn tail_probe_waits_for_first_rtt_after_retried_syn() {
    first_rtt_is_required(Scenario::default());
}

fn first_rtt_is_required(scenario: Scenario) {
    let (mut flow, governor, connected_at) = connect(true, scenario);
    assert_eq!(flow.srtt_ms(), None, "the SYN ACK is Karn-ambiguous without timestamps");
    let sent_at = connected_at + 1;
    flow.queue_send(Bytes::from_static(b"first data")).expect("queue data");
    flow.pump(sent_at);
    assert_eq!(drain(&mut flow).len(), 1);
    let timeout = flow.rto_deadline().expect("conservative first-data RTO");
    assert_eq!(timeout, sent_at + 3000);
    // An implementation may arm an earlier PTO, but it must not send a probe
    // without an RTT sample. Observe wire output instead of timer layout.
    flow.on_timer(sent_at + 1100);
    assert!(drain(&mut flow).is_empty(), "no early duplicate data before an RTT sample");
    acknowledge(&mut flow, TcpFlags::ACK, sent_at + 1200);
    assert_eq!(flow.srtt_ms(), Some(1200));
    flow.queue_send(Bytes::from_static(b"next data")).expect("queue next flight");
    flow.pump(sent_at + 1201);
    drain(&mut flow);
    assert!(flow.next_deadline() < flow.rto_deadline(), "a genuine RTT sample enables TLP");
    drop(flow);
    assert_eq!(governor.used(), 0);
}

#[test]
fn tail_probe_reset_does_not_create_rtt_evidence() {
    let mut recovery = RackTlp::default();
    recovery.note_rtt_sample();
    assert!(recovery.can_send_tlp());
    recovery.mark_tlp_sent(SeqNum(123));
    recovery.reset_tlp();
    assert!(!recovery.can_send_tlp(), "clearing an episode is not a new RTT measurement");
    recovery.note_rtt_sample();
    assert!(recovery.can_send_tlp());
}

#[test]
fn tail_probe_reset_preserves_a_real_new_rtt_sample() {
    let mut recovery = RackTlp::default();
    recovery.note_rtt_sample();
    recovery.mark_tlp_sent(SeqNum(123));
    recovery.note_rtt_sample();
    recovery.reset_tlp();
    assert!(recovery.can_send_tlp(), "reset must retain a newly obtained measurement");
}

#[test]
fn rto_after_a_probe_keeps_tlp_blocked_until_an_unambiguous_ack() {
    rtt_after_last_probe_is_required(Scenario::default());
}

fn rtt_after_last_probe_is_required(scenario: Scenario) {
    let (mut flow, governor, connected_at) = connect(false, scenario);
    assert_eq!(flow.srtt_ms(), Some(scenario.handshake_rtt));
    flow.queue_send(Bytes::from_static(b"old flight")).expect("queue data");
    flow.pump(connected_at + 1);
    drain(&mut flow);
    let probe_at = flow.next_deadline().expect("eligible tail probe");
    assert!(probe_at < flow.rto_deadline().expect("RTO"));
    flow.on_timer(probe_at);
    assert_eq!(drain(&mut flow).len(), 1);
    let retry_at = flow.rto_deadline().expect("RTO following the probe");
    flow.on_timer(retry_at);
    assert_eq!(drain(&mut flow).len(), 1);
    acknowledge(&mut flow, TcpFlags::ACK, retry_at + 10);
    assert_eq!(flow.srtt_ms(), Some(scenario.handshake_rtt), "the retransmitted flight has no new RTT evidence");
    let sent_at = retry_at + 11;
    flow.queue_send(Bytes::from_static(b"fresh flight")).expect("queue fresh data");
    flow.pump(sent_at);
    assert_eq!(drain(&mut flow).len(), 1);
    assert!(flow.rto_deadline().is_some_and(|at| at > sent_at + 120));
    flow.on_timer(sent_at + 120);
    assert!(drain(&mut flow).is_empty(),
        "RTO recovery must not waive the sample required since the last probe");
    acknowledge(&mut flow, TcpFlags::ACK, sent_at + 150);
    flow.queue_send(Bytes::from_static(b"qualified flight")).expect("queue qualified data");
    flow.pump(sent_at + 151);
    drain(&mut flow);
    assert!(flow.next_deadline() < flow.rto_deadline(), "unambiguous progress re-enables TLP");
    drop(flow);
    assert_eq!(governor.used(), 0);
}

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
}

#[test]
fn seeded_tail_probe_rtt_prerequisite_survives_open_modes_recovery_and_wrap() {
    let seed = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4435_5450, |text|
        u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("hexadecimal AUDIT_SEED"));
    let mut random = Random(seed);
    for index in 0..64 {
        let scenario = Scenario {
            algorithm: if index % 2 == 0 { CongestionAlgorithm::Cubic } else { CongestionAlgorithm::Bbr },
            ipv6: index & 2 != 0,
            passive: index & 4 != 0,
            local_isn: if index % 3 == 0 { u32::MAX - 4 } else { u32::try_from(random.next() & u64::from(u32::MAX)).unwrap() },
            remote_isn: u32::try_from(random.next() & u64::from(u32::MAX)).unwrap(),
            start: random.next() % (1_u64 << 34),
            handshake_rtt: 10 + random.next() % 30,
        };
        first_rtt_is_required(scenario);
        rtt_after_last_probe_is_required(scenario);
    }
}
