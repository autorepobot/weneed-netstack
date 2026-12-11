// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! SACK permission is granted by the SYN sent in the opposite direction.
use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::{SynOption, TcpFingerprintProfile};
use weneed_netstack_proto::fingerprint::profile::SynOptionList;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpOption, TcpSegment};

fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut packets = Vec::new();
    flow.drain_transmits_into(&mut packets);
    packets
}

fn peer(flow: &TcpFlow) -> TcpSegment<'static> {
    TcpSegment { source_port: 443, destination_port: 18_000,
        sequence: flow.next_acknowledgment().0, acknowledgment: flow.next_sequence().0,
        flags: TcpFlags::ACK, window: 32_000, urgent_pointer: 0, options: &[], payload: &[] }
}

fn connected(profile: TcpFingerprintProfile, passive: bool, peer_permission: bool) -> (TcpFlow, bool) {
    connected_at(profile, passive, peer_permission,
        [SeqNum(u32::MAX - 2_000), SeqNum(100)], false, CongestionAlgorithm::Cubic)
}

fn connected_at(profile: TcpFingerprintProfile, passive: bool, peer_permission: bool,
    sequences: [SeqNum; 2], ipv6: bool, algorithm: CongestionAlgorithm,
) -> (TcpFlow, bool) {
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let addresses = if ipv6 {
        [IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])]
    } else { [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])] };
    let tuple = FlowTuple::new(IpEndpoint::new(addresses[0], 18_000), IpEndpoint::new(addresses[1], 443));
    let options = if peer_permission { &[2, 4, 5, 180, 4, 2, 0, 0][..] } else { &[2, 4, 5, 180][..] };
    let incoming = TcpSegment { source_port: 443, destination_port: 18_000,
        sequence: sequences[1].0, acknowledgment: 0, flags: TcpFlags::SYN, window: 32_000,
        urgent_pointer: 0, options, payload: &[] };
    let mut flow = if passive {
        TcpFlow::new_passive(tuple, profile, sequences[0], budget,
            &governor, algorithm, &incoming, 0).unwrap()
    } else {
        TcpFlow::new_active(tuple, profile, sequences[0], budget,
            &governor, algorithm, 0).unwrap()
    };
    let local_syn = drain(&mut flow).pop().unwrap();
    let local_segment = TcpSegment { options: local_syn.options.as_slice(), ..peer(&flow) };
    let offered = local_segment.option_iter()
        .any(|option| matches!(option, TcpOption::SackPermitted));
    let mut reply = if passive { peer(&flow) } else { incoming };
    reply.acknowledgment = flow.next_sequence().0;
    reply.flags = if passive { TcpFlags::ACK } else { TcpFlags::SYN.union(TcpFlags::ACK) };
    flow.on_segment(&reply, 40).unwrap();
    assert_eq!(flow.state(), TcpState::Established);
    drain(&mut flow);
    (flow, offered)
}

fn sack(left: SeqNum, right: SeqNum) -> [u8; 12] {
    let mut options = [0; 12];
    options[..2].copy_from_slice(&[5, 10]);
    options[2..6].copy_from_slice(&left.0.to_be_bytes());
    options[6..10].copy_from_slice(&right.0.to_be_bytes());
    options
}

fn profile(mode: u8) -> TcpFingerprintProfile {
    let mut profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };
    match mode {
        0 => profile.sack_permitted = false,
        1 => profile.syn_option_order = SynOptionList::from_slice(&[SynOption::Mss]),
        2 => profile.syn_option_order = SynOptionList::from_slice(&[SynOption::Mss, SynOption::Eol, SynOption::SackPermitted]),
        _ => {}
    }
    profile
}

#[test]
fn unpermitted_sack_cannot_credit_delivery_or_open_the_congestion_window() {
    for passive in [false, true] {
        for mode in 0..3 {
            let (mut flow, offered) = connected(profile(mode), passive, true);
            assert!(!offered);
            let first = flow.next_sequence();
            let window = flow.congestion_window();
            flow.queue_send(Bytes::from(vec![0x5a; window + 1_460])).unwrap();
            flow.pump(50);
            let initial = drain(&mut flow);
            assert_eq!(initial.iter().map(|packet| packet.payload.len()).sum::<usize>(), window);
            let sent_end = flow.next_sequence();
            let mut acknowledgment = peer(&flow);
            acknowledgment.acknowledgment = first.0;
            let options = sack(first.advance(1_460), sent_end);
            acknowledgment.options = &options;
            flow.on_segment(&acknowledgment, 90).unwrap();
            assert_eq!(flow.delivered_bytes(), 0,
                "SACK was never permitted: passive={passive}, mode={mode}");
            assert_eq!(flow.next_sequence(), sent_end, "unpermitted SACK must not release pipe credit");
            assert!(drain(&mut flow).is_empty());
        }
    }
}

#[test]
fn unpermitted_dsack_cannot_change_reordering_state() {
    for passive in [false, true] {
        let (mut flow, offered) = connected(profile(0), passive, true);
        assert!(!offered);
        let first = flow.next_sequence();
        flow.queue_send(Bytes::from_static(b"already received")).unwrap();
        flow.pump(50);
        drain(&mut flow);
        flow.on_segment(&peer(&flow), 90).unwrap();
        let before = flow.reorder_window();
        let mut acknowledgment = peer(&flow);
        let options = sack(first, flow.next_sequence());
        acknowledgment.options = &options;
        flow.on_segment(&acknowledgment, 100).unwrap();
        assert_eq!(flow.reorder_window(), before, "DSACK was not permitted");
    }
}

#[test]
fn active_sack_permission_remains_directional_when_peer_does_not_offer_it() {
    let (mut flow, offered) = connected(profile(3), false, false);
    assert!(offered, "our SYN allows the peer to send SACK");
    let first = flow.next_sequence();
    flow.queue_send(Bytes::from(vec![0x5a; 6 * 1_460])).unwrap();
    flow.pump(50);
    assert_eq!(drain(&mut flow).len(), 6);
    let end = flow.next_sequence();
    let mut acknowledgment = peer(&flow);
    acknowledgment.acknowledgment = first.0;
    let options = sack(first.advance(1_460), end);
    acknowledgment.options = &options;
    flow.on_segment(&acknowledgment, 90).unwrap();
    assert_eq!(flow.delivered_bytes(), 5 * 1_460);
    assert!(flow.next_deadline().is_some_and(|deadline| deadline <= 100),
        "permitted incoming SACK must supply RACK evidence despite reverse-direction omission: {}", flow.diagnostic());
    flow.on_timer(100);
    let repair = drain(&mut flow);
    assert!(repair.iter().any(|packet| packet.sequence == first && !packet.payload.is_empty()),
        "RACK must repair the unsacked prefix");
}

#[test]
fn passive_syn_ack_omission_does_not_grant_incoming_sack_permission() {
    let (mut flow, offered) = connected(profile(3), true, false);
    assert!(!offered, "this implementation suppresses SACK-Permitted in an unnegotiated SYN-ACK");
    let first = flow.next_sequence();
    flow.queue_send(Bytes::from(vec![0x5a; 2 * 1_460])).unwrap();
    flow.pump(50);
    drain(&mut flow);
    let mut acknowledgment = peer(&flow);
    acknowledgment.acknowledgment = first.0;
    let options = sack(first.advance(1_460), flow.next_sequence());
    acknowledgment.options = &options;
    flow.on_segment(&acknowledgment, 90).unwrap();
    assert_eq!(flow.delivered_bytes(), 0);
}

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
        usize::try_from(self.next() % u64::try_from(limit).unwrap()).unwrap()
    }
    fn sequence(&mut self) -> SeqNum {
        SeqNum(u32::try_from(self.next() & u64::from(u32::MAX)).unwrap())
    }
}

fn audit_seed() -> u64 {
    std::env::var("AUDIT_SEED").map_or(0xdec1_0202_6a11_5acc, |raw| {
        let raw = raw.trim();
        raw.strip_prefix("0x").map_or_else(
            || raw.parse().expect("AUDIT_SEED must fit u64"),
            |hex| u64::from_str_radix(hex, 16).expect("AUDIT_SEED must fit hexadecimal u64"),
        )
    })
}

#[test]
fn seeded_directional_sack_delivery_matches_an_independent_byte_set() {
    let mut random = Random(audit_seed());
    for case in 0..96 {
        let mode = u8::try_from(random.below(4)).unwrap();
        let passive = random.below(2) == 0;
        let peer_permission = random.below(2) == 0;
        let mut offer = profile(mode);
        offer.mss = u16::try_from(536 + random.below(925)).unwrap();
        let sequences = if case % 2 == 0 {
            [SeqNum(u32::MAX - u32::try_from(random.below(512)).unwrap()), random.sequence()]
        } else { [random.sequence(), random.sequence()] };
        let algorithm = [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr, CongestionAlgorithm::LocalNoControl][case % 3];
        let (mut flow, offered) = connected_at(offer, passive, peer_permission, sequences, case % 2 == 0, algorithm);
        assert_eq!(offered, mode == 3 && (!passive || peer_permission));
        let length = 3 + random.below(1_022);
        let first = flow.next_sequence();
        flow.queue_send(Bytes::from(vec![0x5a; length])).unwrap();
        flow.pump(50);
        let initial = drain(&mut flow);
        assert_eq!(initial.iter().map(|packet| packet.payload.len()).sum::<usize>(), length);
        let end = flow.next_sequence();
        let window = flow.congestion_window();
        let mut delivered = vec![false; length];
        for now in [90, 91] {
            let left = 1 + random.below(length - 1);
            let right = left + 1 + random.below(length - left);
            let options = sack(first.advance(left), first.advance(right));
            let mut acknowledgment = peer(&flow);
            acknowledgment.acknowledgment = first.0;
            acknowledgment.options = &options;
            flow.on_segment(&acknowledgment, now).unwrap();
            if offered { delivered[left..right].fill(true); }
            let expected = u64::try_from(delivered.iter().filter(|&&byte| byte).count()).unwrap();
            assert_eq!(flow.delivered_bytes(), expected, "case={case}, mode={mode}, passive={passive}, peer={peer_permission}");
            assert_eq!(flow.next_sequence(), end);
            if !offered {
                assert_eq!(flow.congestion_window(), window);
                assert!(!flow.is_recovering());
                assert!(drain(&mut flow).is_empty());
            }
        }
        // A cumulative ACK releases every byte exactly once regardless of overlaps.
        flow.on_segment(&peer(&flow), 100).unwrap();
        assert_eq!(flow.delivered_bytes(), u64::try_from(length).unwrap());
        assert_eq!(flow.earliest_unacked_sequence(), None);
        assert!(!flow.is_recovering());
    }
}

#[test]
fn directional_feedback_keeps_rack_enabled_after_the_scoreboard_drains() {
    for peer_permission in [false, true] {
        let (mut flow, offered) = connected(profile(3), false, peer_permission);
        assert!(offered);
        let first = flow.next_sequence();
        flow.queue_send(Bytes::from(vec![0x5a; 3 * 1_460])).unwrap();
        flow.pump(50);
        assert_eq!(drain(&mut flow).len(), 3);
        // Only the middle packet arrives; the receiver reports its actual bytes.
        let options = sack(first.advance(1_460), first.advance(2 * 1_460));
        let mut acknowledgment = peer(&flow);
        acknowledgment.acknowledgment = first.0;
        acknowledgment.options = &options;
        flow.on_segment(&acknowledgment, 90).unwrap();
        flow.on_timer(100);
        let repair = drain(&mut flow);
        assert_eq!(repair.len(), 1);
        assert_eq!(repair[0].sequence, first);
        // The repaired head and SACKed middle are ACKed together. The surviving
        // original tail predates the acknowledged repair, so RACK still has loss
        // evidence even though the selective scoreboard is now empty.
        acknowledgment.options = &[];
        acknowledgment.acknowledgment = first.advance(2 * 1_460).0;
        flow.on_segment(&acknowledgment, 140).unwrap();
        let tail_repair = drain(&mut flow);
        assert_eq!(tail_repair.len(), 1, "RACK eligibility must survive scoreboard retirement");
        assert_eq!(tail_repair[0].sequence, first.advance(2 * 1_460));
        assert_eq!(tail_repair[0].payload.len(), 1_460);
    }
}

#[test]
fn sack_blocks_on_syn_ack_do_not_become_delivery_or_reordering_evidence() {
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let tuple = FlowTuple::new(IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 18_000),
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
    let initial = SeqNum(u32::MAX);
    let mut flow = TcpFlow::new_active(tuple, profile(3), initial, budget,
        &governor, CongestionAlgorithm::Cubic, 0).unwrap();
    drain(&mut flow);
    let mut options = vec![2, 4, 5, 180, 4, 2];
    options.extend_from_slice(&sack(initial, initial + 1)[..10]);
    let acknowledgment = TcpSegment { source_port: 443, destination_port: 18_000,
        sequence: 100, acknowledgment: flow.next_sequence().0,
        flags: TcpFlags::SYN.union(TcpFlags::ACK), window: 32_000,
        urgent_pointer: 0, options: &options, payload: &[] };
    flow.on_segment(&acknowledgment, 40).unwrap();
    assert_eq!(flow.state(), TcpState::Established);
    assert_eq!(flow.delivered_bytes(), 0);
    assert_eq!(flow.reorder_window(), 10, "SYN is not established-connection SACK feedback");
}

#[test]
fn simultaneous_open_preserves_the_original_directional_sack_offer() {
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let tuple = FlowTuple::new(IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 18_000),
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
    let mut flow = TcpFlow::new_active(tuple, profile(3), SeqNum(u32::MAX - 2_000), budget,
        &governor, CongestionAlgorithm::Cubic, 0).unwrap();
    drain(&mut flow);
    let mut acknowledgment = TcpSegment { source_port: 443, destination_port: 18_000,
        sequence: 100, acknowledgment: 0, flags: TcpFlags::SYN, window: 32_000,
        urgent_pointer: 0, options: &[2, 4, 5, 180], payload: &[] };
    flow.on_segment(&acknowledgment, 20).unwrap();
    assert_eq!(flow.state(), TcpState::SynReceived);
    let syn_ack = drain(&mut flow).pop().unwrap();
    let local = TcpSegment { options: syn_ack.options.as_slice(), ..peer(&flow) };
    assert!(!local.option_iter().any(|option| matches!(option, TcpOption::SackPermitted)));
    acknowledgment.flags = TcpFlags::SYN.union(TcpFlags::ACK);
    acknowledgment.acknowledgment = flow.next_sequence().0;
    flow.on_segment(&acknowledgment, 40).unwrap();
    assert_eq!(flow.state(), TcpState::Established);
    drain(&mut flow);
    let first = flow.next_sequence();
    flow.queue_send(Bytes::from(vec![0x5a; 2 * 1_460])).unwrap();
    flow.pump(50);
    drain(&mut flow);
    let options = sack(first.advance(1_460), first.advance(2 * 1_460));
    let acknowledgment = TcpSegment { acknowledgment: first.0, options: &options, ..peer(&flow) };
    flow.on_segment(&acknowledgment, 90).unwrap();
    assert_eq!(flow.delivered_bytes(), 1_460, "the original SYN allowed this directional SACK");
}
