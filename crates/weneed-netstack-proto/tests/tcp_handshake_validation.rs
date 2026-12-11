// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local handshake checks through the public Sans-IO flow interface.
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpEvent, TcpFlow, TcpFlowError, TcpState};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

struct Pending {
    flow: TcpFlow,
    governor: MemoryGovernor,
    remote_isn: u32,
}

impl Pending {
    fn new(simultaneous: bool, ipv6: bool, local_isn: u32, remote_isn: u32) -> Self {
        let budget = NetstackBudgetConfig::mobile();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let (local, remote) = if ipv6 {
            (IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes()),
             IpAddress::V6(0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes()))
        } else {
            (IpAddress::V4([10, 0, 0, 2]), IpAddress::V4([10, 0, 0, 1]))
        };
        let tuple = FlowTuple::new(IpEndpoint::new(local, 443), IpEndpoint::new(remote, 12000));
        let profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };
        let syn = TcpSegment { source_port: 12000, destination_port: 443, sequence: remote_isn,
            acknowledgment: 0, flags: TcpFlags::SYN, window: 4096, urgent_pointer: 0, options: &[], payload: &[] };
        let flow = if simultaneous {
            let mut flow = TcpFlow::new_active(tuple, profile, SeqNum(local_isn), budget, &governor,
                CongestionAlgorithm::Cubic, 0).expect("active open");
            flow.on_segment(&syn, 1).expect("peer simultaneous SYN");
            flow
        } else {
            TcpFlow::new_passive(tuple, profile, SeqNum(local_isn), budget, &governor,
                CongestionAlgorithm::Cubic, &syn, 1).expect("passive open")
        };
        let mut pending = Self { flow, governor, remote_isn };
        assert_eq!(pending.flow.state(), TcpState::SynReceived);
        pending.flow.drain_transmits_into(&mut Vec::new());
        pending.flow.drain_events_into(&mut Vec::new());
        pending
    }

    fn segment<'a>(&self, sequence: u32, flags: TcpFlags, payload: &'a [u8]) -> TcpSegment<'a> {
        TcpSegment { source_port: 12000, destination_port: 443, sequence,
            acknowledgment: self.flow.next_sequence().0, flags, window: 4096,
            urgent_pointer: 0, options: &[], payload }
    }

    fn finish_and_release(mut self) {
        if self.flow.state() == TcpState::SynReceived {
            let ack = self.segment(self.remote_isn.wrapping_add(1), TcpFlags::ACK, &[]);
            self.flow.on_segment(&ack, 3).expect("ordinary final ACK remains usable");
        }
        assert_eq!(self.flow.state(), TcpState::Established);
        assert_eq!(self.flow.earliest_unacked_sequence(), None);
        drop(self.flow);
        assert_eq!(self.governor.used(), 0, "flow drop returns all reservations");
    }
}

fn rejects_changed_syn(mut pending: Pending, sequence: u32, flags: TcpFlags, payload: &[u8]) {
    let before = (pending.flow.next_sequence(), pending.flow.next_acknowledgment(),
        pending.flow.earliest_unacked_sequence(), pending.flow.rto_deadline(), pending.governor.used());
    let segment = pending.segment(sequence, flags, payload);
    let result = pending.flow.on_segment(&segment, 2);
    assert_eq!(pending.flow.state(), TcpState::SynReceived, "a new SYN must not finish the old handshake");
    assert_eq!(result, Err(TcpFlowError::InvalidPacket));
    assert_eq!((pending.flow.next_sequence(), pending.flow.next_acknowledgment(),
        pending.flow.earliest_unacked_sequence(), pending.flow.rto_deadline(), pending.governor.used()), before);
    assert_eq!(pending.flow.readable_bytes(), 0);
    let mut events = Vec::new();
    pending.flow.drain_events_into(&mut events);
    assert!(!events.contains(&TcpEvent::Connected));
    let mut replies = Vec::new();
    pending.flow.drain_transmits_into(&mut replies);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].flags, TcpFlags::ACK);
    assert_eq!(replies[0].sequence, before.0);
    assert_eq!(replies[0].acknowledgment, before.1);
    assert!(replies[0].payload.is_empty());
    pending.finish_and_release();
}

#[test]
fn syn_received_rejects_changed_syn_before_ack_promotion_and_retains_retry_credit() {
    for simultaneous in [false, true] {
        for ipv6 in [false, true] {
            for (local, remote) in [(700, 100), (u32::MAX, u32::MAX), (u32::MAX - 1, u32::MAX - 2)] {
                for offset in [1_u32, 2, 64, u32::MAX] {
                    for flags in [TcpFlags::SYN, TcpFlags::SYN.union(TcpFlags::ACK)] {
                        for payload in [&[][..], &b"later-handshake-data"[..]] {
                            rejects_changed_syn(Pending::new(simultaneous, ipv6, local, remote),
                                remote.wrapping_add(offset), flags, payload);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn original_syn_repeats_and_normal_final_acks_keep_both_open_modes_working() {
    for simultaneous in [false, true] {
        for ipv6 in [false, true] {
            for remote in [100, u32::MAX, u32::MAX - 2] {
                let mut pending = Pending::new(simultaneous, ipv6, u32::MAX, remote);
                let original = pending.segment(remote, TcpFlags::SYN, &[]);
                pending.flow.on_segment(&original, 2).expect("original SYN repeat");
                assert_eq!(pending.flow.state(), TcpState::SynReceived);
                let flags = if simultaneous { TcpFlags::SYN.union(TcpFlags::ACK) } else { TcpFlags::ACK };
                let sequence = if simultaneous { remote } else { remote.wrapping_add(1) };
                let final_ack = pending.segment(sequence, flags, b"ready");
                pending.flow.on_segment(&final_ack, 3).expect("valid handshake completion");
                assert_eq!(pending.flow.state(), TcpState::Established);
                assert_eq!(pending.flow.readable_bytes(), 5);
                assert_eq!(pending.flow.next_acknowledgment(), SeqNum(remote.wrapping_add(6)));
                pending.finish_and_release();
            }
        }
    }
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

    fn word(&mut self) -> u32 { u32::try_from(self.next() & u64::from(u32::MAX)).expect("low word") }
}

#[test]
fn seeded_syn_received_uses_the_original_syn_sequence_before_accepting_ack() {
    let seed = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4434_4853_u64, |raw| {
        raw.strip_prefix("0x").map_or_else(|| raw.parse().expect("decimal seed"),
            |hex| u64::from_str_radix(hex, 16).expect("hexadecimal seed"))
    });
    let mut random = Random(seed);
    for _ in 0..256 {
        let simultaneous = random.next() & 1 != 0;
        let ipv6 = random.next() & 1 != 0;
        let local = random.word();
        let remote = random.word();
        let offset = match random.next() % 4 {
            0 => 0,
            1 => u32::MAX,
            _ => 1 + random.word() % 128,
        };
        let payload = random.word().to_le_bytes();
        let length = usize::try_from(random.next() % 5).expect("small payload");
        let mut pending = Pending::new(simultaneous, ipv6, local, remote);
        if offset == 0 {
            let valid = pending.segment(remote, TcpFlags::SYN.union(TcpFlags::ACK), &payload[..length]);
            pending.flow.on_segment(&valid, 2).expect("original SYN acknowledgment");
            assert_eq!(pending.flow.state(), TcpState::Established);
            assert_eq!(pending.flow.readable_bytes(), length);
            assert_eq!(pending.flow.next_acknowledgment(), SeqNum(remote).advance(length + 1));
            pending.finish_and_release();
        } else {
            rejects_changed_syn(pending, remote.wrapping_add(offset), TcpFlags::SYN.union(TcpFlags::ACK), &payload[..length]);
        }
    }
}
