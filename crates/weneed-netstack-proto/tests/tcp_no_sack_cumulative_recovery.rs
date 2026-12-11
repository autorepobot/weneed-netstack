// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Omitted local SACK offers preserve cumulative-ACK recovery across directions.
use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::profile::SynOptionList;
use weneed_netstack_proto::fingerprint::{SynOption, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpOption, TcpSegment};

fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut packets = Vec::new();
    flow.drain_transmits_into(&mut packets);
    packets
}

fn peer(flow: &TcpFlow, acknowledgment: SeqNum) -> TcpSegment<'static> {
    TcpSegment { source_port: 443, destination_port: 18_000,
        sequence: flow.next_acknowledgment().0, acknowledgment: acknowledgment.0,
        flags: TcpFlags::ACK, window: 32_000, urgent_pointer: 0, options: &[], payload: &[] }
}

fn connected(mode: u8, passive: bool, ipv6: bool, algorithm: CongestionAlgorithm) -> TcpFlow {
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let profile = TcpFingerprintProfile {
        timestamps_enabled: false,
        sack_permitted: mode != 0,
        syn_option_order: SynOptionList::from_slice(if mode == 2 {
            &[SynOption::Mss, SynOption::Eol, SynOption::SackPermitted]
        } else { &[SynOption::Mss] }),
        ..TcpFingerprintProfile::default()
    };
    let addresses = if ipv6 {
        [IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])]
    } else { [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])] };
    let tuple = FlowTuple::new(IpEndpoint::new(addresses[0], 18_000), IpEndpoint::new(addresses[1], 443));
    let syn = TcpSegment { source_port: 443, destination_port: 18_000,
        sequence: 100, acknowledgment: 0, flags: TcpFlags::SYN, window: 32_000,
        urgent_pointer: 0, options: &[2, 4, 5, 180, 4, 2, 0, 0], payload: &[] };
    let initial = SeqNum(u32::MAX - 3_000);
    let mut flow = if passive {
        TcpFlow::new_passive(tuple, profile, initial, budget, &governor, algorithm, &syn, 100).unwrap()
    } else { TcpFlow::new_active(tuple, profile, initial, budget, &governor, algorithm, 100).unwrap() };
    let local_syn = drain(&mut flow).pop().unwrap();
    let offered = TcpSegment { options: local_syn.options.as_slice(), ..peer(&flow, flow.next_sequence()) };
    assert!(!offered.option_iter().any(|item| matches!(item, TcpOption::SackPermitted)),
        "this direction has no permission to receive SACK: mode={mode}, passive={passive}");
    let mut reply = if passive { peer(&flow, flow.next_sequence()) } else { syn };
    reply.flags = if passive { TcpFlags::ACK } else { TcpFlags::SYN.union(TcpFlags::ACK) };
    reply.acknowledgment = flow.next_sequence().0;
    flow.on_segment(&reply, 120).unwrap();
    assert_eq!(flow.state(), TcpState::Established);
    drain(&mut flow);
    flow
}

fn repair_two_holes(partial_ack_at: u64) {
    for mode in 0..3 {
        for passive in [false, true] {
            for ipv6 in [false, true] {
                for algorithm in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr] {
                    let mut flow = connected(mode, passive, ipv6, algorithm);
                    flow.queue_send(Bytes::from(vec![0x56; 6 * 1_400])).unwrap();
                    flow.pump(121);
                    let original = drain(&mut flow);
                    assert_eq!(original.len(), 6);
                    // Packets 0 and 1 are missing. Each of the four stored later packets
                    // generates a duplicate cumulative ACK, with no SACK option.
                    let duplicate = peer(&flow, original[0].sequence);
                    for now in 141..=144 { flow.on_segment(&duplicate, now).unwrap(); }
                    let first = drain(&mut flow);
                    assert_eq!(first.len(), 1);
                    assert_eq!(first[0].sequence, original[0].sequence);
                    let partial = peer(&flow, original[1].sequence);
                    flow.on_segment(&partial, partial_ack_at).unwrap();
                    let second = drain(&mut flow);
                    assert_eq!(second.len(), 1,
                        "one new missing segment per partial ACK: mode={mode}, passive={passive}, ipv6={ipv6}, algorithm={algorithm:?}, at={partial_ack_at}; {}", flow.diagnostic());
                    assert_eq!(second[0].sequence, original[1].sequence);
                    assert_eq!(second[0].payload, original[1].payload);
                    let completed = peer(&flow, flow.next_sequence());
                    flow.on_segment(&completed, partial_ack_at + 20).unwrap();
                    assert_eq!(flow.delivered_bytes(), 6 * 1_400);
                    assert_eq!(flow.earliest_unacked_sequence(), None);
                    assert!(!flow.is_recovering());
                }
            }
        }
    }
}

#[test]
fn an_omitted_local_sack_offer_does_not_skip_partial_ack_repair() {
    repair_two_holes(159);
}

#[test]
fn an_omitted_local_sack_offer_does_not_repair_received_successors() {
    repair_two_holes(165);
}
