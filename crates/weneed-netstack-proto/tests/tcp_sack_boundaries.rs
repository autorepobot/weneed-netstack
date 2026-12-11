// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpFlowError, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut packets = Vec::new();
    flow.drain_transmits_into(&mut packets);
    packets
}
fn peer(flow: &TcpFlow) -> TcpSegment<'static> {
    TcpSegment { source_port: 443, destination_port: 18000,
        sequence: flow.next_acknowledgment().0, acknowledgment: flow.next_sequence().0,
        flags: TcpFlags::ACK, window: 32_000, urgent_pointer: 0, options: &[], payload: &[] }
}
fn connected(first: SeqNum) -> TcpFlow {
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let tuple = FlowTuple::new(
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 18000),
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
    let mut flow = TcpFlow::new_active(tuple, TcpFingerprintProfile::default(), first,
        budget, &governor, CongestionAlgorithm::Cubic, 0).unwrap();
    drain(&mut flow);
    let mut syn_ack = peer(&flow);
    syn_ack.sequence = 100;
    syn_ack.flags = TcpFlags::SYN.union(TcpFlags::ACK);
    syn_ack.options = &[2, 4, 5, 180, 4, 2, 0, 0];
    flow.on_segment(&syn_ack, 40).unwrap();
    assert_eq!(flow.state(), TcpState::Established);
    drain(&mut flow);
    assert_eq!(flow.reorder_window(), 10);
    flow
}
fn sack(left: SeqNum, right: SeqNum) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..2].copy_from_slice(&[5, 10]);
    bytes[2..6].copy_from_slice(&left.0.to_be_bytes());
    bytes[6..10].copy_from_slice(&right.0.to_be_bytes());
    bytes
}
fn sent_and_acked_across_zero() -> TcpFlow {
    let mut flow = connected(SeqNum(u32::MAX - 9));
    let first_data = flow.next_sequence();
    flow.queue_send(Bytes::from_static(b"0123456789abcdefghij")).unwrap();
    flow.pump(50);
    let sent = drain(&mut flow);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].sequence, first_data);
    assert_eq!(sent[0].payload.as_ref(), b"0123456789abcdefghij");
    let cumulative = peer(&flow);
    flow.on_segment(&cumulative, 90).unwrap();
    assert_eq!(flow.delivered_bytes(), 20);
    assert_eq!(flow.earliest_unacked_sequence(), None);
    assert_eq!(flow.reorder_window(), 10);
    drain(&mut flow);
    flow
}
fn ambiguous_sack_flow(first: SeqNum, reverse: bool) -> TcpFlow {
    let mut flow = connected(first);
    let left = flow.next_sequence();
    let right = left + (1 << 31);
    let options = if reverse { sack(right, left) } else { sack(left, right) };
    let mut ack = peer(&flow);
    ack.options = &options;
    // Either dropping the option or rejecting the packet must preserve recovery.
    if let Err(error) = flow.on_segment(&ack, 41) { assert_eq!(error, TcpFlowError::InvalidPacket); }
    drain(&mut flow);
    flow
}
#[test]
fn undefined_half_space_sack_preserves_reordering_state() {
    for first in [SeqNum(100), SeqNum(u32::MAX - 9)] {
        for reverse in [false, true] {
            let flow = ambiguous_sack_flow(first, reverse);
            assert_eq!(flow.reorder_window(), 10, "an undefined serial interval is not evidence of duplicate delivery");
        }
    }
}
#[test]
fn undefined_half_space_sack_keeps_three_duplicate_ack_repair() {
    for prior_report in [false, true] {
        let mut flow = if prior_report { ambiguous_sack_flow(SeqNum(u32::MAX - 2_000), false) }
            else { connected(SeqNum(u32::MAX - 2_000)) };
        let first_data = flow.next_sequence();
        flow.queue_send(Bytes::from(vec![0x5a; 6 * 1_460])).unwrap();
        flow.pump(50);
        let original = drain(&mut flow);
        assert_eq!(original.len(), 6);
        let mut ack = peer(&flow);
        ack.acknowledgment = first_data.0;
        for now in 90..93 { flow.on_segment(&ack, now).unwrap(); }
        let repair = drain(&mut flow);
        assert_eq!(repair.len(), 1, "three duplicate ACKs identify the unreported first data gap, prior_report={prior_report}");
        assert_eq!(repair[0].sequence, first_data);
        assert_eq!(repair[0].payload.as_ref(), original[0].payload.as_ref());
    }
}
#[test]
fn a_valid_duplicate_range_across_zero_remains_reordering_evidence() {
    let mut flow = sent_and_acked_across_zero();
    let options = sack(SeqNum(u32::MAX - 3), SeqNum(4));
    let mut ack = peer(&flow);
    ack.options = &options;
    flow.on_segment(&ack, 91).unwrap();
    assert_eq!(flow.reorder_window(), 20);
    assert_eq!(flow.delivered_bytes(), 20);
}

#[test]
fn a_valid_selective_range_across_zero_counts_only_its_payload_once() {
    let mut flow = connected(SeqNum(u32::MAX - 2_000));
    let first_data = flow.next_sequence();
    let payload_len = 6 * 1_460;
    flow.queue_send(Bytes::from(vec![0x5a; payload_len])).unwrap();
    flow.pump(50);
    let original = drain(&mut flow);
    assert_eq!(original.len(), 6);
    let options = sack(first_data.advance(1_460), first_data.advance(2_920));
    let mut selective = peer(&flow);
    selective.acknowledgment = first_data.0;
    selective.options = &options;
    flow.on_segment(&selective, 90).unwrap();
    assert_eq!(flow.delivered_bytes(), 1_460);
    flow.on_segment(&selective, 91).unwrap();
    assert_eq!(flow.delivered_bytes(), 1_460);
    let mut cumulative = peer(&flow);
    cumulative.acknowledgment = first_data.advance(payload_len).0;
    flow.on_segment(&cumulative, 92).unwrap();
    assert_eq!(flow.delivered_bytes(), payload_len as u64);
    assert_eq!(flow.earliest_unacked_sequence(), None);
}

#[test]
fn an_undefined_second_sack_option_is_rejected_before_recovery_changes() {
    let mut flow = sent_and_acked_across_zero();
    let before = flow.reorder_window();
    let valid = sack(SeqNum(u32::MAX - 3), SeqNum(4));
    let edge = flow.next_sequence();
    let undefined = sack(edge, edge + (1 << 31));
    let mut options = [0_u8; 20];
    options[..10].copy_from_slice(&valid[..10]);
    options[10..].copy_from_slice(&undefined[..10]);
    let mut ack = peer(&flow);
    ack.options = &options;
    assert_eq!(flow.on_segment(&ack, 91), Err(TcpFlowError::InvalidPacket));
    assert_eq!(flow.reorder_window(), before);
}

#[test]
fn sack_decoder_requires_a_positive_defined_forward_span() {
    use weneed_netstack_proto::wire::transport::{SackBlocks, decode_sack_blocks};
    for start in [0, 1, u32::MAX - 7, u32::MAX, 1 << 31] {
        for span in [0, 1, 8, (1 << 31) - 1, 1 << 31, (1 << 31) + 1, u32::MAX] {
            let left = SeqNum(start);
            let right = left + span;
            let raw = sack(left, right);
            let mut blocks = SackBlocks::new();
            let accepted = decode_sack_blocks(&raw[2..10], &mut blocks);
            assert_eq!(accepted, (1..(1 << 31)).contains(&span), "start={start}, span={span}");
            if accepted {
                assert_eq!(blocks.len(), 1);
                assert_eq!((blocks[0].left, blocks[0].right), (left.0, right.0));
            }
        }
    }
}

#[test]
fn contained_ranges_after_the_sent_data_do_not_change_recovery() {
    let mut flow = connected(SeqNum(u32::MAX - 2_000));
    let first_data = flow.next_sequence();
    flow.queue_send(Bytes::from(vec![0x5a; 1_460])).unwrap();
    flow.pump(50);
    assert_eq!(drain(&mut flow).len(), 1);
    let end = flow.next_sequence();
    let options = independent_two_block_options(sack(end + 100, end + 110), sack(end + 90, end + 120));
    let mut ack = peer(&flow);
    ack.acknowledgment = first_data.0;
    ack.options = &options;
    flow.on_segment(&ack, 90).unwrap();
    assert_eq!(flow.reorder_window(), 10);
    assert_eq!(flow.delivered_bytes(), 0);
    assert_eq!(flow.earliest_unacked_sequence(), Some(first_data));
}

#[test]
fn short_sack_range_at_ack_half_space_boundary_preserves_reordering_state() {
    let mut flow = connected(SeqNum(100));
    let acknowledgment = flow.next_sequence();
    let left = acknowledgment + ((1 << 31) - 10);
    let right = acknowledgment + (1 << 31);
    assert_eq!(left.distance_to(right), Some(10));
    assert_eq!(right.distance_to(acknowledgment), None);
    assert_eq!(acknowledgment.distance_to(right), None);
    let options = sack(left, right);
    let mut ack = peer(&flow);
    ack.options = &options;
    if let Err(error) = flow.on_segment(&ack, 41) {
        assert_eq!(error, TcpFlowError::InvalidPacket);
    }
    assert_eq!(flow.reorder_window(), 10,
        "a short SACK with an undefined right-edge/ACK relation is not established duplicate delivery");
}

#[test]
fn two_short_sack_ranges_half_a_space_apart_are_not_containment_evidence() {
    let mut flow = connected(SeqNum(100));
    let acknowledgment = flow.next_sequence();
    let first_left = acknowledgment + 100;
    let first_right = first_left + 10;
    let second_left = first_left + (1 << 31);
    let second_right = second_left + 10;
    assert_eq!(first_left.distance_to(first_right), Some(10));
    assert_eq!(second_left.distance_to(second_right), Some(10));
    assert_eq!(first_left.distance_to(second_left), None);
    assert_eq!(second_left.distance_to(first_left), None);
    let first = sack(first_left, first_right);
    let second = sack(second_left, second_right);
    let mut options = [0_u8; 20];
    options[..2].copy_from_slice(&[5, 18]);
    options[2..10].copy_from_slice(&first[2..10]);
    options[10..18].copy_from_slice(&second[2..10]);
    let mut ack = peer(&flow);
    ack.options = &options;
    if let Err(error) = flow.on_segment(&ack, 41) {
        assert_eq!(error, TcpFlowError::InvalidPacket);
    }
    assert_eq!(flow.reorder_window(), 10,
        "two disjoint short intervals with undefined relative order do not establish duplicate delivery");
}

fn independent_two_block_options(first: [u8; 12], second: [u8; 12]) -> [u8; 20] {
    let mut options = [0_u8; 20];
    options[..2].copy_from_slice(&[5, 18]);
    options[2..10].copy_from_slice(&first[2..10]);
    options[10..18].copy_from_slice(&second[2..10]);
    options
}

#[test]
fn a_sent_cross_zero_contained_duplicate_still_credits_its_covering_block_once() {
    let mut flow = connected(SeqNum(u32::MAX - 2_000));
    let first_data = flow.next_sequence();
    flow.queue_send(Bytes::from(vec![0x5a; 6 * 1_460])).unwrap();
    flow.pump(50);
    assert_eq!(drain(&mut flow).len(), 6);
    let options = independent_two_block_options(
        sack(first_data.advance(1_460), first_data.advance(2_920)),
        sack(first_data.advance(1_460), first_data.advance(4_380)),
    );
    let mut ack = peer(&flow);
    ack.acknowledgment = first_data.0;
    ack.options = &options;
    flow.on_segment(&ack, 90).unwrap();
    assert_eq!(flow.reorder_window(), 20);
    assert_eq!(flow.delivered_bytes(), 2_920);
    flow.on_segment(&ack, 91).unwrap();
    assert_eq!(flow.reorder_window(), 20);
    assert_eq!(flow.delivered_bytes(), 2_920);
    let mut cumulative = peer(&flow);
    cumulative.acknowledgment = first_data.advance(6 * 1_460).0;
    flow.on_segment(&cumulative, 92).unwrap();
    assert_eq!(flow.delivered_bytes(), 8_760);
    assert_eq!(flow.earliest_unacked_sequence(), None);
}

#[test]
fn short_sack_crossing_the_ack_antipode_is_not_old_duplicate_evidence() {
    let mut flow = connected(SeqNum(100));
    let acknowledgment = flow.next_sequence();
    let left = acknowledgment + ((1 << 31) - 10);
    let right = acknowledgment + ((1 << 31) + 10);
    assert_eq!(left.distance_to(right), Some(20));
    assert_eq!(left.distance_to(acknowledgment), None);
    assert!(right.distance_to(acknowledgment).is_some());
    let options = sack(left, right);
    let mut ack = peer(&flow);
    ack.options = &options;
    if let Err(error) = flow.on_segment(&ack, 41) {
        assert_eq!(error, TcpFlowError::InvalidPacket);
    }
    assert_eq!(flow.reorder_window(), 10);
}

#[test]
fn contained_sacks_crossing_the_ack_antipode_are_not_consistently_after_the_ack() {
    let mut flow = connected(SeqNum(100));
    let acknowledgment = flow.next_sequence();
    let options = independent_two_block_options(
        sack(acknowledgment + ((1 << 31) - 5), acknowledgment + ((1 << 31) + 5)),
        sack(acknowledgment + ((1 << 31) - 10), acknowledgment + ((1 << 31) + 10)),
    );
    let mut ack = peer(&flow);
    ack.options = &options;
    if let Err(error) = flow.on_segment(&ack, 41) {
        assert_eq!(error, TcpFlowError::InvalidPacket);
    }
    assert_eq!(flow.reorder_window(), 10);
}
