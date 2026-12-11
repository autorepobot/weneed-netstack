// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn peer_segment(sequence: SeqNum, acknowledgment: SeqNum, flags: TcpFlags, window: u16) -> TcpSegment<'static> {
    TcpSegment { source_port: 443, destination_port: 18000, sequence: sequence.0, acknowledgment: acknowledgment.0,
        flags, window, urgent_pointer: 0, options: &[], payload: &[] }
}

fn take_packets(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut packets = Vec::new();
    flow.drain_transmits_into(&mut packets);
    packets
}

fn connected(algorithm: CongestionAlgorithm) -> TcpFlow {
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let tuple = FlowTuple::new(
        IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), 18000),
        IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443),
    );
    let mut flow = TcpFlow::new_active(tuple, TcpFingerprintProfile::default(), SeqNum(u32::MAX - 3000),
        budget, &governor, algorithm, 100).unwrap();
    take_packets(&mut flow);
    let mut syn_ack = peer_segment(SeqNum(100), flow.next_sequence(), TcpFlags::SYN.union(TcpFlags::ACK), 32_000);
    syn_ack.options = &[2, 4, 5, 180]; // MSS 1460; no SACK.
    flow.on_segment(&syn_ack, 120).unwrap();
    assert_eq!(flow.state(), TcpState::Established);
    take_packets(&mut flow);
    flow
}

fn two_missing_segments(first_repair_ack: u64, pauses: &[u8]) {
    for algorithm in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr] {
        for &pause in pauses {
            let mut flow = connected(algorithm);
            flow.queue_send(Bytes::from(vec![0x56; 6 * 1460])).unwrap();
            flow.pump(121);
            let original = take_packets(&mut flow);
            assert_eq!(original.len(), 6);
            // The first two segments are lost. The four successfully received
            // successors each elicit a duplicate ACK without selective blocks.
            let ack = peer_segment(flow.next_acknowledgment(), original[0].sequence, TcpFlags::ACK, 32_000);
            for t in 141..=144 { flow.on_segment(&ack, t).unwrap(); }
            let first_repair = take_packets(&mut flow);
            assert_eq!(first_repair.len(), 1);
            assert_eq!(first_repair[0].sequence, original[0].sequence);

            // The receiver has accepted the first repair but still lacks the
            // second segment. It can reopen its temporarily closed window
            // before a persist probe or retransmission timer has fired.
            let mut partial = peer_segment(flow.next_acknowledgment(), original[1].sequence,
                TcpFlags::ACK, if pause != 0 { 0 } else { 32_000 });
            flow.on_segment(&partial, first_repair_ack).unwrap();
            let mut opened = first_repair_ack + 3;
            if pause != 0 {
                assert!(take_packets(&mut flow).is_empty());
                if pause == 2 {
                    let probe_at = flow.next_deadline().unwrap();
                    flow.on_timer(probe_at);
                    let probe = take_packets(&mut flow);
                    assert_eq!(probe.len(), 1);
                    assert_eq!((probe[0].sequence, probe[0].payload.len()), (original[1].sequence, 1));
                    // The receiver can accept one persist byte and then reopen.
                    partial.acknowledgment = original[1].sequence.advance(1).0;
                    opened = probe_at + 1;
                }
                partial.window = 32_000;
                flow.on_segment(&partial, opened).unwrap();
            }
            let next_repair = take_packets(&mut flow);
            assert_eq!(next_repair.len(), 1, "{algorithm:?}, pause={pause}");
            assert_eq!(next_repair[0].sequence.0, partial.acknowledgment);
            assert_eq!(next_repair[0].payload.as_ref(), &original[1].payload[usize::from(pause == 2)..]);
            flow.on_segment(&partial, opened + 1).unwrap();
            assert!(take_packets(&mut flow).is_empty(), "one repair per hole");
        }
    }
}

// Both public reads and shard-level queue drains use the same ReceiveBuffer.
fn partial_read_owners(chunk: usize, reads: usize, app_retains_first_byte: bool) {
    let length = 1_400;
    for queue in [false, true] {
        let mut flow = connected(CongestionAlgorithm::Cubic);
        let body = vec![0x5c; length];
        let mut input = peer_segment(flow.next_acknowledgment(), flow.next_sequence(), TcpFlags::ACK, 32_000);
        input.payload = &body;
        flow.on_segment(&input, 125).unwrap();
        if queue {
            let mut second = peer_segment(flow.next_acknowledgment(), flow.next_sequence(), TcpFlags::ACK, 32_000);
            second.payload = &[0x7a];
            flow.on_segment(&second, 126).unwrap();
        }
        let mut last = None;
        for _ in 0..reads {
            let part = flow.read(chunk).unwrap();
            assert_eq!(part.len(), chunk);
            assert!(part.iter().all(|&byte| byte == 0x5c));
            last = Some(part);
        }
        let rest = flow.read(length).unwrap();
        assert_eq!(rest.len(), length - chunk * reads);
        assert!(rest.iter().all(|&byte| byte == 0x5c));
        if queue {
            assert_eq!(flow.read(length).unwrap().as_ref(), &[0x7a]);
        }
        if app_retains_first_byte {
            drop(rest);
            let prefix = Vec::from(last.unwrap());
            assert_eq!(prefix.capacity(), 1, "one app-owned byte must not pin the whole packet");
        } else {
            drop(last);
            let tail = Vec::from(rest);
            assert_eq!(tail.capacity(), 1, "tiny unread tail must release the old payload");
        }
    }
}

#[test]
fn one_byte_protocol_read_does_not_pin_a_full_packet_in_the_application() {
    partial_read_owners(1, 1, true);
}

#[test]
fn partial_protocol_reads_release_the_original_allocation_held_by_the_stack_tail() {
    partial_read_owners(1_399, 1, false);
    partial_read_owners(1, 1_399, false);
}

#[test]
fn closing_a_receive_gap_can_release_a_partially_overlapped_coalesced_packet() {
    let mut flow = connected(CongestionAlgorithm::Cubic);
    let start = flow.next_acknowledgment();
    let bytes = vec![0x72; 1_401];
    for (offset, end) in [(1, 701), (701, 1_401), (0, 1_400)] {
        let mut input = peer_segment(start.advance(offset), flow.next_sequence(), TcpFlags::ACK, 32_000);
        input.payload = &bytes[offset..end];
        flow.on_segment(&input, if offset == 0 { 128 } else { 126 }).unwrap();
    }
    assert_eq!(flow.next_acknowledgment(), start.advance(bytes.len()));
    assert_eq!(flow.read(1_400).unwrap().as_ref(), &bytes[..1_400]);
    let tail = Vec::from(flow.read(1_400).unwrap());
    assert_eq!(tail, [0x72]);
    assert_eq!(tail.capacity(), 1, "one unread byte must release the overlapped storage");
}

#[test]
fn partial_recovery_resumes_on_window_reopen_without_waiting_for_rto() {
    two_missing_segments(159, &[0, 1, 2]);
}

#[test]
fn a_no_sack_repair_ack_after_a_full_rtt_does_not_retransmit_already_received_successors() {
    two_missing_segments(165, &[0]);
}

