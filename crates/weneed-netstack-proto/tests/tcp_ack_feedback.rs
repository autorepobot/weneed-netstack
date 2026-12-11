// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure ACK feedback must be bounded when both directions lose the receive tail.
use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpFlowError, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn segment(packet: &TcpTransmit, sender: FlowTuple) -> TcpSegment<'_> {
    TcpSegment { source_port: sender.local.port, destination_port: sender.remote.port,
        sequence: packet.sequence.0, acknowledgment: packet.acknowledgment.0, flags: packet.flags,
        window: packet.window, urgent_pointer: 0, options: packet.options.as_slice(), payload: &packet.payload }
}
fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut output = Vec::new();
    flow.drain_transmits_into(&mut output);
    output
}
fn pair(initial: SeqNum, ipv6: bool) -> [TcpFlow; 2] {
    let local = if ipv6 { IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) }
        else { IpAddress::V4([192, 0, 2, 1]) };
    let remote = if ipv6 { IpAddress::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]) }
        else { IpAddress::V4([192, 0, 2, 2]) };
    let tuple = FlowTuple { local: IpEndpoint::new(local, 12_345), remote: IpEndpoint::new(remote, 443) };
    let budget = NetstackBudgetConfig { per_flow_max_rx_bytes: 4_096, delayed_ack_ms: 0, ..NetstackBudgetConfig::mobile() };
    let profile = TcpFingerprintProfile { initial_window: 4_096, window_scale: Some(7),
        timestamps_enabled: false, sack_permitted: false, ..TcpFingerprintProfile::default() };
    let governors = [MemoryGovernor::new(budget.max_total_memory_bytes), MemoryGovernor::new(budget.max_total_memory_bytes)];
    let mut a = TcpFlow::new_active(tuple, profile, initial, budget, &governors[0], CongestionAlgorithm::Cubic, 1).unwrap();
    let syn = drain(&mut a).pop().unwrap();
    let mut b = TcpFlow::new_passive(tuple.reversed(), profile, initial + 1_000, budget, &governors[1], CongestionAlgorithm::Cubic,
        &segment(&syn, tuple), 2).unwrap();
    for packet in drain(&mut b) { a.on_segment(&segment(&packet, tuple.reversed()), 3).unwrap(); }
    for packet in drain(&mut a) { b.on_segment(&segment(&packet, tuple), 4).unwrap(); }
    assert_eq!(a.state(), TcpState::Established);
    assert_eq!(b.state(), TcpState::Established);
    [a, b]
}

#[test]
fn simultaneous_zero_windows_do_not_sustain_a_pure_ack_feedback_loop() {
    for ipv6 in [false, true] {
        for initial in [SeqNum(100), SeqNum(u32::MAX - 2_000)] {
            let mut flows = pair(initial, ipv6);
            let mut prefixes = [Vec::new(), Vec::new()];
            for (side, flow) in flows.iter_mut().enumerate() {
                flow.queue_send(Bytes::from(vec![0x61; 4_061])).unwrap();
                flow.pump(10);
                prefixes[side] = drain(flow);
                flow.queue_send(Bytes::from(vec![0x62; 35])).unwrap();
                flow.pump(11);
                let lost_tail = drain(flow);
                assert_eq!(lost_tail.iter().map(|packet| packet.payload.len()).sum::<usize>(), 35);
                flow.close(12).unwrap();
                assert!(drain(flow).is_empty());
            }
            for (side, packets) in prefixes.iter().enumerate() {
                let tuple = flows[side].tuple();
                for packet in packets { flows[1 - side].on_segment(&segment(packet, tuple), 13).unwrap(); }
            }
            let mut acknowledgments = [None, None];
            for (side, flow) in flows.iter_mut().enumerate() {
                assert_eq!(flow.readable_bytes(), 4_061);
                let ack = drain(flow).pop().expect("zero window ACK");
                assert_eq!(ack.flags, TcpFlags::ACK);
                assert_eq!(ack.window, 0);
                assert!(ack.payload.is_empty());
                acknowledgments[side] = Some(ack);
            }
            let mut packet = acknowledgments[0].take().unwrap();
            let mut sender = 0;
            let mut feedback = 0;
            for _ in 0..16 {
                let tuple = flows[sender].tuple();
                let receiver = 1 - sender;
                flows[receiver].on_segment(&segment(&packet, tuple), 20).unwrap();
                let replies = drain(&mut flows[receiver]);
                assert!(replies.iter().all(|reply| reply.payload.is_empty() && reply.flags == TcpFlags::ACK));
                if replies.is_empty() { break; }
                feedback += replies.len();
                assert_eq!(replies.len(), 1);
                packet = replies.into_iter().next().unwrap();
                sender = receiver;
            }
            assert!(feedback <= 2, "pure ACK loop did not stop: {feedback} responses, ipv6={ipv6}, initial={initial:?}");
            // Ordinary duplicate data still needs an immediate ACK even when the
            // pure-control rate limit has just been exhausted.
            let tuple = flows[0].tuple();
            flows[1].on_segment(&segment(&prefixes[0][0], tuple), 21).unwrap();
            assert_eq!(drain(&mut flows[1]).len(), 1);
            // The next interval must still permit the required control response.
            let tuple = flows[0].tuple();
            let ack = acknowledgments[1].as_ref().unwrap();
            flows[0].on_segment(&segment(ack, tuple.reversed()), 120).unwrap();
            assert_eq!(drain(&mut flows[0]).len(), 1);
        }
    }
}

#[test]
fn out_of_window_pure_ack_responses_share_the_existing_control_rate_limit() {
    for ipv6 in [false, true] {
        let mut flows = pair(SeqNum(u32::MAX - 2_000), ipv6);
        let tuple = flows[1].tuple();
        let ack = TcpSegment {
            source_port: tuple.local.port, destination_port: tuple.remote.port,
            sequence: flows[0].next_acknowledgment().advance(4_097).0,
            acknowledgment: flows[0].next_sequence().0,
            flags: TcpFlags::ACK, window: 32, urgent_pointer: 0, options: &[], payload: &[],
        };
        let mut emitted = 0;
        for now in 20..36 {
            assert_eq!(flows[0].on_segment(&ack, now), Err(TcpFlowError::InvalidPacket));
            emitted += drain(&mut flows[0]).len();
        }
        assert_eq!(emitted, 1, "out-of-window pure ACK responses must be bounded");
        assert_eq!(flows[0].on_segment(&ack, 120), Err(TcpFlowError::InvalidPacket));
        assert_eq!(drain(&mut flows[0]).len(), 1);
    }
}

#[test]
fn pure_ack_throttling_handles_zero_interval_edges_and_clock_regression() {
    let mut flows = pair(SeqNum(100), false);
    let tuple = flows[1].tuple();
    let keepalive = TcpSegment {
        source_port: tuple.local.port, destination_port: tuple.remote.port,
        sequence: flows[0].next_acknowledgment().0.wrapping_sub(1),
        acknowledgment: flows[0].next_sequence().0,
        flags: TcpFlags::ACK, window: 32, urgent_pointer: 0, options: &[], payload: &[],
    };
    for (now, expected) in [(0, 1), (1, 0), (99, 0), (100, 1), (101, 0), (0, 0), (199, 0), (200, 1)] {
        flows[0].on_segment(&keepalive, now).unwrap();
        assert_eq!(drain(&mut flows[0]).len(), expected, "control rate limit at clock={now}");
    }
    let data = TcpSegment { sequence: flows[0].next_acknowledgment().0, payload: b"x", ..keepalive };
    flows[0].on_segment(&data, 201).unwrap();
    assert_eq!(drain(&mut flows[0]).len(), 1, "data ACK must not consume the control response allowance");
    assert_eq!(flows[0].read(1).as_deref(), Some(b"x".as_slice()));
}

#[test]
fn resets_outside_the_receive_window_are_silent() {
    for ipv6 in [false, true] {
        for offset in [u32::MAX, 4_096, 4_097, 1 << 31] {
            let mut flows = pair(SeqNum(u32::MAX - 2_000), ipv6);
            let tuple = flows[1].tuple();
            let reset = TcpSegment {
                source_port: tuple.local.port, destination_port: tuple.remote.port,
                sequence: flows[0].next_acknowledgment().0.wrapping_add(offset), acknowledgment: 0,
                flags: TcpFlags::RST, window: 0, urgent_pointer: 0, options: &[], payload: &[],
            };
            let _ = flows[0].on_segment(&reset, 20);
            assert_eq!(flows[0].state(), TcpState::Established);
            assert!(drain(&mut flows[0]).is_empty(), "RFC 5961 section 3.2: out-of-window reset must be silent, offset={offset}");
        }
    }
}

#[test]
fn a_full_receive_window_silences_nonexact_rst_and_accepts_the_exact_rst() {
    for ipv6 in [false, true] {
        let mut flows = pair(SeqNum(u32::MAX - 2_000), ipv6);
        let tuple = flows[1].tuple();
        let payload = [0x61; 4_096];
        let data = TcpSegment {
            source_port: tuple.local.port, destination_port: tuple.remote.port,
            sequence: flows[0].next_acknowledgment().0, acknowledgment: flows[0].next_sequence().0,
            flags: TcpFlags::ACK, window: 32, urgent_pointer: 0, options: &[], payload: &payload,
        };
        flows[0].on_segment(&data, 10).unwrap();
        assert_eq!(drain(&mut flows[0]).pop().unwrap().window, 0);
        let mut reset = TcpSegment {
            sequence: flows[0].next_acknowledgment().advance(1).0,
            acknowledgment: 0, flags: TcpFlags::RST, payload: &[], ..data
        };
        flows[0].on_segment(&reset, 20).unwrap();
        assert_eq!(flows[0].state(), TcpState::Established);
        assert!(drain(&mut flows[0]).is_empty(), "zero receive window has no nonexact in-window reset sequence");
        reset.sequence = flows[0].next_acknowledgment().0;
        flows[0].on_segment(&reset, 21).unwrap();
        assert_eq!(flows[0].state(), TcpState::Closed);
    }
}

#[test]
fn reset_challenges_preserve_unscaled_credit_but_exclude_its_right_edge() {
    for ipv6 in [false, true] {
        for initial in [SeqNum(100), SeqNum(u32::MAX - 2_000)] {
            for (received, offset, expected_reply) in [(0, 1, true), (0, 4_095, true), (0, 4_096, false),
                (4_061, 1, true), (4_061, 34, true), (4_061, 35, false)]
            {
                let mut flows = pair(initial, ipv6);
                let tuple = flows[1].tuple();
                let payload = vec![0x61; received];
                if received != 0 {
                    let data = TcpSegment {
                        source_port: tuple.local.port, destination_port: tuple.remote.port,
                        sequence: flows[0].next_acknowledgment().0, acknowledgment: flows[0].next_sequence().0,
                        flags: TcpFlags::ACK, window: 32, urgent_pointer: 0, options: &[], payload: &payload,
                    };
                    flows[0].on_segment(&data, 10).unwrap();
                    assert_eq!(drain(&mut flows[0]).pop().unwrap().window, 0);
                }
                let mut reset = TcpSegment {
                    source_port: tuple.local.port, destination_port: tuple.remote.port,
                    sequence: flows[0].next_acknowledgment().advance(offset).0, acknowledgment: 0,
                    flags: TcpFlags::RST, window: 0, urgent_pointer: 0, options: &[], payload: &[],
                };
                flows[0].on_segment(&reset, 20).unwrap();
                assert_eq!(flows[0].state(), TcpState::Established);
                let responses = drain(&mut flows[0]);
                assert_eq!(responses.len(), usize::from(expected_reply), "received={received}, offset={offset}, ipv6={ipv6}");
                assert!(responses.iter().all(|reply| reply.flags == TcpFlags::ACK && reply.payload.is_empty()));
                reset.sequence = flows[0].next_acknowledgment().0;
                flows[0].on_segment(&reset, 21).unwrap();
                assert_eq!(flows[0].state(), TcpState::Closed);
            }
        }
    }
}

#[test]
fn syn_sent_rst_validation_still_depends_on_acknowledging_the_syn() {
    for ipv6 in [false, true] {
        let established = pair(SeqNum(100), ipv6);
        let tuple = established[0].tuple();
        drop(established);
        let budget = NetstackBudgetConfig::mobile();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let mut flow = TcpFlow::new_active(tuple, TcpFingerprintProfile::default(), SeqNum(u32::MAX), budget,
            &governor, CongestionAlgorithm::Cubic, 1).unwrap();
        assert_eq!(drain(&mut flow).len(), 1);
        let mut reset = TcpSegment {
            source_port: tuple.remote.port, destination_port: tuple.local.port,
            sequence: 0x8000_0000, acknowledgment: flow.next_sequence().0,
            flags: TcpFlags::RST, window: 0, urgent_pointer: 0, options: &[], payload: &[],
        };
        flow.on_segment(&reset, 10).unwrap();
        assert_eq!(flow.state(), TcpState::SynSent);
        assert!(drain(&mut flow).is_empty());
        reset.flags = TcpFlags::RST.union(TcpFlags::ACK);
        reset.acknowledgment = reset.acknowledgment.wrapping_add(1);
        flow.on_segment(&reset, 11).unwrap();
        assert_eq!(flow.state(), TcpState::SynSent);
        assert!(drain(&mut flow).is_empty());
        reset.acknowledgment = flow.next_sequence().0;
        flow.on_segment(&reset, 12).unwrap();
        assert_eq!(flow.state(), TcpState::Closed);
    }
}

#[test]
fn syn_received_reset_uses_its_window_instead_of_the_final_ack_sequence_rule() {
    for ipv6 in [false, true] {
        for offset in [1, 4_095, 4_096, u32::MAX] {
            let established = pair(SeqNum(100), ipv6);
            let tuple = established[1].tuple();
            drop(established);
            let budget = NetstackBudgetConfig { per_flow_max_rx_bytes: 4_096, ..NetstackBudgetConfig::mobile() };
            let profile = TcpFingerprintProfile { initial_window: 4_096, timestamps_enabled: false, ..TcpFingerprintProfile::default() };
            let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
            let syn = TcpSegment {
                source_port: tuple.remote.port, destination_port: tuple.local.port,
                sequence: u32::MAX - 2_000, acknowledgment: 0, flags: TcpFlags::SYN,
                window: 4_096, urgent_pointer: 0, options: &[], payload: &[],
            };
            let mut flow = TcpFlow::new_passive(tuple, profile, SeqNum(400), budget, &governor,
                CongestionAlgorithm::Cubic, &syn, 1).unwrap();
            assert_eq!(drain(&mut flow).len(), 1);
            assert_eq!(flow.state(), TcpState::SynReceived);
            let mut reset = TcpSegment { sequence: flow.next_acknowledgment().0.wrapping_add(offset),
                flags: TcpFlags::RST, ..syn };
            assert_eq!(flow.on_segment(&reset, 10), Err(TcpFlowError::InvalidPacket));
            assert_eq!(flow.state(), TcpState::SynReceived);
            let replies = drain(&mut flow);
            assert_eq!(replies.len(), usize::from(offset < 4_096));
            assert!(replies.iter().all(|reply| reply.flags == TcpFlags::ACK));
            reset.sequence = flow.next_acknowledgment().0;
            flow.on_segment(&reset, 11).unwrap();
            assert_eq!(flow.state(), TcpState::Closed);
        }
    }
}

// Independently reviewed progress checks after the control response quota is spent.
fn feedback_packet(flow: &TcpFlow) -> TcpSegment<'static> {
    let peer = flow.tuple().reversed();
    TcpSegment { source_port: peer.local.port, destination_port: peer.remote.port,
        sequence: flow.next_acknowledgment().0.wrapping_sub(1),
        acknowledgment: flow.next_sequence().0, flags: TcpFlags::ACK, window: 32,
        urgent_pointer: 0, options: &[], payload: &[] }
}
fn exhaust_feedback(flow: &mut TcpFlow) {
    let control = feedback_packet(flow);
    flow.on_segment(&control, 20).unwrap();
    assert_eq!(drain(flow).len(), 1);
    flow.on_segment(&control, 21).unwrap();
    assert!(drain(flow).is_empty());
}
#[test]
fn data_fin_and_single_byte_probes_bypass_exhausted_feedback_allowance() {
    for ipv6 in [false, true] {
        for initial in [SeqNum(100), SeqNum(u32::MAX - 2000)] {
            for case in 0..6 {
                let mut flows = pair(initial, ipv6);
                let receiver = &mut flows[0];
                exhaust_feedback(receiver);
                let base = feedback_packet(receiver);
                let next = receiver.next_acknowledgment().0;
                let incoming = match case {
                    0 => TcpSegment { sequence: next, payload: b"x", ..base },
                    1 => TcpSegment { sequence: next, flags: TcpFlags::ACK.union(TcpFlags::FIN), ..base },
                    2 => TcpSegment { payload: b"x", ..base },
                    3 => TcpSegment { sequence: next.wrapping_add(4097), payload: b"x", ..base },
                    4 => TcpSegment { sequence: next.wrapping_add(4097), flags: TcpFlags::ACK.union(TcpFlags::FIN), ..base },
                    _ => TcpSegment { flags: TcpFlags::ACK.union(TcpFlags::FIN), ..base },
                };
                let result = receiver.on_segment(&incoming, 22);
                if case == 3 || case == 4 { assert_eq!(result, Err(TcpFlowError::InvalidPacket)); }
                else { assert!(result.is_ok(), "case={case}: {result:?}"); }
                let output = drain(receiver);
                assert_eq!(output.len(), 1, "case={case}, ipv6={ipv6}, initial={initial:?}");
                assert_eq!(output[0].flags, TcpFlags::ACK);
                if case == 0 { assert_eq!(receiver.readable_bytes(), 1); }
                if case == 1 { assert_eq!(receiver.state(), TcpState::CloseWait); }
            }
        }
    }
}
#[test]
fn suppressed_feedback_still_processes_new_cumulative_ack() {
    for ipv6 in [false, true] {
        let mut flows = pair(SeqNum(u32::MAX-2000), ipv6);
        let receiver = &mut flows[0];
        exhaust_feedback(receiver);
        receiver.queue_send(Bytes::from_static(b"abc")).unwrap();
        receiver.pump(22);
        let emitted = drain(receiver);
        assert_eq!(emitted.iter().map(|p| p.payload.len()).sum::<usize>(), 3);
        assert!(receiver.earliest_unacked_sequence().is_some());
        let ack = feedback_packet(receiver);
        receiver.on_segment(&ack, 23).unwrap();
        assert!(receiver.earliest_unacked_sequence().is_none(), "cumulative ACK must be processed before rate limiting");
        assert!(drain(receiver).is_empty(), "only reciprocal feedback is suppressed");
    }
}
#[test]
fn one_byte_probe_at_a_zero_window_still_gets_immediate_ack() {
    for ipv6 in [false, true] {
        let mut flows = pair(SeqNum(100), ipv6);
        let receiver = &mut flows[0];
        let base = feedback_packet(receiver);
        let full = [0x61; 4096];
        let data = TcpSegment { sequence: receiver.next_acknowledgment().0, payload: &full, ..base };
        receiver.on_segment(&data, 10).unwrap();
        let output = drain(receiver);
        assert_eq!(output.last().unwrap().window, 0);
        exhaust_feedback(receiver);
        let base = feedback_packet(receiver);
        let probe = TcpSegment { sequence: receiver.next_acknowledgment().0, payload: b"x", ..base };
        receiver.on_segment(&probe, 22).unwrap();
        let output = drain(receiver);
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].window, 0);
        assert_eq!(receiver.readable_bytes(), 4096);
    }
}

#[test]
fn suppressed_feedback_still_applies_window_updates_and_pumps_queued_data() {
    for ipv6 in [false, true] {
        let mut flows = pair(SeqNum(u32::MAX-2000), ipv6);
        let sender = &mut flows[0];
        let base = feedback_packet(sender);
        let close_window = TcpSegment { sequence: sender.next_acknowledgment().0, window: 0, ..base };
        sender.on_segment(&close_window, 10).unwrap();
        assert_eq!(sender.peer_window(), 0);
        assert!(drain(sender).is_empty());
        exhaust_feedback(sender);
        sender.queue_send(Bytes::from_static(b"abc")).unwrap();
        sender.pump(22);
        assert!(drain(sender).is_empty());
        let base = feedback_packet(sender);
        let open_window = TcpSegment { sequence: sender.next_acknowledgment().0.wrapping_add(4096), window: 16, ..base };
        sender.on_segment(&open_window, 23).unwrap();
        assert!(sender.peer_window() > 0);
        let emitted = drain(sender);
        assert_eq!(emitted.iter().map(|packet| packet.payload.len()).sum::<usize>(), 3);
        assert!(emitted.iter().all(|packet| !packet.payload.is_empty()), "feedback ACK stays suppressed while data progresses");
    }
}

