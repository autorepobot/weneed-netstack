// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::profile::SynOptionList;
use weneed_netstack_proto::fingerprint::{SynOption, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpEvent, TcpFlow, TcpFlowError, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{SackBlock, SackBlocks, TcpFlags, TcpOption, TcpSegment, decode_sack_blocks};

fn tuple() -> FlowTuple {
    FlowTuple::new(
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12345),
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443),
    )
}

fn active(budget: NetstackBudgetConfig) -> TcpFlow {
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    TcpFlow::new_active(tuple(), TcpFingerprintProfile::default(), SeqNum(100), budget, &governor,
        CongestionAlgorithm::LocalNoControl, 0).expect("active open")
}

fn from_peer(flags: TcpFlags, sequence: u32, acknowledgment: u32) -> TcpSegment<'static> {
    TcpSegment {
        source_port: tuple().remote.port, destination_port: tuple().local.port,
        sequence, acknowledgment, flags, window: 4096, urgent_pointer: 0,
        options: &[], payload: &[],
    }
}

fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut output = Vec::new();
    flow.drain_transmits_into(&mut output);
    output
}

#[test]
fn cumulative_progress_restarts_the_tail_probe_against_the_new_rto() {
    for algorithm in [CongestionAlgorithm::Cubic, CongestionAlgorithm::Bbr] {
        for remaining in [1, 2] {
            let budget = NetstackBudgetConfig::desktop_server();
            let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
            let mut flow = TcpFlow::new_active(tuple(), TcpFingerprintProfile::default(), SeqNum(100),
                budget, &governor, algorithm, 0).unwrap();
            drain(&mut flow);
            let mut syn_ack = from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101);
            syn_ack.options = &[2, 4, 2, 0]; // MSS 512
            flow.on_segment(&syn_ack, 100).unwrap();
            drain(&mut flow);
            flow.queue_send(bytes::Bytes::from(vec![1; (remaining + 1) * 512])).unwrap();
            flow.pump(200);
            let sent = drain(&mut flow);
            assert_eq!(sent.len(), remaining + 1);
            let old_rto = flow.rto_deadline().unwrap();
            let ack_at = flow.next_deadline().unwrap() - 1;
            let ack = from_peer(TcpFlags::ACK, 901, sent[1].sequence.0);
            flow.on_segment(&ack, ack_at).unwrap();
            let delayed_ack = if remaining == 1 { budget.delayed_ack_ms } else { 0 };
            let expected = (ack_at + 2 * flow.srtt_ms().unwrap() + delayed_ack)
                .min(flow.rto_deadline().unwrap());
            assert!(old_rto < expected);
            flow.on_timer(old_rto);
            assert!(drain(&mut flow).is_empty(),
                "{algorithm:?}, {remaining} outstanding: ACK at {ack_at}, old RTO {old_rto}, new probe due {expected}");
            assert_eq!(flow.next_deadline(), Some(expected));
            flow.on_timer(expected);
            let probe = drain(&mut flow);
            assert_eq!(probe.len(), 1);
            assert_eq!(probe[0].sequence, sent.last().unwrap().sequence);
        }
    }
}

#[test]
fn terminal_flows_ignore_duplicate_resets_and_keep_closed_and_time_wait_wire_behavior() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    let syn_ack = from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101);
    flow.on_segment(&syn_ack, 1).unwrap();
    let reset = from_peer(TcpFlags::RST, 901, 0);
    flow.on_segment(&reset, 2).unwrap();
    flow.on_segment_bytes(&reset, None, 3).unwrap();
    flow.abort();
    let mut events = Vec::new();
    flow.drain_events_into(&mut events);
    assert_eq!(events.iter().filter(|event| **event == TcpEvent::Reset).count(), 1);
    assert_eq!(events.iter().filter(|event| **event == TcpEvent::Closed).count(), 1);
    assert!(drain(&mut flow).is_empty()); // The earlier SYN and handshake ACK were still queued.
    flow.on_segment(&syn_ack, 4).unwrap();
    let reply = drain(&mut flow);
    assert_eq!((reply[0].flags, reply[0].sequence, reply[0].acknowledgment), (TcpFlags::RST, SeqNum(101), SeqNum(0)));
    flow.on_segment(&from_peer(TcpFlags::SYN, 1000, 0), 5).unwrap();
    let reply = drain(&mut flow);
    assert_eq!((reply[0].flags, reply[0].sequence, reply[0].acknowledgment),
        (TcpFlags::RST.union(TcpFlags::ACK), SeqNum(0), SeqNum(1001)));
    assert_eq!(flow.next_deadline(), None);

    let mut flow = active(NetstackBudgetConfig::mobile());
    flow.on_segment(&syn_ack, 1).unwrap();
    flow.shutdown_write(2).unwrap();
    let fin = TcpSegment { payload: b"tail", ..from_peer(TcpFlags::FIN.union(TcpFlags::ACK), 901, 102) };
    flow.on_segment(&fin, 3).unwrap();
    assert_eq!(flow.state(), TcpState::TimeWait);
    drain(&mut flow);
    events.clear();
    flow.drain_events_into(&mut events);
    flow.on_segment(&from_peer(TcpFlags::RST, 906, 0), 4).unwrap();
    flow.abort();
    assert_eq!(flow.state(), TcpState::TimeWait);
    assert!(drain(&mut flow).is_empty());
    events.clear();
    flow.drain_events_into(&mut events);
    assert_eq!(events, []);
    flow.on_segment(&fin, 5).unwrap();
    let reply = drain(&mut flow);
    assert_eq!((reply[0].flags, reply[0].acknowledgment), (TcpFlags::ACK, SeqNum(906)));
    assert_eq!(flow.read(16).as_deref(), Some(b"tail".as_slice()));
}

#[test]
fn crossed_syn_retries_syn_ack_and_acknowledges_the_peers_syn_ack() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    let original = drain(&mut flow);
    assert_eq!(original.len(), 1);
    let syn = from_peer(TcpFlags::SYN, 900, 0);
    flow.on_segment(&syn, 1).expect("crossed SYN");
    let reply = drain(&mut flow);
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0].flags, TcpFlags::SYN.union(TcpFlags::ACK));
    let retry_at = flow.rto_deadline().expect("outstanding SYN-ACK");
    flow.on_timer(retry_at);
    let retry = drain(&mut flow);
    assert_eq!(retry.len(), 1);
    assert_eq!((retry[0].sequence, retry[0].acknowledgment, retry[0].flags),
        (reply[0].sequence, reply[0].acknowledgment, reply[0].flags));
    let syn_ack = from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101);
    flow.on_segment(&syn_ack, retry_at + 1).expect("peer SYN-ACK");
    assert_eq!(flow.state(), TcpState::Established);
    let final_ack = drain(&mut flow);
    assert_eq!(final_ack.len(), 1);
    assert_eq!((final_ack[0].flags, final_ack[0].acknowledgment), (TcpFlags::ACK, SeqNum(901)));
    assert!(drain(&mut flow).is_empty());
}

#[test]
fn a_pure_ack_overtaking_data_does_not_request_another_ack() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    let syn_ack = from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101);
    flow.on_segment(&syn_ack, 1).unwrap();
    drain(&mut flow);
    let ahead = from_peer(TcpFlags::ACK, 911, 101);
    flow.on_segment(&ahead, 5).expect("ACK before earlier data");
    assert!(drain(&mut flow).is_empty());
    let keepalive = from_peer(TcpFlags::ACK, 900, 101);
    flow.on_segment(&keepalive, 6).expect("keepalive");
    assert_eq!(drain(&mut flow).len(), 1);
}

#[test]
fn outside_receive_credit_gets_one_ack_and_no_delayed_duplicate() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    flow.on_segment(&from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101), 1).unwrap();
    drain(&mut flow);
    let later = TcpSegment { payload: b"byte", ..from_peer(TcpFlags::ACK, 90_901, 101) };
    flow.on_segment(&later, 2).expect("reply with receive edge");
    assert_eq!(drain(&mut flow).len(), 1);
    flow.on_timer(100);
    assert!(drain(&mut flow).is_empty());
    assert_eq!(flow.readable_bytes(), 0);
}

fn timestamp(value: u32) -> [u8; 12] {
    let mut option = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    option[4..8].copy_from_slice(&value.to_be_bytes());
    option
}

#[test]
fn timestamps_resume_after_a_long_idle_interval() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    let first = timestamp(0);
    let syn_ack = TcpSegment { options: &first,
        ..from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101) };
    flow.on_segment(&syn_ack, 1).unwrap();
    let resumed = timestamp(2_200_000_000);
    let data = TcpSegment { options: &resumed, payload: b"x",
        ..from_peer(TcpFlags::ACK, 901, 101) };
    assert_eq!(flow.on_segment(&data, 10), Err(TcpFlowError::InvalidPacket));
    flow.on_segment(&data, 2_200_000_001).expect("expired timestamp reference");
    assert_eq!(flow.read(1).as_deref(), Some(b"x".as_slice()));
}

#[test]
fn passive_open_uses_only_options_present_before_end_of_list() {
    let profile = TcpFingerprintProfile {
        syn_option_order: SynOptionList::from_slice(&[SynOption::Mss, SynOption::Eol]),
        ..TcpFingerprintProfile::default()
    };
    let peer = TcpFingerprintProfile::default().encode_syn_options(10).unwrap();
    let syn = TcpSegment { options: peer.as_slice(), ..from_peer(TcpFlags::SYN, 900, 0) };
    let budget = NetstackBudgetConfig::mobile();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let mut flow = TcpFlow::new_passive(tuple(), profile, SeqNum(100), budget, &governor,
        CongestionAlgorithm::LocalNoControl, &syn, 1).unwrap();
    let ack = from_peer(TcpFlags::ACK, 901, 101);
    flow.on_segment(&ack, 2).expect("final ACK without timestamp");
    assert_eq!(flow.state(), TcpState::Established);
    assert_eq!(flow.peer_window(), usize::from(ack.window));
}

#[test]
fn tiny_receive_budget_advertises_a_representable_window() {
    let budget = NetstackBudgetConfig { per_flow_initial_rx_bytes: 63, per_flow_max_rx_bytes: 63,
        ..NetstackBudgetConfig::mobile() };
    let mut flow = active(budget);
    let outgoing = drain(&mut flow);
    assert_eq!(outgoing[0].window, 63);
    let options = TcpSegment { options: outgoing[0].options.as_slice(), ..from_peer(TcpFlags::SYN, 0, 0) };
    assert!(options.option_iter().any(|option| matches!(option, TcpOption::WindowScale(5))));
    let peer = [3, 3, 7, 0];
    let syn_ack = TcpSegment { options: &peer, ..from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101) };
    flow.on_segment(&syn_ack, 1).unwrap();
    assert_eq!(drain(&mut flow)[0].window, 1);
}

#[test]
fn resegmented_tail_keeps_new_bytes_and_fin_around_buffered_ranges() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    flow.on_segment(&from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101), 1).unwrap();
    let data = from_peer(TcpFlags::ACK, 901, 101);
    for (offset, part) in [(3, b"de"), (7, b"hi")] {
        flow.on_segment(&TcpSegment { sequence: data.sequence + offset, payload: part, ..data }, 2).unwrap();
    }
    let tail = TcpSegment { sequence: data.sequence + 2, payload: b"cdefghij",
        flags: TcpFlags::ACK.union(TcpFlags::FIN), ..data };
    flow.on_segment(&tail, 3).expect("resegmented ending");
    flow.on_segment(&TcpSegment { payload: b"ab", ..data }, 4).unwrap();
    assert_eq!(flow.state(), TcpState::CloseWait);
    assert_eq!(flow.next_acknowledgment(), SeqNum(912));
    let mut bytes = Vec::new();
    while let Some(chunk) = flow.read(64) { bytes.extend_from_slice(&chunk); }
    assert_eq!(bytes, b"abcdefghij");
}

#[test]
fn reordered_sacks_report_the_triggering_range_and_cover_out_of_order_duplicates() {
    for tracked_ranges in [2, 8] {
        let mut flow = active(NetstackBudgetConfig { max_sack_blocks_tracked: tracked_ranges,
            ..NetstackBudgetConfig::mobile() });
        let offer = TcpFingerprintProfile::default().encode_syn_options(1).unwrap();
        let syn_ack = TcpSegment { options: offer.as_slice(),
            ..from_peer(TcpFlags::SYN.union(TcpFlags::ACK), u32::MAX - 32, 101) };
        flow.on_segment(&syn_ack, 1).unwrap();
        drain(&mut flow);
        let base = flow.next_acknowledgment();
        let range = |left, right| SackBlock { left: base.advance(left).0, right: base.advance(right).0 };
        let mut receive = |offset, payload: &'static [u8]| {
            let ts = timestamp(2);
            let data = TcpSegment { options: &ts, payload,
                ..from_peer(TcpFlags::ACK, base.advance(offset).0, 101) };
            flow.on_segment(&data, 2).unwrap();
            let ack = drain(&mut flow).pop().expect("immediate ACK");
            let options = TcpSegment { options: ack.options.as_slice(), ..data };
            let mut blocks = SackBlocks::new();
            for option in options.option_iter() {
                if let TcpOption::Sack(bytes) = option { assert!(decode_sack_blocks(bytes, &mut blocks)); }
            }
            blocks
        };
        for offset in [10, 30, 70] { receive(offset, b"abcd"); }
        assert_eq!(receive(50, b"abcd")[0], range(50, 54));
        assert_eq!(receive(54, b"ef")[0], range(50, 56));
        let merged = receive(48, b"xxabcdefyy");
        assert_eq!(merged[0], range(50, 56));
        assert_eq!(merged[1], range(48, 58));
    }
}

#[test]
fn full_budget_can_trade_unreadable_tail_for_the_missing_prefix() {
    let budget = NetstackBudgetConfig::mobile();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let mut flow = TcpFlow::new_active(tuple(), TcpFingerprintProfile::default(), SeqNum(100), budget,
        &governor, CongestionAlgorithm::LocalNoControl, 0).unwrap();
    flow.on_segment(&from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101), 1).unwrap();
    let data = from_peer(TcpFlags::ACK, 901, 101);
    let tail = TcpSegment { sequence: 905, payload: b"tail", ..data };
    flow.on_segment(&tail, 2).expect("buffer later bytes");
    assert_eq!(governor.ooo_used(), 4);
    let _other_work = governor.try_reserve(governor.available()).unwrap();
    flow.on_segment(&TcpSegment { payload: b"head", ..data }, 3).expect("advance at hard limit");
    assert_eq!(governor.ooo_used(), 0);
    assert_eq!(flow.read(4).as_deref(), Some(b"head".as_slice()));
    flow.on_segment(&tail, 4).expect("original tail retried");
    assert_eq!(flow.read(4).as_deref(), Some(b"tail".as_slice()));
    assert!(governor.high_watermark() <= governor.limit());
}

#[test]
fn multiple_dsacks_in_one_round_do_not_jump_rack_window_to_full_srtt() {
    use bytes::Bytes;
    fn to_seg(src: FlowTuple, tx: &TcpTransmit) -> TcpSegment<'_> {
        TcpSegment {
            source_port: src.local.port, destination_port: src.remote.port,
            sequence: tx.sequence.0, acknowledgment: tx.acknowledgment.0,
            flags: tx.flags, window: tx.window, urgent_pointer: 0,
            options: tx.options.as_slice(), payload: tx.payload.as_ref(),
        }
    }

    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let client_tuple = tuple();
    let server_tuple = FlowTuple::new(client_tuple.remote, client_tuple.local);
    let profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };

    let mut client = TcpFlow::new_active(client_tuple, profile, SeqNum(1_000), budget, &governor,
        CongestionAlgorithm::Cubic, 0).expect("client");
    let syn = drain(&mut client).pop().expect("SYN");
    let mut server = TcpFlow::new_passive(server_tuple, profile, SeqNum(9_000), budget, &governor,
        CongestionAlgorithm::Cubic, &to_seg(client_tuple, &syn), 20).expect("server");
    let syn_ack = drain(&mut server).pop().expect("SYN-ACK");
    client.on_segment(&to_seg(server_tuple, &syn_ack), 40).expect("handshake");
    let ack = drain(&mut client).pop().expect("ACK");
    server.on_segment(&to_seg(client_tuple, &ack), 60).expect("established");

    // Send five MSS segments at t=100ms; drop #0, deliver #1..#4 at t=120ms, then duplicate #2..#4.
    let payload: Vec<u8> = (0..7_300_usize).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect();
    client.queue_send(Bytes::from(payload.clone())).expect("queue");
    client.pump(100);
    let sent = drain(&mut client);
    assert_eq!(sent.len(), 5);
    let mut feedbacks = Vec::new();
    for tx in &sent[1..] {
        server.on_segment(&to_seg(client_tuple, tx), 120).expect("ooo");
        feedbacks.extend(drain(&mut server));
    }
    for tx in &sent[2..] {
        server.on_segment(&to_seg(client_tuple, tx), 120).expect("dup ooo");
        feedbacks.extend(drain(&mut server));
    }
    for fb in &feedbacks {
        client.on_segment(&to_seg(server_tuple, fb), 140).expect("sack/dsack");
    }
    // One DSACK round increases reorder_window from 10ms to 20ms (not 40ms): loss_delay = 40+20 = 60ms -> t=160ms.
    assert!(drain(&mut client).is_empty(), "should still wait for 20ms reorder window at t=140ms");
    client.on_timer(160);
    let retries = drain(&mut client);
    assert!(retries.iter().any(|tx| tx.sequence == sent[0].sequence),
        "first dropped segment must retransmit at t=160ms (one-round 20ms window), not t=180ms");
    for tx in &retries {
        server.on_segment(&to_seg(client_tuple, tx), 180).expect("deliver retry");
    }
    let mut received = Vec::new();
    while let Some(chunk) = server.read(4096) { received.extend_from_slice(&chunk); }
    assert_eq!(received, payload);
}

#[test]
fn repeated_dsack_after_a_completed_flight_counts_as_one_round() {
    duplicate_feedback_after_completed_flight(false);
}

#[test]
fn only_a_duplicate_of_the_recovery_packet_undoes_the_cubic_reduction() {
    duplicate_feedback_after_completed_flight(true);
}

fn duplicate_feedback_after_completed_flight(delayed_original: bool) {
    use bytes::Bytes;
    fn deliver(flow: &mut TcpFlow, tx: &TcpTransmit, now: u64) {
        let endpoints = flow.tuple();
        let segment = TcpSegment {
            source_port: endpoints.remote.port, destination_port: endpoints.local.port,
            sequence: tx.sequence.0, acknowledgment: tx.acknowledgment.0,
            flags: tx.flags, window: tx.window, urgent_pointer: 0,
            options: tx.options.as_slice(), payload: &tx.payload,
        };
        flow.on_segment(&segment, now).unwrap();
    }
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let client_tuple = tuple();
    let profile = TcpFingerprintProfile { timestamps_enabled: false, ..TcpFingerprintProfile::default() };
    let mut client = TcpFlow::new_active(client_tuple, profile, SeqNum(u32::MAX - 900), budget, &governor,
        CongestionAlgorithm::Cubic, 0).unwrap();
    let syn = drain(&mut client).pop().unwrap();
    let mut server = TcpFlow::new_passive(client_tuple.reversed(), profile, SeqNum(9_000), budget, &governor,
        CongestionAlgorithm::Cubic, &TcpSegment {
            source_port: client_tuple.local.port, destination_port: client_tuple.remote.port,
            sequence: syn.sequence.0, acknowledgment: syn.acknowledgment.0, flags: syn.flags,
            window: syn.window, urgent_pointer: 0, options: syn.options.as_slice(), payload: &syn.payload,
        }, 20).unwrap();
    deliver(&mut client, &drain(&mut server).pop().unwrap(), 40);
    deliver(&mut server, &drain(&mut client).pop().unwrap(), 60);
    client.queue_send(Bytes::from(vec![0x31; 1460])).unwrap();
    client.pump(100);
    let first = drain(&mut client).pop().unwrap();
    deliver(&mut server, &first, 120);
    // Multiple in-network copies of one data packet yield separate valid DSACKs.
    for i in 0..3 {
        deliver(&mut server, &first, 120 + i);
        let feedback = drain(&mut server).pop().unwrap();
        deliver(&mut client, &feedback, 140 + i);
        assert_eq!(client.earliest_unacked_sequence(), None);
        assert_eq!(client.reorder_window(), 20, "multiple copies with no new flight, copy {i}");
    }
    assert_eq!(server.read(1460).unwrap().as_ref(), vec![0x31;1460]);
    client.queue_send(Bytes::from(vec![0x72; 5 * 1460])).unwrap();
    client.pump(200);
    let flight = drain(&mut client);
    assert_eq!(flight.len(), 5);
    for packet in &flight[1..] {
        deliver(&mut server, packet, 220);
        for feedback in drain(&mut server) {
            deliver(&mut client, &feedback, 240);
        }
    }
    assert!(drain(&mut client).is_empty());
    let old_cwnd = client.congestion_window();
    client.on_timer(260);
    let retries = drain(&mut client);
    assert!(retries.iter().any(|packet| packet.sequence == flight[0].sequence));

    let before = client.congestion_window();
    assert!(before < old_cwnd);
    // The original first-flight segment was acknowledged long before the later loss.
    // Deliver one late network copy while the second flight's hole remains open.
    deliver(&mut server, &first, 241);
    for feedback in drain(&mut server) {
        deliver(&mut client, &feedback, 261);
    }
    assert_eq!(client.congestion_window(), before, "a duplicate from an older flight does not undo a later genuine loss");
    if delayed_original {
        deliver(&mut server, &flight[0], 279);
        for feedback in drain(&mut server) { deliver(&mut client, &feedback, 299); }
    }
    let before_final_ack = client.congestion_window();
    for packet in &retries { deliver(&mut server, packet, 280); }
    for feedback in drain(&mut server) { deliver(&mut client, &feedback, 300); }
    if delayed_original {
        assert!(client.congestion_window() >= old_cwnd && client.congestion_window() > before_final_ack);
    } else {
        assert!(client.congestion_window() < old_cwnd);
    }
    let mut got = Vec::new();
    while let Some(bytes) = server.read(1460) { got.extend_from_slice(&bytes); }
    assert_eq!(got, vec![0x72; 5 * 1460]);
}

#[test]
fn acknowledgment_of_an_accepted_persist_byte_opens_the_next_dsack_round() {
    use bytes::Bytes;
    let mut flow = active(NetstackBudgetConfig::desktop_server());
    let _syn = drain(&mut flow);
    let syn_ack = TcpSegment { options: &[4, 2, 0, 0],
        ..from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101) };
    flow.on_segment(&syn_ack, 40).unwrap();
    drain(&mut flow);
    flow.queue_send(Bytes::from_static(b"a")).unwrap();
    flow.pump(100);
    assert_eq!(drain(&mut flow)[0].payload.as_ref(), b"a");

    let first_duplicate = TcpSegment { options: &[5,10, 0,0,0,101, 0,0,0,102, 0,0], window: 0,
        ..from_peer(TcpFlags::ACK, 901, 102) };
    flow.on_segment(&first_duplicate, 140).unwrap();
    assert_eq!(flow.reorder_window(), 20);
    flow.queue_send(Bytes::from_static(b"b")).unwrap();
    flow.pump(200);
    assert!(drain(&mut flow).is_empty());
    flow.on_timer(1200);
    let probe = drain(&mut flow);
    assert_eq!(probe.len(), 1);
    assert_eq!(probe[0].payload.as_ref(), b"b");
    assert_eq!(probe[0].sequence, SeqNum(102));
    let accepted = TcpSegment { window: 0, ..from_peer(TcpFlags::ACK, 901, 103) };
    flow.on_segment(&accepted, 1240).unwrap();
    assert_eq!(flow.earliest_unacked_sequence(), None);
    let probe_duplicate = TcpSegment { options: &[5,10, 0,0,0,102, 0,0,0,103, 0,0],
        ..accepted };
    for now in 1241..=1243 {
        flow.on_segment(&probe_duplicate, now).unwrap();
        assert_eq!(flow.reorder_window(), 30);
    }
}

#[test]
fn same_position_nonzero_window_reduction_limits_new_data_until_reopened() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    flow.on_segment(&from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101), 1).unwrap();
    drain(&mut flow);
    let update = from_peer(TcpFlags::ACK, 901, 101);
    flow.on_segment(&update, 2).unwrap();
    flow.on_segment(&TcpSegment { window: 32, ..update }, 3).unwrap();
    flow.queue_send(bytes::Bytes::from_static(&[0x3b; 128])).unwrap();
    flow.pump(4);
    let sent: usize = drain(&mut flow).iter().map(|segment| segment.payload.len()).sum();
    assert_eq!(sent, 32);
    flow.on_segment(&TcpSegment { window: 128, ..update }, 5).unwrap();
    let resumed: usize = drain(&mut flow).iter().map(|segment| segment.payload.len()).sum();
    assert_eq!(resumed, 96);
}

#[test]
fn a_receiver_that_releases_sacked_data_before_rto_recovers_on_the_next_ack() {
    use bytes::Bytes;
    for retained_segments in 0..=2 {
        let mut flow = active(NetstackBudgetConfig::mobile());
        let peer_syn = TcpSegment { options: &[2, 4, 2, 0, 4, 2, 0, 0],
            ..from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101) };
        flow.on_segment(&peer_syn, 1).unwrap();
        drain(&mut flow);
        flow.queue_send(Bytes::from(vec![7; 1536])).unwrap();
        flow.pump(2);
        let flight = drain(&mut flow);
        assert_eq!(flight.len(), 3);
        let tail_start = flight[1].sequence.0;
        let tail_end = flow.next_sequence().0;
        let mut sack = vec![5, 10];
        sack.extend_from_slice(&tail_start.to_be_bytes());
        sack.extend_from_slice(&tail_end.to_be_bytes());
        let ack = from_peer(TcpFlags::ACK, 901, flight[0].sequence.0);
        flow.on_segment(&TcpSegment { options: &sack, ..ack }, 4).unwrap();
        assert_eq!(flow.delivered_bytes(), 1024);
        drain(&mut flow);
        for _ in 0..8 {
            let earlier = flow.next_deadline().unwrap();
            if earlier >= flow.rto_deadline().unwrap() { break; }
            flow.on_timer(earlier);
            drain(&mut flow);
        }
        let timeout = flow.rto_deadline().unwrap();
        assert_eq!(flow.next_deadline(), Some(timeout));
        flow.on_timer(timeout);
        assert!(drain(&mut flow).iter().any(|packet| packet.sequence == flight[0].sequence));
        // A receiver may discard the queued tail under memory pressure (RFC 2018 §8).
        let progress = if retained_segments == 2 { tail_end } else { tail_start };
        let fresh_sack = if retained_segments == 1 {
            sack[2..6].copy_from_slice(&flight[2].sequence.0.to_be_bytes());
            sack.as_slice()
        } else {
            &[]
        };
        flow.on_segment(&TcpSegment { acknowledgment: progress, options: fresh_sack, ..ack }, timeout + 8).unwrap();
        let retry = drain(&mut flow);
        if retained_segments == 2 {
            assert!(retry.iter().all(|packet| packet.payload.is_empty()));
        } else {
            assert!(retry.iter().any(|packet| packet.sequence == flight[1].sequence && packet.payload == flight[1].payload),
                "formerly SACKed data should resume when the next cumulative ACK exposes the missing tail");
            if retained_segments == 0 {
                flow.on_segment(&TcpSegment { acknowledgment: flight[2].sequence.0, ..ack }, timeout + 16).unwrap();
                assert!(drain(&mut flow).iter().any(|packet| packet.sequence == flight[2].sequence));
            } else {
                assert!(retry.iter().all(|packet| packet.sequence != flight[2].sequence));
            }
            flow.on_segment(&TcpSegment { acknowledgment: tail_end, ..ack }, timeout + 24).unwrap();
        }
        assert_eq!(flow.delivered_bytes(), 1536, "retransmission must not duplicate delivery credit");
    }
}

#[test]
fn a_full_pre_rto_delivery_map_does_not_lose_later_delivery_credits() {
    use bytes::Bytes;
    let mut flow = active(NetstackBudgetConfig { max_sack_blocks_tracked: 1, ..NetstackBudgetConfig::mobile() });
    let peer_syn = TcpSegment { options: &[2, 4, 2, 0, 4, 2, 0, 0], ..from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101) };
    flow.on_segment(&peer_syn, 1).unwrap();
    drain(&mut flow);
    flow.queue_send(Bytes::from(vec![7; 1024])).unwrap();
    flow.pump(2);
    let first = drain(&mut flow);
    assert_eq!(first.len(), 2);
    let old_end = flow.next_sequence().0;
    let ack = from_peer(TcpFlags::ACK, 901, first[0].sequence.0);
    let mut block = vec![5,10];
    block.extend_from_slice(&first[1].sequence.0.to_be_bytes());
    block.extend_from_slice(&old_end.to_be_bytes());
    flow.on_segment(&TcpSegment { options: &block, ..ack }, 4).unwrap();
    assert_eq!(flow.delivered_bytes(), 512);
    drain(&mut flow);
    for _ in 0..8 {
        let earlier = flow.next_deadline().unwrap();
        if earlier >= flow.rto_deadline().unwrap() { break; }
        flow.on_timer(earlier);
        drain(&mut flow);
    }
    let timeout = flow.rto_deadline().unwrap();
    flow.on_timer(timeout);
    drain(&mut flow);
    flow.queue_send(Bytes::from(vec![8; 1024])).unwrap();
    flow.pump(timeout + 1);
    let later = drain(&mut flow);
    assert_eq!(later.len(), 2);
    let final_ack = flow.next_sequence().0;
    block[2..6].copy_from_slice(&later[1].sequence.0.to_be_bytes());
    block[6..10].copy_from_slice(&final_ack.to_be_bytes());
    flow.on_segment(&TcpSegment { options: &block, ..ack }, timeout + 2).unwrap();
    flow.on_segment(&TcpSegment { acknowledgment: old_end, ..ack }, timeout + 3).unwrap();
    flow.on_segment(&TcpSegment { acknowledgment: final_ack, ..ack }, timeout + 4).unwrap();
    assert_eq!(flow.delivered_bytes(), 2048, "cumulative ACK must retire every transmitted payload byte exactly once");
}

#[test]
fn public_passive_open_validates_the_endpoints_and_the_initial_syn_before_admission() {
    let budget = NetstackBudgetConfig::mobile();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let open = |tuple, segment: &TcpSegment<'_>| {
        TcpFlow::new_passive(tuple, TcpFingerprintProfile::default(), SeqNum(100), budget, &governor,
            CongestionAlgorithm::LocalNoControl, segment, 0)
    };
    let regular = tuple();
    let syn = from_peer(TcpFlags::SYN, 900, 0);
    for address in [IpAddress::V6([1; 16]), IpAddress::V4([0; 4]), IpAddress::V4([224, 0, 0, 1])] {
        let remote = IpEndpoint::new(address, regular.remote.port);
        assert!(matches!(open(FlowTuple::new(regular.local, remote), &syn), Err(TcpFlowError::InvalidState)));
    }
    for flags in [TcpFlags::ACK, TcpFlags::SYN.union(TcpFlags::ACK), TcpFlags::SYN.union(TcpFlags::RST)] {
        assert!(matches!(open(regular, &TcpSegment { flags, ..syn }), Err(TcpFlowError::InvalidPacket)));
    }
    assert_eq!(governor.high_watermark(), 0);
    let ecn_syn = TcpSegment { flags: TcpFlags::SYN.union(TcpFlags::ECE).union(TcpFlags::CWR), ..syn };
    let mut server = open(regular, &ecn_syn).expect("ordinary ECN-capable SYN");
    assert_eq!(server.state(), TcpState::SynReceived);
    assert_eq!(drain(&mut server)[0].acknowledgment, SeqNum(901));
}

#[test]
fn a_future_ack_resynchronizes_a_live_sender_without_acknowledging_its_data() {
    let mut flow = active(NetstackBudgetConfig::mobile());
    let syn_ack = from_peer(TcpFlags::SYN.union(TcpFlags::ACK), 900, 101);
    flow.on_segment(&syn_ack, 1).unwrap();
    flow.queue_send(bytes::Bytes::from_static(b"data")).unwrap();
    flow.pump(2);
    drain(&mut flow);
    let deadline = flow.rto_deadline();
    let first = flow.earliest_unacked_sequence();
    let send_next = flow.next_sequence();
    let receive_next = flow.next_acknowledgment();
    let ack = from_peer(TcpFlags::ACK, receive_next.0, send_next.advance(1).0);
    assert_eq!(flow.on_segment(&ack, 3), Err(TcpFlowError::InvalidPacket));
    let replies = drain(&mut flow);
    assert_eq!(replies.len(), 1, "return the synchronized receive edge");
    assert_eq!((replies[0].flags, replies[0].sequence, replies[0].acknowledgment),
        (TcpFlags::ACK, send_next, receive_next));
    assert!(replies[0].payload.is_empty());
    assert_eq!((flow.state(), flow.earliest_unacked_sequence(), flow.rto_deadline()),
        (TcpState::Established, first, deadline));
    flow.on_segment(&from_peer(TcpFlags::ACK, receive_next.0, send_next.0), 4).unwrap();
    assert!(flow.earliest_unacked_sequence().is_none());
}

#[test]
fn antipodal_sack_endpoints_cannot_consume_a_scoreboard_slot() {
    use weneed_netstack_proto::tcp::sack::{SackScoreboard, SeqRange};
    for start in [0_u32, u32::MAX - 3] {
        let left = SeqNum(start);
        let half = SeqRange { left, right: left + (1_u32 << 31) };
        let reverse = SeqRange { left: half.right, right: half.left };
        let valid = SeqRange { left, right: left + 7 };
        let mut board = SackScoreboard::new(1);
        board.insert(half);
        let occupied = board.ranges().len();
        board.insert(valid);
        assert_eq!((half.is_valid(), reverse.is_valid(), occupied, board.ranges()),
                   (false, false, 0, [valid].as_slice()));
        assert!(SeqRange { left, right: left + (u32::MAX / 2) }.is_valid());
        assert!(!SeqRange { left, right: left }.is_valid());
        assert!(!SeqRange { left, right: half.right + 1 }.is_valid());
    }
}
