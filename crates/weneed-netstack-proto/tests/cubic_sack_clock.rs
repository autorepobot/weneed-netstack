// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpOption, TcpSegment};

fn on_wire(packet: &TcpTransmit, tuple: FlowTuple) -> TcpSegment<'_> {
    TcpSegment {
        source_port: tuple.remote.port, destination_port: tuple.local.port,
        sequence: packet.sequence.0, acknowledgment: packet.acknowledgment.0,
        flags: packet.flags, window: packet.window, urgent_pointer: 0,
        options: packet.options.as_slice(), payload: &packet.payload,
    }
}

fn take(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
    let mut frames = Vec::new();
    flow.drain_transmits_into(&mut frames);
    frames
}

fn reorder_first_flight(algorithm: CongestionAlgorithm) {
    let peers = FlowTuple::new(
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 1900),
        IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 1901),
    );
    let budget = NetstackBudgetConfig::desktop_server();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let profile = TcpFingerprintProfile::default;
    let mut tx = TcpFlow::new_active(peers, profile(), SeqNum(100), budget, &governor, algorithm, 0).unwrap();
    let syn = take(&mut tx).pop().unwrap();
    let mut rx = TcpFlow::new_passive(peers.reversed(), profile(), SeqNum(900), budget,
        &governor, CongestionAlgorithm::Cubic, &on_wire(&syn, peers.reversed()), 2).unwrap();
    let syn_ack = take(&mut rx).pop().unwrap();
    tx.on_segment(&on_wire(&syn_ack, peers), 4).unwrap();
    let final_ack = take(&mut tx).pop().unwrap();
    rx.on_segment(&on_wire(&final_ack, peers.reversed()), 6).unwrap();
    assert_eq!((tx.state(), rx.state()), (TcpState::Established, TcpState::Established));

    let first_byte = tx.next_sequence();
    tx.queue_send(Bytes::from(vec![0x42; 64_000])).unwrap();
    tx.pump(8);
    let frames = take(&mut tx);
    let first = &frames[0];
    let second = &frames[1];
    let before = tx.congestion_window();
    rx.on_segment(&on_wire(second, peers.reversed()), 12).unwrap();
    let sack = take(&mut rx).pop().expect("reordered segment generates an immediate SACK");
    assert_eq!(sack.acknowledgment, first_byte);
    assert!(on_wire(&sack, peers).option_iter().any(|option| matches!(option, TcpOption::Sack(_))));
    tx.on_segment(&on_wire(&sack, peers), 16).unwrap();
    let after_sack = tx.congestion_window();
    assert_eq!(tx.delivered_bytes(), second.payload.len() as u64);

    rx.on_segment(&on_wire(first, peers.reversed()), 18).unwrap();
    rx.on_timer(50);
    let cumulative = take(&mut rx).pop().expect("closing the gap acknowledges both segments");
    let bytes = first.payload.len() + second.payload.len();
    assert_eq!(cumulative.acknowledgment, first_byte.advance(bytes));
    tx.on_segment(&on_wire(&cumulative, peers), 53).unwrap();
    assert_eq!(tx.delivered_bytes(), bytes as u64);
    println!("{algorithm:?} first SACK {} B; cumulative {bytes} B; cwnd {before} -> {after_sack} -> {}",
        second.payload.len(), tx.congestion_window());
    if algorithm == CongestionAlgorithm::Cubic {
        assert_eq!(after_sack, before);
        assert_eq!(tx.congestion_window(), before + bytes);
    }
}

#[test]
fn cubic_reordered_data_waits_for_cumulative_ack_before_growing() {
    reorder_first_flight(CongestionAlgorithm::Cubic);
}

#[test]
fn bbr_retains_early_delivery_credit_and_closing_the_gap_counts_each_byte_once() {
    reorder_first_flight(CongestionAlgorithm::Bbr);
}
