// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use std::sync::Arc;
use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

fn established_flow() -> (TcpFlow, TcpSegment<'static>, MemoryGovernor) {
    let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12_000);
    let remote = IpEndpoint::new(IpAddress::V4([198, 51, 100, 2]), 443);
    let budget = NetstackBudgetConfig::mobile();
    let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
    let mut flow = TcpFlow::new_active(
        FlowTuple::new(local, remote), TcpFingerprintProfile::default(), SeqNum(1_000),
        budget, &governor, CongestionAlgorithm::LocalNoControl, 0,
    ).expect("create flow");
    let syn_ack = TcpSegment {
        source_port: remote.port,
        destination_port: local.port,
        sequence: 2_000,
        acknowledgment: flow.next_sequence().0,
        flags: TcpFlags::SYN.union(TcpFlags::ACK),
        window: 8_192,
        urgent_pointer: 0,
        options: &[],
        payload: &[],
    };
    flow.on_segment(&syn_ack, 1).expect("complete handshake");
    assert_eq!(flow.state(), TcpState::Established);
    (flow, syn_ack, governor)
}

#[test]
fn owned_segment_releases_the_callers_backing_when_buffered() {
    let (mut flow, syn_ack, _) = established_flow();
    let owner: Arc<[u8]> = vec![0x5a; 4096].into();
    let backing = Arc::downgrade(&owner);
    let slice = Bytes::from_owner(owner).slice(256..272);
    let segment = TcpSegment {
        sequence: flow.next_acknowledgment().0,
        flags: TcpFlags::ACK,
        payload: &[0x5a; 16],
        ..syn_ack
    };
    flow.on_segment_bytes(&segment, Some(slice), 2).expect("receive owned data");
    assert!(backing.upgrade().is_none());
    assert_eq!(flow.read(16).as_deref(), Some(segment.payload));
}

#[test]
fn inconsistent_owned_payload_uses_the_segment_bytes() {
    let (mut flow, syn_ack, governor) = established_flow();
    let initial_charge = governor.used();

    for owned in [Bytes::new(), Bytes::from_static(b"long unrelated buffer")] {
        let body = b"payload";
        let data = TcpSegment {
            sequence: flow.next_acknowledgment().0,
            flags: TcpFlags::ACK,
            payload: body,
            ..syn_ack
        };
        flow.on_segment_bytes(&data, Some(owned), 2).expect("accept payload");
        assert_eq!(flow.read(body.len()).as_deref(), Some(body.as_slice()));
        assert_eq!(flow.read(1), None);
        assert_eq!(governor.used(), initial_charge);
    }
}

#[test]
fn matched_owned_source_is_consistent_through_tail_coalescing_and_resegmentation() {
    let (mut flow, peer, _) = established_flow();
    let start = flow.next_acknowledgment().0;
    for offset in 0..5 {
        let segment = TcpSegment {
            sequence: start + offset,
            flags: TcpFlags::ACK,
            payload: b"x",
            ..peer
        };
        flow.on_segment_bytes(&segment, Some(Bytes::from_static(b"a")), 2).unwrap();
    }
    let crossing = TcpSegment {
        sequence: start + 3,
        flags: TcpFlags::ACK,
        payload: b"xxxx",
        ..peer
    };
    flow.on_segment_bytes(&crossing, Some(Bytes::from_static(b"aabc")), 3).unwrap();
    let mut received = Vec::new();
    while let Some(part) = flow.read(16) { received.extend_from_slice(&part); }
    assert_eq!(received, b"aaaaabc");
}

#[test]
fn adjacent_reordered_segments_use_the_owned_bytes_before_the_missing_prefix() {
    let (mut flow, peer, governor) = established_flow();
    let baseline = governor.used();
    let start = flow.next_acknowledgment().0;
    for (offset, owned) in [(1, &b"bc"[..]), (3, &b"de"[..]), (0, &b"a"[..])] {
        let segment = TcpSegment {
            sequence: start + offset, flags: TcpFlags::ACK,
            payload: &b"XX"[..owned.len()], ..peer
        };
        flow.on_segment_bytes(&segment, Some(Bytes::from_static(owned)), 2).unwrap();
    }
    let mut received = Vec::new();
    while let Some(part) = flow.read(16) { received.extend_from_slice(&part); }
    assert_eq!(received, b"abcde");
    assert_eq!(governor.ooo_used(), 0);
    assert_eq!(governor.used(), baseline);
}
