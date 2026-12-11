// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use bytes::Bytes;
use weneed_netstack_proto::{IpEndpoint, NetstackShard, ShardConfig};
use weneed_netstack_proto::fingerprint::{IpIdMode, TcpFingerprintProfile};
use weneed_netstack_proto::wire::{IpAddress, IpPacket};

const LOCAL: IpAddress = IpAddress::V4([192, 0, 2, 41]);
const REMOTE: IpAddress = IpAddress::V4([198, 51, 100, 42]);

fn tcp_frame(profile: TcpFingerprintProfile, port: u16) -> Bytes {
    let mut sender = NetstackShard::new(ShardConfig::default());
    let mut peer = NetstackShard::new(ShardConfig::default());
    let listener = IpEndpoint::new(REMOTE, 443);
    assert!(peer.listen(listener, TcpFingerprintProfile::default()));
    let tuple = sender.connect(IpEndpoint::new(LOCAL, port), listener, profile, 0).unwrap();
    for now in 1..=3 {
        while let Some(frame) = sender.poll_outbound() { peer.handle_packet(&frame, now); }
        while let Some(frame) = peer.poll_outbound() { sender.handle_packet(&frame, now); }
    }
    sender.send(&tuple, Bytes::from(vec![0x5a; 1024]), 4).unwrap();
    sender.poll_outbound().unwrap()
}

fn echo_frame(profile: TcpFingerprintProfile, identifier: u16) -> Bytes {
    let mut sender = NetstackShard::new(ShardConfig { default_profile: profile, ..ShardConfig::default() });
    let [hi, lo] = identifier.to_be_bytes();
    assert!(sender.send_icmp(LOCAL, REMOTE, 0, 0, [hi, lo, 0, 1], &[0xa5; 1024]));
    sender.poll_outbound().unwrap()
}

fn check_router_fragmentable(output: fn(TcpFingerprintProfile, u16) -> Bytes, protocol: u8) {
    for mode in [IpIdMode::Zero, IpIdMode::PerFlowSequential] {
        let profile = TcpFingerprintProfile { ipv4_df: false, ipv4_id_mode: mode, ..TcpFingerprintProfile::default() };
        let mut ids = HashSet::new();
        for port in [35_031, 35_032] {
            let wire = output(profile, port);
            let ip = IpPacket::parse(&wire).unwrap();
            assert_eq!((ip.header.source, ip.header.destination, ip.header.protocol), (LOCAL, REMOTE, protocol));
            assert!(wire.len() > 600 && !ip.header.dont_fragment);
            assert!(ids.insert(ip.header.identification), "router-fragmentable sibling packets share an ID");
        }
    }
}

#[test]
fn router_fragmentable_tcp_connections_use_distinct_ipv4_ids() {
    check_router_fragmentable(tcp_frame, 6);
}

#[test]
fn router_fragmentable_echo_replies_use_distinct_ipv4_ids() {
    check_router_fragmentable(echo_frame, 1);
}

#[test]
fn atomic_tcp_and_echo_can_keep_the_zero_id_profile() {
    let profile = TcpFingerprintProfile { ipv4_df: true, ipv4_id_mode: IpIdMode::Zero, ..TcpFingerprintProfile::default() };
    for frame in [tcp_frame(profile, 35_033), echo_frame(profile, 35_033)] {
        let ip = IpPacket::parse(&frame).unwrap();
        assert!(ip.header.dont_fragment);
        assert_eq!(ip.header.identification, 0);
    }
}
