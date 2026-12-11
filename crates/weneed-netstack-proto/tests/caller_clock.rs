// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::{NetstackShard, ShardConfig, fingerprint::TcpFingerprintProfile, tcp::IpEndpoint, wire::IpAddress};

fn connected(shard: &mut NetstackShard, port: u16, now: u64) {
    let local=IpEndpoint::new(IpAddress::V4([192,0,2,1]),port);
    let remote=IpEndpoint::new(IpAddress::V4([192,0,2,2]),443);
    shard.connect(local,remote,TcpFingerprintProfile::default(),now).unwrap();
    assert!(shard.poll_outbound().is_some());
}

#[test]
fn caller_supplied_large_clock_origin_keeps_the_first_handshake_timer_live() {
    let mut shard=NetstackShard::new(ShardConfig::default());
    let start=13_400_000_000_000_u64;
    connected(&mut shard,32_000,start);
    let wake=shard.next_timer_deadline().expect("live SYN must arrange a wake");
    assert!(wake<=start+300);
    shard.advance_time(start+299);
    assert!(shard.poll_outbound().is_none());
    assert_eq!(shard.next_timer_deadline(),Some(start+300));
    shard.advance_time(start+300);
    assert!(shard.poll_outbound().is_some());
}

#[test]
fn jumping_the_caller_clock_preserves_timers_already_due_and_future_syn_retry() {
    let mut shard=NetstackShard::new(ShardConfig::default());
    connected(&mut shard,32_000,0);
    let start=13_400_000_000_000_u64;
    connected(&mut shard,32_001,start);
    assert_eq!(shard.next_timer_deadline(),Some(300));
    shard.advance_time(start+10);
    while shard.poll_outbound().is_some() {}
    assert_eq!(shard.next_timer_deadline(),Some(start+300));
    shard.advance_time(start+300);
    assert!(shard.poll_outbound().is_some());
}

#[test]
fn automatic_open_clock_advances_at_large_caller_epochs() {
    use weneed_netstack_proto::FlowTuple;
    let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 32002);
    let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
    for origin in [0, (1_u64 << 63) / 250, u64::MAX / 250, u64::MAX - 32] {
        let mut shard = NetstackShard::new(ShardConfig::default());
        let mut open = |now| {
            let tuple = shard.connect(local, remote, TcpFingerprintProfile::default(), now).unwrap();
            assert_eq!(tuple, FlowTuple::new(local, remote));
            let next = shard.flow_sequence_numbers(&tuple).unwrap().0;
            shard.release(&tuple);
            next
        };
        let start = open(origin);
        for offset in 1..=300 {
            assert_eq!(open(origin), start.advance(offset), "same tick at {origin}, open {offset}");
        }
        let after_delay = open(origin + 2);
        let delta = start.distance_to(after_delay).unwrap();
        assert!((500..=801).contains(&delta), "clock step at {origin}: {delta}");
        assert_eq!(open(0), after_delay.advance(1), "backward sample at {origin}");
    }
}
