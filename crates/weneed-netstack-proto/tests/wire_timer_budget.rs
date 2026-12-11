// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::budget::{MemoryGovernor, MemoryPressure, NetstackBudgetConfig};
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig};
use weneed_netstack_proto::tcp::recovery::RtoEstimator;
use weneed_netstack_proto::timer::HierarchicalTimerWheel;
use weneed_netstack_proto::wire::checksum::{checksum_bytes, incremental_update, internet_checksum};
use weneed_netstack_proto::wire::fragment::{FragmentReassembler, FragmentReassemblyConfig};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet, write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::{IcmpMessage, TcpFlags, TcpSegment, TcpWrite, UdpDatagram, write_icmp, write_tcp, write_udp};

#[test]
fn a_steady_rtt_sample_resets_retransmit_backoff() {
    let mut estimator = RtoEstimator::default();
    estimator.sample(1);
    estimator.back_off();
    estimator.back_off();
    assert_eq!(estimator.rto_ms(), 800);
    estimator.sample(1);
    assert_eq!(estimator.srtt_ms(), Some(1));
    assert_eq!(estimator.rto_ms(), 200);
}

#[test]
fn rtt_smoothing_and_backoff_preserve_their_upper_bounds() {
    let mut estimator = RtoEstimator::default();
    estimator.sample(u64::MAX);
    assert_eq!(estimator.srtt_ms(), Some(60_000));
    assert_eq!(estimator.rto_ms(), 60_000);
    estimator.sample(0);
    assert_eq!(estimator.srtt_ms(), Some(52_500));
    assert_eq!(estimator.rto_ms(), 60_000);
    estimator.back_off();
    assert_eq!(estimator.rto_ms(), 60_000);
}

#[test]
fn releasing_a_full_budget_notifies_each_registered_worker_once() {
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }

    let governor = MemoryGovernor::new(1_024);
    let lease = governor.try_reserve(1_024).expect("fill the pool");
    let workers = [(); 3].map(|()| Arc::new(WakeCount::default()));
    let mut waits = Vec::new();
    for worker in &workers {
        let waker = Waker::from(Arc::clone(worker));
        let mut context = Context::from_waker(&waker);
        let mut wait = Box::pin(governor.wait_for_release());
        assert!(wait.as_mut().poll(&mut context).is_pending());
        assert!(wait.as_mut().poll(&mut context).is_pending());
        waits.push(wait);
    }

    drop(lease);
    for worker in &workers { assert_eq!(worker.0.load(Ordering::Relaxed), 1); }
}

#[test]
fn checksum_odd_parts_and_incremental_update() {
    let bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(checksum_bytes(&bytes), 0x220d);
    assert_eq!(internet_checksum(&[&bytes[..3], &bytes[3..]]), checksum_bytes(&bytes));
    let updated = incremental_update(checksum_bytes(&[0, 1, 0, 2]), 2, 3);
    assert_eq!(updated, checksum_bytes(&[0, 1, 0, 3]));
}

#[test]
fn ipv4_tcp_udp_icmp_round_trip() {
    let source = IpAddress::V4([192, 0, 2, 1]);
    let destination = IpAddress::V4([198, 51, 100, 2]);
    let tcp = write_tcp(source, destination, &TcpWrite {
        source_port: 1234, destination_port: 443, sequence: 7, acknowledgment: 9,
        flags: TcpFlags::ACK.union(TcpFlags::PSH), window: 1024, urgent_pointer: 0,
        options: &[1, 1, 1, 1], payload: b"abc",
    }).expect("tcp");
    let parsed = TcpSegment::parse(source, destination, &tcp, true).expect("parse tcp");
    assert_eq!(parsed.payload, b"abc");
    assert_eq!(parsed.sequence, 7);
    let header = IpHeader { source, destination, protocol: 6, hop_limit: 64,
        traffic_class: 0, identification: 5, dont_fragment: true, flow_label: 0 };
    let packet = write_ip_packet(&header, &tcp).expect("ip");
    let parsed_ip = IpPacket::parse(&packet).expect("parse ip");
    assert_eq!(parsed_ip.payload, tcp);
    assert!(parsed_ip.header.dont_fragment);
    let udp = write_udp(source, destination, 53, 1053, b"dns").expect("udp");
    assert_eq!(UdpDatagram::parse(source, destination, &udp, true).expect("parse udp").payload, b"dns");
    let icmp = write_icmp(source, destination, 3, 4, [0, 0, 0x04, 0xb0], b"embedded!").expect("icmp");
    let icmp = IcmpMessage::parse(source, destination, &icmp, true).expect("parse icmp");
    assert_eq!(icmp.packet_too_big_mtu(), Some(1200));
}

#[test]
fn ipv6_round_trip_and_fragment_reassembly() {
    let source = IpAddress::V6([1; 16]);
    let destination = IpAddress::V6([2; 16]);
    let header = IpHeader { source, destination, protocol: 17, hop_limit: 64,
        traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0xabcde };
    let packet = write_ip_packet(&header, b"payload").expect("ipv6");
    let parsed = IpPacket::parse(&packet).expect("parse ipv6");
    assert_eq!(parsed.header.flow_label, 0xabcde);
    assert_eq!(parsed.payload, b"payload");

    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
    let first = write_ipv6_fragment([1; 16], [2; 16], 9, 17, 0, true, b"12345678").expect("fragment 1");
    let second = write_ipv6_fragment([1; 16], [2; 16], 9, 17, 8, false, b"abcd").expect("fragment 2");
    assert_eq!(reassembler.ingest(&IpPacket::parse(&first).expect("parse 1"), 0), Some(None));
    let complete = reassembler.ingest(&IpPacket::parse(&second).expect("parse 2"), 1);
    assert_eq!(complete, Some(Some(b"12345678abcd".to_vec())));
}

#[test]
fn overlap_and_timeout_drop_entire_fragment_datagrams() {
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
    let first = write_ipv4_fragment([1; 4], [2; 4], 4, 17, 0, true, b"12345678").expect("first");
    let overlap = write_ipv4_fragment([1; 4], [2; 4], 4, 17, 0, true, b"abcdefgh").expect("overlap");
    assert_eq!(reassembler.ingest(&IpPacket::parse(&first).expect("first"), 0), Some(None));
    assert_eq!(reassembler.ingest(&IpPacket::parse(&overlap).expect("overlap"), 1), None);
    assert_eq!(reassembler.stats().overlap_dropped, 1);
    let another = write_ipv4_fragment([1; 4], [2; 4], 5, 17, 0, true, b"12345678").expect("another");
    assert_eq!(reassembler.ingest(&IpPacket::parse(&another).expect("another"), 2), Some(None));
    reassembler.expire(15_002);
    assert_eq!(reassembler.stats().timeouts, 1);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn incomplete_fragments_expire_without_tcp_activity() {
    let fragment = FragmentReassemblyConfig { timeout_ms: 50, ..FragmentReassemblyConfig::default() };
    let mut shard = NetstackShard::new(ShardConfig { fragment, ..ShardConfig::default() });
    let first = write_ipv4_fragment([1; 4], [2; 4], 5, 17, 0, true, b"12345678").expect("first");
    let second = write_ipv4_fragment([1; 4], [2; 4], 5, 17, 8, true, b"abcdefgh").expect("second");
    shard.handle_packet(&first, 0);
    assert_eq!(shard.next_timer_deadline(), Some(50));
    shard.handle_packet(&second, 2);
    assert_eq!(shard.governor().used(), 16);
    shard.advance_time(50);
    assert_eq!(shard.governor().used(), 16);
    assert_eq!(shard.next_timer_deadline(), Some(52));
    shard.advance_time(52);
    assert_eq!(shard.governor().used(), 0);
    assert_eq!(shard.next_timer_deadline(), None);
}

#[test]
fn configured_fragment_credits_are_shared_across_shards_and_returned() {
    for (entry_limit, byte_limit) in [(2, 256), (16, 16)] {
        let config = ShardConfig {
            budget: NetstackBudgetConfig {
                max_ip_frag_entries: entry_limit, max_ip_frag_bytes_global: byte_limit,
                ..NetstackBudgetConfig::mobile()
            },
            ..ShardConfig::default()
        };
        let governor = MemoryGovernor::new(4096);
        let mut left = NetstackShard::with_governor(config.clone(), governor.clone());
        let mut right = NetstackShard::with_governor(config, governor.clone());
        let fragment = |id| write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], id, 17, 0, true, b"12345678").unwrap();
        left.handle_packet(&fragment(1), 0);
        right.handle_packet(&fragment(2), 0);
        right.handle_packet(&fragment(3), 0);
        assert_eq!(governor.used(), 16);
        drop(left);
        assert_eq!(governor.used(), 8);
        right.handle_packet(&fragment(3), 1);
        assert_eq!(governor.used(), 16);
        right.advance_time(16_000);
        assert_eq!(governor.used(), 0);
    }
}

#[test]
fn older_timer_at_a_higher_level_fires_before_a_newer_timer() {
    let mut wheel = HierarchicalTimerWheel::new(0);
    let older = wheel.schedule_at(70, "older").expect("older");
    assert_eq!(wheel.advance_to(64), [] as [(weneed_netstack_proto::timer::TimerId, &str); 0]);
    let newer = wheel.schedule_at(90, "newer").expect("newer");
    assert_eq!(wheel.next_deadline(), Some(70));
    assert_eq!(wheel.advance_to(70), vec![(older, "older")]);
    assert_eq!(wheel.advance_to(90), vec![(newer, "newer")]);
}

#[test]
fn occupied_current_slot_can_hold_a_deadline_after_the_wrap() {
    let mut wheel = HierarchicalTimerWheel::new(63);
    let after_wrap = wheel.schedule_at(4_096, "after wrap").expect("later");
    let before_wrap = wheel.schedule_at(130, "before wrap").expect("earlier");
    assert_eq!(wheel.next_deadline(), Some(130));
    assert_eq!(wheel.advance_to(130), vec![(before_wrap, "before wrap")]);
    assert_eq!(wheel.advance_to(4_096), vec![(after_wrap, "after wrap")]);
}

#[test]
fn timer_slot_minimum_survives_tied_cancellation_and_a_nearby_tick() {
    let mut wheel = HierarchicalTimerWheel::new(0);
    let a = wheel.schedule_at(65, "one").expect("one");
    let b = wheel.schedule_at(65, "two").expect("two");
    let later = wheel.schedule_at(66, "later").expect("later");
    assert_eq!(wheel.advance_to(1), Vec::<(_, &str)>::new());
    let near = wheel.schedule_at(64, "near").expect("near");
    assert_eq!(wheel.advance_to(64), vec![(near, "near")]);
    assert_eq!(wheel.next_deadline(), Some(65));
    assert_eq!(wheel.cancel(a), Some("one"));
    assert_eq!(wheel.next_deadline(), Some(65));
    assert_eq!(wheel.cancel(b), Some("two"));
    assert_eq!(wheel.next_deadline(), Some(66));
    assert_eq!(wheel.advance_to(66), vec![(later, "later")]);
    assert_eq!(wheel.next_deadline(), None);
}

#[test]
fn timer_cascade_cancel_and_budget_watermarks() {
    let mut wheel = HierarchicalTimerWheel::new(0);
    let short = wheel.schedule_after(3, "short").expect("short");
    let long = wheel.schedule_after(4_100, "long").expect("long");
    let cancelled = wheel.schedule_after(70, "cancel").expect("cancel");
    assert_eq!(wheel.cancel(cancelled), Some("cancel"));
    assert_eq!(wheel.advance_to(2), [] as [(weneed_netstack_proto::timer::TimerId, &str); 0]);
    assert_eq!(wheel.advance_to(3), vec![(short, "short")]);
    assert_eq!(wheel.advance_to(4_099), [] as [(weneed_netstack_proto::timer::TimerId, &str); 0]);
    assert_eq!(wheel.advance_to(4_100), vec![(long, "long")]);

    let governor = MemoryGovernor::new(100);
    let mut lease = governor.try_reserve(75).expect("75");
    assert_eq!(governor.pressure(), MemoryPressure::Elevated);
    lease.resize(90).expect("90");
    assert_eq!(governor.pressure(), MemoryPressure::Critical);
    assert!(lease.resize(101).is_err());
    lease.resize(100).expect("100");
    assert_eq!(governor.pressure(), MemoryPressure::Full);
    drop(lease);
    assert_eq!(governor.used(), 0);
    assert_eq!(governor.high_watermark(), 100);
}

