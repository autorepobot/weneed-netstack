#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use bytes::Bytes;
use weneed_netstack_proto::engine::CongestionAlgorithm;
use weneed_netstack_proto::fingerprint::{FingerprintPreset, TcpFingerprintProfile};
use weneed_netstack_proto::tcp::SeqNum;
use weneed_netstack_proto::wire::{IpAddress, IpPacket, TcpSegment};
use weneed_netstack_proto::{IpEndpoint, NetstackShard, ShardConfig};

#[test]
fn rto_after_mtu_decrease_obeys_one_segment_loss_window() { check_route_change(false); }

#[test]
fn tail_probe_after_mtu_decrease_is_one_tail_packet() { check_route_change(true); }

#[test]
fn rejected_tcp_frame_is_replaced_when_the_link_notification_arrives_first() {
    for split in [false, true] {
        for ipv6 in [false, true] {
            let ip = |n| if ipv6 {
                let mut octets = [0; 16];
                octets[0] = 0x20;
                octets[15] = n;
                IpAddress::V6(octets)
            } else { IpAddress::V4([192, 0, 2, n]) };
            let mut sender = NetstackShard::new(ShardConfig::default());
            let mut receiver = NetstackShard::new(ShardConfig::default());
            sender.set_split_tcp_output(split);
            assert!(sender.set_tcp_link_mtu(1500));
            let local = IpEndpoint::new(ip(1), 32414);
            let remote = IpEndpoint::new(ip(2), 443);
            let profile = TcpFingerprintProfile::default();
            assert!(receiver.listen(remote, profile));
            let flow = sender.connect(local, remote, profile, 1).unwrap();
            receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), 2);
            sender.handle_packet_bytes(receiver.poll_outbound().unwrap(), 3);
            receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), 4);

            let data = Bytes::from((0_u8..251).cycle().take(1400).collect::<Vec<_>>());
            sender.send(&flow, data.clone(), 10).unwrap();
            let (head, body, _, _) = sender.poll_outbound_parts_for_device().unwrap();
            assert_eq!(!body.is_empty(), split);
            assert!(head.len() + body.len() > 1280);
            assert!(sender.poll_outbound().is_none());
            assert!(sender.set_tcp_link_mtu(1280));
            let reject = |shard: &mut NetstackShard| {
                if split { shard.on_device_packet_parts_too_big(&head, &body, Some(1280), 11); }
                else { shard.on_device_packet_too_big(&head, Some(1280), 11); }
            };
            reject(&mut sender);
            while let Some(frame) = sender.poll_outbound() {
                assert!(frame.len() <= 1280);
                receiver.handle_packet_bytes(frame, 12);
            }
            let mut delivered = Vec::new();
            while let Some(chunk) = receiver.read(&flow.reversed(), data.len(), 12) {
                delivered.extend_from_slice(&chunk);
            }
            assert_eq!(delivered.len(), data.len(), "split={split}, IPv6={ipv6}");
            assert_eq!(delivered, data);
            // A second notification for the obsolete queued frame must not replace it again.
            reject(&mut sender);
            assert!(sender.poll_outbound().is_none());
        }
    }
}

fn check_route_change(tail_only: bool) {
    for (mtu, ipv6, preset) in [
        (1500_u16, false, FingerprintPreset::Windows11),
        (9000, false, FingerprintPreset::Windows11),
        (9000, true, FingerprintPreset::Android),
    ] {
        let config = ShardConfig { algorithm: CongestionAlgorithm::Cubic, ..ShardConfig::default() };
        let mut sender = NetstackShard::new(config.clone());
        let mut receiver = NetstackShard::new(config);
        for shard in [&mut sender, &mut receiver] { assert!(shard.set_tcp_link_mtu(mtu)); }
        let ip = |n| if ipv6 { let mut bytes = [0; 16]; bytes[0] = 0x20; bytes[15] = n; IpAddress::V6(bytes) } else { IpAddress::V4([192,0,2,n]) };
        let local = IpEndpoint::new(ip(1), 32_412);
        let remote = IpEndpoint::new(ip(2), 443);
        let profile = TcpFingerprintProfile { mss: mtu - if ipv6 { 60 } else { 40 }, ..TcpFingerprintProfile::preset(preset) };
        assert!(receiver.listen(remote, profile));
        let flow = sender.connect_with_isn(local, remote, profile, SeqNum(u32::MAX-200), 1).unwrap();
        receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), 11);
        sender.handle_packet_bytes(receiver.poll_outbound().unwrap(), 21);
        receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), 31);
        let size = sender.effective_mss(&flow).unwrap() - 20;
        let payload: Vec<u8> = (0..size).map(|n| u8::try_from(n % 251).unwrap()).collect();
        sender.send(&flow, Bytes::copy_from_slice(&payload), 32).unwrap();
        assert!(sender.poll_outbound().is_some());
        assert!(sender.poll_outbound().is_none());
        assert!(sender.set_tcp_link_mtu(1280));
        let new_mss = sender.effective_mss(&flow).unwrap();
        let (now, repair) = loop {
            let now = sender.flow_next_deadline(&flow).unwrap();
            assert!(now < 5_000);
            sender.advance_time(now);
            let mut repair = Vec::new();
            while let Some(pkt) = sender.poll_outbound() { repair.push(pkt); }
            if sender.flow_congestion_window(&flow).unwrap() <= new_mss {
                assert!(!tail_only, "PTO must precede RTO");
                break (now, repair);
            }
            if tail_only && !repair.is_empty() { break (now, repair); }
        };
        let lengths: Vec<_> = repair.iter().map(|pkt| {
            let ip = IpPacket::parse(pkt).unwrap();
            TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap().payload.len()
        }).collect();
        let lw = sender.flow_congestion_window(&flow).unwrap();
        println!("mtu={mtu}->1280 IPv6={ipv6} old_payload={size} loss_window={lw} timeout_ms={now} repair_lengths={lengths:?}");
        if tail_only {
            let last = IpPacket::parse(&repair[repair.len()-1]).unwrap();
            let tcp = TcpSegment::parse(last.header.source, last.header.destination, last.payload, true).unwrap();
            assert_eq!(tcp.sequence.wrapping_add(u32::try_from(tcp.payload.len()).unwrap()), (u32::MAX-199).wrapping_add(u32::try_from(size).unwrap()));
            assert_eq!(lengths.len(), 1, "one PTO permits one probe");
        } else {
            assert!(lengths.iter().sum::<usize>() <= lw);
        }
        for pkt in repair { receiver.handle_packet_bytes(pkt, now+10); }
        let mut delivered = Vec::new();
        for tick in now+11..now+if tail_only { 800 } else { 320 } {
            receiver.advance_time(tick); sender.advance_time(tick);
            while let Some(pkt) = receiver.poll_outbound() { sender.handle_packet_bytes(pkt,tick); }
            while let Some(pkt) = sender.poll_outbound() { receiver.handle_packet_bytes(pkt,tick); }
            while let Some(data) = receiver.read(&flow.reversed(),size,tick) { delivered.extend_from_slice(&data); }
            if delivered.len() == payload.len() { break; }
        }
        assert_eq!(delivered.len(),size,"remaining segments should be ACK-clocked");
        assert_eq!(delivered, payload);
    }
}

#[test]
fn fast_retransmit_of_a_multi_packet_hole_uses_the_current_mss() {
    check_multi_packet_hole(false);
}

#[test]
fn rack_repair_of_a_multi_packet_hole_uses_the_current_mss() {
    check_multi_packet_hole(true);
}

fn check_multi_packet_hole(sack_permitted: bool) {
    let config = ShardConfig { algorithm: CongestionAlgorithm::Cubic, ..ShardConfig::default() };
    let mut sender = NetstackShard::new(config.clone());
    let mut receiver = NetstackShard::new(config);
    for shard in [&mut sender, &mut receiver] { assert!(shard.set_tcp_link_mtu(9000)); }
    let local = IpEndpoint::new(IpAddress::V4([192,0,2,1]), 32_413);
    let peer = IpEndpoint::new(IpAddress::V4([192,0,2,2]), 443);
    let profile = TcpFingerprintProfile { mss: 8960, sack_permitted, ..TcpFingerprintProfile::preset(FingerprintPreset::Windows11) };
    assert!(receiver.listen(peer, profile));
    let flow = sender.connect_with_isn(local, peer, profile, SeqNum(u32::MAX-200), 1).unwrap();
    receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), 11);
    sender.handle_packet_bytes(receiver.poll_outbound().unwrap(), 21);
    receiver.handle_packet_bytes(sender.poll_outbound().unwrap(), 31);
    let mut expected = vec![0x49; 8000];
    sender.send(&flow, Bytes::copy_from_slice(&expected), 32).unwrap();
    assert!(sender.poll_outbound().is_some());
    assert!(sender.poll_outbound().is_none());
    // The small packets must already be in flight when the path shrinks.
    // The reduced congestion window no longer permits sending past the old jumbo hole.
    for value in 1..=6 {
        let data = vec![value; 128];
        sender.send(&flow, Bytes::copy_from_slice(&data), 35).unwrap();
        expected.extend_from_slice(&data);
    }
    assert!(sender.set_tcp_link_mtu(1280));
    let mut frames = 0;
    while let Some(pkt) = sender.poll_outbound() {
        frames += 1;
        receiver.handle_packet_bytes(pkt,45);
    }
    assert!(frames >= 3, "three out-of-order segments should generate duplicate ACKs");
    while let Some(pkt) = receiver.poll_outbound() { sender.handle_packet_bytes(pkt,55); }
    let mut delivered = Vec::new();
    let mut first_repair = None;
    for tick in 55..195 {
        sender.advance_time(tick); receiver.advance_time(tick);
        let mut bytes = 0;
        while let Some(pkt) = sender.poll_outbound() {
            let ip = IpPacket::parse(&pkt).unwrap();
            let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
            bytes += tcp.payload.len();
            receiver.handle_packet_bytes(pkt,tick);
        }
        if bytes != 0 && first_repair.is_none() { first_repair = Some((tick,bytes)); }
        while let Some(pkt) = receiver.poll_outbound() { sender.handle_packet_bytes(pkt,tick); }
        while let Some(data) = receiver.read(&flow.reversed(),expected.len(),tick) { delivered.extend_from_slice(&data); }
    }
    println!("SACK={sack_permitted}, first repair={first_repair:?}, delivered={}/{}",delivered.len(),expected.len());
    assert!(first_repair.is_some_and(|(_,bytes)| bytes <= 1240), "oversized repair before an ACK of the repaired range");
    assert_eq!(delivered.len(),expected.len(),"RACK/NewReno ACK clock must complete the hole before RTO");
    assert_eq!(delivered,expected);
}
