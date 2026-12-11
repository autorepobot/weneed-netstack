// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hop-by-Hop placement is distinct from the policy of skipping its options.

use weneed_netstack_proto::wire::ip::{write_ip_packet, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::write_udp;
use weneed_netstack_proto::wire::{IcmpUnreachableKind, IpAddress, IpHeader, build_icmp_unreachable_reply};
use weneed_netstack_proto::{NetstackShard, ShardConfig, ShardEvent};

const SOURCE: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DESTINATION: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const BODY: &[u8] = b"Hop-by-Hop must immediately follow the IPv6 header";

fn header(protocol: u8) -> IpHeader {
    IpHeader { source: IpAddress::V6(SOURCE), destination: IpAddress::V6(DESTINATION),
        protocol, hop_limit: 64, traffic_class: 0, identification: 0, dont_fragment: false, flow_label: 0 }
}

fn received(frames: Vec<Vec<u8>>) -> bool {
    let mut shard = NetstackShard::new(ShardConfig::default());
    for frame in frames { shard.handle_packet(&frame, 0); }
    if let Some(ShardEvent::Udp { payload, .. }) = shard.poll_event() {
        assert_eq!(payload.as_ref(), BODY);
        true
    } else { false }
}

#[test]
fn misplaced_or_repeated_hop_by_hop_does_not_deliver_udp() {
    let mut delivered = Vec::new();
    for first in [60, 0] {
        // Either Destination -> HBH -> UDP or HBH -> HBH -> UDP.
        let mut content = vec![0, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0];
        content.extend_from_slice(&write_udp(header(first).source, header(first).destination, 1234, 5678, BODY).unwrap());
        let forms = [
            vec![write_ip_packet(&header(first), &content).unwrap()],
            vec![write_ipv6_fragment(SOURCE, DESTINATION, 1, first, 0, false, &content).unwrap()],
            vec![write_ipv6_fragment(SOURCE, DESTINATION, 2, first, 24, false, &content[24..]).unwrap(),
                write_ipv6_fragment(SOURCE, DESTINATION, 2, first, 0, true, &content[..24]).unwrap()],
        ];
        for (form, frames) in forms.into_iter().enumerate() {
            if received(frames) { delivered.push((first, form)); }
        }
    }
    assert_eq!(delivered, []);
}

#[test]
fn invalid_hop_position_is_not_a_port_unreachable_invoking_packet() {
    let mut replied = Vec::new();
    for first in [60, 0] {
        let mut content = vec![0, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0];
        content.extend_from_slice(&write_udp(header(first).source, header(first).destination, 1234, 5678, BODY).unwrap());
        let packets = [
            write_ip_packet(&header(first), &content).unwrap(),
            write_ipv6_fragment(SOURCE, DESTINATION, 1, first, 0, false, &content).unwrap(),
            write_ipv6_fragment(SOURCE, DESTINATION, 2, first, 0, true, &content[..24]).unwrap(),
        ];
        for (form, packet) in packets.into_iter().enumerate() {
            if build_icmp_unreachable_reply(&packet, IcmpUnreachableKind::Port).is_some() {
                replied.push((first, form));
            }
        }
    }
    assert_eq!(replied, []);
}

#[test]
fn one_hop_by_hop_before_fragmentation_is_still_processed_normally() {
    let ip = header(0);
    let udp = write_udp(ip.source, ip.destination, 1234, 5678, BODY).unwrap();
    let mut ordinary = vec![17, 0, 1, 4, 0, 0, 0, 0];
    ordinary.extend_from_slice(&udp);
    assert!(received(vec![write_ip_packet(&ip, &ordinary).unwrap()]));
    let forms = [
        vec![write_ipv6_fragment(SOURCE, DESTINATION, 3, 17, 0, false, &udp).unwrap()],
        vec![write_ipv6_fragment(SOURCE, DESTINATION, 4, 17, 8, false, &udp[8..]).unwrap(),
            write_ipv6_fragment(SOURCE, DESTINATION, 4, 17, 0, true, &udp[..8]).unwrap()],
    ];
    for frames in forms {
        let with_hop = frames.into_iter().map(|mut frame| {
            frame[6] = 0;
            frame.splice(40..40, [44, 0, 1, 4, 0, 0, 0, 0]);
            let length = u16::try_from(frame.len() - 40).unwrap();
            frame[4..6].copy_from_slice(&length.to_be_bytes());
            frame
        }).collect();
        assert!(received(with_hop));
    }
}
