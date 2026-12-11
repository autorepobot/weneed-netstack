// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::{TcpFingerprintProfile, extract_syn_fingerprint};
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::{TcpFlags, TcpWrite, write_ip_tcp_packet};

fn rng(state: &mut u64) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 32) as u32
}

fn base_syn(v6: bool, seed: u32) -> Vec<u8> {
    let (source, destination) = if v6 {
        (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]))
    } else {
        (IpAddress::V4([10, 0, 0, 1]), IpAddress::V4([10, 0, 0, 2]))
    };
    let profile = TcpFingerprintProfile::default();
    let options = profile.encode_syn_options(seed).expect("options");
    let header = IpHeader {
        source, destination, protocol: 6, hop_limit: 64, traffic_class: 0,
        identification: seed, dont_fragment: true, flow_label: 0,
    };
    let result = write_ip_tcp_packet(&header, &TcpWrite {
        source_port: 20_000, destination_port: 443, sequence: seed, acknowledgment: 0,
        flags: TcpFlags::SYN, window: 64_240, urgent_pointer: 0,
        options: options.as_slice(), payload: &[],
    });
    if result.is_none() { eprintln!("SYN builder returned None v6={} options_len={}", v6, options.len()); }
    result.expect("SYN").to_vec()
}

fn mutate(packet: &mut Vec<u8>, seed: &mut u64, index: usize) {
    match index % 12 {
        0 => {
            if !packet.is_empty() {
                let position = rng(seed) as usize % packet.len();
                packet[position] ^= 1 << (rng(seed) % 8);
            }
        }
        1 => {
            let length = rng(seed) as usize % packet.len().saturating_add(1);
            packet.truncate(length);
        }
        2 => if !packet.is_empty() { packet[0] = 0x4f },
        3 => {
            if packet.len() >= 4 { packet[2] = 0; packet[3] = 0; }
        }
        4 => {
            if packet.len() >= 20 { packet[6] = 0x20; }
        }
        5 => {
            if packet.len() >= 60 {
                let offset = 20 + (rng(seed) as usize % 24);
                packet[offset] = 0;
            }
        }
        6 => {
            if packet.len() >= 60 {
                let offset = 20 + (rng(seed) as usize % 24);
                packet[offset] = 0xff;
            }
        }
        7 => {
            if packet.len() >= 60 {
                let offset = 20 + (rng(seed) as usize % 24);
                packet[offset] = 2;
                if offset + 1 < packet.len() { packet[offset + 1] = 0; }
            }
        }
        8 => {
            if packet.len() >= 60 {
                let offset = 20 + (rng(seed) as usize % 24);
                packet[offset] = 5;
                if offset + 1 < packet.len() { packet[offset + 1] = 2; }
            }
        }
        9 => {
            if packet.len() >= 60 {
                let offset = 20 + (rng(seed) as usize % 24);
                packet[offset] = 5;
                if offset + 1 < packet.len() { packet[offset + 1] = 10; }
            }
        }
        10 => {
            if packet.len() >= 60 {
                let offset = 20 + (rng(seed) as usize % 24);
                packet[offset] = 0xff;
                if offset + 1 < packet.len() { packet[offset + 1] = 0xff; }
            }
        }
        _ => {
            if packet.len() >= 20 {
                let tail = rng(seed) as usize % 8;
                for _ in 0..tail { packet.push(u8::try_from(rng(seed) & 0xff).expect("byte")); }
            }
        }
    }
}

#[test]
fn deterministic_100k_shard_and_50k_fingerprint_fuzz() {
    let mut shard = NetstackShard::new(ShardConfig {
        budget: NetstackBudgetConfig::mobile(),
        ..ShardConfig::default()
    });
    shard.listen(weneed_netstack_proto::tcp::IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443), TcpFingerprintProfile::default());
    let mut seed = 0x1234_5678_9abc_def0_u64;
    let limit = 20 * 1024 * 1024;
    for index in 0..100_000 {
        let mut packet = if index % 3 == 0 {
            base_syn(true, rng(&mut seed))
        } else if index % 11 == 0 {
            let offset = if index % 2 == 0 { 0 } else { 8 };
            if index % 4 == 0 {
                write_ipv6_fragment([1; 16], [2; 16], rng(&mut seed), 6, offset, true, b"12345678").expect("fragment")
            } else {
                write_ipv4_fragment([10, 0, 0, 1], [10, 0, 0, 2], u16::try_from(rng(&mut seed) & 0xffff).expect("id"), 6, offset, true, b"12345678").expect("fragment")
            }
        } else {
            base_syn(false, rng(&mut seed))
        };
        mutate(&mut packet, &mut seed, index);
        shard.handle_packet(&packet, index as u64 % 20_000);
        assert!(shard.governor().used() <= limit, "iteration {index}");
        if index % 10_000 == 0 { shard.advance_time(index as u64); }
    }
    shard.advance_time(120_000);
    let retained = shard.governor().used();
    let mut event_bytes = 0;
    while let Some(event) = shard.poll_event() {
        let payload_len = match event {
            ShardEvent::Udp { payload, .. } => payload.len(),
            ShardEvent::Icmp { body, .. } => body.len(),
            ShardEvent::FlowError(..) => 0,
            _ => continue,
        };
        event_bytes += std::mem::size_of::<ShardEvent>() + payload_len;
    }
    assert_eq!(retained, event_bytes, "only undelivered events may retain budget after expiry");
    assert_eq!(shard.governor().used(), 0);
    assert!(shard.governor().high_watermark() <= limit);

    for index in 0..50_000 {
        let mut packet = base_syn(index % 2 == 0, rng(&mut seed));
        mutate(&mut packet, &mut seed, index + 7);
        let _ = extract_syn_fingerprint(&packet);
    }
}




