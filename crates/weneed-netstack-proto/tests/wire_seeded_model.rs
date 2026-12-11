// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Seeded protocol checks against scalar checksum and byte-coverage oracles.
//! Set `AUDIT_SEED` to a decimal or hexadecimal u64 to reproduce one input stream.

use bytes::Bytes;
use weneed_netstack_proto::budget::MemoryGovernor;
use weneed_netstack_proto::wire::checksum::{checksum_bytes, incremental_update, internet_checksum};
use weneed_netstack_proto::wire::ip::{write_ip_packet, write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::transport::{
    IcmpMessage, TcpFlags, TcpSegment, TcpWrite, UdpDatagram, icmp_send_packet_len, udp_fragment_count, write_icmp,
    write_tcp, write_udp,
};
use weneed_netstack_proto::wire::{FragmentReassembler, FragmentReassemblyConfig, IpAddress, IpHeader, IpPacket};
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig};

struct Input(u64);

impl Input {
    fn new(domain: u64) -> Self {
        let seed = std::env::var("AUDIT_SEED").map_or(0x7a41_793b_e6c5_020d, |value| {
            value.strip_prefix("0x").map_or_else(
                || value.parse::<u64>().unwrap(),
                |hex| u64::from_str_radix(hex, 16).unwrap(),
            )
        });
        Self(seed ^ domain)
    }

    fn word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.word() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut out = vec![0; length];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.word().to_le_bytes()[..chunk.len()]);
        }
        out
    }
}

// Fold after every network-order word. This is deliberately independent of the
// implementation's native-endian vector sums, chunking and wide carry handling.
fn scalar_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(pair[0]) * 256 + pair.get(1).copied().map_or(0, u32::from);
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap()
}

fn pseudo_packet(source: IpAddress, destination: IpAddress, protocol: u8, packet: &[u8]) -> Vec<u8> {
    let mut bytes = source.octets().to_vec();
    bytes.extend_from_slice(destination.octets());
    match source {
        IpAddress::V4(_) => {
            bytes.extend_from_slice(&[0, protocol]);
            bytes.extend_from_slice(&u16::try_from(packet.len()).unwrap().to_be_bytes());
        }
        IpAddress::V6(_) => {
            bytes.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(&[0, 0, 0, protocol]);
        }
    }
    bytes.extend_from_slice(packet);
    bytes
}

fn addresses(ipv6: bool, input: &mut Input) -> (IpAddress, IpAddress) {
    if ipv6 {
        let mut src = [0; 16];
        let mut dst = [0; 16];
        src.copy_from_slice(&input.bytes(16));
        dst.copy_from_slice(&input.bytes(16));
        src[0] = 0xfd;
        dst[0] = 0xfd;
        (IpAddress::V6(src), IpAddress::V6(dst))
    } else {
        let last = u8::try_from(input.below(254) + 1).unwrap();
        (IpAddress::V4([192, 0, 2, last]), IpAddress::V4([198, 51, 100, last]))
    }
}

#[test]
fn seeded_checksums_match_a_scalar_network_order_oracle() {
    let mut input = Input::new(0x5d85_24ae_794b_10a1);
    let fixed = [0, 1, 2, 3, 19, 20, 21, 511, 512, 513, 65_535, 65_536, 1_048_577];
    for index in 0..37 {
        let length = fixed.get(index).copied().unwrap_or_else(|| input.below(100_000));
        let bytes = input.bytes(length);
        let expected = scalar_checksum(&bytes);
        assert_eq!(checksum_bytes(&bytes), expected, "length {length}");
        let cut1 = input.below(length + 1);
        let cut2 = cut1 + input.below(length - cut1 + 1);
        assert_eq!(internet_checksum(&[&bytes[..cut1], &[], &bytes[cut1..cut2], &bytes[cut2..]]), expected);
        if length >= 2 {
            let offset = input.below(length / 2) * 2;
            let old = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            let new = u16::try_from(input.below(65_536)).unwrap();
            let mut changed = bytes.clone();
            changed[offset..offset + 2].copy_from_slice(&new.to_be_bytes());
            let updated = incremental_update(expected, old, new);
            let rebuilt = scalar_checksum(&changed);
            // RFC 1624's incremental form may use the other one's-complement
            // zero representation for an artificial, entirely zero message.
            assert!(updated == rebuilt || (updated == 0 && rebuilt == u16::MAX));
        }
    }
}

fn check_udp(source: IpAddress, destination: IpAddress, body: &[u8], input: &mut Input) {
    let source_port = u16::try_from(input.below(65_536)).unwrap();
    let destination_port = u16::try_from(input.below(65_536)).unwrap();
    let mut packet = write_udp(source, destination, source_port, destination_port, body).unwrap();
    assert_eq!(scalar_checksum(&pseudo_packet(source, destination, 17, &packet)), 0);
    assert_eq!(usize::from(u16::from_be_bytes([packet[4], packet[5]])), packet.len());
    assert_ne!(&packet[6..8], &[0, 0]);
    let parsed = UdpDatagram::parse(source, destination, &packet, true).unwrap();
    assert_eq!((parsed.source_port, parsed.destination_port), (source_port, destination_port));
    assert_eq!(parsed.payload, body);
    packet[0] ^= 1;
    assert!(UdpDatagram::parse(source, destination, &packet, true).is_none());
    packet[6..8].fill(0);
    assert_eq!(UdpDatagram::parse(source, destination, &packet, true).is_some(), matches!(source, IpAddress::V4(_)));
}

fn check_tcp(source: IpAddress, destination: IpAddress, body: &[u8], input: &mut Input) {
    let options = vec![1; input.below(11) * 4];
    let write = TcpWrite {
        source_port: u16::try_from(input.below(65_536)).unwrap(),
        destination_port: u16::try_from(input.below(65_536)).unwrap(),
        sequence: u32::try_from(input.word() & u64::from(u32::MAX)).unwrap(),
        acknowledgment: u32::try_from(input.word() & u64::from(u32::MAX)).unwrap(),
        flags: TcpFlags(u16::try_from(input.below(512)).unwrap()),
        window: u16::try_from(input.below(65_536)).unwrap(),
        urgent_pointer: u16::try_from(input.below(65_536)).unwrap(),
        options: &options,
        payload: body,
    };
    let mut packet = write_tcp(source, destination, &write).unwrap();
    assert_eq!(scalar_checksum(&pseudo_packet(source, destination, 6, &packet)), 0);
    let parsed = TcpSegment::parse(source, destination, &packet, true).unwrap();
    assert_eq!((parsed.sequence, parsed.acknowledgment), (write.sequence, write.acknowledgment));
    assert_eq!((parsed.flags, parsed.window, parsed.urgent_pointer), (write.flags, write.window, write.urgent_pointer));
    assert_eq!(parsed.options, options);
    assert_eq!(parsed.payload, body);
    packet[15] ^= 0x40;
    assert!(TcpSegment::parse(source, destination, &packet, true).is_none());
    assert!(write_tcp(source, destination, &TcpWrite { flags: TcpFlags(write.flags.0 | 0x200), ..write }).is_none());
}

fn check_icmp(source: IpAddress, destination: IpAddress, body: &[u8], input: &mut Input) {
    let message_type = if matches!(source, IpAddress::V4(_)) { 8 } else { 128 };
    let rest = u32::try_from(input.word() & u64::from(u32::MAX)).unwrap().to_be_bytes();
    let mut packet = write_icmp(source, destination, message_type, 0, rest, body).unwrap();
    let checksum_input = if matches!(source, IpAddress::V4(_)) {
        packet.clone()
    } else {
        pseudo_packet(source, destination, 58, &packet)
    };
    assert_eq!(scalar_checksum(&checksum_input), 0);
    let parsed = IcmpMessage::parse(source, destination, &packet, true).unwrap();
    assert_eq!((parsed.message_type, parsed.code, parsed.rest_of_header), (message_type, 0, rest));
    assert_eq!(parsed.body, body);
    packet[4] ^= 0x20;
    assert!(IcmpMessage::parse(source, destination, &packet, true).is_none());
}

#[test]
fn seeded_transport_round_trips_have_independently_verified_checksums() {
    let mut input = Input::new(0x879a_c2f1_c975_6a7b);
    for index in 0..64 {
        let (source, destination) = addresses(index % 2 == 0, &mut input);
        let length = if index < 8 { index } else { input.below(65_455) };
        let body = input.bytes(length);
        check_udp(source, destination, &body, &mut input);
        check_tcp(source, destination, &body, &mut input);
        check_icmp(source, destination, &body, &mut input);
    }
}

fn reference_icmp_length(ipv6: bool, kind: u8, code: u8, rest: [u8; 4], body_len: usize) -> Option<usize> {
    let short_mrd = ipv6 && matches!(kind, 152 | 153);
    if short_mrd && (rest != [0; 4] || body_len != 0) { return None; }
    let short_control = ipv6 && rest == [0, 255, 255, 255]
        && matches!((kind, code, body_len), (159, 0, 0 | 2 | 3) | (155, 0, 2 | 3));
    let icmp_length = if short_mrd || short_control { 4 } else { 8 };
    let router_alert = usize::from(ipv6 && matches!(kind, 130..=132 | 143 | 151..=153)) * 8;
    let header_length = if ipv6 { 40 } else { 20 };
    let total = header_length + router_alert + icmp_length + body_len;
    let limit = usize::from(u16::MAX) + if ipv6 { 40 } else { 0 };
    (total <= limit).then_some(total)
}

#[test]
fn seeded_icmp_all_types_agree_on_encoding_lengths_and_exact_mtu_boundaries() {
    let mut input = Input::new(0xb175_41df_35f4_68eb);
    for ipv6 in [false, true] {
        let (source, destination) = addresses(ipv6, &mut input);
        for kind in 0..=255 {
            for code in [0, 1, 255] {
                let body_len = [0, 2, 3, 4, 32, 1224, 1232, 65_528][input.below(8)];
                let body = input.bytes(body_len);
                let rest = if input.below(2) == 0 { [0; 4] } else { [0, 255, 255, 255] };
                let expected = reference_icmp_length(ipv6, kind, code, rest, body_len);
                assert_eq!(icmp_send_packet_len(source, kind, code, rest, body_len), expected);
                let mut shard = NetstackShard::new(ShardConfig::default());
                assert_eq!(shard.send_icmp(source, destination, kind, code, rest, &body), expected.is_some());
                if let Some(length) = expected {
                    let frame = shard.poll_outbound().unwrap();
                    assert_eq!(frame.len(), length);
                    let packet = IpPacket::parse(&frame).unwrap();
                    let checksum_input = if ipv6 {
                        pseudo_packet(source, destination, 58, packet.payload)
                    } else {
                        packet.payload.to_vec()
                    };
                    assert_eq!(scalar_checksum(&checksum_input), 0);
                    if let Ok(mtu) = u16::try_from(length)
                        && mtu > NetstackShard::MIN_TCP_LINK_MTU {
                        assert!(shard.set_tcp_link_mtu(mtu));
                        assert!(shard.send_icmp(source, destination, kind, code, rest, &body));
                        assert_eq!(shard.poll_outbound().unwrap().len(), length);
                        assert!(shard.set_tcp_link_mtu(mtu - 1));
                        assert!(!shard.send_icmp(source, destination, kind, code, rest, &body));
                    }
                }
                assert!(shard.poll_outbound().is_none());
                assert_eq!(shard.governor().used(), 0);
            }
        }
    }
}

fn reference_fragment_lengths(ipv6: bool, payload_length: usize, mtu: usize) -> Vec<usize> {
    let transport_length = 8 + payload_length;
    let ip_length = if ipv6 { 40 } else { 20 };
    if ip_length + transport_length <= mtu {
        return vec![transport_length];
    }
    let mut remaining = transport_length;
    let capacity = mtu - if ipv6 { 48 } else { 20 };
    let mut lengths = Vec::new();
    while remaining != 0 {
        let length = if remaining <= capacity { remaining } else { (capacity / 8) * 8 };
        lengths.push(length);
        remaining -= length;
    }
    lengths
}

fn check_fragment_wire(frame: &[u8], ipv6: bool, fragmented: bool, offset: usize, more: bool, span: usize) {
    if ipv6 {
        assert_eq!(usize::from(u16::from_be_bytes([frame[4], frame[5]])) + 40, frame.len());
        assert_eq!(frame[6], if fragmented { 44 } else { 17 });
        if fragmented {
            assert_eq!(frame[40], 17);
            let flags = u16::from_be_bytes([frame[42], frame[43]]);
            assert_eq!(usize::from(flags & 0xfff8), offset);
            assert_eq!(flags & 1 != 0, more);
            assert_eq!(frame.len(), 48 + span);
        } else {
            assert_eq!(frame.len(), 40 + span);
        }
    } else {
        assert_eq!(scalar_checksum(&frame[..20]), 0);
        assert_eq!(usize::from(u16::from_be_bytes([frame[2], frame[3]])), frame.len());
        let flags = u16::from_be_bytes([frame[6], frame[7]]);
        assert_eq!(usize::from(flags & 0x1fff) * 8, offset);
        assert_eq!(flags & 0x2000 != 0, more);
        assert_eq!(frame.len(), 20 + span);
    }
}

fn shuffled_reassembly(frames: &mut [Bytes], expected: &[u8], input: &mut Input) {
    for index in (1..frames.len()).rev() {
        frames.swap(index, input.below(index + 1));
    }
    let mut reassembler = FragmentReassembler::new(FragmentReassemblyConfig::default());
    let mut unique_bytes = 0;
    for (index, raw) in frames.iter().enumerate() {
        let packet = IpPacket::parse(raw).unwrap();
        let output = reassembler.ingest(&packet, u64::try_from(index).unwrap());
        unique_bytes += packet.payload.len();
        if index + 1 == frames.len() {
            assert_eq!(output, Some(Some(expected.to_vec())));
            assert_eq!(reassembler.buffered_bytes(), 0);
        } else {
            assert_eq!(output, Some(None));
            assert_eq!(reassembler.buffered_bytes(), unique_bytes);
            if input.below(3) == 0 {
                assert_eq!(reassembler.ingest(&packet, u64::try_from(index).unwrap()), Some(None));
                assert_eq!(reassembler.buffered_bytes(), unique_bytes);
            }
        }
    }
    assert_eq!(reassembler.stats().completed, 1);
    reassembler.expire(u64::MAX);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

fn fragmented_case(ipv6: bool, payload_len: usize, mtu: u16, input: &mut Input) {
    let (source, destination) = addresses(ipv6, input);
    let route = FlowTuple::new(IpEndpoint::new(source, 12345), IpEndpoint::new(destination, 54321));
    let body = input.bytes(payload_len);
    let lengths = reference_fragment_lengths(ipv6, payload_len, usize::from(mtu));
    assert_eq!(udp_fragment_count(source, payload_len, Some(mtu), true), Some(lengths.len()));
    assert_eq!(udp_fragment_count(source, payload_len, Some(mtu), false), (lengths.len() == 1).then_some(1));
    let budget = MemoryGovernor::new(8 << 20);
    let mut shard = NetstackShard::with_governor(ShardConfig {
        fragment_oversized_udp: true, ..ShardConfig::default()
    }, budget.clone());
    let required = NetstackShard::udp_send_charge_bytes(source, payload_len, Some(mtu), true).unwrap();
    let charge = budget.try_charge(required).unwrap();
    assert!(shard.send_udp_precharged_with_mtu(route, &body, Some(mtu), charge));
    let mut assembled = Vec::new();
    let mut frames = Vec::new();
    for (index, &length) in lengths.iter().enumerate() {
        let frame = shard.poll_outbound().unwrap();
        check_fragment_wire(&frame, ipv6, lengths.len() > 1, assembled.len(), index + 1 < lengths.len(), length);
        assert!(frame.len() <= usize::from(mtu));
        let packet = IpPacket::parse(&frame).unwrap();
        assert_eq!(packet.fragment_offset, assembled.len());
        assembled.extend_from_slice(packet.payload);
        frames.push(frame);
    }
    assert!(shard.poll_outbound().is_none());
    assert_eq!(budget.used(), 0);
    assert_eq!(scalar_checksum(&pseudo_packet(source, destination, 17, &assembled)), 0);
    assert_eq!(&assembled[8..], body);
    if frames.len() > 1 {
        shuffled_reassembly(&mut frames, &assembled, input);
    }
}

#[test]
fn seeded_udp_fragmentation_matches_byte_coverage_and_accounting_oracles() {
    let mut input = Input::new(0xf281_ba4d_57e3_a140);
    for ipv6 in [false, true] {
        let minimum = if ipv6 { 56 } else { 28 };
        let mtus = [minimum, minimum + 7, 1280, 1500, 9000, u16::MAX];
        for index in 0..12 {
            let length = if index == 10 { if ipv6 { 65_527 } else { 65_507 } } else { input.below(9000) };
            fragmented_case(ipv6, length, mtus[index % mtus.len()], &mut input);
        }
    }
}

fn fragment(ipv6: bool, id: u32, offset: usize, more: bool, data: &[u8]) -> Vec<u8> {
    if ipv6 {
        write_ipv6_fragment([0x21; 16], [0x22; 16], id, 17, offset, more, data).unwrap()
    } else {
        write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], u16::try_from(id).unwrap(), 17, offset, more, data).unwrap()
    }
}

#[test]
fn seeded_overlap_expiration_and_ip_bounds_preserve_reassembly_invariants() {
    let mut input = Input::new(0x0362_680f_313e_dc55);
    for ipv6 in [false, true] {
        for index in 0..32 {
            let data_len = 16 + input.below(128) * 8;
            let data = input.bytes(data_len);
            let timeout = 1 + input.word() % 10_000;
            let mut receiver = FragmentReassembler::new(FragmentReassemblyConfig {
                timeout_ms: timeout, max_entries: 1, max_total_bytes: data_len, ..FragmentReassemblyConfig::default()
            });
            let first = fragment(ipv6, index, 0, true, &data);
            assert_eq!(receiver.ingest(&IpPacket::parse(&first).unwrap(), 0), Some(None));
            assert_eq!(receiver.buffered_bytes(), data_len);
            let other = fragment(ipv6, index + 100, data_len, false, &data[..8]);
            assert!(receiver.ingest(&IpPacket::parse(&other).unwrap(), 0).is_none());
            assert_eq!(receiver.buffered_bytes(), data_len);
            let overlap = fragment(ipv6, index, data_len - 8, true, &data[..16]);
            assert!(receiver.ingest(&IpPacket::parse(&overlap).unwrap(), 0).is_none());
            assert_eq!(receiver.buffered_bytes(), 0);
            assert_eq!(receiver.stats().overlap_dropped, 1);
            assert_eq!(receiver.ingest(&IpPacket::parse(&first).unwrap(), 0), Some(None));
            receiver.expire(timeout - 1);
            assert_eq!(receiver.buffered_bytes(), data_len);
            receiver.expire(timeout);
            assert_eq!(receiver.buffered_bytes(), 0);
            assert_eq!(receiver.stats().timeouts, 1);
            for cut in [0, 1, 19, first.len() - 1] {
                assert!(IpPacket::parse(&first[..cut]).is_none());
            }
            let (source, destination) = addresses(ipv6, &mut input);
            let header = IpHeader { source, destination, protocol: 17, hop_limit: 64, traffic_class: 0,
                identification: index, dont_fragment: false, flow_label: 0 };
            let full = write_ip_packet(&header, &data).unwrap();
            assert_eq!(IpPacket::parse(&full).unwrap().payload, data);
            let mut padded = full;
            padded.extend_from_slice(&input.bytes(32));
            assert_eq!(IpPacket::parse(&padded).unwrap().payload, data);
        }
    }
}
