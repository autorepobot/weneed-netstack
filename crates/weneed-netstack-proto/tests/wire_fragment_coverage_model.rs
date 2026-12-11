// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent byte-coverage model for shared fragment tables and first-header metadata.
//! Reproduce a stream with `AUDIT_SEED` (decimal or 0x-prefixed u64).

use std::collections::BTreeMap;

use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::wire::checksum::checksum_bytes;
use weneed_netstack_proto::wire::fragment::SharedFragmentReassembler;
use weneed_netstack_proto::wire::ip::{write_ipv4_fragment, write_ipv6_fragment};
use weneed_netstack_proto::wire::{FragmentReassemblyConfig, IpHeader, IpPacket};
use weneed_netstack_proto::{NetstackShard, ShardConfig};

const DEFAULT_SEED: u64 = 0x0a97_d34b_11e6_2058;
const SOURCE6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DESTINATION6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

struct Input(u64);

impl Input {
    fn new(domain: u64) -> Self {
        let seed = std::env::var("AUDIT_SEED").map_or(DEFAULT_SEED, |value| {
            value.strip_prefix("0x").map_or_else(
                || value.parse::<u64>().unwrap(),
                |hex| u64::from_str_radix(hex, 16).unwrap(),
            )
        });
        Self(seed ^ domain)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

struct Datagram {
    ipv6: bool,
    id: u16,
    bytes: Vec<u8>,
    pieces: Vec<(usize, usize)>,
}

impl Datagram {
    fn new(input: &mut Input, ipv6: bool, id: u16, empty_terminal: bool) -> Self {
        let count = 2 + input.below(5);
        let mut pieces = Vec::new();
        let mut length = 0;
        for index in 0..count {
            let size = if index + 1 == count {
                if empty_terminal { 0 } else { 1 + input.below(24) }
            } else { 8 * (1 + input.below(3)) };
            pieces.push((length, length + size));
            length += size;
        }
        let bytes = (0..length).map(|_| u8::try_from(input.below(256)).unwrap()).collect();
        Self { ipv6, id, bytes, pieces }
    }

    fn frame(&self, piece: usize, ecn: u8) -> Vec<u8> {
        let (start, end) = self.pieces[piece];
        let more = piece + 1 != self.pieces.len();
        let data = &self.bytes[start..end];
        let mut frame = if self.ipv6 {
            // RFC 8200: only offset zero supplies the reassembled Next Header.
            let protocol = if piece == 0 { 17 } else { [6, 17, 58, 60][piece % 4] };
            write_ipv6_fragment(SOURCE6, DESTINATION6, u32::from(self.id), protocol, start, more, data).unwrap()
        } else {
            write_ipv4_fragment([192, 0, 2, 1], [198, 51, 100, 2], self.id, 17, start, more, data).unwrap()
        };
        let traffic = if piece == 0 { 0xa0 | ecn } else { 0x54 | ecn };
        let ttl = if piece == 0 { 51 } else { 19 };
        if self.ipv6 {
            let first = 0x6000_0000_u32 | (u32::from(traffic) << 20) | u32::try_from(piece + 100).unwrap();
            frame[..4].copy_from_slice(&first.to_be_bytes());
            frame[7] = ttl;
        } else {
            frame[1] = traffic;
            frame[8] = ttl;
            frame[10..12].fill(0);
            let checksum = checksum_bytes(&frame[..20]);
            frame[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        frame
    }
}

struct Entry {
    coverage: Vec<Option<u8>>,
    seen: Vec<bool>,
    terminal: Option<usize>,
    deadline: u64,
    ecn: [bool; 4],
}

impl Entry {
    fn bytes(&self) -> usize { self.coverage.iter().filter(|byte| byte.is_some()).count() }
}

#[derive(Debug)]
enum Outcome {
    Buffered,
    Capacity,
    InvalidEcn,
    Complete { bytes: Vec<u8>, ecn: u8 },
}

struct Oracle {
    entries: BTreeMap<(usize, usize), Entry>,
    clocks: [u64; 2],
    timeout: u64,
    local_bytes: usize,
    global_bytes: usize,
    local_entries: usize,
    global_entries: usize,
}

impl Oracle {
    fn bytes(&self) -> usize { self.entries.values().map(Entry::bytes).sum() }

    fn expire(&mut self, bucket: usize, now: u64) {
        self.clocks[bucket] = self.clocks[bucket].max(now);
        let clock = self.clocks[bucket];
        self.entries.retain(|&(owner, _), entry| owner != bucket || entry.deadline > clock);
    }

    fn clear(&mut self, bucket: usize) { self.entries.retain(|&(owner, _), _| owner != bucket); }

    fn ingest(&mut self, bucket: usize, index: usize, datagram: &Datagram, piece: usize, ecn: u8, now: u64) -> Outcome {
        self.expire(bucket, now);
        let key = (bucket, index);
        if let Some(entry) = self.entries.get_mut(&key)
            && entry.seen[piece]
        {
            entry.ecn[usize::from(ecn)] = true;
            return Outcome::Buffered;
        }
        let (start, end) = datagram.pieces[piece];
        let additional = end - start;
        let own: Vec<_> = self.entries.iter().filter(|((owner, _), _)| *owner == bucket).collect();
        if own.iter().map(|(_, entry)| entry.bytes()).sum::<usize>() + additional > self.local_bytes
            || self.bytes() + additional > self.global_bytes
            || (!self.entries.contains_key(&key)
                && (own.len() == self.local_entries || self.entries.len() == self.global_entries))
        {
            return Outcome::Capacity;
        }
        let clock = self.clocks[bucket];
        let timeout = if datagram.ipv6 { self.timeout.min(60_000) } else { self.timeout };
        let entry = self.entries.entry(key).or_insert_with(|| Entry {
            coverage: vec![None; datagram.bytes.len()], seen: vec![false; datagram.pieces.len()],
            terminal: None, deadline: clock + timeout, ecn: [false; 4],
        });
        for (slot, byte) in entry.coverage[start..end].iter_mut().zip(&datagram.bytes[start..end]) {
            assert!(slot.is_none());
            *slot = Some(*byte);
        }
        entry.seen[piece] = true;
        entry.ecn[usize::from(ecn)] = true;
        if !datagram.ipv6 { entry.deadline = clock + timeout; }
        if piece + 1 == datagram.pieces.len() { entry.terminal = Some(end); }
        if entry.terminal.is_none_or(|length| entry.coverage[..length].iter().any(Option::is_none)) {
            return Outcome::Buffered;
        }
        let entry = self.entries.remove(&key).unwrap();
        if entry.ecn[0] && entry.ecn[1..].iter().any(|seen| *seen) { return Outcome::InvalidEcn; }
        let ecn = if entry.ecn[3] { 3 } else if entry.ecn[1] { 1 } else if entry.ecn[2] { 2 } else { 0 };
        Outcome::Complete { bytes: entry.coverage.into_iter().map(Option::unwrap).collect(), ecn }
    }
}

fn check_completion(header: IpHeader, payload: &[u8], datagram: &Datagram, expected: &[u8], ecn: u8) {
    assert_eq!(payload, expected);
    assert_eq!((header.protocol, header.hop_limit, header.traffic_class), (17, 51, 0xa0 | ecn));
    assert_eq!(header.identification, u32::from(datagram.id));
    assert_eq!(header.flow_label, if datagram.ipv6 { 100 } else { 0 });
}

struct World {
    tables: [SharedFragmentReassembler; 2],
    shard: NetstackShard,
    governor: MemoryGovernor,
    oracle: Oracle,
    completed: usize,
    capacity: usize,
    invalid_ecn: usize,
}

impl World {
    fn new(local_bytes: usize, global_bytes: usize, timeout: u64) -> Self {
        let budget = NetstackBudgetConfig { max_ip_frag_entries: 5, max_ip_frag_bytes_global: global_bytes,
            ..NetstackBudgetConfig::mobile() };
        let config = FragmentReassemblyConfig { timeout_ms: timeout, max_entries: 4,
            max_total_bytes: local_bytes, ..FragmentReassemblyConfig::default() };
        let governor = MemoryGovernor::new(global_bytes);
        Self {
            tables: std::array::from_fn(|_| SharedFragmentReassembler::new(config, &budget, &governor)),
            shard: NetstackShard::new(ShardConfig::default()), governor,
            oracle: Oracle { entries: BTreeMap::new(), clocks: [0; 2], timeout,
                local_bytes, global_bytes, local_entries: 4, global_entries: 5 },
            completed: 0, capacity: 0, invalid_ecn: 0,
        }
    }

    fn check_accounting(&self) {
        assert_eq!(self.governor.used(), self.oracle.bytes());
        for (bucket, table) in self.tables.iter().enumerate() {
            let earliest = self.oracle.entries.iter().filter(|((owner, _), _)| *owner == bucket)
                .map(|(_, entry)| entry.deadline).min();
            match (table.next_expiration(), earliest) {
                (None, None) => {}
                (Some(actual), Some(expected)) => assert!(actual <= expected),
                pair => panic!("expiry availability disagrees with live entries: {pair:?}"),
            }
        }
    }

    fn ingest(&mut self, bucket: usize, index: usize, datagram: &Datagram, piece: usize, ecn: u8, now: u64) {
        let expected = self.oracle.ingest(bucket, index, datagram, piece, ecn, now);
        let frame = datagram.frame(piece, ecn);
        let packet = IpPacket::parse(&frame).unwrap();
        let before = self.shard.metrics_snapshot();
        let (actual, _) = self.shard.reassemble_shared_for_dispatch(&self.tables[bucket], &packet, frame.len(), now);
        let after = self.shard.metrics_snapshot();
        let expected_capacity = matches!(expected, Outcome::Capacity);
        let expected_invalid = matches!(expected, Outcome::InvalidEcn);
        match expected {
            Outcome::Complete { bytes, ecn } => {
                let (header, payload) = actual.expect("oracle completed byte coverage");
                check_completion(header, &payload, datagram, &bytes, ecn);
                self.completed += 1;
            }
            Outcome::Capacity => { assert!(actual.is_none()); self.capacity += 1; }
            Outcome::InvalidEcn => { assert!(actual.is_none()); self.invalid_ecn += 1; }
            Outcome::Buffered => assert!(actual.is_none()),
        }
        assert_eq!(after.resource_dropped - before.resource_dropped, u64::from(expected_capacity));
        assert_eq!(after.malformed_dropped - before.malformed_dropped, u64::from(expected_invalid));
        self.check_accounting();
    }

    fn expire(&mut self, bucket: usize, now: u64) {
        self.oracle.expire(bucket, now);
        let _ = self.tables[bucket].expire(now);
        self.check_accounting();
    }

    fn clear(&mut self, bucket: usize) {
        self.oracle.clear(bucket);
        self.tables[bucket].clear();
        self.check_accounting();
    }
}

#[test]
fn seeded_shared_fragment_pools_match_byte_coverage_and_expiration_model() {
    let mut input = Input::new(0x6374_8bda_15f0_962c);
    let datagrams: Vec<_> = (0..10).map(|index| Datagram::new(
        &mut input, index % 2 == 0, u16::try_from(index + 1).unwrap(), index % 3 == 0,
    )).collect();
    let mut completed = 0;
    let mut capacity = 0;
    for (local, global) in [(72, 96), (160, 224), (256, 320)] {
        let mut world = World::new(local, global, 127);
        let mut now = 0_u64;
        for step in 0..1536 {
            now += u64::try_from(input.below(3)).unwrap();
            let bucket = input.below(2);
            if step % 71 == 0 {
                world.clear(bucket);
            } else if step % 43 == 0 {
                now += 129;
                world.expire(bucket, now);
            } else {
                let index = input.below(datagrams.len());
                let datagram = &datagrams[index];
                let piece = input.below(datagram.pieces.len());
                let ecn = if index.is_multiple_of(3) { 0 } else { u8::try_from(1 + input.below(3)).unwrap() };
                // Physical queues may report an older timestamp than the bucket clock.
                let reported = if step % 17 == 0 { now.saturating_sub(5) } else { now };
                world.ingest(bucket, index, datagram, piece, ecn, reported);
            }
        }
        world.expire(0, now + 1000);
        world.expire(1, now + 1000);
        assert_eq!(world.governor.used(), 0);
        completed += world.completed;
        capacity += world.capacity;
    }
    assert!(completed > 0, "stream must exercise successful completion");
    assert!(capacity > 0, "stream must exercise shared/local capacity rejection");
}

#[test]
fn seeded_fragment_order_duplicates_and_ecn_restore_only_the_first_header() {
    let mut input = Input::new(0x41b8_f093_c26e_d75a);
    let mut world = World::new(4096, 8192, 70_000);
    let mut expected_valid = 0;
    let mut expected_invalid = 0;
    for index in 0..128 {
        let datagram = Datagram::new(&mut input, index % 2 == 0,
            u16::try_from(index + 100).unwrap(), index % 4 == 0);
        let mut order: Vec<_> = (0..datagram.pieces.len()).collect();
        for end in (1..order.len()).rev() { order.swap(end, input.below(end + 1)); }
        let mixed_not_ect = index % 5 == 0;
        let all_not_ect = index % 5 == 1;
        for (position, &piece) in order.iter().enumerate() {
            let ecn = if all_not_ect || (mixed_not_ect && position == 0) { 0 }
                else { u8::try_from(1 + input.below(3)).unwrap() };
            world.ingest(index % 2, index, &datagram, piece, ecn, 10);
            if position + 1 != order.len() {
                let duplicate_ecn = if ecn == 0 { 0 } else { 3 };
                world.ingest(index % 2, index, &datagram, piece, duplicate_ecn, 11);
            }
        }
        if mixed_not_ect { expected_invalid += 1; } else { expected_valid += 1; }
        assert_eq!(world.governor.used(), 0);
    }
    assert_eq!(world.completed, expected_valid);
    assert_eq!(world.invalid_ecn, expected_invalid);
    assert_eq!(world.capacity, 0);
}
