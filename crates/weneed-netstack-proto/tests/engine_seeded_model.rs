// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic model checks for bounded tables, accounting and MTU admission.
//! `AUDIT_SEED` accepts a decimal u64 or a hexadecimal value prefixed with `0x`.

use std::collections::VecDeque;
use weneed_netstack_proto::budget::{MemoryGovernor, MemoryLease};
use weneed_netstack_proto::engine::time_wait::{TimeWaitRecord, TimeWaitTable};
use weneed_netstack_proto::tcp::SeqNum;
use weneed_netstack_proto::wire::IpAddress;
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig};

struct Inputs(u64);

impl Inputs {
    fn new(domain: u64) -> Self {
        let seed = std::env::var("AUDIT_SEED").map_or(0x90ad_aaba_a3b6_2026, |value| {
            value.strip_prefix("0x").map_or_else(
                || value.parse().unwrap(),
                |hex| u64::from_str_radix(hex, 16).unwrap(),
            )
        });
        Self(seed ^ domain)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

fn route(index: u8) -> FlowTuple {
    let (source, destination) = if index.is_multiple_of(2) {
        (IpAddress::V4([192, 0, 2, index + 1]), IpAddress::V4([198, 51, 100, 2]))
    } else {
        let mut source = [0; 16];
        source[0] = 0xfd;
        source[15] = index + 1;
        let mut destination = source;
        destination[15] = 254;
        (IpAddress::V6(source), IpAddress::V6(destination))
    };
    FlowTuple::new(IpEndpoint::new(source, 40_000 + u16::from(index)), IpEndpoint::new(destination, 443))
}

#[test]
fn seeded_time_wait_matches_an_insertion_order_reference() {
    let mut inputs = Inputs::new(0x5449_4d45);
    let capacity = 1 + inputs.below(32);
    let mut table = TimeWaitTable::new(capacity);
    let mut model: VecDeque<(FlowTuple, TimeWaitRecord)> = VecDeque::new();
    for operation in 0..768 {
        let flow = route(u8::try_from(inputs.below(64)).unwrap());
        if inputs.below(4) == 0 {
            let previous = table.remove(&flow);
            let expected = model.iter().position(|(key, _)| *key == flow).map(|index| model.remove(index).unwrap().1);
            assert_eq!(previous.map(|record| record.expires_at_ms), expected.map(|record| record.expires_at_ms));
        } else {
            let expiry = match inputs.below(6) {
                0 => 0,
                1 => u64::MAX,
                2 => u64::MAX - u64::try_from(inputs.below(256)).unwrap(),
                _ => inputs.next(),
            };
            let record = TimeWaitRecord {
                next_sequence: SeqNum(u32::try_from(inputs.next() & u64::from(u32::MAX)).unwrap()),
                next_acknowledgment: SeqNum(u32::try_from(inputs.next() & u64::from(u32::MAX)).unwrap()),
                expires_at_ms: expiry,
                inserted_at_ms: operation,
            };
            table.insert(flow, record);
            if let Some((_, old)) = model.iter_mut().find(|(key, _)| *key == flow) {
                *old = record;
            } else {
                if model.len() == capacity { model.pop_front(); }
                model.push_back((flow, record));
            }
        }
        assert_eq!(table.len(), model.len());
        assert_eq!(table.next_expiration(), model.iter().map(|(_, record)| record.expires_at_ms).min());
        for (key, expected) in &model {
            let actual = table.get(key).unwrap();
            assert_eq!((actual.next_sequence, actual.next_acknowledgment, actual.expires_at_ms, actual.inserted_at_ms),
                (expected.next_sequence, expected.next_acknowledgment, expected.expires_at_ms, expected.inserted_at_ms));
        }
    }
    for (flow, _) in model { assert!(table.remove(&flow).is_some()); }
    assert!(table.is_empty());
    assert_eq!(table.next_expiration(), None);
}

#[test]
fn seeded_logical_four_gib_budget_matches_a_scalar_ledger() {
    let mut inputs = Inputs::new(0x4255_4447_4554);
    let limit = usize::try_from(u32::MAX).unwrap();
    let governor = MemoryGovernor::new(limit);
    let mut leases: Vec<MemoryLease> = (0..16).map(|_| governor.empty_lease()).collect();
    let mut reserved = [0_usize; 16];
    let mut out_of_order = [0_usize; 16];
    for _ in 0..1_024 {
        let index = inputs.below(leases.len());
        match inputs.below(6) {
            0 | 1 => {
                let desired = match inputs.below(5) {
                    0 => 0,
                    1 => limit,
                    2 => limit - 1,
                    _ => inputs.below(limit),
                };
                let others = reserved.iter().sum::<usize>() - reserved[index];
                let expected = desired <= limit - others;
                assert_eq!(leases[index].resize(desired).is_ok(), expected);
                if expected {
                    reserved[index] = desired;
                    out_of_order[index] = out_of_order[index].min(desired);
                }
            }
            2 => {
                let requested = inputs.below(limit);
                let taken = requested.min(reserved[index] - out_of_order[index]);
                let detached = leases[index].detach(requested);
                assert_eq!(detached.reserved(), taken);
                reserved[index] -= taken;
                drop(detached);
            }
            3 => {
                let requested = inputs.below(limit);
                let expected = requested <= reserved[index] - out_of_order[index];
                assert_eq!(leases[index].try_grow_ooo(requested, limit), expected);
                if expected { out_of_order[index] += requested; }
            }
            4 => {
                let requested = inputs.below(limit);
                leases[index].release_ooo(requested);
                out_of_order[index] = out_of_order[index].saturating_sub(requested);
            }
            _ => {
                leases[index].release();
                assert!(leases[index].resize(0).is_err());
                leases[index] = governor.empty_lease();
                reserved[index] = 0;
                out_of_order[index] = 0;
            }
        }
        assert_eq!(leases[index].reserved(), reserved[index]);
        assert_eq!(governor.used(), reserved.iter().sum());
        assert_eq!(governor.ooo_used(), out_of_order.iter().sum());
        assert_eq!(governor.available(), limit - reserved.iter().sum::<usize>());
    }
    drop(leases);
    assert_eq!((governor.used(), governor.ooo_used()), (0, 0));
}

#[test]
fn seeded_partitioned_charges_do_not_cross_pools_or_overflow() {
    let mut inputs = Inputs::new(0x5041_5254);
    let total = usize::try_from(u32::MAX).unwrap();
    let handoff = inputs.below(total);
    let (regular, transfer) = MemoryGovernor::partition(total, handoff);
    let pools = [regular, transfer];
    let mut peak = 0;
    for _ in 0..256 {
        let amounts = [inputs.below(pools[0].limit().saturating_add(1)), inputs.below(pools[1].limit().saturating_add(1))];
        let mut charges = [pools[0].try_charge(amounts[0]).unwrap(), pools[1].try_charge(amounts[1]).unwrap()];
        let used = amounts[0] + amounts[1];
        peak = peak.max(used);
        assert_eq!(pools[0].combined_usage(), (used, peak));
        let mut target = pools[1].empty_lease();
        assert!(!charges[0].transfer_partial(&mut target, amounts[0]));
        assert_eq!(target.reserved(), 0);
        let partial = inputs.below(amounts[1].saturating_add(1));
        assert!(charges[1].transfer_partial(&mut target, partial));
        assert_eq!(pools[0].combined_usage(), (used, peak));
        drop(charges);
        assert_eq!(pools[1].combined_usage(), (partial, peak));
        drop(target);
        assert_eq!(pools[0].combined_usage(), (0, peak));
    }
}

#[test]
fn seeded_mtu_admission_releases_rejected_udp_and_icmp_credit() {
    let mut inputs = Inputs::new(0x4d54_5521);
    for ipv6 in [false, true] {
        let flow = route(u8::from(ipv6));
        let overhead = if ipv6 { 48 } else { 28 };
        let kind = if ipv6 { 128 } else { 8 };
        let mut shard = NetstackShard::new(ShardConfig::default());
        for _ in 0..32 {
            let mtu = 101 + inputs.below(65_435);
            assert!(shard.set_tcp_link_mtu(u16::try_from(mtu).unwrap()));
            for body_len in [0, mtu - overhead, mtu - overhead + 1] {
                let body = vec![inputs.next().to_le_bytes()[0]; body_len];
                let expected = body_len + overhead <= mtu;
                for icmp in [false, true] {
                    let admitted = if icmp {
                        shard.send_icmp(flow.local.address, flow.remote.address, kind, 0, [0; 4], &body)
                    } else { shard.send_udp(flow, &body) };
                    assert_eq!(admitted, expected);
                    if expected {
                        let (raw, _, lease) = shard.poll_outbound_for_device().unwrap();
                        assert_eq!(raw.len(), body_len + overhead);
                        assert!(raw.len() <= mtu);
                        assert!(shard.governor().used() > 0);
                        drop(lease);
                    } else { assert_eq!(shard.pending_outbound_packets(), 0); }
                    assert_eq!(shard.governor().used(), 0);
                }
            }
        }
    }
}
