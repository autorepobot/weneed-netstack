// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stateful public-API checks for credit ownership and mixed-family UDP batches.
//! Each `AUDIT_SEED` is replayable without wall-clock timing or new dependencies.

use bytes::Bytes;
use weneed_netstack_proto::budget::{MemoryCharge, MemoryGovernor, MemoryLease};
use weneed_netstack_proto::wire::{IpAddress, IpPacket};
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig};

struct Inputs(u64);

impl Inputs {
    fn new(domain: u64) -> Self {
        let seed = std::env::var("AUDIT_SEED").map_or(0x92e0_2026_1209_0001, |value| {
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

    fn amount(&mut self, limit: usize) -> usize {
        match self.below(5) {
            0 => 0,
            1 => limit,
            2 => limit.saturating_sub(1),
            _ => self.below(limit.saturating_add(1)),
        }
    }
}

struct Ledger {
    charges: Vec<Option<MemoryCharge>>,
    leases: Vec<MemoryLease>,
    charged: [usize; 16],
    leased: [usize; 16],
    live: [bool; 16],
}

impl Ledger {
    fn used(&self, pool: usize) -> usize {
        (pool..16).step_by(2).map(|index| self.charged[index] + self.leased[index]).sum()
    }

    fn check(&self, pools: &[MemoryGovernor; 2], peak: &mut usize) {
        let used = [self.used(0), self.used(1)];
        let combined = used[0] + used[1];
        *peak = (*peak).max(combined);
        for (pool, governor) in pools.iter().enumerate() {
            assert_eq!(governor.used(), used[pool]);
            assert_eq!(governor.available(), governor.limit() - used[pool]);
            assert_eq!(governor.combined_usage(), (combined, *peak));
        }
        for (index, lease) in self.leases.iter().enumerate() {
            assert_eq!(lease.reserved(), self.leased[index]);
            assert_eq!(self.charges[index].as_ref().map_or(0, MemoryCharge::reserved), self.charged[index]);
        }
    }
}

#[test]
fn seeded_charge_ownership_matches_a_partitioned_scalar_ledger() {
    let mut inputs = Inputs::new(0x4352_4544_4954);
    let total = usize::try_from(u32::MAX).unwrap();
    let handoff = 1 + inputs.below(total - 1);
    let (regular, handoff) = MemoryGovernor::partition(total, handoff);
    let pools = [regular, handoff];
    let mut ledger = Ledger {
        charges: (0..16).map(|_| None).collect(),
        leases: (0..16).map(|index| pools[index % 2].empty_lease()).collect(),
        charged: [0; 16], leased: [0; 16], live: [true; 16],
    };
    let mut peak = 0;
    for _ in 0..1_024 {
        let source = inputs.below(16);
        let destination = inputs.below(16);
        let pool = source % 2;
        let amount = inputs.amount(pools[pool].limit());
        match inputs.below(8) {
            0 => {
                let expected = amount <= pools[pool].limit() - ledger.used(pool);
                if let Some(charge) = &mut ledger.charges[source] {
                    assert_eq!(charge.try_grow(amount).is_ok(), expected);
                    if expected { ledger.charged[source] += amount; }
                } else {
                    let result = pools[pool].try_charge(amount);
                    assert_eq!(result.is_ok(), expected);
                    if let Ok(charge) = result {
                        ledger.charges[source] = Some(charge);
                        ledger.charged[source] = amount;
                    }
                }
            }
            1 => {
                if let Some(charge) = &mut ledger.charges[source] {
                    charge.shrink(amount);
                    ledger.charged[source] = ledger.charged[source].saturating_sub(amount);
                }
            }
            2 => {
                if let Some(charge) = &mut ledger.charges[source] {
                    let expected = pool == destination % 2 && ledger.live[destination]
                        && amount <= ledger.charged[source];
                    assert_eq!(charge.transfer_partial(&mut ledger.leases[destination], amount), expected);
                    if expected {
                        ledger.charged[source] -= amount;
                        ledger.leased[destination] += amount;
                    }
                }
            }
            3 => {
                if let Some(charge) = ledger.charges[source].take() {
                    let expected = pool == destination % 2 && ledger.live[destination];
                    let result = charge.transfer_to(&mut ledger.leases[destination]);
                    assert_eq!(result.is_ok(), expected);
                    if let Err(charge) = result { ledger.charges[source] = Some(charge); }
                    else {
                        ledger.leased[destination] += ledger.charged[source];
                        ledger.charged[source] = 0;
                    }
                }
            }
            4 if source != destination && pool == destination % 2 && ledger.charges[destination].is_none() => {
                if let Some(charge) = &mut ledger.charges[source] {
                    let expected = amount <= ledger.charged[source];
                    let result = charge.split(amount);
                    assert_eq!(result.is_some(), expected);
                    if let Some(split) = result {
                        ledger.charges[destination] = Some(split);
                        ledger.charged[source] -= amount;
                        ledger.charged[destination] = amount;
                    }
                }
            }
            5 => {
                let removed = amount.min(ledger.leased[source]);
                let detached = ledger.leases[source].detach(amount);
                assert_eq!(detached.reserved(), removed);
                ledger.leased[source] -= removed;
                drop(detached);
            }
            6 => {
                ledger.leases[source].release();
                ledger.leased[source] = 0;
                ledger.live[source] = false;
                if inputs.below(2) == 0 {
                    ledger.leases[source] = pools[pool].empty_lease();
                    ledger.live[source] = true;
                }
            }
            _ => {
                ledger.charges[source] = None;
                ledger.charged[source] = 0;
            }
        }
        ledger.check(&pools, &mut peak);
    }
    drop(ledger);
    assert_eq!(pools[0].combined_usage(), (0, peak));
    assert_eq!(pools[1].combined_usage(), (0, peak));
}

fn tuple(index: u8, ipv6: bool) -> FlowTuple {
    let (source, destination) = if ipv6 {
        let mut source = [0; 16];
        source[0] = 0xfd;
        source[15] = index + 1;
        let mut destination = source;
        destination[15] = 254;
        (IpAddress::V6(source), IpAddress::V6(destination))
    } else {
        (IpAddress::V4([192, 0, 2, index + 1]), IpAddress::V4([198, 51, 100, 254]))
    };
    FlowTuple::new(IpEndpoint::new(source, 40_000 + u16::from(index)), IpEndpoint::new(destination, 443))
}

// Independent arithmetic: IPv6 adds a Fragment Header only when fragmented;
// every nonfinal fragment is the largest multiple of eight fitting the link.
fn expected_batch_charge(body: usize, ipv6: bool, mtu: usize, fragmented: bool) -> Option<(usize, usize)> {
    let ip = if ipv6 { 40 } else { 20 };
    if ip + 8 + body <= mtu {
        return Some((body + NetstackShard::DATAGRAM_SEND_OVERHEAD, 1));
    }
    if !fragmented { return None; }
    let fragment_ip = if ipv6 { 48 } else { 20 };
    let span = ((mtu - fragment_ip) / 8) * 8;
    let mut remaining = body + 8;
    let mut frames = 1;
    while remaining > mtu - fragment_ip {
        remaining -= span;
        frames += 1;
    }
    let metadata = NetstackShard::DATAGRAM_SEND_OVERHEAD - 48;
    Some((body + 8 + frames * (fragment_ip + metadata), frames))
}

#[test]
fn seeded_mixed_udp_batches_preserve_credit_and_packet_order() {
    let mut inputs = Inputs::new(0x0042_4154_4348);
    for fragmented in [false, true] {
        let config = ShardConfig { fragment_oversized_udp: fragmented, ..ShardConfig::default() };
        let mut shard = NetstackShard::new(config);
        for _ in 0..24 {
            let mtu = 128 + inputs.below(1_373);
            assert!(shard.set_tcp_link_mtu(u16::try_from(mtu).unwrap()));
            let packets: Vec<_> = (0..16).map(|index| {
                let ipv6 = inputs.below(2) != 0;
                let mut flow = tuple(index, ipv6);
                let valid = inputs.below(4) != 0;
                if !valid { flow.remote.address = IpAddress::V4([0; 4]); }
                let body = Bytes::from(vec![index; inputs.below(4_097)]);
                (flow, body)
            }).collect();
            let available = inputs.below(36_001);
            let charge = shard.governor().try_charge(available).unwrap();
            let mut remaining = available;
            let mut expected = Vec::new();
            let mut accepted_charge = 0;
            for (flow, body) in &packets {
                if flow.remote.address == IpAddress::V4([0; 4]) { continue; }
                let ipv6 = matches!(flow.local.address, IpAddress::V6(_));
                if let Some((required, frames)) = expected_batch_charge(body.len(), ipv6, mtu, fragmented)
                    && required <= remaining
                {
                    remaining -= required;
                    accepted_charge += required;
                    expected.push((*flow, frames));
                }
            }
            let start = shard.outbound_packet_sequence();
            assert_eq!(shard.send_udp_batch_precharged(&packets, None, charge), expected.len());
            assert_eq!(shard.governor().used(), accepted_charge);
            let mut sequence = start;
            let mut retained = Vec::new();
            for (flow, frames) in expected {
                for _ in 0..frames {
                    let (raw, next, lease) = shard.poll_outbound_for_device().unwrap();
                    sequence = sequence.wrapping_add(1);
                    assert_eq!(next, sequence);
                    assert!(raw.len() <= mtu);
                    let packet = IpPacket::parse(&raw).unwrap();
                    assert_eq!((packet.header.source, packet.header.destination), (flow.local.address, flow.remote.address));
                    retained.push(lease.unwrap());
                }
            }
            assert!(shard.poll_outbound_for_device().is_none());
            shard.release_idle_packet_storage();
            assert_eq!(shard.governor().used(), accepted_charge);
            while !retained.is_empty() {
                let removed = retained.swap_remove(inputs.below(retained.len()));
                accepted_charge -= removed.reserved();
                drop(removed);
                assert_eq!(shard.governor().used(), accepted_charge);
            }
            assert_eq!(accepted_charge, 0);
        }
    }
}
