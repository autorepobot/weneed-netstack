// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Arc, DatagramState, FlowTuple, FxHashMap, FxHashSet, Hash, IpAddress, IpEndpoint, StreamState, UdpIngress, RETAINED_FLOW_SLOTS};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct Ipv4StreamKey {
    local: [u8; 4],
    remote: [u8; 4],
    local_port: u16,
    remote_port: u16,
}

impl Ipv4StreamKey {
    fn from_flow(flow: &FlowTuple) -> Option<Self> {
        let (IpAddress::V4(local), IpAddress::V4(remote)) = (flow.local.address, flow.remote.address)
            else { return None };
        Some(Self { local, remote, local_port: flow.local.port, remote_port: flow.remote.port })
    }
}

#[derive(Default)]
pub(crate) struct StreamTable {
    pub(super) ipv4: FxHashMap<Ipv4StreamKey, Arc<StreamState>>,
    pub(super) other: FxHashMap<FlowTuple, Arc<StreamState>>,
}

impl StreamTable {
    pub(super) fn get(&self, flow: &FlowTuple) -> Option<&Arc<StreamState>> {
        match Ipv4StreamKey::from_flow(flow) {
            Some(key) => self.ipv4.get(&key),
            None => self.other.get(flow),
        }
    }

    pub(super) fn contains_key(&self, flow: &FlowTuple) -> bool { self.get(flow).is_some() }

    pub(super) fn insert(&mut self, flow: FlowTuple, state: Arc<StreamState>) {
        match Ipv4StreamKey::from_flow(&flow) {
            Some(key) => self.ipv4.insert(key, state),
            None => self.other.insert(flow, state),
        };
    }

    pub(super) fn remove(&mut self, flow: &FlowTuple) {
        match Ipv4StreamKey::from_flow(flow) {
            Some(key) => self.ipv4.remove(&key),
            None => self.other.remove(flow),
        };
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Arc<StreamState>> + '_ {
        self.ipv4.values().chain(self.other.values())
    }

    pub(super) fn drain(&mut self) -> impl Iterator<Item = (FlowTuple, Arc<StreamState>)> + '_ {
        self.ipv4.drain().map(|(key, state)| {
            let local = IpEndpoint::new(IpAddress::V4(key.local), key.local_port);
            let remote = IpEndpoint::new(IpAddress::V4(key.remote), key.remote_port);
            (FlowTuple::new(local, remote), state)
        }).chain(self.other.drain())
    }

    pub(super) fn shrink_excess(&mut self) {
        shrink_split_maps(&mut self.ipv4, &mut self.other);
    }
}

// A long-lived binding or connection can keep an index nonempty across traffic bursts.
pub(crate) fn sparse_index_target(live: usize, capacity: usize, retained: usize) -> Option<usize> {
    (capacity > retained.saturating_mul(2) && live <= capacity / 4)
        .then(|| live.saturating_mul(2).max(retained))
}

pub(crate) fn remove_sparse_set_entry<K: Eq + Hash>(set: &mut FxHashSet<K>, key: &K) -> bool {
    let removed = set.remove(key);
    if removed && let Some(target) = sparse_index_target(set.len(), set.capacity(), RETAINED_FLOW_SLOTS) {
        set.shrink_to(target);
    }
    removed
}

pub(crate) fn remove_index_entry<K: Eq + Hash, V>(map: &mut FxHashMap<K, V>, key: &K, retained: usize) {
    if map.remove(key).is_some() && let Some(target) = sparse_index_target(map.len(), map.capacity(), retained) {
        map.shrink_to(target);
    }
}

fn shrink_split_maps<K: Eq + Hash, L: Eq + Hash, V>(ipv4: &mut FxHashMap<K, V>, other: &mut FxHashMap<L, V>) {
    let count = ipv4.len() + other.len();
    let target = count.max(RETAINED_FLOW_SLOTS);
    let (ipv4_capacity, other_capacity) = (ipv4.capacity(), other.capacity());
    if ipv4_capacity + other_capacity <= target.saturating_mul(2) { return; }

    let spare = target - count;
    let ipv4_spare = if ipv4_capacity >= other_capacity { spare } else { 0 };
    ipv4.shrink_to(ipv4.len() + ipv4_spare);
    other.shrink_to(other.len() + spare - ipv4_spare);
}

pub(crate) type UdpBinding = Arc<DatagramState<UdpIngress>>;

#[derive(Default)]
pub(crate) struct UdpBindings {
    pub(super) ipv4: FxHashMap<u64, UdpBinding>,
    pub(super) ipv6: FxHashMap<([u8; 16], u16), UdpBinding>,
}

impl UdpBindings {
    fn ipv4_key(address: [u8; 4], port: u16) -> u64 {
        (u64::from(u32::from_ne_bytes(address)) << 16) | u64::from(port)
    }

    pub(super) fn is_empty(&self) -> bool { self.ipv4.is_empty() && self.ipv6.is_empty() }

    pub(super) fn len(&self) -> usize { self.ipv4.len() + self.ipv6.len() }

    pub(super) fn get(&self, endpoint: &IpEndpoint) -> Option<&UdpBinding> {
        match endpoint.address {
            IpAddress::V4(address) => self.ipv4.get(&Self::ipv4_key(address, endpoint.port)),
            IpAddress::V6(address) => self.ipv6.get(&(address, endpoint.port)),
        }
    }

    pub(super) fn insert(&mut self, endpoint: IpEndpoint, state: UdpBinding) {
        match endpoint.address {
            IpAddress::V4(address) => self.ipv4.insert(Self::ipv4_key(address, endpoint.port), state),
            IpAddress::V6(address) => self.ipv6.insert((address, endpoint.port), state),
        };
    }

    pub(super) fn remove(&mut self, endpoint: &IpEndpoint) {
        match endpoint.address {
            IpAddress::V4(address) => remove_index_entry(&mut self.ipv4, &Self::ipv4_key(address, endpoint.port), RETAINED_FLOW_SLOTS),
            IpAddress::V6(address) => remove_index_entry(&mut self.ipv6, &(address, endpoint.port), RETAINED_FLOW_SLOTS),
        }
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &UdpBinding> + '_ {
        self.ipv4.values().chain(self.ipv6.values())
    }

    pub(super) fn shrink_excess(&mut self) {
        shrink_split_maps(&mut self.ipv4, &mut self.ipv6);
    }
}
