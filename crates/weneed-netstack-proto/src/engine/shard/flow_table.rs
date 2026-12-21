// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::hash_map::Values;
use std::iter::Chain;

use bytes::Bytes;
use rustc_hash::{FxHashMap, FxHashSet};

use super::parse_oversized_tcp_parts;
use crate::tcp::types::Ipv4FlowTuple;
use crate::tcp::{FlowTuple, TcpFlow};
use crate::wire::compact_bytes;

pub(super) const INLINE_FLOW_LIMIT: usize = 64;

pub(super) enum FlowTable {
    Inline(FxHashMap<FlowTuple, TcpFlow>),
    Boxed(BoxedFlowTable),
}

#[derive(Default)]
pub(super) struct BoxedFlowTable {
    ipv4: FxHashMap<Ipv4FlowTuple, Box<TcpFlow>>,
    other: FxHashMap<FlowTuple, Box<TcpFlow>>,
}

impl BoxedFlowTable {
    pub(super) fn len(&self) -> usize { self.ipv4.len() + self.other.len() }
    pub(super) fn capacity(&self) -> usize { self.ipv4.capacity() + self.other.capacity() }

    pub(super) fn get(&self, tuple: &FlowTuple) -> Option<&TcpFlow> {
        match Ipv4FlowTuple::from_tuple(*tuple) {
            Some(key) => self.ipv4.get(&key),
            None => self.other.get(tuple),
        }.map(Box::as_ref)
    }

    pub(super) fn get_mut(&mut self, tuple: &FlowTuple) -> Option<&mut TcpFlow> {
        match Ipv4FlowTuple::from_tuple(*tuple) {
            Some(key) => self.ipv4.get_mut(&key),
            None => self.other.get_mut(tuple),
        }.map(Box::as_mut)
    }

    pub(super) fn insert(&mut self, tuple: FlowTuple, flow: TcpFlow) -> Option<TcpFlow> {
        let stored = Box::new(flow);
        match Ipv4FlowTuple::from_tuple(tuple) {
            Some(key) => self.ipv4.insert(key, stored),
            None => self.other.insert(tuple, stored),
        }.map(|old| *old)
    }

    pub(super) fn remove(&mut self, tuple: &FlowTuple) -> Option<TcpFlow> {
        match Ipv4FlowTuple::from_tuple(*tuple) {
            Some(key) => self.ipv4.remove(&key),
            None => self.other.remove(tuple),
        }.map(|flow| *flow)
    }

    pub(super) fn shrink_to(&mut self, capacity: usize) {
        let spare = capacity.saturating_sub(self.len());
        let ipv4_spare = match (self.ipv4.is_empty(), self.other.is_empty()) {
            (false, false) => spare / 2,
            (true, false) => 0,
            (true, true) if self.ipv4.capacity() < self.other.capacity() => 0,
            (_, true) => spare,
        };
        self.ipv4.shrink_to(self.ipv4.len() + ipv4_spare);
        self.other.shrink_to(self.other.len() + spare - ipv4_spare);
    }
}

impl Default for FlowTable {
    fn default() -> Self { Self::Inline(FxHashMap::default()) }
}

pub(super) enum FlowValues<'a> {
    Inline(Values<'a, FlowTuple, TcpFlow>),
    Boxed(Chain<Values<'a, Ipv4FlowTuple, Box<TcpFlow>>, Values<'a, FlowTuple, Box<TcpFlow>>>),
}

impl<'a> Iterator for FlowValues<'a> {
    type Item = &'a TcpFlow;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Inline(iter) => iter.next(),
            Self::Boxed(iter) => iter.next().map(Box::as_ref),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Inline(iter) => iter.size_hint(), Self::Boxed(iter) => iter.size_hint() }
    }
}

impl FlowTable {
    pub(super) fn compact_unowned_tcp_payload(&self, prefix: &[u8], payload: &mut Bytes) {
        if payload.is_empty() { return; }
        if parse_oversized_tcp_parts(prefix, payload).is_some_and(|(tuple, sequence)|
            self.get(&tuple).is_some_and(|flow| flow.holds_payload_slice(sequence, payload)))
        { return; }
        *payload = compact_bytes(std::mem::take(payload));
    }

    pub(super) fn len(&self) -> usize {
        match self { Self::Inline(map) => map.len(), Self::Boxed(map) => map.len() }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn capacity(&self) -> usize {
        match self { Self::Inline(map) => map.capacity(), Self::Boxed(map) => map.capacity() }
    }

    pub(super) fn contains_key(&self, tuple: &FlowTuple) -> bool {
        match self { Self::Inline(map) => map.contains_key(tuple), Self::Boxed(map) => map.get(tuple).is_some() }
    }

    #[cfg(test)]
    pub(super) fn reserve(&mut self, additional: usize) {
        match self { Self::Inline(map) => map.reserve(additional), Self::Boxed(map) => map.ipv4.reserve(additional) }
    }

    pub(super) fn get(&self, tuple: &FlowTuple) -> Option<&TcpFlow> {
        match self {
            Self::Inline(map) => map.get(tuple),
            Self::Boxed(map) => map.get(tuple),
        }
    }

    pub(super) fn get_mut(&mut self, tuple: &FlowTuple) -> Option<&mut TcpFlow> {
        match self {
            Self::Inline(map) => map.get_mut(tuple),
            Self::Boxed(map) => map.get_mut(tuple),
        }
    }

    pub(super) fn insert(&mut self, tuple: FlowTuple, flow: TcpFlow) -> Option<TcpFlow> {
        debug_assert_eq!(tuple, flow.tuple());
        match self {
            Self::Inline(map) if map.len() < INLINE_FLOW_LIMIT => map.insert(tuple, flow),
            Self::Inline(map) => {
                let inline = std::mem::take(map);
                let mut boxed = BoxedFlowTable::default();
                let ipv4 = inline.keys().filter(|key| Ipv4FlowTuple::from_tuple(**key).is_some()).count()
                    + usize::from(Ipv4FlowTuple::from_tuple(tuple).is_some());
                boxed.ipv4.reserve(ipv4);
                boxed.other.reserve(inline.len() + 1 - ipv4);
                for (tuple, flow) in inline { boxed.insert(tuple, flow); }
                let replaced = boxed.insert(tuple, flow);
                *self = Self::Boxed(boxed);
                replaced
            }
            Self::Boxed(map) => map.insert(tuple, flow),
        }
    }

    pub(super) fn remove(&mut self, tuple: &FlowTuple) -> Option<TcpFlow> {
        match self {
            Self::Inline(map) => map.remove(tuple),
            Self::Boxed(map) => map.remove(tuple),
        }
    }

    pub(super) fn values(&self) -> FlowValues<'_> {
        match self {
            Self::Inline(map) => FlowValues::Inline(map.values()),
            Self::Boxed(map) => FlowValues::Boxed(map.ipv4.values().chain(map.other.values())),
        }
    }

    pub(super) fn for_each_mut(&mut self, mut visit: impl FnMut(&mut TcpFlow)) {
        match self {
            Self::Inline(map) => map.values_mut().for_each(visit),
            Self::Boxed(map) => {
                map.ipv4.values_mut().map(Box::as_mut).for_each(&mut visit);
                map.other.values_mut().map(Box::as_mut).for_each(visit);
            }
        }
    }

    pub(super) fn shrink_to(&mut self, capacity: usize) {
        match self { Self::Inline(map) => map.shrink_to(capacity), Self::Boxed(map) => map.shrink_to(capacity), }
    }
}

#[derive(Default)]
pub(super) struct FlowTupleSet {
    pub(super) ipv4: FxHashSet<Ipv4FlowTuple>,
    pub(super) other: FxHashSet<FlowTuple>,
}

impl FlowTupleSet {
    pub(super) fn len(&self) -> usize { self.ipv4.len() + self.other.len() }
    pub(super) fn is_empty(&self) -> bool { self.ipv4.is_empty() && self.other.is_empty() }

    pub(super) fn insert(&mut self, tuple: FlowTuple) {
        if let Some(key) = Ipv4FlowTuple::from_tuple(tuple) {
            self.ipv4.insert(key);
        } else {
            self.other.insert(tuple);
        }
    }

    pub(super) fn remove(&mut self, tuple: &FlowTuple) {
        if let Some(key) = Ipv4FlowTuple::from_tuple(*tuple) {
            self.ipv4.remove(&key);
        } else {
            self.other.remove(tuple);
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = FlowTuple> + '_ {
        self.ipv4.iter().copied().map(Ipv4FlowTuple::into_tuple).chain(self.other.iter().copied())
    }

    pub(super) fn shrink_excess(&mut self, retained: usize) {
        let target = self.len().max(retained);
        let (ipv4_capacity, other_capacity) = (self.ipv4.capacity(), self.other.capacity());
        if ipv4_capacity + other_capacity <= target.saturating_mul(2) { return; }

        let spare = target - self.len();
        let ipv4_spare = if ipv4_capacity >= other_capacity { spare } else { 0 };
        self.ipv4.shrink_to(self.ipv4.len() + ipv4_spare);
        self.other.shrink_to(self.other.len() + spare - ipv4_spare);
    }
}
