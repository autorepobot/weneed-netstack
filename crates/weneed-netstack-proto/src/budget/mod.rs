// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Global memory budgets, elastic flow limits, and pressure backpressure.

pub mod governor;

pub use governor::{MemoryCharge, MemoryGovernor, MemoryLease, MemoryPressure, NetstackBudgetConfig};

// Release a burst allocation after occupancy falls below one quarter. Retain
// room for twice the survivor count to avoid rehashing on small fluctuations.
pub(crate) fn reclaim_sparse_map<K: Eq + std::hash::Hash, V>(map: &mut rustc_hash::FxHashMap<K, V>, retained: usize) {
    let capacity = map.capacity();
    if capacity > retained.saturating_mul(2) && map.len() <= capacity / 4 {
        if map.is_empty() { *map = rustc_hash::FxHashMap::default(); }
        else { map.shrink_to(map.len().saturating_mul(2).max(retained)); }
    }
}
