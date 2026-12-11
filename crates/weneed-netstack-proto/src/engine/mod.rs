// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! O(1) flow dispatch, stateless datagram delivery, and shard timers.

pub mod shard;
pub mod time_wait;

pub use shard::{CongestionAlgorithm, NetstackShard, ShardConfig, ShardEvent, ShardMetrics, ShardMetricsSnapshot, StagedRead};
