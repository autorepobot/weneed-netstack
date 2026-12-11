#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]
//! Sans-IO TCP/IP protocol core.
//!
//! Time is supplied by the caller as milliseconds. No operating-system networking
//! or async runtime is used. Each shard uses an independently seeded `RandomState`
//! for unpredictable ISNs and IPv4 IDs; deterministic ISNs remain available through
//! `connect_with_isn` for protocol fixtures.

pub mod budget;
pub mod congestion;
pub mod engine;
pub mod fingerprint;
pub mod tcp;
pub mod timer;
pub mod wire;

pub use engine::{NetstackShard, ShardConfig, ShardEvent, ShardMetricsSnapshot};
pub use tcp::{FlowTuple, IpEndpoint, TcpState};
