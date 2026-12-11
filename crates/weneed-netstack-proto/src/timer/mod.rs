// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hierarchical timing wheel with O(1) average insertion and cancellation.

pub mod wheel;

pub use wheel::{HierarchicalTimerWheel, TimerId, TimerWheelError};
