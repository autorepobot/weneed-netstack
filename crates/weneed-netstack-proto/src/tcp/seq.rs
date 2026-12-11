// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::ops::{Add, AddAssign};

/// RFC 9293 serial number arithmetic over a wrapping 32-bit sequence space.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct SeqNum(pub u32);

impl SeqNum {
    /// Signed distance `self - other` in RFC 1982 serial arithmetic.
    #[must_use]
    #[allow(
        clippy::cast_possible_wrap,
        reason = "RFC 1982 serial number comparison intentionally reinterprets wrapping u32 difference as signed i32."
    )]
    pub const fn wrapping_diff(self, other: Self) -> i32 {
        self.0.wrapping_sub(other.0) as i32
    }

    #[must_use]
    pub const fn is_before(self, other: Self) -> bool {
        self.wrapping_diff(other) < 0
    }

    #[must_use]
    pub const fn is_before_or_equal(self, other: Self) -> bool {
        self.wrapping_diff(other) <= 0
    }

    #[must_use]
    pub const fn distance_to(self, later: Self) -> Option<u32> {
        let distance = later.wrapping_diff(self);
        if distance >= 0 { Some(distance.cast_unsigned()) } else { None }
    }

    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "TCP sequence space is modulo 2^32, so advancing by a length wraps to the low 32 bits."
    )]
    pub const fn advance(self, amount: usize) -> Self {
        Self(self.0.wrapping_add(amount as u32))
    }
}

impl Add<u32> for SeqNum {
    type Output = Self;

    fn add(self, rhs: u32) -> Self::Output {
        Self(self.0.wrapping_add(rhs))
    }
}

impl AddAssign<u32> for SeqNum {
    fn add_assign(&mut self, rhs: u32) {
        self.0 = self.0.wrapping_add(rhs);
    }
}
