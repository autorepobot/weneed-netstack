// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pluggable congestion control and BBR-ready delivery-rate sampling.

pub mod bbr;
pub mod cubic;
pub mod delivery;
mod dispatch;

pub use bbr::{BbrController, BbrState};
pub use cubic::{CongestionController, CubicController, LocalNoControl, Pacing};
pub use delivery::{DeliveryRateEstimator, RateSample, SentSegmentMeta};
pub(crate) use dispatch::FlowController;

// A ratio may fit even when its intermediate product does not. Keep ordinary
// samples in native integers and saturate only the final quotient.
#[inline]
fn mul_div_u64(value: u64, factor: u64, divisor: u64) -> Option<u64> {
    if let Some(product) = value.checked_mul(factor) {
        return product.checked_div(divisor);
    }
    let quotient = (u128::from(value) * u128::from(factor)).checked_div(u128::from(divisor))?;
    Some(u64::try_from(quotient).unwrap_or(u64::MAX))
}

#[inline]
fn mul_div_usize(value: usize, factor: usize, divisor: usize) -> usize {
    let divisor = divisor.max(1);
    if let Some(product) = value.checked_mul(factor) {
        return product / divisor;
    }
    let quotient = (value as u128 * factor as u128) / divisor as u128;
    usize::try_from(quotient).unwrap_or(usize::MAX)
}

// RFC 6928 §2. The caller supplies a validated wire MSS.
pub(crate) fn initial_window(mss: usize) -> usize {
    (10 * mss).min((2 * mss).max(14_600))
}

fn wire_mss(mss: usize) -> usize {
    if mss == 0 { 536 } else { mss.min(usize::from(u16::MAX)) }
}

#[cfg(test)]
mod mss_tests {
    use super::*;

    #[test]
    fn controller_segment_sizes_are_nonzero_and_wire_bounded() {
        let mut cubic = CubicController::new(usize::MAX, 0);
        assert_eq!(cubic.congestion_window(), 4 * usize::from(u16::MAX));
        cubic.on_mss_update(36);
        assert_eq!(cubic.congestion_window(), 144);
        cubic.on_mss_update(0);
        assert_eq!(cubic.congestion_window(), 144);
        cubic.set_negotiated_mss(0);
        assert_eq!(cubic.congestion_window(), 5_360);

        let mut bbr = BbrController::new(usize::MAX, 0);
        assert_eq!(bbr.congestion_window(), 4 * usize::from(u16::MAX));
        bbr.on_mss_update(36);
        assert_eq!(bbr.congestion_window(), 144);
        bbr.on_mss_update(0);
        assert_eq!(bbr.congestion_window(), 144);
        bbr.set_negotiated_mss(0);
        assert_eq!(bbr.congestion_window(), 5_360);
    }
}
