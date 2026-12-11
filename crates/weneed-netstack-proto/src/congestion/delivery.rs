// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SentSegmentMeta {
    pub sent_time_ms: u64,
    pub delivered_bytes: u64,
    pub delivered_time_ms: u64,
    pub is_app_limited: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RateSample {
    pub delivered: u64,
    pub interval: u64,
    pub rtt: u64,
    pub is_app_limited: bool,
    pub pacing_rate: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct DeliveryRateEstimator {
    delivered_bytes: u64,
    delivered_time_ms: u64,
    flight_started: bool,
    is_app_limited: bool,
    estimated_rate: Option<u64>,
}
impl DeliveryRateEstimator {
    pub(crate) fn start_flight(&mut self, sent_time_ms: u64) -> SentSegmentMeta {
        self.flight_started = true;
        self.delivered_time_ms = sent_time_ms;
        self.snapshot(sent_time_ms)
    }

    #[must_use]
    pub fn snapshot(&self, sent_time_ms: u64) -> SentSegmentMeta {
        SentSegmentMeta {
            sent_time_ms,
            delivered_bytes: self.delivered_bytes,
            // Every packet before the flight's first ACK shares the same delivery epoch.
            delivered_time_ms: if self.flight_started || self.delivered_bytes != 0 { self.delivered_time_ms } else { sent_time_ms },
            is_app_limited: self.is_app_limited,
        }
    }
    #[must_use]
    pub const fn delivered_bytes(&self) -> u64 { self.delivered_bytes }
    #[must_use]
    pub const fn estimated_rate_bytes_per_second(&self) -> Option<u64> { self.estimated_rate }
    pub fn mark_app_limited(&mut self) { self.is_app_limited = true; }
    pub fn clear_app_limited(&mut self) { self.is_app_limited = false; }

    pub fn on_ack(&mut self, sent: SentSegmentMeta, ack_time: u64, rtt: u64, newly_acked: usize, pacing_rate: Option<u64>) -> RateSample {
        let interval = ack_time.saturating_sub(sent.delivered_time_ms)
            .max(ack_time.saturating_sub(sent.sent_time_ms)).max(1);
        if newly_acked == 0 {
            return RateSample { delivered: 0, interval, rtt, is_app_limited: sent.is_app_limited,
                pacing_rate: pacing_rate.or(self.estimated_rate) };
        }
        self.delivered_bytes = self.delivered_bytes.saturating_add(newly_acked as u64);
        let delivered = self.delivered_bytes.saturating_sub(sent.delivered_bytes);
        self.delivered_time_ms = ack_time;
        if !sent.is_app_limited { self.is_app_limited = false; }
        let rate = super::mul_div_u64(delivered, 1_000, interval);
        if rate.is_some_and(|candidate| self.estimated_rate.is_none_or(|old| candidate >= old || !sent.is_app_limited)) {
            self.estimated_rate = rate;
        }
        RateSample {
            delivered,
            interval,
            rtt,
            is_app_limited: sent.is_app_limited,
            pacing_rate: pacing_rate.or(self.estimated_rate),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_app_limited_lower_rate_replaces_estimate_while_app_limited_does_not() {
        let mut estimator = DeliveryRateEstimator::default();
        let initial = estimator.start_flight(0);
        let first = estimator.on_ack(initial, 10, 10, 10_000, None);
        assert_eq!(first.pacing_rate, Some(1_000_000));

        // Lower rate sample while app-limited must NOT drag down the estimated bandwidth.
        estimator.mark_app_limited();
        let app_limited_meta = estimator.snapshot(10);
        let _ = estimator.on_ack(app_limited_meta, 110, 10, 1_000, None);
        assert_eq!(estimator.estimated_rate_bytes_per_second(), Some(1_000_000));

        // Lower rate sample while NOT app-limited MUST replace the stale higher estimate.
        estimator.clear_app_limited();
        let full_meta = estimator.snapshot(110);
        let sample = estimator.on_ack(full_meta, 210, 10, 5_000, None);
        assert!(!sample.is_app_limited);
        assert_eq!(estimator.estimated_rate_bytes_per_second(), Some(50_000));
    }
}

#[cfg(test)]
mod delivery_rate_tests {
    use super::*;

    #[test]
    fn duplicate_ack_from_an_old_snapshot_preserves_delivery_epoch_and_estimate() {
        let mut estimator = DeliveryRateEstimator::default();
        let first = estimator.start_flight(10);
        let next = estimator.snapshot(12);
        assert_eq!(estimator.on_ack(first, 20, 10, 100, None).pacing_rate, Some(10_000));
        estimator.mark_app_limited();
        let before = estimator.snapshot(40);
        let duplicate = estimator.on_ack(next, 40, 28, 0, Some(7));
        assert_eq!(duplicate.delivered, 0);
        assert_eq!(duplicate.pacing_rate, Some(7));
        assert_eq!(estimator.snapshot(40), before);
        assert_eq!(estimator.estimated_rate_bytes_per_second(), Some(10_000));
        let mut fresh = DeliveryRateEstimator::default();
        let initial = fresh.snapshot(1);
        assert_eq!(fresh.on_ack(initial, 8, 7, 0, None).pacing_rate, None);
        assert_eq!(fresh.snapshot(9).delivered_time_ms, 9);
    }
}
