// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::bbr::FlightDelivery;
use super::{BbrController, CongestionController, CubicController, LocalNoControl, RateSample};
use crate::tcp::SeqNum;

/// The flow constructor selects from these three built-in algorithms only.
/// Keep the large controller states boxed so selecting BBR cannot enlarge every
/// flow; the tag replaces the dynamic trait object's vtable pointer.
pub(crate) enum FlowController {
    Cubic(Box<CubicController>),
    Bbr(Box<BbrController>),
    Local(LocalNoControl),
}

const _: () = assert!(
    std::mem::size_of::<FlowController>() <= std::mem::size_of::<Box<dyn CongestionController>>()
);

impl FlowController {
    #[inline]
    pub(crate) fn on_bbr_delivery(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample, rtt_sample_ms: Option<u64>,
        flight: impl FnOnce() -> FlightDelivery,
    ) {
        if let Self::Bbr(controller) = self {
            controller.on_ack_with_flight(now_ms, acked_bytes, sample, rtt_sample_ms, || Some(flight()));
        }
    }
}

impl CongestionController for FlowController {
    #[inline]
    fn congestion_window(&self) -> usize {
        match self {
            Self::Cubic(controller) => controller.congestion_window(),
            Self::Bbr(controller) => controller.congestion_window(),
            Self::Local(controller) => controller.congestion_window(),
        }
    }

    #[inline]
    fn on_ack(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample) {
        match self {
            Self::Cubic(controller) => controller.on_ack(now_ms, acked_bytes, sample),
            Self::Bbr(controller) => controller.on_ack(now_ms, acked_bytes, sample),
            Self::Local(controller) => controller.on_ack(now_ms, acked_bytes, sample),
        }
    }

    #[inline]
    fn on_ack_with_rtt_sample(&mut self, now_ms: u64, acked_bytes: usize, sample: &RateSample, rtt_sample_ms: Option<u64>) {
        match self {
            Self::Cubic(controller) => controller.on_ack_with_rtt_sample(now_ms, acked_bytes, sample, rtt_sample_ms),
            Self::Bbr(controller) => controller.on_ack_with_rtt_sample(now_ms, acked_bytes, sample, rtt_sample_ms),
            Self::Local(controller) => controller.on_ack_with_rtt_sample(now_ms, acked_bytes, sample, rtt_sample_ms),
        }
    }

    #[inline]
    fn on_cumulative_ack(&mut self, acknowledgment: SeqNum, next: SeqNum, rtt_sample_ms: Option<u64>) {
        match self {
            Self::Cubic(controller) => controller.on_cumulative_ack(acknowledgment, next, rtt_sample_ms),
            Self::Bbr(controller) => controller.on_cumulative_ack(acknowledgment, next, rtt_sample_ms),
            Self::Local(controller) => controller.on_cumulative_ack(acknowledgment, next, rtt_sample_ms),
        }
    }

    #[inline]
    fn on_application_limited(&mut self, limited: bool) {
        match self {
            Self::Cubic(controller) => controller.on_application_limited(limited),
            Self::Bbr(controller) => controller.on_application_limited(limited),
            Self::Local(controller) => controller.on_application_limited(limited),
        }
    }

    #[inline]
    fn on_send_idle(&mut self, now_ms: u64) {
        match self {
            Self::Cubic(controller) => controller.on_send_idle(now_ms),
            Self::Bbr(controller) => controller.on_send_idle(now_ms),
            Self::Local(controller) => controller.on_send_idle(now_ms),
        }
    }

    #[inline]
    fn on_send_resume(&mut self, now_ms: u64) {
        match self {
            Self::Cubic(controller) => controller.on_send_resume(now_ms),
            Self::Bbr(controller) => controller.on_send_resume(now_ms),
            Self::Local(controller) => controller.on_send_resume(now_ms),
        }
    }

    #[inline]
    fn on_mss_update(&mut self, mss: usize) {
        match self {
            Self::Cubic(controller) => controller.on_mss_update(mss),
            Self::Bbr(controller) => controller.on_mss_update(mss),
            Self::Local(controller) => controller.on_mss_update(mss),
        }
    }

    #[inline]
    fn on_congestion(&mut self, now_ms: u64) {
        match self {
            Self::Cubic(controller) => controller.on_congestion(now_ms),
            Self::Bbr(controller) => controller.on_congestion(now_ms),
            Self::Local(controller) => controller.on_congestion(now_ms),
        }
    }

    #[inline]
    fn on_rto(&mut self, now_ms: u64) {
        match self {
            Self::Cubic(controller) => controller.on_rto(now_ms),
            Self::Bbr(controller) => controller.on_rto(now_ms),
            Self::Local(controller) => controller.on_rto(now_ms),
        }
    }

    #[inline]
    fn undo_congestion(&mut self, now_ms: u64) {
        match self {
            Self::Cubic(controller) => controller.undo_congestion(now_ms),
            Self::Bbr(controller) => controller.undo_congestion(now_ms),
            Self::Local(controller) => controller.undo_congestion(now_ms),
        }
    }

    #[inline]
    fn pacing_rate(&self) -> Option<u64> {
        match self {
            Self::Cubic(controller) => controller.pacing_rate(),
            Self::Bbr(controller) => controller.pacing_rate(),
            Self::Local(controller) => controller.pacing_rate(),
        }
    }

    #[inline]
    fn bypass_low_latency_pacing(&self) -> bool {
        match self {
            Self::Cubic(controller) => controller.bypass_low_latency_pacing(),
            Self::Bbr(controller) => controller.bypass_low_latency_pacing(),
            Self::Local(controller) => controller.bypass_low_latency_pacing(),
        }
    }

    #[inline]
    fn diagnostic(&self) -> String {
        match self {
            Self::Cubic(controller) => controller.diagnostic(),
            Self::Bbr(controller) => controller.diagnostic(),
            Self::Local(controller) => controller.diagnostic(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_same(actual: &FlowController, expected: &dyn CongestionController) {
        assert_eq!(actual.congestion_window(), expected.congestion_window());
        assert_eq!(actual.pacing_rate(), expected.pacing_rate());
        assert_eq!(actual.bypass_low_latency_pacing(), expected.bypass_low_latency_pacing());
        assert_eq!(actual.diagnostic(), expected.diagnostic());
    }

    fn exercise(mut actual: FlowController, mut expected: Box<dyn CongestionController>) {
        assert_same(&actual, expected.as_ref());
        let mut now = 0_u64;
        let mut acknowledgment = u32::MAX - 4_095;
        for index in 0..256_u32 {
            now += if index.is_multiple_of(64) { 11_000 } else { 40 };
            acknowledgment = acknowledgment.wrapping_add(1_460);
            let rtt = match index % 5 { 0 => None, 1 => Some(0), _ => Some(40 + u64::from(index % 17)) };
            let acked = if index.is_multiple_of(19) { 0 } else { 1_460 };
            let sample = RateSample {
                delivered: if index.is_multiple_of(67) { u64::MAX } else { u64::from(index % 8 + 1) * 1_460 },
                interval: if index.is_multiple_of(23) { 0 } else { 40 },
                rtt: rtt.unwrap_or(40),
                is_app_limited: index.is_multiple_of(13),
                pacing_rate: Some(u64::from(index + 1) * 100_000),
            };
            let next = SeqNum(acknowledgment.wrapping_add(8 * 1_460));
            actual.on_cumulative_ack(SeqNum(acknowledgment), next, rtt);
            expected.on_cumulative_ack(SeqNum(acknowledgment), next, rtt);
            actual.on_application_limited(sample.is_app_limited);
            expected.on_application_limited(sample.is_app_limited);
            if index.is_multiple_of(7) {
                actual.on_ack(now, acked, &sample);
                expected.on_ack(now, acked, &sample);
            } else {
                actual.on_ack_with_rtt_sample(now, acked, &sample, rtt);
                expected.on_ack_with_rtt_sample(now, acked, &sample, rtt);
            }
            assert_same(&actual, expected.as_ref());
            if index.is_multiple_of(29) {
                actual.on_congestion(now);
                expected.on_congestion(now);
                assert_same(&actual, expected.as_ref());
                actual.undo_congestion(now + 1);
                expected.undo_congestion(now + 1);
            }
            if index.is_multiple_of(37) {
                actual.on_rto(now);
                expected.on_rto(now);
                assert_same(&actual, expected.as_ref());
                actual.on_rto(now + 1);
                expected.on_rto(now + 1);
                assert_same(&actual, expected.as_ref());
                actual.undo_congestion(now + 2);
                expected.undo_congestion(now + 2);
            }
            if index.is_multiple_of(41) {
                actual.on_send_idle(now);
                expected.on_send_idle(now);
                actual.on_send_resume(now + 5_000);
                expected.on_send_resume(now + 5_000);
            }
            if index.is_multiple_of(43) {
                let mss = match index % 3 { 0 => 0, 1 => 1_200, _ => usize::MAX };
                actual.on_mss_update(mss);
                expected.on_mss_update(mss);
            }
            assert_same(&actual, expected.as_ref());
        }
    }

    #[test]
    fn closed_dispatch_preserves_boxed_controller_event_traces() {
        for mss in [0, 536, 1_460, usize::MAX] {
            let initial_window = mss.saturating_mul(10);
            exercise(FlowController::Cubic(Box::new(CubicController::new(mss, initial_window))),
                Box::new(CubicController::new(mss, initial_window)));
            exercise(FlowController::Bbr(Box::new(BbrController::new(mss, initial_window))),
                Box::new(BbrController::new(mss, initial_window)));
            exercise(FlowController::Local(LocalNoControl), Box::new(LocalNoControl));
        }
    }

    #[test]
    fn closed_dispatch_keeps_per_flow_storage_within_a_trait_object() {
        assert!(std::mem::size_of::<FlowController>() <= std::mem::size_of::<Box<dyn CongestionController>>());
        assert!(std::mem::align_of::<FlowController>() <= std::mem::align_of::<Box<dyn CongestionController>>());
    }
}
