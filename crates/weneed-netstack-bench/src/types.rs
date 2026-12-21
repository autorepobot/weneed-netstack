// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Duration;

#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub engine: String,
    pub flows: usize,
    pub shards: usize,
    pub rtt_ms: u64,
    pub loss_percent: u32,
    pub reorder_percent: u32,
    pub payload_bytes: usize,
    pub mobile: bool,
    pub algorithm: String,
    pub ack_delay_ms: u64,
    pub socket_buffer_bytes: usize,
    pub timeout_seconds: u64,
    pub full_duplex: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct FlowObservation {
    pub connected_ms: u64,
    pub completed_ms: u64,
    pub hash_ok: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessStats {
    pub cpu_ms: Option<f64>,
    pub peak_rss_bytes: Option<u64>,
    pub rss_bytes: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct BenchResult {
    pub config: BenchConfig,
    pub wall_ms: f64,
    pub cpu_ms: Option<f64>,
    pub cpu_percent: Option<f64>,
    pub peak_rss_bytes: Option<u64>,
    pub rss_bytes: Option<u64>,
    pub budget_peak_bytes: usize,
    pub budget_client_peak_bytes: usize,
    pub budget_server_peak_bytes: usize,
    pub packets: u64,
    pub dropped_packets: u64,
    pub throughput_mbps: f64,
    pub pps: f64,
    pub connect_p50_ms: u64,
    pub connect_p95_ms: u64,
    pub connect_p99_ms: u64,
    pub complete_p50_ms: u64,
    pub complete_p95_ms: u64,
    pub complete_p99_ms: u64,
    pub hash_ok: bool,
}

impl BenchResult {
    #[must_use]
    #[allow(clippy::too_many_arguments, clippy::cast_precision_loss)]
    pub fn new(config: BenchConfig, observations: &[FlowObservation], wall: Duration,
        cpu_start_ms: Option<f64>, stats: ProcessStats, budget_client_peak_bytes: usize, budget_server_peak_bytes: usize,
        packets: u64, dropped_packets: u64,
    ) -> Self {
        let wall_ms = wall.as_secs_f64() * 1000.0;
        let cpu_ms = stats.cpu_since(cpu_start_ms);
        let bytes = config.flows as f64 * config.payload_bytes as f64
            * if config.full_duplex { 2.0 } else { 1.0 };
        let seconds = wall.as_secs_f64().max(0.000_001);
        let connect = percentiles(observations.iter().map(|item| item.connected_ms).collect());
        let complete = percentiles(observations.iter().map(|item| item.completed_ms).collect());
        Self {
            hash_ok: observations.len() == config.flows && observations.iter().all(|item| item.hash_ok),
            throughput_mbps: bytes * 8.0 / seconds / 1_000_000.0,
            pps: packets as f64 / seconds,
            cpu_percent: cpu_ms.filter(|_| wall_ms > 0.0).map(|cpu| cpu / wall_ms * 100.0),
            wall_ms,
            cpu_ms,
            peak_rss_bytes: stats.peak_rss_bytes,
            rss_bytes: stats.rss_bytes,
            budget_peak_bytes: budget_client_peak_bytes + budget_server_peak_bytes,
            budget_client_peak_bytes,
            budget_server_peak_bytes,
            packets,
            dropped_packets,
            connect_p50_ms: connect[0], connect_p95_ms: connect[1], connect_p99_ms: connect[2],
            complete_p50_ms: complete[0], complete_p95_ms: complete[1], complete_p99_ms: complete[2],
            config,
        }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let socket_max = if self.config.mobile {
            let profile = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile();
            (profile.per_flow_max_rx_bytes == profile.per_flow_max_tx_bytes).then_some(profile.per_flow_max_rx_bytes)
        } else {
            Some(self.config.socket_buffer_bytes)
        };
        format!(
            concat!(
                "{{\"engine\":\"{}\",\"flows\":{},\"shards\":{},\"rtt_ms\":{},\"loss_percent\":{},",
                "\"full_duplex\":{},",
                "\"reorder_percent\":{},\"payload_bytes\":{},\"mobile\":{},\"algorithm\":\"{}\",\"ack_delay_ms\":{},\"socket_buffer_bytes\":{},\"socket_buffer_option_bytes\":{},\"wall_ms\":{:.3},",
                "\"cpu_ms\":{},\"cpu_percent\":{},\"peak_rss_bytes\":{},\"rss_bytes\":{},",
                "\"budget_peak_bytes\":{},\"budget_client_peak_bytes\":{},\"budget_server_peak_bytes\":{},",
                "\"packets\":{},\"dropped_packets\":{},",
                "\"throughput_mbps\":{:.3},\"pps\":{:.3},\"connect_p50_ms\":{},",
                "\"connect_p95_ms\":{},\"connect_p99_ms\":{},\"complete_p50_ms\":{},",
                "\"complete_p95_ms\":{},\"complete_p99_ms\":{},\"hash_ok\":{}}}"
            ),
            self.config.engine, self.config.flows, self.config.shards, self.config.rtt_ms,
            self.config.loss_percent, self.config.full_duplex, self.config.reorder_percent, self.config.payload_bytes,
            self.config.mobile, self.config.algorithm, self.config.ack_delay_ms, measured(socket_max), self.config.socket_buffer_bytes, self.wall_ms, measured(self.cpu_ms), measured(self.cpu_percent),
            measured(self.peak_rss_bytes), measured(self.rss_bytes), self.budget_peak_bytes,
            self.budget_client_peak_bytes, self.budget_server_peak_bytes, self.packets,
            self.dropped_packets, self.throughput_mbps, self.pps, self.connect_p50_ms,
            self.connect_p95_ms, self.connect_p99_ms, self.complete_p50_ms,
            self.complete_p95_ms, self.complete_p99_ms, self.hash_ok,
        )
    }
}

pub(crate) fn percentiles(mut values: Vec<u64>) -> [u64; 3] {
    if values.is_empty() { return [0, 0, 0]; }
    values.sort_unstable();
    let at = |percent: usize| values[percentile_index(values.len() - 1, percent)];
    [at(50), at(95), at(99)]
}

// Distribute the product so even a large sample array on a 32-bit target
// computes floor(last * percent / 100) without a wider intermediate.
fn percentile_index(last: usize, percent: usize) -> usize {
    (last / 100) * percent + (last % 100) * percent / 100
}

pub fn measured<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

impl ProcessStats {
    pub fn cpu_since(self, start: Option<f64>) -> Option<f64> {
        self.cpu_ms.zip(start).and_then(|(end, start)| (end >= start).then_some(end - start))
    }
}

#[must_use]
pub fn process_stats() -> ProcessStats {
    #[cfg(windows)]
    {
        let command = format!(
            "$p=Get-Process -Id {}; $p.TotalProcessorTime.TotalMilliseconds.ToString('R',[cultureinfo]::InvariantCulture); $p.PeakWorkingSet64; $p.WorkingSet64",
            std::process::id(),
        );
        for shell in ["pwsh", "powershell.exe"] {
            if let Ok(output) = std::process::Command::new(shell).args(["-NoProfile", "-Command", &command]).output()
                && output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let mut fields = text.lines().map(str::trim);
                return ProcessStats {
                    cpu_ms: fields.next().and_then(|s| s.parse().ok()),
                    peak_rss_bytes: fields.next().and_then(|s| s.parse().ok()),
                    rss_bytes: fields.next().and_then(|s| s.parse().ok()),
                };
            }
        }
        ProcessStats::default()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // AT_CLKTCK in the process's ELF auxiliary vector is the kernel's user clock rate.
        static HZ: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
        let hz = *HZ.get_or_init(|| {
            let auxv = std::fs::read("/proc/self/auxv").ok()?;
            let word = std::mem::size_of::<usize>();
            auxv.chunks_exact(2 * word).find_map(|pair| {
                let (key, value) = pair.split_at(word);
                let kind = usize::from_ne_bytes(key.try_into().ok()?);
                let value = usize::from_ne_bytes(value.try_into().ok()?);
                (kind == 17 && value != 0).then_some(value)
            })
        });
        let mut stats = ProcessStats::default();
        if let (Ok(stat), Some(hz)) = (std::fs::read_to_string("/proc/self/stat"), hz) {
            stats.cpu_ms = proc_cpu_ms(&stat, hz);
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(value) = line.strip_prefix("VmHWM:") { stats.peak_rss_bytes = parse_kib(value); }
                if let Some(value) = line.strip_prefix("VmRSS:") { stats.rss_bytes = parse_kib(value); }
            }
        }
        stats
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    { ProcessStats::default() }
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
#[allow(clippy::cast_precision_loss)]
fn proc_cpu_ms(stat: &str, hz: usize) -> Option<f64> {
    let hz = std::num::NonZeroUsize::new(hz)?;
    // comm (field 2) is enclosed in parentheses and may contain spaces and ')'.
    let (_, suffix) = stat.rsplit_once(')')?;
    let mut after_comm = suffix.split_whitespace();
    let user = after_comm.nth(11)?.parse::<u64>().ok()?;
    let system = after_comm.next()?.parse::<u64>().ok()?;
    Some((user as f64 + system as f64) * 1000.0 / hz.get() as f64)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_kib(value: &str) -> Option<u64> {
    value.split_whitespace().next()?.parse::<u64>().ok()?.checked_mul(1024)
}

#[cfg(test)]
mod stats_tests {
    use super::*;

    #[test]
    fn process_clock_uses_the_real_rate_and_complete_comm_field() {
        let stat = "1 (udp ) bench) R 1 2 3 4 5 6 7 8 9 10 125 375 0 0";
        assert_eq!(proc_cpu_ms(stat, 250), Some(2000.0));
        assert_eq!(proc_cpu_ms(stat, 0), None);
        assert_eq!(proc_cpu_ms("unavailable", 100), None);
    }

    #[test]
    fn absent_process_samples_are_distinct_from_observed_zero() {
        assert_eq!(measured(ProcessStats::default().cpu_since(Some(1.0))), "null");
        assert_eq!(measured(Some(0_u64)), "0");
    }
}

#[cfg(test)]
mod long_transfer_tests {
    use super::*;

    #[test]
    fn payload_totals_larger_than_four_gibibytes_keep_the_full_rate() {
        let config = BenchConfig {
            engine: "self".into(), flows: 1024, shards: 1, rtt_ms: 0, loss_percent: 0, reorder_percent: 0,
            payload_bytes: 8 * 1024 * 1024, mobile: false, timeout_seconds: 120, full_duplex: false,
            algorithm: "cubic".into(), ack_delay_ms: 40, socket_buffer_bytes: 16 * 1024,
        };
        let result = BenchResult::new(config, &[], Duration::from_secs(1), None, ProcessStats::default(), 0, 0, 0, 0);
        assert!((result.throughput_mbps - 68_719.476_736).abs() < 0.000_001);
    }
}

#[cfg(test)]
mod percentile_tests {
    use super::*;
    #[test]
    fn percentile_indices_preserve_large_32_bit_populations() {
        for last in [0, 1, 100, 43_999_999, usize::MAX] {
            for percent in [50, 95, 99] {
                assert_eq!(percentile_index(last, percent) as u128, last as u128 * percent as u128 / 100);
            }
        }
        assert_eq!(percentiles(vec![4, 1, 3, 2]), [2, 3, 3]);
    }
}
