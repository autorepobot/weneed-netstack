#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod self_bench;
mod sim;
mod smol_bench;
mod types;
mod udp_bench;

use std::time::Instant;
use types::{BenchConfig, BenchResult, process_stats};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(json) => println!("{json}"),
        Err(error) => {
            eprintln!("benchmark error: {error}");
            std::process::exit(1);
        }
    }
}

/// Read shared options at argument boundaries, using the same last-value rule as the workload parsers.
fn last_option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let mut result = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        if matches!(flag.as_str(), "--mobile" | "--full-duplex" | "--transparent" | "--udp-batch" | "--udp-sharded") { continue; }
        let value = iter.next();
        if flag == name { result = value.map(String::as_str); }
    }
    result
}

fn run(raw_args: &[String]) -> Result<String, String> {
    if last_option(raw_args, "--engine") == Some("udp") {
        return udp_bench::run_cli(raw_args);
    }
    let config = parse_args(raw_args)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.shards.max(1))
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    let cpu_start = process_stats().cpu_ms;
    let start = Instant::now();
    let (observations, budget_peak, packets) = runtime.block_on(run_with_deadline(
        config.timeout_seconds, async {
            match config.engine.as_str() {
                "self" => self_bench::run(&config).await,
                "smol" if config.full_duplex => smol_bench::run_duplex(&config).await,
                "smol" => smol_bench::run(&config).await,
                _ => Err("--engine must be self or smol".to_string()),
            }
        },
    ))?;
    let wall = start.elapsed();
    let stats = process_stats();
    let result = BenchResult::new(config, &observations, wall, cpu_start, stats,
        budget_peak.0, budget_peak.1, packets.0, packets.1);
    let json = result.to_json();
    if let Some(path) = last_option(raw_args, "--output") {
        std::fs::write(path, format!("{json}\n")).map_err(|error| error.to_string())?;
    }
    if !result.hash_ok {
        return Err(format!("end-to-end hash validation failed: {json}"));
    }
    Ok(json)
}

async fn run_with_deadline<T>(seconds: u64, task: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
    let deadline = tokio::time::Instant::now().checked_add(std::time::Duration::from_secs(seconds))
        .ok_or_else(|| "timeout exceeds the platform clock range".to_string())?;
    tokio::time::timeout_at(deadline, task).await.map_err(|_| format!("benchmark timed out after {seconds}s"))?
}

fn parse_args(raw_args: &[String]) -> Result<BenchConfig, String> {
    let mut config = BenchConfig {
        engine: "self".to_string(), flows: 1, shards: 1, rtt_ms: 0,
        loss_percent: 0, reorder_percent: 0, payload_bytes: 16 * 1024,
        mobile: false, timeout_seconds: 120, full_duplex: false,
        algorithm: "cubic".to_string(), ack_delay_ms: 40, socket_buffer_bytes: 16 * 1024,
    };
    let mut args = raw_args.iter().cloned();
    while let Some(argument) = args.next() {
        if argument == "--mobile" {
            config.mobile = true;
            continue;
        }
        if argument == "--full-duplex" {
            config.full_duplex = true;
            continue;
        }
        if argument == "--output" {
            args.next().ok_or_else(|| "missing value for --output".to_string())?;
            continue;
        }
        let value = args.next().ok_or_else(|| format!("missing value for {argument}"))?;
        match argument.as_str() {
            "--engine" => config.engine = value,
            "--flows" => config.flows = parse(&argument, &value)?,
            "--shards" => config.shards = parse(&argument, &value)?,
            "--rtt-ms" => config.rtt_ms = parse(&argument, &value)?,
            "--loss-percent" => config.loss_percent = parse(&argument, &value)?,
            "--reorder-percent" => config.reorder_percent = parse(&argument, &value)?,
            "--payload-bytes" => config.payload_bytes = parse(&argument, &value)?,
            "--timeout-seconds" => config.timeout_seconds = parse(&argument, &value)?,
            "--algorithm" => config.algorithm = value,
            "--ack-delay-ms" => config.ack_delay_ms = parse(&argument, &value)?,
            "--socket-buffer-bytes" => config.socket_buffer_bytes = parse(&argument, &value)?,
            _ => return Err(format!("unknown argument {argument}")),
        }
    }
    if config.flows == 0 || config.shards == 0 || config.payload_bytes == 0 {
        return Err("flows, shards, and payload-bytes must be positive".to_string());
    }
    if !config.mobile && config.socket_buffer_bytes == 0 {
        return Err("--socket-buffer-bytes must be positive for a TCP transfer".to_string());
    }
    validate_flow_ports(config.flows, 20_000)?;
    config.ack_delay_ms = config.ack_delay_ms.min(weneed_netstack_proto::budget::NetstackBudgetConfig::MAX_DELAYED_ACK_MS);
    match (config.engine.as_str(), config.algorithm.as_str()) {
        ("self", "bbr" | "cubic" | "local") | ("smol", "cubic" | "local") => {}
        _ => return Err(format!("unsupported engine/algorithm: {}/{}", config.engine, config.algorithm)),
    }
    if config.engine == "smol" && config.mobile {
        return Err("the smol benchmark does not implement the mobile budget profile".to_string());
    }
    if config.engine == "smol" && config.shards != 1 {
        return Err("the smol benchmark uses exactly one shard".to_string());
    }
    if config.loss_percent > 100 || config.reorder_percent > 100 {
        return Err("loss and reordering percentages must be in 0..=100".to_string());
    }
    Ok(config)
}

/// The runners assign one consecutive local port per flow.
fn validate_flow_ports(flows: usize, first: u16) -> Result<(), String> {
    let available = usize::from(u16::MAX - first) + 1;
    if flows > available {
        return Err(format!("requested {flows} flows but the port range beginning at {first} supports {available}"));
    }
    Ok(())
}

fn parse<T: std::str::FromStr>(name: &str, value: &str) -> Result<T, String> {
    value.parse::<T>().map_err(|_| format!("invalid {name}: {value}"))
}

#[cfg(test)]
mod cli_tests;
