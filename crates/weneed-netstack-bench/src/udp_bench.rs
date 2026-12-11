// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{CongestionAlgorithm, ShardConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::IpEndpoint;
use weneed_netstack_proto::wire::ip::{IpAddress, write_ipv4_fragment};
use weneed_netstack_proto::wire::transport::{write_icmp, write_udp};
use weneed_netstack_tokio::{Packet, PacketBatch, PacketDevice, ShardedNetstack};
use crate::sim::{HubStats, LinkConfig, channels, hash_bytes, payload, payload_hash};
use crate::types::{ProcessStats, measured, percentiles, process_stats};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpBindMode {
    Explicit,
    TransparentSingle,
    TransparentSharded,
}

#[derive(Clone, Debug)]
pub struct UdpBenchConfig {
    pub mode: String,
    pub flows: usize,
    pub shards: usize,
    pub payload_bytes: usize,
    pub packets_per_flow: usize,
    pub inflight: usize,
    pub mobile: bool,
    pub bind_mode: UdpBindMode,
    pub batch_api: bool,
    pub timeout_seconds: u64,
}

#[derive(Clone, Debug)]
pub struct UdpBenchResult {
    pub config: UdpBenchConfig,
    pub wall_ms: f64,
    pub cpu_ms: Option<f64>,
    pub peak_rss_bytes: Option<u64>,
    pub budget_client_peak_bytes: usize,
    pub budget_server_peak_bytes: usize,
    pub sent_datagrams: u64,
    pub received_datagrams: u64,
    pub dropped_datagrams: u64,
    pub wire_packets: u64,
    pub throughput_mbps: f64,
    pub datagram_pps: f64,
    pub rtt_us: Option<[u64; 3]>,
    pub reassembled_ok: u64,
    pub flood_packets_injected: u64,
    pub tcp_flows_ok: usize,
    pub budget_within_limit: bool,
    pub drain_zero_ok: bool,
    pub hash_ok: bool,
}

impl UdpBenchResult {
    #[must_use]
    pub fn to_json(&self) -> String {
        let mixed = self.config.mode == "u4";
        format!(
            concat!(
                "{{\"engine\":\"udp\",\"mode\":\"{}\",\"flows\":{},\"shards\":{},\"payload_bytes\":{},",
                "\"runtime_threads\":{},\"tcp_payload_bytes\":{},\"packets_per_flow\":{},\"inflight\":{},\"mobile\":{},\"transparent\":{},\"batch_api\":{},\"sharded_transparent\":{},",
                "\"wall_ms\":{:.3},\"cpu_ms\":{},\"peak_rss_bytes\":{},",
                "\"budget_peak_bytes\":{},\"budget_client_peak_bytes\":{},\"budget_server_peak_bytes\":{},",
                "\"sent_datagrams\":{},\"received_datagrams\":{},\"dropped_datagrams\":{},\"wire_packets\":{},",
                "\"throughput_mbps\":{:.3},\"datagram_pps\":{:.3},",
                "\"rtt_p50_us\":{},\"rtt_p95_us\":{},\"rtt_p99_us\":{},",
                "\"reassembled_ok\":{},\"flood_packets_injected\":{},\"tcp_flows_ok\":{},",
                "\"budget_within_limit\":{},\"drain_zero_ok\":{},\"hash_ok\":{}}}"
            ),
            self.config.mode,
            if mixed { self.config.flows.max(8) } else { self.config.flows },
            if mixed { 1 } else { self.config.shards },
            if mixed { U4_FRAGMENT_PAYLOAD } else { self.config.payload_bytes },
            self.config.shards,
            measured(mixed.then_some(U4_TCP_PAYLOAD)),
            if mixed { self.sent_datagrams } else { self.config.packets_per_flow as u64 },
            measured((!mixed).then_some(self.config.inflight.min(self.config.packets_per_flow))),
            self.config.mobile,
            !mixed && self.config.bind_mode != UdpBindMode::Explicit,
            !mixed && self.config.batch_api,
            !mixed && self.config.bind_mode == UdpBindMode::TransparentSharded,
            self.wall_ms,
            measured(self.cpu_ms),
            measured(self.peak_rss_bytes),
            self.budget_client_peak_bytes + self.budget_server_peak_bytes,
            self.budget_client_peak_bytes,
            self.budget_server_peak_bytes,
            self.sent_datagrams,
            self.received_datagrams,
            self.dropped_datagrams,
            self.wire_packets,
            self.throughput_mbps,
            self.datagram_pps,
            measured(self.rtt_us.map(|values| values[0])),
            measured(self.rtt_us.map(|values| values[1])),
            measured(self.rtt_us.map(|values| values[2])),
            self.reassembled_ok,
            self.flood_packets_injected,
            self.tcp_flows_ok,
            self.budget_within_limit,
            self.drain_zero_ok,
            self.hash_ok,
        )
    }
}

pub fn run_cli(args: &[String]) -> Result<String, String> {
    let config = parse_udp_args(args)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.shards.max(1))
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    let cpu_start = process_stats().cpu_ms;
    let result = runtime.block_on(crate::run_with_deadline(config.timeout_seconds, async {
        match config.mode.as_str() {
            "u1" | "u2" | "u3" => run_echo_pipeline(config, cpu_start).await,
            "u4" => run_u4_frag_flood(config, cpu_start).await,
            other => Err(format!("unknown --udp-mode {other}, expected u1|u2|u3|u4")),
        }
    }))?;
    let json = result.to_json();
    if let Some(path) = super::last_option(args, "--output") {
        std::fs::write(path, format!("{json}\n")).map_err(|error| error.to_string())?;
    }
    if !result.hash_ok {
        return Err(format!("UDP benchmark validation failed: {json}"));
    }
    Ok(json)
}

fn parse_udp_args(args: &[String]) -> Result<UdpBenchConfig, String> {
    let mut config = UdpBenchConfig {
        mode: "u1".to_string(),
        flows: 1,
        shards: 1,
        payload_bytes: 1_200,
        packets_per_flow: 20_000,
        inflight: 32,
        mobile: false,
        bind_mode: UdpBindMode::Explicit,
        batch_api: false,
        timeout_seconds: 120,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mobile" => { config.mobile = true; i += 1; }
            "--transparent" => {
                if config.bind_mode == UdpBindMode::Explicit {
                    config.bind_mode = UdpBindMode::TransparentSingle;
                }
                i += 1;
            }
            "--udp-batch" => { config.batch_api = true; i += 1; }
            "--udp-sharded" => { config.bind_mode = UdpBindMode::TransparentSharded; i += 1; }
            "--engine" | "--output" => {
                if args.get(i + 1).is_none() { return Err(format!("missing value for {}", args[i])); }
                i += 2;
            }
            flag => {
                let value = args.get(i + 1).ok_or_else(|| format!("missing value for {flag}"))?;
                match flag {
                    "--udp-mode" => config.mode.clone_from(value),
                    "--flows" => config.flows = parse_num(flag, value)?,
                    "--shards" => config.shards = parse_num(flag, value)?,
                    "--payload-bytes" => config.payload_bytes = parse_num(flag, value)?,
                    "--packets-per-flow" => config.packets_per_flow = parse_num(flag, value)?,
                    "--inflight" => config.inflight = parse_num(flag, value)?,
                    "--timeout-seconds" => config.timeout_seconds = parse_num(flag, value)?,
                    _ => return Err(format!("unknown UDP benchmark argument {flag}")),
                }
                i += 2;
            }
        }
    }
    if config.mode == "u3" && config.bind_mode == UdpBindMode::Explicit {
        config.bind_mode = UdpBindMode::TransparentSingle;
    }
    if config.flows == 0 || config.shards == 0 || config.payload_bytes < 16 || config.packets_per_flow == 0 || config.inflight == 0 {
        return Err("flows, shards, packets-per-flow, inflight must be positive and payload-bytes >= 16".to_string());
    }
    crate::validate_flow_ports(config.flows, if config.mode == "u4" { 30_000 } else { 20_000 })?;
    if u32::try_from(config.packets_per_flow - 1).is_err() {
        return Err("packet sequence exceeds the benchmark wire format".to_string());
    }
    Ok(config)
}

fn parse_num<T: std::str::FromStr>(name: &str, value: &str) -> Result<T, String> {
    value.parse::<T>().map_err(|_| format!("invalid {name}: {value}"))
}

fn make_tagged_payload(flow_id: u32, seq: u32, sent_us: u64, size: usize) -> Bytes {
    let mut buf = BytesMut::with_capacity(size);
    buf.put_u32(flow_id);
    buf.put_u32(seq);
    buf.put_u64(sent_us);
    let fill = u8::try_from((flow_id ^ seq) & 0xff).unwrap_or(0);
    buf.resize(size, fill);
    buf.freeze()
}

fn verify_tagged_payload(bytes: &[u8], expected_flow: u32, expected_size: usize) -> Option<(u32, u64)> {
    if bytes.len() != expected_size || bytes.len() < 16 {
        return None;
    }
    let flow = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if flow != expected_flow {
        return None;
    }
    let seq = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let sent_us = u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let fill = u8::try_from((flow ^ seq) & 0xff).unwrap_or(0);
    if !bytes[16..].iter().all(|&byte| byte == fill) {
        return None;
    }
    Some((seq, sent_us))
}

// The live set is bounded by the configured send window. An echo must match
// a sent datagram, including its timestamp, and can be consumed only once.
struct EchoLedger {
    flow_id: u32,
    size: usize,
    outstanding: HashMap<u32, u64>,
}

impl EchoLedger {
    fn new(flow_id: u32, size: usize) -> Self {
        Self { flow_id, size, outstanding: HashMap::new() }
    }

    fn outgoing(&mut self, sequence: usize, time: u64) -> Result<Bytes, String> {
        let seq = u32::try_from(sequence).map_err(|_| "sequence exceeds benchmark wire format")?;
        self.outstanding.insert(seq, time);
        Ok(make_tagged_payload(self.flow_id, seq, time, self.size))
    }

    fn received(&mut self, reply: &[u8]) -> Result<u64, String> {
        let (seq, time) = verify_tagged_payload(reply, self.flow_id, self.size)
            .ok_or("UDP echo payload mismatch")?;
        if self.outstanding.get(&seq) != Some(&time) {
            return Err("unexpected UDP echo sequence or timestamp".to_string());
        }
        self.outstanding.remove(&seq);
        Ok(time)
    }
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
async fn run_echo_pipeline(config: UdpBenchConfig, cpu_start: Option<f64>) -> Result<UdpBenchResult, String> {
    let link = LinkConfig::default();
    let (left, right, hub) = channels(config.shards, link);
    let budget = if config.mobile { NetstackBudgetConfig::mobile() } else { NetstackBudgetConfig::desktop_server() };
    let shard_config = ShardConfig {
        budget,
        max_queued_datagrams: if config.mobile { 1_024 } else { 4_096 },
        ..ShardConfig::default()
    };
    let mut client = ShardedNetstack::from_devices(shard_config.clone(), left).map_err(|e| e.to_string())?;
    let mut server = ShardedNetstack::from_devices(shard_config, right).map_err(|e| e.to_string())?;

    let total_packets = u64::try_from(config.flows).ok().zip(u64::try_from(config.packets_per_flow).ok())
        .and_then(|(flows, packets)| flows.checked_mul(packets))
        .ok_or_else(|| "UDP packet total exceeds the counter range".to_string())?;
    let server_rx = Arc::new(AtomicU64::new(0));
    let server_done = Arc::new(tokio::sync::Notify::new());
    let server_stop = Arc::new(AtomicBool::new(false));
    let mut server_tasks = Vec::new();
    let mut server_endpoints = Vec::with_capacity(config.flows);

    if matches!(config.bind_mode, UdpBindMode::TransparentSingle | UdpBindMode::TransparentSharded) {
        for index in 0..config.flows {
            let third = u8::try_from(10 + (index / 250)).unwrap_or(250);
            let fourth = u8::try_from(1 + (index % 250)).unwrap_or(1);
            let port = u16::try_from(5_000 + (index % 10_000)).unwrap_or(5_000);
            server_endpoints.push(IpEndpoint::new(IpAddress::V4([10, 0, third, fourth]), port));
        }
        if config.bind_mode == UdpBindMode::TransparentSharded {
            let channels = server.bind_udp_transparent_sharded().map_err(|e| e.to_string())?;
            let batch_api = config.batch_api;
            for chan in channels {
                let rx_counter = Arc::clone(&server_rx);
                let done = Arc::clone(&server_done);
                let stop = Arc::clone(&server_stop);
                server_tasks.push(tokio::spawn(async move {
                    let notified = done.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if stop.load(Ordering::Acquire) { return Ok::<(), String>(()); }
                    let mut local_rx = 0_u64;
                    if batch_api {
                        let mut batch = Vec::with_capacity(64);
                        loop {
                            batch.clear();
                            let res = tokio::select! {
                                biased;
                                res = chan.recv_with_meta_batch(&mut batch, 64) => Some(res),
                                () = &mut notified => None,
                            };
                            let Some(res) = res else { break; };
                            let n = res.map_err(|e| e.to_string())?;
                            let _ = chan.reply_batch(batch.drain(..).map(|(p, m)| (m, p))).map_err(|e| e.to_string())?;
                            local_rx += u64::try_from(n).unwrap_or(0);
                        }
                    } else {
                        loop {
                            let res = tokio::select! {
                                biased;
                                res = chan.recv_with_meta() => Some(res),
                                () = &mut notified => None,
                            };
                            let Some(res) = res else { break; };
                            let (payload, meta) = res.map_err(|e| e.to_string())?;
                            chan.reply(meta, payload).map_err(|e| e.to_string())?;
                            local_rx += 1;
                        }
                    }
                    rx_counter.fetch_add(local_rx, Ordering::Relaxed);
                    Ok::<(), String>(())
                }));
            }
        } else {
            let transparent = Arc::new(server.bind_udp_transparent().map_err(|e| e.to_string())?);
            let rx_counter = Arc::clone(&server_rx);
            let target = total_packets;
            let chan = Arc::clone(&transparent);
            let batch_api = config.batch_api;
            server_tasks.push(tokio::spawn(async move {
                let mut echoed = 0_u64;
                if batch_api {
                    let mut batch = Vec::with_capacity(64);
                    while echoed < target {
                        batch.clear();
                        let n = chan.recv_with_meta_batch(&mut batch, 64).await.map_err(|e| e.to_string())?;
                        let _ = chan.reply_batch(batch.drain(..).map(|(p, m)| (m, p))).map_err(|e| e.to_string())?;
                        let added = u64::try_from(n).unwrap_or(0);
                        echoed += added;
                        rx_counter.fetch_add(added, Ordering::Relaxed);
                    }
                } else {
                    while echoed < target {
                        let (payload, reply) = chan.recv_with_reply().await.map_err(|e| e.to_string())?;
                        reply.send(payload).map_err(|e| e.to_string())?;
                        echoed += 1;
                        rx_counter.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok::<(), String>(())
            }));
        }
    } else {
        for index in 0..config.flows {
            let port = u16::try_from(7_000 + index).map_err(|_| "too many UDP flows".to_string())?;
            let ep = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), port);
            server_endpoints.push(ep);
            let chan = server.bind_udp(ep).map_err(|e| e.to_string())?;
            let rx_counter = Arc::clone(&server_rx);
            let per_flow = u64::try_from(config.packets_per_flow).unwrap_or(u64::MAX);
            let batch_api = config.batch_api;
            server_tasks.push(tokio::spawn(async move {
                if batch_api {
                    let mut batch = Vec::with_capacity(64);
                    let mut echoed = 0_u64;
                    while echoed < per_flow {
                        batch.clear();
                        let n = chan.recv_batch(&mut batch, 64).await.map_err(|e| e.to_string())?;
                        let _ = chan.send_batch(batch.drain(..).map(|(p, src)| (src, p))).map_err(|e| e.to_string())?;
                        let added = u64::try_from(n).unwrap_or(0);
                        echoed += added;
                        rx_counter.fetch_add(added, Ordering::Relaxed);
                    }
                } else {
                    for _ in 0..per_flow {
                        let (payload, src) = chan.recv_from().await.map_err(|e| e.to_string())?;
                        chan.send_to(src, payload).map_err(|e| e.to_string())?;
                        rx_counter.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok::<(), String>(())
            }));
        }
    }

    let start = Instant::now();
    let batch_api = config.batch_api;
    let mut client_tasks = Vec::with_capacity(config.flows);
    for (index, &remote) in server_endpoints.iter().enumerate().take(config.flows) {
        let local_port = u16::try_from(20_000 + index).map_err(|_| "too many UDP flows".to_string())?;
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), local_port);
        let chan = client.bind_udp(local).map_err(|e| e.to_string())?;
        let packets_per_flow = config.packets_per_flow;
        let inflight = config.inflight.min(packets_per_flow);
        let payload_bytes = config.payload_bytes;
        let flow_id = u32::try_from(index).unwrap_or(0);
        client_tasks.push(tokio::spawn(async move {
            let mut latencies = Vec::with_capacity(packets_per_flow.min(4_096));
            let sample_stride = (packets_per_flow / 4_096).max(1);
            let mut sent = 0_usize;
            let mut received = 0_usize;
            let mut ledger = EchoLedger::new(flow_id, payload_bytes);
            if batch_api {
                let mut out_batch = Vec::with_capacity(inflight);
                while sent < inflight {
                    let now_us = elapsed_us(start);
                    out_batch.push((remote, ledger.outgoing(sent, now_us)?));
                    sent += 1;
                }
                let _ = chan.send_batch(out_batch.drain(..)).map_err(|e| e.to_string())?;
                let mut rx_batch = Vec::with_capacity(inflight);
                while received < packets_per_flow {
                    rx_batch.clear();
                    let n = chan.recv_batch(&mut rx_batch, inflight).await.map_err(|e| e.to_string())?;
                    let now_us = elapsed_us(start);
                    for (reply, from) in rx_batch.drain(..) {
                        if from != remote { return Err("unexpected UDP reply endpoint".to_string()); }
                        let sent_us = ledger.received(&reply)?;
                        if received.is_multiple_of(sample_stride) {
                            latencies.push(now_us.saturating_sub(sent_us));
                        }
                        received += 1;
                    }
                    let to_send = n.min(packets_per_flow.saturating_sub(sent));
                    if to_send > 0 {
                        let send_us = elapsed_us(start);
                        for _ in 0..to_send {
                            out_batch.push((remote, ledger.outgoing(sent, send_us)?));
                            sent += 1;
                        }
                        let _ = chan.send_batch(out_batch.drain(..)).map_err(|e| e.to_string())?;
                    }
                }
            } else {
                while sent < inflight {
                    let now_us = elapsed_us(start);
                    let data = ledger.outgoing(sent, now_us)?;
                    chan.send_to(remote, data).map_err(|e| e.to_string())?;
                    sent += 1;
                }
                while received < packets_per_flow {
                    let (reply, from) = chan.recv_from().await.map_err(|e| e.to_string())?;
                    let now_us = elapsed_us(start);
                    if from != remote { return Err("unexpected UDP reply endpoint".to_string()); }
                    let sent_us = ledger.received(&reply)?;
                    if received.is_multiple_of(sample_stride) {
                        latencies.push(now_us.saturating_sub(sent_us));
                    }
                    received += 1;
                    if sent < packets_per_flow {
                        let data = ledger.outgoing(sent, elapsed_us(start))?;
                        chan.send_to(remote, data).map_err(|e| e.to_string())?;
                        sent += 1;
                    }
                }
            }
            Ok::<(u64, u64, Vec<u64>), String>((
                u64::try_from(sent).unwrap_or(0),
                u64::try_from(received).unwrap_or(0),
                latencies,
            ))
        }));
    }

    let timeout = Duration::from_secs(config.timeout_seconds);
    let mut total_sent = 0_u64;
    let mut total_recv = 0_u64;
    let mut all_latencies = Vec::new();
    for task in client_tasks {
        let (sent, recv, lats) = tokio::time::timeout(timeout, task)
            .await
            .map_err(|_| "UDP client task timed out".to_string())?
            .map_err(|e| e.to_string())??;
        total_sent += sent;
        total_recv += recv;
        all_latencies.extend(lats);
    }
    server_stop.store(true, Ordering::Release);
    server_done.notify_waiters();
    for task in server_tasks {
        tokio::time::timeout(timeout, task)
            .await
            .map_err(|_| "UDP server task timed out".to_string())?
            .map_err(|e| e.to_string())??;
    }

    let wall = start.elapsed();
    let stats: ProcessStats = process_stats();
    let client_peak = client.budget_snapshot().map_err(|e| e.to_string())?.1;
    let server_peak = server.budget_snapshot().map_err(|e| e.to_string())?.1;
    let (wire_packets, _) = hub.stats.snapshot();
    client.shutdown().await;
    server.shutdown().await;
    for join in hub.joins { join.abort(); }
    let client_end = client.budget_snapshot().map_err(|e| e.to_string())?.0;
    let server_end = server.budget_snapshot().map_err(|e| e.to_string())?.0;

    let seconds = wall.as_secs_f64().max(0.000_001);
    // Bidirectional echo carries 2 * total_recv datagrams across the stack pair.
    let total_datagrams = total_recv.saturating_mul(2);
    let total_bytes = (total_datagrams as f64) * (config.payload_bytes as f64);
    let [p50, p95, p99] = percentiles(all_latencies);
    let drain_zero_ok = client_end == 0 && server_end == 0;
    let hash_ok = total_sent == total_packets && total_recv == total_packets && server_rx.load(Ordering::Relaxed) == total_packets && drain_zero_ok;

    Ok(UdpBenchResult {
        config,
        wall_ms: wall.as_secs_f64() * 1_000.0,
        cpu_ms: stats.cpu_since(cpu_start),
        peak_rss_bytes: stats.peak_rss_bytes,
        budget_client_peak_bytes: client_peak,
        budget_server_peak_bytes: server_peak,
        sent_datagrams: total_sent,
        received_datagrams: total_recv,
        dropped_datagrams: total_sent.saturating_sub(total_recv),
        wire_packets,
        throughput_mbps: total_bytes * 8.0 / seconds / 1_000_000.0,
        datagram_pps: total_datagrams as f64 / seconds,
        rtt_us: Some([p50, p95, p99]),
        reassembled_ok: 0,
        flood_packets_injected: 0,
        tcp_flows_ok: 0,
        budget_within_limit: client_peak <= budget.max_total_memory_bytes && server_peak <= budget.max_total_memory_bytes,
        drain_zero_ok,
        hash_ok,
    })
}

fn record_fragment_echo(bytes: &[u8], expected: &[u8], seen: &mut [bool]) -> bool {
    let Some((tag, body)) = bytes.split_first_chunk::<4>() else { return false };
    if Some(body) != expected.get(4..) { return false; }
    let Ok(sequence) = usize::try_from(u32::from_be_bytes(*tag)) else { return false };
    seen.get_mut(sequence).is_some_and(|slot| !std::mem::replace(slot, true))
}

/// U4: Fragmented UDP reassembly (>MTU) + UDP/ICMP flood alongside concurrent TCP transfers
/// under bounded `MemoryGovernor` budget.
const U4_FRAGMENT_PAYLOAD: usize = 3_000;
const U4_TCP_PAYLOAD: usize = 256 * 1024;

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
async fn run_u4_frag_flood(config: UdpBenchConfig, cpu_start: Option<f64>) -> Result<UdpBenchResult, String> {
    let link = LinkConfig::default();
    let (left, right, hub) = channels(1, link);
    let (inject_tx, inject_rx) = mpsc::unbounded_channel::<Bytes>();
    let mut right_devices = right;
    let base_right = right_devices.pop().ok_or_else(|| "missing right device".to_string())?;
    let right_notifier = base_right.rx_notifier().ok_or_else(|| "missing right notifier".to_string())?;
    let injected_right = InjectDevice { inner: base_right, extra_rx: inject_rx, stats: Arc::clone(&hub.stats) };

    let budget = if config.mobile { NetstackBudgetConfig::mobile() } else { NetstackBudgetConfig::desktop_server() };
    let shard_config = ShardConfig {
        budget,
        algorithm: CongestionAlgorithm::Cubic,
        ..ShardConfig::default()
    };
    let mut client = ShardedNetstack::from_devices(shard_config.clone(), left).map_err(|e| e.to_string())?;
    let mut server = ShardedNetstack::from_devices(shard_config, vec![injected_right]).map_err(|e| e.to_string())?;

    let tcp_ep = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
    let listener = server.listen(tcp_ep, TcpFingerprintProfile::default()).map_err(|e| e.to_string())?;
    let frag_ep = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 9_000);
    let frag_chan = server.bind_udp(frag_ep).map_err(|e| e.to_string())?;
    let icmp_chan = server.bind_icmp(IpAddress::V4([10, 0, 0, 2])).map_err(|e| e.to_string())?;

    let tcp_flows = config.flows.max(8);
    let tcp_payload = Arc::new(payload(U4_TCP_PAYLOAD));
    let expected_tcp_hash = payload_hash(&tcp_payload);
    let frag_count = config.packets_per_flow.clamp(32, 512);
    let frag_payload_size = U4_FRAGMENT_PAYLOAD;
    let frag_expected_data = Arc::new(payload(frag_payload_size));
    let expected_body = Arc::clone(&frag_expected_data);

    let start = Instant::now();

    // 1. Concurrent fragmented UDP receiver task.
    let frag_recv_task = tokio::spawn(async move {
        let mut ok_count = 0_u64;
        let mut seen = vec![false; frag_count];
        for _ in 0..frag_count {
            match tokio::time::timeout(Duration::from_secs(10), frag_chan.recv_from()).await {
                Ok(Ok((bytes, from))) if from == IpEndpoint::new(IpAddress::V4([10, 0, 99, 1]), 40_000)
                    && record_fragment_echo(&bytes, &expected_body, &mut seen) => {
                    ok_count += 1;
                }
                _ => break,
            }
        }
        ok_count
    });

    // 2. Inject fragmented 3000-byte UDP datagrams + UDP/ICMP flood packets into server ingress.
    let flood_injected = Arc::new(AtomicU64::new(0));
    let flood_counter = Arc::clone(&flood_injected);
    let frag_data_for_tx = Arc::clone(&frag_expected_data);
    let flood_task = tokio::spawn(async move {
        let src_v4 = [10, 0, 99, 1];
        let dst_v4 = [10, 0, 0, 2];
        let mut fragment_payload = frag_data_for_tx.as_ref().clone();
        // Pre-build UDP and ICMP flood packets (still parsed, validated, and budgeted).
        let flood_udp = write_udp(IpAddress::V4([10, 0, 88, 1]), IpAddress::V4(dst_v4), 50_000, 9_999, &[0xaa; 512])
            .ok_or_else(|| "write flood udp".to_string())?;
        let flood_frame = write_ipv4_fragment(
            [10, 0, 88, 1], dst_v4, 1, 17, 0, false, &flood_udp,
        ).ok_or_else(|| "write flood ip".to_string())?;
        let flood_bytes = Bytes::from(flood_frame);
        let flood_icmp = write_icmp(IpAddress::V4([10, 0, 88, 2]), IpAddress::V4(dst_v4), 8, 0, [0, 1, 0, 1], &[0xbb; 64])
            .ok_or_else(|| "write flood icmp".to_string())?;
        let flood_icmp_frame = write_ipv4_fragment(
            [10, 0, 88, 2], dst_v4, 2, 1, 0, false, &flood_icmp,
        ).ok_or_else(|| "write flood icmp ip".to_string())?;
        let flood_icmp_bytes = Bytes::from(flood_icmp_frame);

        for idx in 0..frag_count {
            let sequence = u32::try_from(idx).map_err(|_| "fragment test sequence overflow")?;
            fragment_payload[..4].copy_from_slice(&sequence.to_be_bytes());
            let udp_wire = write_udp(IpAddress::V4(src_v4), IpAddress::V4(dst_v4), 40_000, 9_000, &fragment_payload)
                .ok_or_else(|| "write_udp failed".to_string())?;
            let ip_id = u16::try_from(100 + idx).unwrap_or(100);
            // Split 3008-byte UDP payload into 3 8-byte aligned IPv4 fragments: 1024 + 1024 + 960.
            let f1 = write_ipv4_fragment(src_v4, dst_v4, ip_id, 17, 0, true, &udp_wire[..1024])
                .ok_or_else(|| "frag1".to_string())?;
            let f2 = write_ipv4_fragment(src_v4, dst_v4, ip_id, 17, 1024, true, &udp_wire[1024..2048])
                .ok_or_else(|| "frag2".to_string())?;
            let f3 = write_ipv4_fragment(src_v4, dst_v4, ip_id, 17, 2048, false, &udp_wire[2048..])
                .ok_or_else(|| "frag3".to_string())?;
            // Send fragments out of order (f2, f1, f3) to exercise reassembly.
            let _ = inject_tx.send(Bytes::from(f2));
            let _ = inject_tx.send(Bytes::from(f1));
            let _ = inject_tx.send(Bytes::from(f3));
            // Interleave 12 UDP + 4 ICMP flood packets per fragmented datagram.
            for _ in 0..12 {
                let _ = inject_tx.send(flood_bytes.clone());
                flood_counter.fetch_add(1, Ordering::Relaxed);
            }
            for _ in 0..4 {
                let _ = inject_tx.send(flood_icmp_bytes.clone());
                flood_counter.fetch_add(1, Ordering::Relaxed);
            }
            right_notifier.notify_one();
            if idx % 8 == 7 {
                tokio::task::yield_now().await;
            }
        }
        Ok::<(), String>(())
    });

    // 3. Run concurrent TCP flows alongside the fragment + flood storm.
    let (obs_tx, mut obs_rx) = mpsc::unbounded_channel();
    let expected_len = tcp_payload.len();
    let acceptor = tokio::spawn(async move {
        for _ in 0..tcp_flows {
            let mut stream = listener.accept().await.map_err(|e| e.to_string())?;
            let tx = obs_tx.clone();
            tokio::spawn(async move {
                let mut hash = 14_695_981_039_346_655_037_u64;
                let mut total = 0_usize;
                let mut buf = [0_u8; 8192];
                let mut ok = true;
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => { hash = hash_bytes(hash, &buf[..n]); total += n; }
                        Err(_) => { ok = false; break; }
                    }
                }
                let _ = stream.shutdown().await;
                let _ = tx.send(ok && total == expected_len && hash == expected_tcp_hash);
            });
        }
        Ok::<(), String>(())
    });

    let mut tcp_clients = Vec::with_capacity(tcp_flows);
    for idx in 0..tcp_flows {
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), u16::try_from(30_000 + idx).map_err(|_| "too many U4 TCP flows")?);
        let mut stream = client.connect(local, tcp_ep, TcpFingerprintProfile::default()).await.map_err(|e| e.to_string())?;
        let data = Arc::clone(&tcp_payload);
        tcp_clients.push(tokio::spawn(async move {
            stream.write_all(&data).await.map_err(|e| e.to_string())?;
            stream.shutdown().await.map_err(|e| e.to_string())
        }));
    }

    let mut tcp_ok = 0_usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(config.timeout_seconds);
    for _ in 0..tcp_flows {
        let ok = tokio::time::timeout_at(deadline, obs_rx.recv())
            .await
            .map_err(|_| "U4 TCP flow starved/timed out under UDP flood".to_string())?
            .ok_or_else(|| "U4 obs channel closed".to_string())?;
        if ok { tcp_ok += 1; }
    }
    acceptor.await.map_err(|e| e.to_string())??;
    for task in tcp_clients { task.await.map_err(|e| e.to_string())??; }
    flood_task.await.map_err(|e| e.to_string())??;
    let reassembled_ok = frag_recv_task.await.map_err(|e| e.to_string())?;
    drop(icmp_chan);

    let wall = start.elapsed();
    let stats = process_stats();
    let client_peak = client.budget_snapshot().map_err(|e| e.to_string())?.1;
    let server_peak = server.budget_snapshot().map_err(|e| e.to_string())?.1;
    let (wire_packets, _) = hub.stats.snapshot();
    client.shutdown().await;
    server.shutdown().await;
    for join in hub.joins { join.abort(); }
    let client_end = client.budget_snapshot().map_err(|e| e.to_string())?.0;
    let server_end = server.budget_snapshot().map_err(|e| e.to_string())?.0;

    let seconds = wall.as_secs_f64().max(0.000_001);
    let tcp_bytes = tcp_ok as f64 * expected_len as f64;
    let budget_within_limit = client_peak <= budget.max_total_memory_bytes && server_peak <= budget.max_total_memory_bytes;
    let drain_zero_ok = client_end == 0 && server_end == 0;
    let hash_ok = tcp_ok == tcp_flows && reassembled_ok == u64::try_from(frag_count).unwrap_or(u64::MAX) && budget_within_limit && drain_zero_ok;

    Ok(UdpBenchResult {
        config,
        wall_ms: wall.as_secs_f64() * 1_000.0,
        cpu_ms: stats.cpu_since(cpu_start),
        peak_rss_bytes: stats.peak_rss_bytes,
        budget_client_peak_bytes: client_peak,
        budget_server_peak_bytes: server_peak,
        sent_datagrams: u64::try_from(frag_count).unwrap_or(0),
        received_datagrams: reassembled_ok,
        dropped_datagrams: u64::try_from(frag_count).unwrap_or(0).saturating_sub(reassembled_ok),
        wire_packets,
        throughput_mbps: tcp_bytes * 8.0 / seconds / 1_000_000.0,
        datagram_pps: reassembled_ok as f64 / seconds,
        rtt_us: None,
        reassembled_ok,
        flood_packets_injected: flood_injected.load(Ordering::Relaxed),
        tcp_flows_ok: tcp_ok,
        budget_within_limit,
        drain_zero_ok,
        hash_ok,
    })
}

struct InjectDevice<D> {
    inner: D,
    extra_rx: mpsc::UnboundedReceiver<Bytes>,
    stats: Arc<HubStats>,
}

impl<D: PacketDevice> PacketDevice for InjectDevice<D> {
    fn rx_notifier(&self) -> Option<Arc<tokio::sync::Notify>> { self.inner.rx_notifier() }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> std::io::Result<usize> {
        let before = out.len();
        let result = match self.inner.recv_batch(out) {
            Err(err) if err.kind() != std::io::ErrorKind::BrokenPipe => return Err(err),
            result => result,
        };
        if result.is_err() {
            // Only buffered direct input can still be consumed after the link stops.
            self.extra_rx.close();
        }
        let mut injected = 0;
        while out.remaining_capacity() > 0 {
            match self.extra_rx.try_recv() {
                Ok(bytes) => {
                    if out.push(Packet::new(bytes)) { injected += 1; } else { break; }
                }
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        if injected > 0 {
            // The direct input bypasses the simulated link that counts ordinary frames.
            self.stats.packets.fetch_add(injected as u64, Ordering::Relaxed);
        }
        if result.is_err() && !self.extra_rx.is_empty() {
            if let Some(signal) = self.rx_notifier() { signal.notify_one(); }
            return Ok(out.len() - before);
        }
        result.map(|received| received + injected)
    }
    fn send_batch(&mut self, batch: &mut PacketBatch) -> std::io::Result<usize> {
        self.inner.send_batch(batch)
    }
}

fn elapsed_us(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn direct_input_counts_only_frames_appended_to_the_device_batch() {
        let (mut local, _peer) = weneed_netstack_tokio::MemoryPacketDevice::channels(1);
        let (send, extra_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(HubStats::default());
        let mut device = InjectDevice { inner: local.pop().unwrap(), extra_rx, stats: Arc::clone(&stats) };
        send.send(Bytes::from_static(b"one")).unwrap();
        send.send(Bytes::from_static(b"two")).unwrap();
        let mut out = PacketBatch::with_capacity(1);
        for expected in [1, 2] {
            assert_eq!(device.recv_batch(&mut out).unwrap(), 1);
            assert_eq!(device.recv_batch(&mut out).unwrap(), 0);
            assert_eq!(stats.snapshot(), (expected, 0));
            out.clear();
        }
        assert_eq!(device.recv_batch(&mut out).unwrap(), 0);
        assert_eq!(stats.snapshot(), (2, 0));
    }

    #[test]
    fn closing_the_link_drains_already_accepted_direct_input() {
        let (mut local, peer) = weneed_netstack_tokio::MemoryPacketDevice::channels(1);
        let (send, extra_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(HubStats::default());
        let mut device = InjectDevice { inner: local.pop().unwrap(), extra_rx, stats: Arc::clone(&stats) };
        for bytes in [b"first".as_slice(), b"last"] { send.send(Bytes::from_static(bytes)).unwrap(); }
        drop(peer);
        let mut out = PacketBatch::with_capacity(1);
        assert_eq!(device.recv_batch(&mut out).unwrap(), 1);
        assert!(send.is_closed());
        assert_eq!(out.pop().unwrap().bytes.as_ref(), b"first");
        assert_eq!(device.recv_batch(&mut out).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(out.pop().unwrap().bytes.as_ref(), b"last");
        assert_eq!(stats.snapshot(), (2, 0));
    }

    #[test]
    fn interior_bytes_sequence_and_timestamp_are_all_checked() {
        let mut ledger = EchoLedger::new(1, 32);
        let first = ledger.outgoing(0, 123).unwrap();
        let second = ledger.outgoing(1, 124).unwrap();
        let mut changed = second.to_vec();
        changed[22] ^= 1;
        assert!(ledger.received(&changed).is_err());
        changed = second.to_vec();
        changed[15] ^= 1;
        assert!(ledger.received(&changed).is_err());
        assert!(ledger.received(&make_tagged_payload(1, 2, 124, 32)).is_err());
        assert_eq!(ledger.received(&second), Ok(124));
        assert!(ledger.received(&second).is_err());
        assert_eq!(ledger.received(&first), Ok(123));
        assert!(ledger.outstanding.is_empty());
    }

    #[test]
    fn fragment_echo_count_requires_distinct_complete_payloads() {
        let expected = [0; 12];
        let mut seen = [false; 2];
        assert!(record_fragment_echo(&expected, &expected, &mut seen));
        assert!(!record_fragment_echo(&expected, &expected, &mut seen));
        let mut second = expected;
        second[3] = 1;
        second[6] = 1;
        assert!(!record_fragment_echo(&second, &expected, &mut seen));
        assert_eq!(seen, [true, false]);
        second[6] = 0;
        assert!(record_fragment_echo(&second, &expected, &mut seen));
        assert_eq!(seen, [true, true]);
    }
}

#[cfg(test)]
mod argument_boundary_tests {
    use super::*;

    #[test]
    fn each_mode_validates_the_actual_client_port_range() {
        for (mode, edge, next) in [("u1", "45536", "45537"), ("u3", "45536", "45537"), ("u4", "35536", "35537")] {
            let args = ["--udp-mode", mode, "--flows", edge].map(str::to_owned);
            assert!(parse_udp_args(&args).is_ok());
            let args = ["--udp-mode", mode, "--flows", next].map(str::to_owned);
            assert!(parse_udp_args(&args).is_err());
        }
    }

    #[test]
    fn missing_output_value_fails_before_the_workload_runs() {
        let args = ["--engine", "udp", "--output"].map(str::to_owned);
        assert!(parse_udp_args(&args).is_err());
    }
}
