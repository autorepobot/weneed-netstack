// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{CongestionAlgorithm, ShardConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint};
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_tokio::ShardedNetstack;
use crate::sim::{LinkConfig, channels, hash_bytes, payload, payload_hash};
use crate::types::{BenchConfig, FlowObservation};

#[allow(clippy::too_many_lines)]
pub async fn run(config: &BenchConfig) -> Result<(Vec<FlowObservation>, (usize, usize), (u64, u64)), String> {
    let link = LinkConfig { rtt_ms: config.rtt_ms, loss_percent: config.loss_percent, reorder_percent: config.reorder_percent };
    let (left, right, hub) = channels(config.shards, link);
    let mut budget = if config.mobile { NetstackBudgetConfig::mobile() } else { NetstackBudgetConfig::desktop_server() };
    if !config.mobile {
        budget.per_flow_max_rx_bytes = config.socket_buffer_bytes;
        budget.per_flow_max_tx_bytes = config.socket_buffer_bytes;
        budget.per_flow_initial_rx_bytes = budget.per_flow_initial_rx_bytes.min(config.socket_buffer_bytes);
        budget.per_flow_initial_tx_bytes = budget.per_flow_initial_tx_bytes.min(config.socket_buffer_bytes);
    }
    budget.delayed_ack_ms = config.ack_delay_ms;
    let shard_config = ShardConfig {
        budget,
        local_no_control: false,
        algorithm: match config.algorithm.as_str() {
            "bbr" => CongestionAlgorithm::Bbr,
            "local" => CongestionAlgorithm::LocalNoControl,
            _ => CongestionAlgorithm::Cubic,
        },
        ..ShardConfig::default()
    };
    let mut client = ShardedNetstack::from_devices(shard_config.clone(), left).map_err(|error| error.to_string())?;
    let mut server = ShardedNetstack::from_devices(shard_config, right).map_err(|error| error.to_string())?;
    let listen_endpoint = IpEndpoint::new(IpAddress::V4([10, 0, 0, 2]), 443);
    let listener = server.listen(listen_endpoint, TcpFingerprintProfile::default()).map_err(|error| error.to_string())?;
    let data = Arc::new(payload(config.payload_bytes));
    let expected_hash = payload_hash(&data);
    let (observations_tx, mut observations_rx) = mpsc::unbounded_channel();
    let start = Instant::now();
    let flows = config.flows;
    let payload_bytes = config.payload_bytes;
    let acceptor_tx = observations_tx.clone();
    let duplex = config.full_duplex;
    let acceptor_data = Arc::clone(&data);
    let acceptor = tokio::spawn(async move {
        for _ in 0..flows {
            let mut stream = listener.accept().await.map_err(|error| error.to_string())?;
            let connected_ms = millis(start);
            let observation_tx = acceptor_tx.clone();
            let expected_hash = expected_hash;
            if duplex {
                let data = Arc::clone(&acceptor_data);
                tokio::spawn(async move {
                    let result = duplex_exchange(stream, data, expected_hash).await;
                    let observation = FlowObservation { connected_ms, completed_ms: millis(start), hash_ok: result.is_ok() };
                    let _ = observation_tx.send(observation);
                });
            } else {
            tokio::spawn(async move {
                let mut hash = 14_695_981_039_346_655_037_u64;
                let mut length = 0_usize;
                let mut buffer = [0_u8; 8192];
                let mut read_result = Ok(());
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) => break,
                        Ok(amount) => {
                            hash = hash_bytes(hash, &buffer[..amount]);
                            length = length.saturating_add(amount);
                        }
                        Err(error) => { read_result = Err(error); break; }
                    }
                }
                let completed_ms = millis(start);
                let _ = stream.shutdown().await;
                let observation = FlowObservation {
                    connected_ms,
                    completed_ms,
                    hash_ok: read_result.is_ok() && length == payload_bytes && hash == expected_hash,
                };
                let _ = observation_tx.send(observation);
            });
            }
        }
        Ok::<(), String>(())
    });
    drop(observations_tx);

    let mut clients = Vec::with_capacity(config.flows);
    for index in 0..config.flows {
        if config.mobile && index % 64 == 0 && index > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let port = u16::try_from(20_000 + index).map_err(|_| "too many flows for benchmark ports".to_string())?;
        let local = IpEndpoint::new(IpAddress::V4([10, 0, 0, 1]), port);
        let remote = listen_endpoint;
        let _routing_check = FlowTuple::new(local, remote).symmetric_hash();
        let stream = client.connect(local, remote, TcpFingerprintProfile::default()).await.map_err(|error| error.to_string())?;
        let data = Arc::clone(&data);
        let task = if duplex {
            tokio::spawn(duplex_exchange(stream, data, expected_hash))
        } else {
            tokio::spawn(async move {
                let mut stream = stream;
                stream.write_all(&data).await.map_err(|error| error.to_string())?;
                stream.shutdown().await.map_err(|error| error.to_string())
            })
        };
        clients.push(task);
    }

    let mut observations = Vec::with_capacity(config.flows);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(config.timeout_seconds);
    let debug = std::env::var_os("WENEED_NETSTACK_DEBUG").is_some();
    let debug_interval_ms = std::env::var_os("WENEED_NETSTACK_DEBUG_INTERVAL_MS")
        .and_then(|value| value.to_str().and_then(|text| text.parse::<u64>().ok())).unwrap_or(5_000);
    while observations.len() < config.flows {
        let wait_deadline = if debug {
            (tokio::time::Instant::now() + Duration::from_millis(debug_interval_ms)).min(deadline)
        } else { deadline };
        let observation = match tokio::time::timeout_at(wait_deadline, observations_rx.recv()).await {
            Ok(observation) => observation,
            Err(_) if debug && tokio::time::Instant::now() < deadline => {
                let diagnostics = client.flow_diagnostics().await.unwrap_or_default();
                eprintln!("netstack-debug completed={} client={diagnostics:?}", observations.len());
                continue;
            }
            Err(_) => {
                let diagnostics = client.flow_diagnostics().await.unwrap_or_default();
                return Err(format!("benchmark timed out after {} completed flows: {diagnostics:?}", observations.len()));
            }
        }.ok_or_else(|| "observation channel closed early".to_string())?;
        observations.push(observation);
    }
    acceptor.await.map_err(|error| error.to_string())??;
    for task in clients { task.await.map_err(|error| error.to_string())??; }
    let client_budget_peak = client.budget_snapshot().map_err(|error| error.to_string())?.1;
    let server_budget_peak = server.budget_snapshot().map_err(|error| error.to_string())?.1;
    let packets = hub.stats.snapshot();
    client.shutdown().await;
    server.shutdown().await;
    for join in hub.joins { join.abort(); }
    Ok((observations, (client_budget_peak, server_budget_peak), packets))
}

async fn duplex_exchange(stream: weneed_netstack_tokio::NetstackTcpStream, data: Arc<Vec<u8>>, expected_hash: u64) -> Result<(), String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        writer.write_all(&data).await.map_err(|error| error.to_string())?;
        writer.shutdown().await.map_err(|error| error.to_string())
    };
    let read = async {
        let mut hash = 14_695_981_039_346_655_037_u64;
        let mut length = 0_usize;
        let mut buffer = [0_u8; 8192];
        loop {
            let amount = reader.read(&mut buffer).await.map_err(|error| error.to_string())?;
            if amount == 0 { break; }
            hash = hash_bytes(hash, &buffer[..amount]);
            length = length.saturating_add(amount);
        }
        Ok::<(u64, usize), String>((hash, length))
    };
    let (write_result, read_result) = tokio::join!(write, read);
    write_result?;
    let (hash, length) = read_result?;
    if hash == expected_hash && length == data.len() { Ok(()) } else { Err("full-duplex hash or length mismatch".to_string()) }
}

fn millis(start: Instant) -> u64 { u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX) }














