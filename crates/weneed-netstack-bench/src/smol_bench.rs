// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use weneed_netstack_tokio::PacketDevice;
use crate::sim::{BenchDevice, LinkConfig, channels, hash_bytes, payload, payload_hash};
use crate::types::{BenchConfig, FlowObservation};

struct Endpoint {
    interface: Interface,
    device: BenchDevice,
    sockets: SocketSet<'static>,
}
impl Endpoint {
    fn new(mut device: BenchDevice, address: IpAddress, seed: u64) -> Self {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut interface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        interface.update_ip_addrs(|addresses| {
            let _ = addresses.push(IpCidr::new(address, 24));
        });
        Self { interface, device, sockets: SocketSet::new(Vec::new()) }
    }
    fn add_socket(&mut self, config: &BenchConfig) -> SocketHandle {
        let mut socket = TcpSocket::new(
            TcpSocketBuffer::new(vec![0; config.socket_buffer_bytes]),
            TcpSocketBuffer::new(vec![0; config.socket_buffer_bytes]),
        );
        socket.set_nagle_enabled(false);
        socket.set_ack_delay((config.ack_delay_ms != 0).then(|| smoltcp::time::Duration::from_millis(config.ack_delay_ms)));
        socket.set_congestion_control(if config.algorithm == "local" {
            smoltcp::socket::tcp::CongestionControl::None
        } else {
            smoltcp::socket::tcp::CongestionControl::Cubic
        });
        self.sockets.add(socket)
    }
    fn poll(&mut self, timestamp: SmolInstant) {
        let _ = self.interface.poll(timestamp, &mut self.device, &mut self.sockets);
    }
}

// A drained receive buffer can still be open. Finished distinguishes orderly EOF from reset.
fn peer_eof(socket: &mut TcpSocket<'_>) -> Result<bool, String> {
    if socket.may_recv() { return Ok(false); }
    match socket.recv_slice(&mut []) {
        Err(smoltcp::socket::tcp::RecvError::Finished) => Ok(true),
        Err(error) => Err(format!("smoltcp receive ended without FIN: {error:?}")),
        Ok(_) => Ok(false),
    }
}

#[cfg(test)]
fn assert_eof_at_completion(sockets: &mut SocketSet<'_>, handles: &[SocketHandle]) {
    for &handle in handles {
        let socket = sockets.get_mut::<TcpSocket>(handle);
        assert_eq!(socket.recv_slice(&mut []), Err(smoltcp::socket::tcp::RecvError::Finished),
            "benchmark reported completion before peer EOF ({:?})", socket.state());
    }
}

#[derive(Clone, Debug, Default)]
struct StreamEnd {
    write_closed: bool,
    peer_eof: bool,
}

#[derive(Clone, Debug)]
struct FlowState {
    sent: usize,
    received: usize,
    server_sent: usize,
    client_received: usize,
    client_hash: u64,
    hash: u64,
    connected_ms: Option<u64>,
    completed_ms: Option<u64>,
    hash_ok: bool,
    client_end: StreamEnd,
    server_end: StreamEnd,
}
impl FlowState {
    fn new() -> Self {
        Self {
            sent: 0, received: 0, server_sent: 0, client_received: 0,
            client_hash: 14_695_981_039_346_655_037, hash: 14_695_981_039_346_655_037,
            connected_ms: None, completed_ms: None, hash_ok: false,
            client_end: StreamEnd::default(), server_end: StreamEnd::default(),
        }
    }

    fn observe_passive_open(&mut self, socket_state: TcpState, start: Instant) {
        // A tiny request and its FIN can arrive in the same interface poll as the handshake ACK.
        if self.connected_ms.is_none() && matches!(socket_state, TcpState::Established | TcpState::CloseWait) {
            self.connected_ms = Some(millis(start));
        }
    }

    fn observation(self) -> Result<FlowObservation, String> {
        Ok(FlowObservation {
            connected_ms: self.connected_ms.ok_or("missing smoltcp passive-open time")?,
            completed_ms: self.completed_ms.ok_or("missing smoltcp completion time")?,
            hash_ok: self.hash_ok,
        })
    }
}

#[allow(clippy::too_many_lines)]
pub async fn run(config: &BenchConfig) -> Result<(Vec<FlowObservation>, (usize, usize), (u64, u64)), String> {
    let link = LinkConfig { rtt_ms: config.rtt_ms, loss_percent: config.loss_percent, reorder_percent: config.reorder_percent };
    let (left, right, hub) = channels(1, link);
    let left = left.into_iter().next().ok_or_else(|| "missing left device".to_string())?;
    let right = right.into_iter().next().ok_or_else(|| "missing right device".to_string())?;
    let client_address = IpAddress::v4(10, 0, 0, 1);
    let server_address = IpAddress::v4(10, 0, 0, 2);
    let mut client = Endpoint::new(left, client_address, 100);
    let mut server = Endpoint::new(right, server_address, 200);
    let data = payload(config.payload_bytes);
    let expected_hash = payload_hash(&data);
    let mut client_handles = Vec::with_capacity(config.flows);
    let mut server_handles = Vec::with_capacity(config.flows);
    for index in 0..config.flows {
        let client_handle = client.add_socket(config);
        let server_handle = server.add_socket(config);
        {
            let socket = server.sockets.get_mut::<TcpSocket>(server_handle);
            socket.listen(443).map_err(|error| format!("smoltcp listen: {error:?}"))?;
        }
        {
            let port = u16::try_from(20_000 + index).map_err(|_| "too many flows".to_string())?;
            let context = client.interface.context();
            let socket = client.sockets.get_mut::<TcpSocket>(client_handle);
            socket.connect(context, (server_address, 443), port).map_err(|error| format!("smoltcp connect: {error:?}"))?;
        }
        client_handles.push(client_handle);
        server_handles.push(server_handle);
    }
    let mut states = (0..config.flows).map(|_| FlowState::new()).collect::<Vec<_>>();
    let mut active = (0..config.flows).collect::<BTreeSet<_>>();
    let mut server_by_port = BTreeMap::new();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(config.timeout_seconds);
    let mut scratch = [0_u8; 8192];
    while !active.is_empty() {
        if Instant::now() >= deadline {
            let pending = active.iter().take(12).map(|index| {
                let state = &states[*index];
                let client_state = client.sockets.get::<TcpSocket>(client_handles[*index]).state();
                let server_state = server_by_port.get(&u16::try_from(20_000 + *index).unwrap_or(0)).map_or(TcpState::Closed, |handle| server.sockets.get::<TcpSocket>(*handle).state());
                format!("{index}:c={client_state:?}/s={server_state:?}/sent={}/recv={}", state.sent, state.received)
            }).collect::<Vec<_>>().join("; ");
            return Err(format!("smoltcp timed out after {} completed flows: {pending}", config.flows - active.len()));
        }
        let now = SmolInstant::from_millis(i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX));
        client.poll(now);
        server.poll(now);
        for handle in &server_handles {
            if let Some(remote) = server.sockets.get::<TcpSocket>(*handle).remote_endpoint() {
                server_by_port.entry(remote.port).or_insert(*handle);
            }
        }
        let mut completed = Vec::new();
        for index in active.iter().copied() {
            let state = &mut states[index];
            if let Some(server_handle) = server_by_port.get(&u16::try_from(20_000 + index).unwrap_or(0)).copied() {
                let socket = server.sockets.get_mut::<TcpSocket>(server_handle);
                state.observe_passive_open(socket.state(), start);
                if socket.can_recv() {
                    match socket.recv_slice(&mut scratch) {
                        Ok(amount) => {
                            state.hash = hash_bytes(state.hash, &scratch[..amount]);
                            state.received = state.received.saturating_add(amount);
                        }
                        Err(_) => return Err(format!("smoltcp receive failed on flow {index}")),
                    }
                }
                if state.received == data.len() && state.completed_ms.is_none() && peer_eof(socket)? {
                    state.completed_ms = Some(millis(start));
                    state.hash_ok = state.hash == expected_hash;
                    if !state.server_end.write_closed {
                        socket.close();
                        state.server_end.write_closed = true;
                    }
                    completed.push(index);
                }
            }
            {
                let socket = client.sockets.get_mut::<TcpSocket>(client_handles[index]);
                if state.sent < data.len() && socket.can_send() {
                    match socket.send_slice(&data[state.sent..]) {
                        Ok(amount) => state.sent = state.sent.saturating_add(amount),
                        Err(_) => return Err(format!("smoltcp send failed on flow {index}")),
                    }
                }
                if state.sent == data.len() && !state.client_end.write_closed {
                    socket.close();
                    state.client_end.write_closed = true;
                }
            }
        }
        for index in completed { active.remove(&index); }
        client.poll(now);
        server.poll(now);
        if active.is_empty() { break; }
        let client_delay = client.interface.poll_delay(now, &client.sockets);
        let server_delay = server.interface.poll_delay(now, &server.sockets);
        let delay = match (client_delay, server_delay) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (Some(delay), None) | (None, Some(delay)) => Some(delay),
            (None, None) => None,
        }.map(|delay| Duration::from_millis(delay.total_millis()));
        let application_progress = active.iter().copied().any(|index| {
            let socket = client.sockets.get::<TcpSocket>(client_handles[index]);
            if states[index].sent < data.len() && socket.can_send() {
                return true;
            }
            server_by_port.get(&u16::try_from(20_000 + index).unwrap_or(0)).is_some_and(|handle| {
                let socket = server.sockets.get::<TcpSocket>(*handle);
                socket.can_recv() || (states[index].received == data.len() && !socket.may_recv())
            })
        });
        if application_progress { tokio::task::yield_now().await; continue; }
        wait_for_activity(&client.device, &server.device, delay, deadline).await?;
    }
    #[cfg(test)]
    assert_eof_at_completion(&mut server.sockets, &server_handles);
    let observations = states.into_iter().map(FlowState::observation).collect::<Result<_, _>>()?;
    let packets = hub.stats.snapshot();
    for join in hub.joins { join.abort(); }
    Ok((observations, (0, 0), packets))
}

#[allow(clippy::too_many_lines)]
pub async fn run_duplex(config: &BenchConfig) -> Result<(Vec<FlowObservation>, (usize, usize), (u64, u64)), String> {
    let link = LinkConfig { rtt_ms: config.rtt_ms, loss_percent: config.loss_percent, reorder_percent: config.reorder_percent };
    let (left, right, hub) = channels(1, link);
    let left = left.into_iter().next().ok_or_else(|| "missing left device".to_string())?;
    let right = right.into_iter().next().ok_or_else(|| "missing right device".to_string())?;
    let client_address = IpAddress::v4(10, 0, 0, 1);
    let server_address = IpAddress::v4(10, 0, 0, 2);
    let mut client = Endpoint::new(left, client_address, 100);
    let mut server = Endpoint::new(right, server_address, 200);
    let data = payload(config.payload_bytes);
    let expected_hash = payload_hash(&data);
    let mut client_handles = Vec::with_capacity(config.flows);
    let mut server_handles = Vec::with_capacity(config.flows);
    for index in 0..config.flows {
        let client_handle = client.add_socket(config);
        let server_handle = server.add_socket(config);
        {
            let socket = server.sockets.get_mut::<TcpSocket>(server_handle);
            socket.listen(443).map_err(|error| format!("smoltcp listen: {error:?}"))?;
        }
        {
            let port = u16::try_from(20_000 + index).map_err(|_| "too many flows".to_string())?;
            let context = client.interface.context();
            let socket = client.sockets.get_mut::<TcpSocket>(client_handle);
            socket.connect(context, (server_address, 443), port).map_err(|error| format!("smoltcp connect: {error:?}"))?;
        }
        client_handles.push(client_handle);
        server_handles.push(server_handle);
    }
    let mut states = (0..config.flows).map(|_| FlowState::new()).collect::<Vec<_>>();
    let mut active = (0..config.flows).collect::<BTreeSet<_>>();
    let mut server_by_port = BTreeMap::new();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(config.timeout_seconds);
    let mut scratch = [0_u8; 8192];
    while !active.is_empty() {
        if Instant::now() >= deadline {
            let pending = active.iter().take(12).map(|index| {
                let state = &states[*index];
                format!("{index}:sent={}/{} reverse_sent={}/{} received={}/{} reverse_received={}/{}",
                    state.sent, data.len(), state.server_sent, data.len(), state.received, data.len(), state.client_received, data.len())
            }).collect::<Vec<_>>().join("; ");
            return Err(format!("smoltcp full-duplex timed out after {} completed flows: {pending}", config.flows - active.len()));
        }
        let now = SmolInstant::from_millis(i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX));
        client.poll(now);
        server.poll(now);
        for handle in &server_handles {
            if let Some(remote) = server.sockets.get::<TcpSocket>(*handle).remote_endpoint() {
                server_by_port.entry(remote.port).or_insert(*handle);
            }
        }
        let mut completed = Vec::new();
        for index in active.iter().copied() {
            let state = &mut states[index];
            if let Some(server_handle) = server_by_port.get(&u16::try_from(20_000 + index).unwrap_or(0)).copied() {
                let socket = server.sockets.get_mut::<TcpSocket>(server_handle);
                state.observe_passive_open(socket.state(), start);
                if socket.can_recv() {
                    match socket.recv_slice(&mut scratch) {
                        Ok(amount) => {
                            state.hash = hash_bytes(state.hash, &scratch[..amount]);
                            state.received = state.received.saturating_add(amount);
                        }
                        Err(_) => return Err(format!("smoltcp receive failed on flow {index}")),
                    }
                }
                if state.received == data.len() && !state.server_end.peer_eof { state.server_end.peer_eof = peer_eof(socket)?; }
                if state.server_sent < data.len() && socket.can_send() {
                    match socket.send_slice(&data[state.server_sent..]) {
                        Ok(amount) => state.server_sent = state.server_sent.saturating_add(amount),
                        Err(_) => return Err(format!("smoltcp reverse send failed on flow {index}")),
                    }
                }
                if state.received == data.len() && state.server_sent == data.len() && !state.server_end.write_closed {
                    socket.close();
                    state.server_end.write_closed = true;
                }
            }
            {
                let socket = client.sockets.get_mut::<TcpSocket>(client_handles[index]);
                if socket.can_recv() {
                    match socket.recv_slice(&mut scratch) {
                        Ok(amount) => {
                            state.client_hash = hash_bytes(state.client_hash, &scratch[..amount]);
                            state.client_received = state.client_received.saturating_add(amount);
                        }
                        Err(_) => return Err(format!("smoltcp reverse receive failed on flow {index}")),
                    }
                }
                if state.client_received == data.len() && !state.client_end.peer_eof { state.client_end.peer_eof = peer_eof(socket)?; }
                if state.sent < data.len() && socket.can_send() {
                    match socket.send_slice(&data[state.sent..]) {
                        Ok(amount) => state.sent = state.sent.saturating_add(amount),
                        Err(_) => return Err(format!("smoltcp send failed on flow {index}")),
                    }
                }
                if state.sent == data.len() && state.client_received == data.len() && !state.client_end.write_closed {
                    socket.close();
                    state.client_end.write_closed = true;
                }
            }
            if state.sent == data.len() && state.server_sent == data.len()
                && state.received == data.len() && state.client_received == data.len()
                && state.client_end.peer_eof && state.server_end.peer_eof && state.completed_ms.is_none()
            {
                state.completed_ms = Some(millis(start));
                state.hash_ok = state.hash == expected_hash && state.client_hash == expected_hash;
                completed.push(index);
            }
        }
        for index in completed { active.remove(&index); }
        client.poll(now);
        server.poll(now);
        if active.is_empty() { break; }
        let client_delay = client.interface.poll_delay(now, &client.sockets);
        let server_delay = server.interface.poll_delay(now, &server.sockets);
        let delay = match (client_delay, server_delay) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (Some(delay), None) | (None, Some(delay)) => Some(delay),
            (None, None) => None,
        }.map(|delay| Duration::from_millis(delay.total_millis()));
        let application_progress = active.iter().copied().any(|index| {
            let client_socket = client.sockets.get::<TcpSocket>(client_handles[index]);
            if (states[index].sent < data.len() && client_socket.can_send()) || client_socket.can_recv()
                || (states[index].client_received == data.len() && !states[index].client_end.peer_eof && !client_socket.may_recv())
            {
                return true;
            }
            server_by_port.get(&u16::try_from(20_000 + index).unwrap_or(0)).is_some_and(|handle| {
                let socket = server.sockets.get::<TcpSocket>(*handle);
                (states[index].server_sent < data.len() && socket.can_send()) || socket.can_recv()
                    || (states[index].received == data.len() && !states[index].server_end.peer_eof && !socket.may_recv())
            })
        });
        if application_progress { tokio::task::yield_now().await; continue; }
        wait_for_activity(&client.device, &server.device, delay, deadline).await?;
    }
    #[cfg(test)]
    {
        assert_eof_at_completion(&mut server.sockets, &server_handles);
        assert_eof_at_completion(&mut client.sockets, &client_handles);
    }
    let observations = states.into_iter().map(FlowState::observation).collect::<Result<_, _>>()?;
    let packets = hub.stats.snapshot();
    for join in hub.joins { join.abort(); }
    Ok((observations, (0, 0), packets))
}

fn millis(start: Instant) -> u64 { u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX) }







async fn wait_for_activity(client: &BenchDevice, server: &BenchDevice, delay: Option<Duration>, deadline: Instant) -> Result<(), String> {
    // smoltcp's Device API represents both an empty queue and EOF as None.
    // The caller has already drained socket data and checked application progress.
    if client.input_ended() && server.input_ended() {
        return Err("smoltcp benchmark hub stopped before completion".to_owned());
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    tokio::select! {
        () = tokio::time::sleep(delay.map_or(remaining, |wait| wait.min(remaining))) => {}
        () = wait_notifier(client.rx_notifier()) => {}
        () = wait_notifier(server.rx_notifier()) => {}
    }
    Ok(())
}

async fn wait_notifier(notifier: Option<std::sync::Arc<tokio::sync::Notify>>) {
    if let Some(notifier) = notifier {
        notifier.notified().await;
    } else {
        std::future::pending::<()>().await;
    }
}











