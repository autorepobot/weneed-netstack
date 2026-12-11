// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary TCP exchanges between weneed and smoltcp on an in-memory IP link.
use std::cell::Cell;
use std::net::{IpAddr, Ipv6Addr};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{RecvError, Socket, SocketBuffer, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress as SmolAddress, IpCidr};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::wire::ip::IpAddress;
use weneed_netstack_proto::{FlowTuple, IpEndpoint, NetstackShard, ShardConfig, ShardEvent, TcpState};

// smoltcp accepts a function pointer for its timestamp clock.
thread_local! { static NOW_MS: Cell<u32> = const { Cell::new(1) }; }

struct Link(NetstackShard);
struct FromShard(Bytes);
struct ToShard<'a>(&'a mut NetstackShard, u64);

impl RxToken for FromShard {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) }
}

impl TxToken for ToShard<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.handle_packet_bytes(packet.into(), self.1);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = FromShard;
    type TxToken<'a> = ToShard<'a>;

    fn receive(&mut self, now: Instant) -> Option<(FromShard, ToShard<'_>)> {
        let packet = self.0.poll_outbound()?;
        Some((FromShard(packet), ToShard(&mut self.0, now.total_millis().try_into().unwrap())))
    }

    fn transmit(&mut self, now: Instant) -> Option<ToShard<'_>> {
        Some(ToShard(&mut self.0, now.total_millis().try_into().unwrap()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

#[derive(Clone, Copy)]
enum Peer { Weneed, Smoltcp }

struct Pair {
    link: Link,
    interface: Interface,
    sockets: SocketSet<'static>,
    socket: SocketHandle,
    flow: FlowTuple,
    now: u32,
    shard_eof: bool,
}

impl Pair {
    fn new(shard_ip: IpAddress, peer_ip: IpAddress, opener: Peer, timestamps: bool) -> Self {
        let mut link = Link(NetstackShard::new(ShardConfig::default()));
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 42;
        let mut interface = Interface::new(config, &mut link, Instant::from_millis(1));
        let peer = SmolAddress::from(IpAddr::from(peer_ip));
        let prefix_len = if matches!(peer_ip, IpAddress::V4(_)) { 24 } else { 64 };
        interface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(peer, prefix_len)).unwrap());
        let mut socket = Socket::new(SocketBuffer::new(vec![0; 8192]), SocketBuffer::new(vec![0; 8192]));
        if timestamps {
            socket.set_tsval_generator(Some(|| NOW_MS.with(Cell::get)));
        }
        let profile = TcpFingerprintProfile::default();
        let (local_port, remote_port) = match opener {
            Peer::Weneed => (31000, 8443),
            Peer::Smoltcp => (8443, 31000),
        };
        let flow = FlowTuple::new(IpEndpoint::new(shard_ip, local_port), IpEndpoint::new(peer_ip, remote_port));
        match opener {
            Peer::Weneed => {
                socket.listen((peer, remote_port)).unwrap();
                assert_eq!(link.0.connect(flow.local, flow.remote, profile, 1).unwrap(), flow);
            }
            Peer::Smoltcp => {
                assert!(link.0.listen(flow.local, profile));
                let remote = SmolAddress::from(IpAddr::from(shard_ip));
                socket.connect(interface.context(), (remote, local_port), (peer, remote_port)).unwrap();
            }
        }
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        Self { link, interface, sockets, socket: handle, flow, now: 1, shard_eof: false }
    }

    fn socket(&self) -> &Socket<'static> { self.sockets.get(self.socket) }
    fn socket_mut(&mut self) -> &mut Socket<'static> { self.sockets.get_mut(self.socket) }

    fn until(&mut self, phase: &str, ready: impl Fn(&Self) -> bool) {
        for _ in 0..2000 {
            self.now += 1;
            NOW_MS.with(|clock| clock.set(self.now));
            self.link.0.advance_time(u64::from(self.now));
            self.interface.poll(Instant::from_millis(self.now), &mut self.link, &mut self.sockets);
            while let Some(event) = self.link.0.poll_event() {
                match event {
                    ShardEvent::PeerClosed(peer) => {
                        assert_eq!(peer.flow, self.flow);
                        self.shard_eof = true;
                    }
                    ShardEvent::Reset(_) | ShardEvent::FlowError(..) => panic!("unexpected {event:?} in {phase}"),
                    _ => {}
                }
            }
            if ready(self) { return; }
        }
        panic!("timed out in {phase}, weneed={:?}, smoltcp={:?}", self.link.0.flow_states(), self.socket().state());
    }

    fn send_then_fin(&mut self, sender: Peer, data: &[u8]) {
        match sender {
            Peer::Weneed => {
                self.link.0.send(&self.flow, Bytes::copy_from_slice(data), self.now.into()).unwrap();
                self.link.0.shutdown_write(&self.flow, self.now.into()).unwrap();
            }
            Peer::Smoltcp => {
                let socket = self.socket_mut();
                assert_eq!(socket.send_slice(data).unwrap(), data.len());
                socket.close();
            }
        }
    }

    fn verify_at_eof(&mut self, receiver: Peer, expected: &[u8]) {
        let mut actual = Vec::new();
        match receiver {
            Peer::Weneed => {
                self.until("weneed peer EOF", |pair| pair.shard_eof);
                while let Some(chunk) = self.link.0.read(&self.flow, 733, self.now.into()) {
                    actual.extend_from_slice(&chunk);
                }
            }
            Peer::Smoltcp => {
                self.until("smoltcp peer FIN", |pair| {
                    matches!(pair.socket().state(), State::CloseWait | State::TimeWait)
                });
                let mut buffer = [0; 733];
                let socket = self.socket_mut();
                while socket.can_recv() {
                    let n = socket.recv_slice(&mut buffer).unwrap();
                    actual.extend_from_slice(&buffer[..n]);
                }
                assert_eq!(socket.recv_slice(&mut buffer), Err(RecvError::Finished));
            }
        }
        assert_eq!(actual, expected);
    }
}

fn exchange(shard_ip: IpAddress, peer_ip: IpAddress, opener: Peer) {
    let responder = match opener { Peer::Weneed => Peer::Smoltcp, Peer::Smoltcp => Peer::Weneed };
    let request: Vec<u8> = (0u32..4609).map(|n| n.wrapping_mul(31).to_le_bytes()[0]).collect();
    let response: Vec<u8> = (0u32..3203).map(|n| (n ^ (n >> 8) ^ 0x5d).to_le_bytes()[0]).collect();
    for timestamps in [false, true] {
        let mut pair = Pair::new(shard_ip, peer_ip, opener, timestamps);
        pair.until("three-way handshake", |p| {
            p.socket().state() == State::Established && p.link.0.flow_state(&p.flow) == Some(TcpState::Established)
        });
        assert_eq!(pair.socket().timestamp_enabled(), timestamps);
        pair.send_then_fin(opener, &request);
        pair.verify_at_eof(responder, &request);
        pair.send_then_fin(responder, &response);
        pair.verify_at_eof(opener, &response);
        pair.until("final ACK", |p| match opener {
            Peer::Weneed => p.link.0.time_wait_count() == 1 && p.socket().state() == State::Closed,
            Peer::Smoltcp => p.socket().state() == State::TimeWait && p.link.0.active_flow_count() == 0,
        });
    }
}

const V4: [IpAddress; 2] = [IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])];
const V6: [IpAddress; 2] = [
    IpAddress::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets()),
    IpAddress::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets()),
];

#[test]
fn ipv4_weneed_opens_smoltcp_replies_after_eof() { exchange(V4[0], V4[1], Peer::Weneed); }
#[test]
fn ipv4_smoltcp_opens_weneed_replies_after_eof() { exchange(V4[0], V4[1], Peer::Smoltcp); }
#[test]
fn ipv6_weneed_opens_smoltcp_replies_after_eof() { exchange(V6[0], V6[1], Peer::Weneed); }
#[test]
fn ipv6_smoltcp_opens_weneed_replies_after_eof() { exchange(V6[0], V6[1], Peer::Smoltcp); }
