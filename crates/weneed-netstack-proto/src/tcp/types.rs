// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::hash::{Hash, Hasher};
use rustc_hash::FxHasher;
use crate::wire::ip::IpAddress;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpEndpoint {
    pub address: IpAddress,
    pub port: u16,
}

impl IpEndpoint {
    #[must_use]
    pub const fn new(address: IpAddress, port: u16) -> Self {
        Self { address, port }
    }
}

impl From<IpEndpoint> for std::net::SocketAddr {
    fn from(endpoint: IpEndpoint) -> Self {
        Self::new(std::net::IpAddr::from(endpoint.address), endpoint.port)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FlowTuple {
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
}

impl FlowTuple {
    #[must_use]
    pub const fn new(local: IpEndpoint, remote: IpEndpoint) -> Self {
        Self { local, remote }
    }

    #[must_use]
    pub const fn reversed(self) -> Self {
        Self { local: self.remote, remote: self.local }
    }

    /// True when both addresses have the same family and can identify a TCP peer.
    /// An unspecified address remains valid for binding a listener, but cannot
    /// appear as a source or destination on a TCP connection.
    #[must_use]
    pub fn has_usable_tcp_addresses(self) -> bool {
        match (self.local.address, self.remote.address) {
            (IpAddress::V4(a), IpAddress::V4(b)) => {
                let usable = |ip: [u8; 4]| ip[0] != 0 && ip[0] < 224;
                usable(a) && usable(b)
            }
            (IpAddress::V6(a), IpAddress::V6(b)) => {
                let usable = |ip: [u8; 16]| ip[0] != 0xff && ip != [0; 16];
                usable(a) && usable(b)
            }
            _ => false,
        }
    }

    /// Both directions produce the same shard index.
    #[must_use]
    pub fn symmetric_hash(self) -> u64 {
        let local_first = match (self.local.address, self.remote.address) {
            (IpAddress::V4(local), IpAddress::V4(remote)) => {
                (u32::from_be_bytes(local), self.local.port) <= (u32::from_be_bytes(remote), self.remote.port)
            }
            _ => endpoint_key(self.local) <= endpoint_key(self.remote),
        };
        let (first, second) = if local_first { (self.local, self.remote) } else { (self.remote, self.local) };
        let mut hasher = FxHasher::default();
        first.hash(&mut hasher);
        second.hash(&mut hasher);
        hasher.finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Ipv4FlowTuple {
    local: [u8; 4],
    remote: [u8; 4],
    local_port: u16,
    remote_port: u16,
}

impl Ipv4FlowTuple {
    pub(crate) fn from_tuple(flow: FlowTuple) -> Option<Self> {
        let (IpAddress::V4(local), IpAddress::V4(remote)) = (flow.local.address, flow.remote.address)
            else { return None };
        Some(Self { local, remote, local_port: flow.local.port, remote_port: flow.remote.port })
    }

    pub(crate) fn into_tuple(self) -> FlowTuple {
        FlowTuple::new(
            IpEndpoint::new(IpAddress::V4(self.local), self.local_port),
            IpEndpoint::new(IpAddress::V4(self.remote), self.remote_port),
        )
    }
}

fn endpoint_key(endpoint: IpEndpoint) -> ([u8; 16], u16, u8) {
    match endpoint.address {
        IpAddress::V4(bytes) => {
            let mut key = [0_u8; 16];
            if let Some(destination) = key.get_mut(12..16) {
                destination.copy_from_slice(&bytes);
            }
            (key, endpoint.port, 4)
        }
        IpAddress::V6(bytes) => (bytes, endpoint.port, 6),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl TcpState {
    #[must_use]
    pub const fn accepts_payload(self) -> bool {
        matches!(self, Self::Established | Self::FinWait1 | Self::FinWait2)
    }

    #[must_use]
    pub const fn is_half_open(self) -> bool {
        matches!(self, Self::SynSent | Self::SynReceived)
    }
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    fn reference_hash(flow: FlowTuple) -> u64 {
        let (first, second) = if endpoint_key(flow.local) <= endpoint_key(flow.remote) {
            (flow.local, flow.remote)
        } else {
            (flow.remote, flow.local)
        };
        let mut hasher = FxHasher::default();
        first.hash(&mut hasher);
        second.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn compact_ipv4_order_preserves_existing_hash_and_family_order() {
        for index in 0..4096_u32 {
            let first_v4 = index.wrapping_mul(0x9e37_79b9).to_be_bytes();
            let second_v4 = index.rotate_left(11).wrapping_add(0xfeed_0123).to_be_bytes();
            let mut first_v6 = [0_u8; 16];
            let mut second_v6 = [0_u8; 16];
            first_v6[12..].copy_from_slice(&first_v4);
            second_v6[12..].copy_from_slice(&second_v4);
            let port = u16::try_from(index).unwrap();
            for local in [IpAddress::V4(first_v4), IpAddress::V6(first_v6)] {
                for remote in [IpAddress::V4(second_v4), IpAddress::V6(second_v6), local] {
                    for remote_port in [0, port, u16::MAX] {
                        let flow = FlowTuple::new(IpEndpoint::new(local, port), IpEndpoint::new(remote, remote_port));
                        assert_eq!(flow.symmetric_hash(), reference_hash(flow));
                        assert_eq!(flow.reversed().symmetric_hash(), reference_hash(flow));
                    }
                }
            }
        }
    }
}
