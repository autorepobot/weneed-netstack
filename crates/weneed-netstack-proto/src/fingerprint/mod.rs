// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-flow TCP/IP fingerprint profiles and privacy-normalizing extraction.

pub mod profile;

pub use profile::{FlowLabelMode, FingerprintPreset, IpIdMode, NormalizedTcpFingerprint, StackOptions, SynOption, TcpFingerprintProfile, extract_syn_fingerprint};

use crate::tcp::FlowTuple;
use crate::wire::{checksum::pseudo_header_checksum, ip::IpAddress};

#[derive(Clone, Copy, Debug)]
pub(crate) struct IpHeaderProfile {
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub dont_fragment: bool,
    pub id_mode: Option<IpIdMode>,
    pub flow_label: u32,
}

impl IpHeaderProfile {
    pub(crate) fn with_tcp_checksum(self, tuple: FlowTuple) -> IpTransmitProfile {
        let tcp_pseudo_header_base = pseudo_header_checksum(tuple.local.address, tuple.remote.address, 6, 0);
        IpTransmitProfile { header: self, tcp_pseudo_header_base }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct IpTransmitProfile {
    pub header: IpHeaderProfile,
    pub tcp_pseudo_header_base: u32,
}

impl IpTransmitProfile {
    pub(crate) fn from_tcp(tuple: FlowTuple, profile: &TcpFingerprintProfile) -> Self {
        let (hop_limit, id_mode, flow_label) = match tuple.local.address {
            IpAddress::V4(_) => (profile.ipv4_ttl, Some(profile.ipv4_id_mode), 0),
            IpAddress::V6(_) => (profile.ipv6_hop_limit, None, match profile.ipv6_flow_label_mode {
                FlowLabelMode::Zero => 0,
                FlowLabelMode::PerFlowRandom => u32::try_from(tuple.symmetric_hash() & 0x000f_ffff).unwrap_or(0),
            }),
        };
        IpHeaderProfile { hop_limit, traffic_class: profile.ipv4_tos & 0xfc, dont_fragment: profile.ipv4_df, id_mode, flow_label }
            .with_tcp_checksum(tuple)
    }
}
