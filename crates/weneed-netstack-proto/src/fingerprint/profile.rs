// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::wire::ip::IpPacket;
use crate::wire::transport::{SackBlock, TcpFlags, TcpOption, TcpOptionIter, TcpSegment};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StackOptions {
    bytes: [u8; 40],
    len: u8,
}
impl StackOptions {
    #[must_use]
    pub const fn new() -> Self { Self { bytes: [0; 40], len: 0 } }
    #[must_use]
    pub const fn len(&self) -> usize { self.len as usize }
    #[must_use]
    pub const fn is_empty(&self) -> bool { self.len == 0 }
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self.bytes.get(..self.len()) {
            Some(bytes) => bytes,
            None => &[],
        }
    }
    pub(crate) fn timestamp(value: u32, echo: u32) -> Self {
        let mut bytes = [0; 40];
        bytes[..4].copy_from_slice(&[1, 1, 8, 10]);
        bytes[4..8].copy_from_slice(&value.to_be_bytes());
        bytes[8..12].copy_from_slice(&echo.to_be_bytes());
        Self { bytes, len: 12 }
    }

    pub fn push(&mut self, byte: u8) -> Option<()> {
        let index = self.len();
        let slot = self.bytes.get_mut(index)?;
        *slot = byte;
        self.len = self.len.checked_add(1)?;
        Some(())
    }
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len().checked_add(bytes.len())?;
        if end > 40 { return None; }
        let start = self.len();
        let destination = self.bytes.get_mut(start..end)?;
        destination.copy_from_slice(bytes);
        self.len = u8::try_from(end).ok()?;
        Some(())
    }
}
impl Default for StackOptions {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpIdMode {
    Zero,
    PerFlowSequential,
    Random,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowLabelMode {
    Zero,
    PerFlowRandom,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SynOption {
    Mss,
    Nop,
    WindowScale,
    SackPermitted,
    Timestamp,
    Eol,
    Other(u8),
}

impl SynOption {
    #[must_use]
    pub const fn wire_kind(self) -> u8 {
        match self {
            Self::Eol => 0,
            Self::Nop => 1,
            Self::Mss => 2,
            Self::WindowScale => 3,
            Self::SackPermitted => 4,
            Self::Timestamp => 8,
            Self::Other(kind) => kind,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SynOptionList {
    entries: [SynOption; 16],
    len: u8,
}
impl SynOptionList {
    pub(crate) fn negotiation_options(&self) -> Self {
        let mut options = [SynOption::Eol; 4];
        let mut len = 0;
        for &option in self.iter().take_while(|&&option| option != SynOption::Eol) {
            if matches!(option, SynOption::Mss | SynOption::WindowScale | SynOption::SackPermitted | SynOption::Timestamp)
                && !options[..len].contains(&option)
            {
                options[len] = option;
                len += 1;
            }
        }
        Self::from_slice(&options[..len])
    }

    #[must_use]
    pub fn from_slice(options: &[SynOption]) -> Self {
        let mut list = Self::default();
        let len = options.len().min(list.entries.len());
        list.len = u8::try_from(len).unwrap_or(16);
        if let Some(destination) = list.entries.get_mut(..len) {
            destination.copy_from_slice(options.get(..len).unwrap_or(&[]));
        }
        list
    }
}
impl Default for SynOptionList {
    fn default() -> Self { Self { entries: [SynOption::Other(0); 16], len: 0 } }
}
impl std::ops::Deref for SynOptionList {
    type Target = [SynOption];
    fn deref(&self) -> &Self::Target { self.entries.get(..usize::from(self.len)).unwrap_or(&[]) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FingerprintPreset {
    DefaultWeneed,
    Windows11,
    LinuxModern,
    MacOs,
    Ios,
    Android,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Public fingerprint configuration exposes independent IP/TCP wire capability flags directly."
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpFingerprintProfile {
    pub ipv4_ttl: u8,
    /// Prefer DF on IPv4. With DF clear, TCP and ICMP use reassembly-safe IDs and
    /// send an atomic DF-set packet if the identifier space is temporarily exhausted.
    pub ipv4_df: bool,
    pub ipv4_tos: u8,
    pub ipv4_id_mode: IpIdMode,
    pub ipv6_hop_limit: u8,
    pub ipv6_flow_label_mode: FlowLabelMode,
    pub initial_window: u16,
    pub mss: u16,
    pub window_scale: Option<u8>,
    pub timestamps_enabled: bool,
    pub sack_permitted: bool,
    /// Reserved for fingerprint compatibility. Live TCP flows currently decline ECN.
    pub ecn_enabled: bool,
    pub syn_option_order: SynOptionList,
}

impl Default for TcpFingerprintProfile {
    fn default() -> Self {
        Self::preset(FingerprintPreset::DefaultWeneed)
    }
}

impl TcpFingerprintProfile {
    #[must_use]
    pub fn preset(preset: FingerprintPreset) -> Self {
        let mut profile = Self {
            ipv4_ttl: 64,
            ipv4_df: true,
            ipv4_tos: 0,
            ipv4_id_mode: IpIdMode::Random,
            ipv6_hop_limit: 64,
            ipv6_flow_label_mode: FlowLabelMode::Zero,
            initial_window: 64_240,
            mss: 1_460,
            window_scale: Some(7),
            timestamps_enabled: true,
            sack_permitted: true,
            ecn_enabled: false,
            syn_option_order: SynOptionList::from_slice(&[
                SynOption::Mss,
                SynOption::SackPermitted,
                SynOption::Timestamp,
                SynOption::Nop,
                SynOption::WindowScale,
            ]),
        };
        match preset {
            FingerprintPreset::DefaultWeneed | FingerprintPreset::LinuxModern => {}
            FingerprintPreset::Windows11 => {
                profile.ipv4_ttl = 128;
                profile.ipv6_hop_limit = 128;
                profile.ipv4_id_mode = IpIdMode::PerFlowSequential;
                profile.window_scale = Some(8);
                profile.timestamps_enabled = false;
                profile.syn_option_order = SynOptionList::from_slice(&[
                    SynOption::Mss,
                    SynOption::Nop,
                    SynOption::WindowScale,
                    SynOption::Nop,
                    SynOption::Nop,
                    SynOption::SackPermitted,
                ]);
            }
            FingerprintPreset::MacOs | FingerprintPreset::Ios => {
                profile.initial_window = 65_535;
                profile.window_scale = Some(6);
                profile.syn_option_order = SynOptionList::from_slice(&[
                    SynOption::Mss,
                    SynOption::Nop,
                    SynOption::WindowScale,
                    SynOption::Nop,
                    SynOption::Nop,
                    SynOption::Timestamp,
                    SynOption::SackPermitted,
                    SynOption::Eol,
                ]);
                if matches!(preset, FingerprintPreset::Ios) {
                    profile.mss = 1_440;
                }
            }
            FingerprintPreset::Android => {
                profile.initial_window = 65_535;
                profile.mss = 1_400;
                profile.window_scale = Some(8);
            }
        }
        profile
    }

    /// JA4T of the profile's active SYN before per-flow MTU and receive-budget adjustments.
    /// If the active SYN options cannot be encoded, the display uses `00` for each
    /// option-derived field. An active connection with that profile can fail before sending a SYN.
    #[must_use]
    pub fn to_ja4t_string(&self) -> String {
        let encoded = self.encode_syn_options(0).unwrap_or_default();
        let mut mss = None;
        let mut scale = None;
        let kinds = TcpOptionIter::from_bytes(encoded.as_slice())
            .map(|option| normalized_option(option, &mut mss, &mut scale).wire_kind().to_string())
            .collect::<Vec<_>>();
        let options = if kinds.is_empty() { "00".to_owned() } else { kinds.join("-") };
        let mss = mss.unwrap_or(0);
        let window_scale = scale.filter(|&shift| shift != 0).map_or_else(|| "00".to_owned(), |shift| shift.to_string());
        format!("{}_{options}_{mss:02}_{window_scale}", self.initial_window)
    }

    #[must_use]
    pub fn encode_syn_options(&self, timestamp_value: u32) -> Option<StackOptions> {
        self.encode_syn_options_with_echo(timestamp_value, 0)
    }

    #[must_use]
    pub fn encode_syn_options_with_echo(&self, timestamp_value: u32, timestamp_echo: u32) -> Option<StackOptions> {
        self.encode_syn_options_with_mss(self.mss, timestamp_value, timestamp_echo, true, true, true)
    }

    #[must_use]
    pub fn encode_synack_options(&self, timestamp_value: u32, timestamp_echo: u32,
        negotiate_window_scale: bool, negotiate_sack: bool, negotiate_timestamps: bool,
    ) -> Option<StackOptions> {
        self.encode_syn_options_with_mss(
            self.mss, timestamp_value, timestamp_echo, negotiate_window_scale, negotiate_sack, negotiate_timestamps,
        )
    }

    #[must_use]
    pub(crate) fn encode_syn_options_with_mss(&self, mss: u16, timestamp_value: u32, timestamp_echo: u32,
        negotiate_window_scale: bool, negotiate_sack: bool, negotiate_timestamps: bool,
    ) -> Option<StackOptions> {
        let mut out = StackOptions::new();
        for option in self.syn_option_order.iter() {
            match *option {
                SynOption::Mss => {
                    out.extend_from_slice(&[2, 4])?;
                    out.extend_from_slice(&mss.to_be_bytes())?;
                }
                SynOption::Nop => out.push(1)?,
                SynOption::WindowScale => {
                    if negotiate_window_scale && let Some(shift) = self.window_scale {
                        out.extend_from_slice(&[3, 3, shift.min(14)])?;
                    }
                }
                SynOption::SackPermitted => {
                    if negotiate_sack && self.sack_permitted {
                        out.extend_from_slice(&[4, 2])?;
                    }
                }
                SynOption::Timestamp => {
                    if negotiate_timestamps && self.timestamps_enabled {
                        out.extend_from_slice(&[8, 10])?;
                        out.extend_from_slice(&timestamp_value.to_be_bytes())?;
                        out.extend_from_slice(&timestamp_echo.to_be_bytes())?;
                    }
                }
                SynOption::Eol => { out.push(0)?; break; }
                SynOption::Other(_) => return None,
            }
        }
        while !out.len().is_multiple_of(4) {
            out.push(u8::from(!self.syn_option_order.contains(&SynOption::Eol)))?;
        }
        Some(out)
    }

    /// Encode post-handshake TS and SACK options. A profile without TS never
    /// acquires TS later in the connection lifetime.
    #[must_use]
    pub fn encode_ack_options(&self, timestamps_enabled: bool, sack_enabled: bool, timestamp_value: u32, timestamp_echo: u32, sack_blocks: &[SackBlock]) -> Option<StackOptions> {
        let offered = self.syn_option_order.split(|option| *option == SynOption::Eol).next().unwrap_or_default();
        let mut out = if timestamps_enabled && self.timestamps_enabled && offered.contains(&SynOption::Timestamp) {
            StackOptions::timestamp(timestamp_value, timestamp_echo)
        } else {
            StackOptions::new()
        };
        if sack_enabled && self.sack_permitted && !sack_blocks.is_empty() && offered.contains(&SynOption::SackPermitted) {
            let available = 40_usize.checked_sub(out.len())?;
            let count = sack_blocks.len().min((available.saturating_sub(2)) / 8).min(4);
            if count > 0 {
                out.extend_from_slice(&[5, u8::try_from(2 + count * 8).unwrap_or(40)])?;
                for block in sack_blocks.iter().take(count) {
                    out.extend_from_slice(&block.left.to_be_bytes())?;
                    out.extend_from_slice(&block.right.to_be_bytes())?;
                }
            }
        }
        while !out.len().is_multiple_of(4) {
            out.push(1)?;
        }
        Some(out)
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Public extracted SYN fingerprint mirrors independent IP/TCP wire capability flags."
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedTcpFingerprint {
    pub initial_ttl: u8,
    pub df: bool,
    pub window: u16,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub option_order: Vec<SynOption>,
    pub timestamps_enabled: bool,
    pub sack_permitted: bool,
    pub ecn_enabled: bool,
}

fn normalized_option(option: TcpOption<'_>, mss: &mut Option<u16>, scale: &mut Option<u8>) -> SynOption {
    match option {
        TcpOption::End => SynOption::Eol,
        TcpOption::Nop => SynOption::Nop,
        TcpOption::Mss(value) => { *mss = Some(value); SynOption::Mss }
        TcpOption::WindowScale(value) => { *scale = Some(value); SynOption::WindowScale }
        TcpOption::SackPermitted => SynOption::SackPermitted,
        TcpOption::Timestamp { .. } => SynOption::Timestamp,
        TcpOption::Sack(_) => SynOption::Other(5),
        TcpOption::Unknown { kind, .. } => SynOption::Other(kind),
    }
}

/// Extract only structural OS fingerprint facts. TSval/TSecr, IP ID, flow
/// label, ISN, source address, and residual hop count are never returned.
#[must_use]
pub fn extract_syn_fingerprint(raw_ip_packet: &[u8]) -> Option<NormalizedTcpFingerprint> {
    let packet = IpPacket::parse(raw_ip_packet)?;
    if packet.is_fragment() || packet.header.protocol != 6 {
        return None;
    }
    let tcp = TcpSegment::parse(packet.header.source, packet.header.destination, packet.payload, true)?;
    if !tcp.flags.contains(TcpFlags::SYN) || tcp.flags.contains(TcpFlags::ACK) {
        return None;
    }
    let observed_ttl = packet.header.hop_limit;
    let initial_ttl = if observed_ttl <= 64 { 64 } else if observed_ttl <= 128 { 128 } else { 255 };
    let mut fingerprint = NormalizedTcpFingerprint {
        initial_ttl,
        df: packet.header.dont_fragment,
        window: tcp.window,
        mss: None,
        window_scale: None,
        option_order: Vec::new(),
        timestamps_enabled: false,
        sack_permitted: false,
        ecn_enabled: tcp.flags.contains(TcpFlags::ECE) && tcp.flags.contains(TcpFlags::CWR),
    };
    let mut options = tcp.option_iter();
    for option in options.by_ref() {
        let normalized = normalized_option(option, &mut fingerprint.mss, &mut fingerprint.window_scale);
        fingerprint.sack_permitted |= normalized == SynOption::SackPermitted;
        fingerprint.timestamps_enabled |= normalized == SynOption::Timestamp;
        fingerprint.option_order.push(normalized);
    }
    if !options.is_valid() {
        return None;
    }
    Some(fingerprint)
}

#[cfg(test)]
mod eol_encoding_tests {
    use super::*;
    #[test]
    fn first_eol_terminates_syn_and_synack_options() {
        for trailing in [SynOption::Mss, SynOption::Timestamp, SynOption::Other(30)] {
            let p = TcpFingerprintProfile { syn_option_order: SynOptionList::from_slice(&[
                SynOption::Mss, SynOption::Eol, trailing,
            ]), ..TcpFingerprintProfile::default() };
            for encoded in [p.encode_syn_options(1), p.encode_synack_options(1, 2, true, true, true)] {
                assert_eq!(encoded.unwrap().as_slice(), &[2, 4, 5, 180, 0, 0, 0, 0]);
            }
        }
    }
}

#[cfg(test)]
mod ja4_custom_tests {
    use super::*;

    #[test]
    fn unencodable_active_profile_formats_placeholders_and_fails_before_sending() {
        use crate::engine::{NetstackShard, ShardConfig};
        use crate::tcp::{IpEndpoint, TcpFlowError};
        use crate::wire::ip::IpAddress;

        let profile = TcpFingerprintProfile {
            syn_option_order: SynOptionList::from_slice(&[SynOption::Mss, SynOption::Other(30)]),
            ..TcpFingerprintProfile::default()
        };
        let mut shard = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 12_345);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        assert_eq!(profile.to_ja4t_string(), "64240_00_00_00");
        assert_eq!(shard.connect(local, remote, profile, 0), Err(TcpFlowError::InvalidState));
        assert!(shard.poll_outbound().is_none());
        assert_eq!(shard.active_flow_count(), 0);
    }

    #[test]
    fn ja4_uses_the_encoded_syn_options_and_absent_field_placeholders() {
        use SynOption::{Eol, Mss, Nop, Other, SackPermitted, Timestamp, WindowScale};
        for (order, shift, expected) in [
            ([Eol, Mss, WindowScale].as_slice(), Some(7), "64240_0_00_00"),
            (&[Timestamp, SackPermitted], None, "64240_00_00_00"),
            (&[WindowScale], Some(19), "64240_3-1_00_14"),
            (&[Mss, WindowScale, Nop], Some(0), "64240_2-3-1_07_00"),
            (&[Mss, Other(30)], Some(3), "64240_00_00_00"),
        ] {
            let profile = TcpFingerprintProfile { syn_option_order: SynOptionList::from_slice(order),
                mss: 7, window_scale: shift, sack_permitted: false, timestamps_enabled: false,
                ..TcpFingerprintProfile::default() };
            assert_eq!(profile.to_ja4t_string(), expected);
        }
    }
}
