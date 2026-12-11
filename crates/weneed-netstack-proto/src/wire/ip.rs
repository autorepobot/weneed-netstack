// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::checksum::checksum_bytes;
use bytes::BytesMut;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IpAddress {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpAddress {
    #[must_use]
    pub const fn octets(&self) -> &[u8] {
        match self {
            Self::V4(bytes) => bytes,
            Self::V6(bytes) => bytes,
        }
    }

    #[must_use]
    pub const fn version(self) -> IpVersion {
        match self {
            Self::V4(_) => IpVersion::V4,
            Self::V6(_) => IpVersion::V6,
        }
    }

    /// True for IPv4/IPv6 multicast or the IPv4 limited broadcast address.
    #[must_use]
    pub const fn is_multicast_or_limited_broadcast(self) -> bool {
        match self {
            Self::V4(bytes) => matches!(bytes, [224..=239, _, _, _] | [255, 255, 255, 255]),
            Self::V6(bytes) => bytes[0] == 0xff,
        }
    }

    #[must_use]
    pub const fn is_unspecified(self) -> bool {
        match self {
            Self::V4(bytes) => matches!(bytes, [0, 0, 0, 0]),
            Self::V6(bytes) => matches!(bytes, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        }
    }
}

impl From<IpAddress> for std::net::IpAddr {
    fn from(address: IpAddress) -> Self {
        match address {
            IpAddress::V4(bytes) => Self::V4(std::net::Ipv4Addr::from(bytes)),
            IpAddress::V6(bytes) => Self::V6(std::net::Ipv6Addr::from(bytes)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpHeader {
    pub source: IpAddress,
    pub destination: IpAddress,
    pub protocol: u8,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub identification: u32,
    pub dont_fragment: bool,
    pub flow_label: u32,
}

impl IpHeader {
    #[must_use]
    pub const fn version(self) -> IpVersion {
        self.source.version()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct IpPacket<'a> {
    pub header: IpHeader,
    pub payload: &'a [u8],
    pub fragment_offset: usize,
    pub more_fragments: bool,
    pub fragment_id: u32,
    // Bytes sharing the 16-bit IP length field with the reassembled payload:
    // IPv4 IHL (20..=60) or IPv6 extension headers preceding the Fragment header.
    length_field_overhead: u16,
}

impl<'a> IpPacket<'a> {
    #[must_use]
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        match raw.first().copied()? >> 4 {
            4 => Self::parse_ipv4(raw),
            6 => Self::parse_ipv6(raw),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_fragment(&self) -> bool {
        self.fragment_offset != 0 || self.more_fragments
    }

    /// Maximum reassembled payload length allowed by this packet's 16-bit IP
    /// length field (RFC 791 §3.2 for IPv4 IHL; RFC 8200 §4.5 for IPv6
    /// extension headers preceding the Fragment header).
    #[must_use]
    pub fn reassembled_payload_limit(&self) -> usize {
        usize::from(u16::MAX.saturating_sub(self.length_field_overhead))
    }

    /// Reassembly and ingress queues must use the same identity. An IPv6
    /// fragment's Next Header is meaningful for reassembly only at offset zero.
    #[doc(hidden)]
    #[must_use]
    pub const fn fragment_key(&self) -> (IpAddress, IpAddress, u8, u32) {
        let protocol = match self.header.source { IpAddress::V4(_) => self.header.protocol, IpAddress::V6(_) => 0 };
        (self.header.source, self.header.destination, protocol, self.fragment_id)
    }

    fn parse_ipv4(raw: &'a [u8]) -> Option<Self> {
        let first = *raw.first()?;
        let header_len = usize::from(first & 0x0f).checked_mul(4)?;
        if header_len < 20 || raw.len() < header_len {
            return None;
        }
        let total_len = usize::from(read_u16(raw, 2)?);
        if total_len < header_len || total_len > raw.len() {
            return None;
        }
        if checksum_bytes(raw.get(..header_len)?) != 0 {
            return None;
        }
        let flags_offset = read_u16(raw, 6)?;
        let identification = read_u16(raw, 4)?;
        let fragment_offset = usize::from(flags_offset & 0x1fff).checked_mul(8)?;
        let source = IpAddress::V4(read_array(raw, 12)?);
        let destination = IpAddress::V4(read_array(raw, 16)?);
        Some(Self {
            header: IpHeader {
                source,
                destination,
                protocol: *raw.get(9)?,
                hop_limit: *raw.get(8)?,
                traffic_class: *raw.get(1)?,
                identification: u32::from(identification),
                dont_fragment: flags_offset & 0x4000 != 0,
                flow_label: 0,
            },
            payload: raw.get(header_len..total_len)?,
            fragment_offset,
            more_fragments: flags_offset & 0x2000 != 0,
            fragment_id: u32::from(identification),
            length_field_overhead: u16::try_from(header_len).ok()?,
        })
    }

    fn parse_ipv6(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 40 {
            return None;
        }
        let payload_len = usize::from(read_u16(raw, 4)?);
        let total_len = 40_usize.checked_add(payload_len)?;
        if total_len > raw.len() {
            return None;
        }
        let first_word = read_u32(raw, 0)?;
        let source = IpAddress::V6(read_array(raw, 8)?);
        let destination = IpAddress::V6(read_array(raw, 24)?);
        let (protocol, payload_offset, fragment_offset, more_fragments, fragment_id, unfragmentable_ext_len) =
            ipv6_upper_header_parts(raw, total_len)?;
        Some(Self {
            header: IpHeader {
                source,
                destination,
                protocol,
                hop_limit: *raw.get(7)?,
                traffic_class: ((first_word >> 20) & 0xff) as u8,
                identification: fragment_id,
                dont_fragment: false,
                flow_label: first_word & 0x000f_ffff,
            },
            payload: raw.get(payload_offset..total_len)?,
            fragment_offset,
            more_fragments,
            fragment_id,
            length_field_overhead: u16::try_from(unfragmentable_ext_len).ok()?,
        })
    }
}

fn ipv6_options_header(bytes: &[u8]) -> Option<(u8, usize)> {
    let length = (usize::from(*bytes.get(1)?) + 1) * 8;
    (length <= bytes.len()).then_some((*bytes.first()?, length))
}

// The endpoint implements Pad1/PadN and the RFC 8200 skip action. Stop at an
// option that requires discard so callers can inspect this extension, while the
// transport dispatcher never receives the payload behind it.
fn ipv6_destination_header(bytes: &[u8]) -> Option<(u8, usize)> {
    let (next, length) = ipv6_options_header(bytes)?;
    let mut options = bytes.get(2..length)?;
    while let Some((&kind, tail)) = options.split_first() {
        if kind == 0 {
            options = tail;
        } else {
            let (&size, data) = tail.split_first()?;
            options = data.get(usize::from(size)..)?;
            if kind >> 6 != 0 { return Some((60, 0)); }
        }
    }
    Some((next, length))
}

// A zero returned span leaves an unsupported extension at the endpoint:
// the application must not see the following transport segment.
pub(crate) fn ipv6_extension_header(kind: u8, bytes: &[u8]) -> Option<(u8, usize)> {
    if kind == 60 { return ipv6_destination_header(bytes); }
    let (next, length) = ipv6_options_header(bytes)?;
    // RFC 8200 section 4.4: this host implements no Routing Types.
    if kind == 43 && *bytes.get(3)? != 0 { return Some((43, 0)); }
    Some((next, length))
}

// RFC 8200 sections 4.1 and 4.4 require receiver-order processing, including
// Routing headers with zero Segments Left, even after Fragment. Reuse the
// ordinary extension semantics and keep the separate eight-header limit.
pub(crate) fn ipv6_fragmentable_header(mut next: u8, bytes: &[u8]) -> Option<(u8, usize)> {
    let mut skipped = 0;
    for _ in 0..8 {
        if !matches!(next, 43 | 60) { return Some((next, skipped)); }
        let (upper, length) = ipv6_extension_header(next, bytes.get(skipped..)?)?;
        // Leave unsupported routing or discard-action options at the endpoint.
        if length == 0 { return Some((next, skipped)); }
        next = upper;
        skipped += length;
    }
    (!matches!(next, 43 | 60)).then_some((next, skipped))
}

/// Resolves the upper-layer protocol and payload offset through a bounded IPv6
/// extension-header chain. Fragment metadata is returned only when present.
#[doc(hidden)]
pub(crate) fn ipv6_upper_header(raw: &[u8], total_len: usize) -> Option<(u8, usize, usize, bool, u32)> {
    let (protocol, payload_offset, fragment_offset, more_fragments, fragment_id, _) =
        ipv6_upper_header_parts(raw, total_len)?;
    Some((protocol, payload_offset, fragment_offset, more_fragments, fragment_id))
}

fn ipv6_upper_header_parts(raw: &[u8], total_len: usize) -> Option<(u8, usize, usize, bool, u32, usize)> {
    if total_len > raw.len() || total_len < 40 { return None; }
    let mut protocol = *raw.get(6)?;
    let mut payload_offset = 40;
    for _ in 0..8 {
        match protocol {
            // Hop-by-Hop is only valid immediately after the IPv6 fixed header.
            0 if payload_offset != 40 => return None,
            0 | 43 | 60 => {
                let extension = raw.get(payload_offset..total_len)?;
                let (next, length) = ipv6_extension_header(protocol, extension)?;
                if length == 0 {
                    return Some((protocol, payload_offset, 0, false, 0, payload_offset.saturating_sub(40)));
                }
                protocol = next;
                payload_offset += length;
            }
            44 => {
                let fragment = raw.get(payload_offset..total_len)?.first_chunk::<8>()?;
                let offset_flags = read_u16(fragment, 2)?;
                let offset = usize::from(offset_flags & 0xfff8);
                let more = offset_flags & 1 != 0;
                let unfragmentable_ext_len = payload_offset.saturating_sub(40);
                payload_offset += fragment.len();
                let (next, skipped) = if offset == 0 && !more {
                    ipv6_fragmentable_header(fragment[0], raw.get(payload_offset..total_len)?)?
                } else {
                    (fragment[0], 0)
                };
                return Some((
                    next,
                    payload_offset + skipped,
                    offset,
                    more,
                    read_u32(fragment, 4)?,
                    unfragmentable_ext_len,
                ));
            }
            _ => return Some((protocol, payload_offset, 0, false, 0, payload_offset.saturating_sub(40))),
        }
    }
    // The successor of the eighth extension can already be an upper-layer protocol.
    (!matches!(protocol, 0 | 43 | 44 | 60))
        .then_some((protocol, payload_offset, 0, false, 0, payload_offset.saturating_sub(40)))
}

#[must_use]
pub fn write_ip_header_bytes(out: &mut BytesMut, header: &IpHeader, payload_len: usize) -> Option<usize> {
    match (header.source, header.destination) {
        (IpAddress::V4(source), IpAddress::V4(destination)) => {
            out.extend_from_slice(&encode_ipv4_header(header, payload_len, source, destination)?);
            Some(20)
        }
        (IpAddress::V6(source), IpAddress::V6(destination)) => {
            out.extend_from_slice(&encode_ipv6_header(header, payload_len, source, destination)?);
            Some(40)
        }
        _ => None,
    }
}

fn encode_ipv4_header(header: &IpHeader, payload_len: usize, source: [u8; 4], destination: [u8; 4]) -> Option<[u8; 20]> {
    let total = u16::try_from(20_usize.checked_add(payload_len)?).ok()?;
    let id = u16::try_from(header.identification & 0xffff).ok()?;
    let flags = if header.dont_fragment { 0x4000_u16 } else { 0 };
    let mut bytes = [0_u8; 20];
    bytes[..2].copy_from_slice(&[0x45, header.traffic_class]);
    bytes[2..4].copy_from_slice(&total.to_be_bytes());
    bytes[4..6].copy_from_slice(&id.to_be_bytes());
    bytes[6..8].copy_from_slice(&flags.to_be_bytes());
    bytes[8..10].copy_from_slice(&[header.hop_limit, header.protocol]);
    bytes[12..16].copy_from_slice(&source);
    bytes[16..20].copy_from_slice(&destination);
    let checksum = checksum_bytes(&bytes);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    Some(bytes)
}

fn encode_ipv6_header(header: &IpHeader, payload_len: usize, source: [u8; 16], destination: [u8; 16]) -> Option<[u8; 40]> {
    let length = u16::try_from(payload_len).ok()?;
    let first = 0x6000_0000_u32
        | (u32::from(header.traffic_class) << 20)
        | (header.flow_label & 0x000f_ffff);
    let mut bytes = [0_u8; 40];
    bytes[..4].copy_from_slice(&first.to_be_bytes());
    bytes[4..6].copy_from_slice(&length.to_be_bytes());
    bytes[6..8].copy_from_slice(&[header.protocol, header.hop_limit]);
    bytes[8..24].copy_from_slice(&source);
    bytes[24..40].copy_from_slice(&destination);
    Some(bytes)
}

#[must_use]
pub fn write_ip_packet(header: &IpHeader, payload: &[u8]) -> Option<Vec<u8>> {
    match (header.source, header.destination) {
        (IpAddress::V4(source), IpAddress::V4(destination)) => {
            let bytes = encode_ipv4_header(header, payload.len(), source, destination)?;
            let mut out = Vec::with_capacity(20_usize.checked_add(payload.len())?);
            out.extend_from_slice(&bytes);
            out.extend_from_slice(payload);
            Some(out)
        }
        (IpAddress::V6(source), IpAddress::V6(destination)) => {
            let bytes = encode_ipv6_header(header, payload.len(), source, destination)?;
            let mut out = Vec::with_capacity(40_usize.checked_add(payload.len())?);
            out.extend_from_slice(&bytes);
            out.extend_from_slice(payload);
            Some(out)
        }
        _ => None,
    }
}

#[must_use]
pub fn write_ipv4_fragment(
    source: [u8; 4],
    destination: [u8; 4],
    identification: u16,
    protocol: u8,
    fragment_offset: usize,
    more_fragments: bool,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if !fragment_offset.is_multiple_of(8) {
        return None;
    }
    let offset_units = u16::try_from(fragment_offset / 8).ok()?;
    if offset_units > 0x1fff {
        return None;
    }
    let total = u16::try_from(20_usize.checked_add(payload.len())?).ok()?;
    let mut out = Vec::with_capacity(usize::from(total));
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&identification.to_be_bytes());
    let flags = (if more_fragments { 0x2000 } else { 0 }) | offset_units;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[64, protocol, 0, 0]);
    out.extend_from_slice(&source);
    out.extend_from_slice(&destination);
    let checksum = checksum_bytes(&out);
    out.get_mut(10..12)?.copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

#[must_use]
pub fn write_ipv6_fragment(
    source: [u8; 16],
    destination: [u8; 16],
    identification: u32,
    protocol: u8,
    fragment_offset: usize,
    more_fragments: bool,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if !fragment_offset.is_multiple_of(8) {
        return None;
    }
    let offset_units = u16::try_from(fragment_offset / 8).ok()?;
    if offset_units > 0x1fff {
        return None;
    }
    let payload_len = u16::try_from(8_usize.checked_add(payload.len())?).ok()?;
    let mut out = Vec::with_capacity(48 + payload.len());
    out.extend_from_slice(&0x6000_0000_u32.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&[44, 64]);
    out.extend_from_slice(&source);
    out.extend_from_slice(&destination);
    out.extend_from_slice(&[protocol, 0]);
    let offset_flags = (offset_units << 3) | u16::from(more_fragments);
    out.extend_from_slice(&offset_flags.to_be_bytes());
    out.extend_from_slice(&identification.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

#[must_use]
pub fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(read_array(bytes, offset)?))
}

#[must_use]
pub fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(read_array(bytes, offset)?))
}

#[must_use]
pub fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    <[u8; N]>::try_from(bytes.get(offset..end)?).ok()
}
