// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::checksum::{checksum_bytes, checksum_with_pseudo_header, pseudo_header_checksum, transport_checksum};
use super::ip::{IpAddress, IpHeader, IpPacket, ipv6_extension_header, read_array, read_u16, read_u32, write_ip_header_bytes};
use crate::tcp::SeqNum;
use bytes::{Bytes, BytesMut};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpFlags(pub u16);

impl TcpFlags {
    pub const FIN: Self = Self(0x001);
    pub const SYN: Self = Self(0x002);
    pub const RST: Self = Self(0x004);
    pub const PSH: Self = Self(0x008);
    pub const ACK: Self = Self(0x010);
    pub const ECE: Self = Self(0x040);
    pub const CWR: Self = Self(0x080);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct TcpSegment<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub urgent_pointer: u16,
    pub options: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    #[must_use]
    pub fn parse(source: IpAddress, destination: IpAddress, bytes: &'a [u8], verify_checksum: bool) -> Option<Self> {
        ip_header_len_for_transport(source, destination, bytes.len())?;
        let fixed = bytes.first_chunk::<20>()?;
        let header_len = usize::from(fixed[12] >> 4) * 4;
        let options_len = header_len.checked_sub(20)?;
        let (options, payload) = bytes.get(20..)?.split_at_checked(options_len)?;
        if verify_checksum && transport_checksum(source, destination, 6, bytes) != 0 {
            return None;
        }
        Some(Self {
            source_port: u16::from_be_bytes([fixed[0], fixed[1]]),
            destination_port: u16::from_be_bytes([fixed[2], fixed[3]]),
            sequence: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
            acknowledgment: u32::from_be_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]),
            flags: TcpFlags(u16::from_be_bytes([fixed[12], fixed[13]]) & 0x01ff),
            window: u16::from_be_bytes([fixed[14], fixed[15]]),
            urgent_pointer: u16::from_be_bytes([fixed[18], fixed[19]]),
            options,
            payload,
        })
    }

    #[must_use]
    pub fn option_iter(&self) -> TcpOptionIter<'a> {
        TcpOptionIter::from_bytes(self.options)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SackBlock {
    pub left: u32,
    pub right: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SackBlocks {
    entries: [SackBlock; 4],
    len: usize,
}
impl SackBlocks {
    #[must_use]
    pub const fn new() -> Self { Self { entries: [SackBlock { left: 0, right: 0 }; 4], len: 0 } }
    pub fn push(&mut self, block: SackBlock) -> bool {
        let Some(slot) = self.entries.get_mut(self.len) else { return false };
        *slot = block;
        self.len += 1;
        true
    }
}
impl std::ops::Deref for SackBlocks {
    type Target = [SackBlock];
    fn deref(&self) -> &Self::Target { self.entries.get(..self.len).unwrap_or(&[]) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpOption<'a> {
    End,
    Nop,
    Mss(u16),
    WindowScale(u8),
    SackPermitted,
    Timestamp { value: u32, echo_reply: u32 },
    Sack(&'a [u8]),
    Unknown { kind: u8, data: &'a [u8] },
}

#[derive(Clone, Debug)]
pub struct TcpOptionIter<'a> {
    bytes: &'a [u8],
    position: usize,
    valid: bool,
    ended: bool,
}

impl<'a> TcpOptionIter<'a> {
    pub(crate) const fn from_bytes(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0, valid: true, ended: false }
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.valid
    }
}

impl<'a> Iterator for TcpOptionIter<'a> {
    type Item = TcpOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended || !self.valid {
            return None;
        }
        let kind = *self.bytes.get(self.position)?;
        match kind {
            0 => {
                self.ended = true;
                Some(TcpOption::End)
            }
            1 => {
                self.position += 1;
                Some(TcpOption::Nop)
            }
            _ => {
                let Some(&length_byte) = self.bytes.get(self.position + 1) else {
                    self.valid = false;
                    return None;
                };
                let length = usize::from(length_byte);
                if length < 2 {
                    self.valid = false;
                    return None;
                }
                let end = match self.position.checked_add(length) {
                    Some(end) if end <= self.bytes.len() => end,
                    _ => {
                        self.valid = false;
                        return None;
                    }
                };
                let data = self.bytes.get(self.position + 2..end)?;
                self.position = end;
                match (kind, data.len()) {
                    (2, 2) => Some(TcpOption::Mss(u16::from_be_bytes(read_array(data, 0)?))),
                    (3, 1) => Some(TcpOption::WindowScale(*data.first()?)),
                    (4, 0) => Some(TcpOption::SackPermitted),
                    (5, length) if length % 8 == 0 => Some(TcpOption::Sack(data)),
                    (8, 8) => Some(TcpOption::Timestamp {
                        value: read_u32(data, 0)?,
                        echo_reply: read_u32(data, 4)?,
                    }),
                    _ => Some(TcpOption::Unknown { kind, data }),
                }
            }
        }
    }
}

#[must_use]
pub fn decode_sack_blocks(mut bytes: &[u8], output: &mut SackBlocks) -> bool {
    *output = SackBlocks::new();
    if !bytes.len().is_multiple_of(8) {
        return false;
    }
    while !bytes.is_empty() {
        let (Some(left), Some(right)) = (read_u32(bytes, 0), read_u32(bytes, 4)) else {
            return false;
        };
        // A half-space interval has no defined serial direction.
        if SeqNum(right).wrapping_diff(SeqNum(left)) <= 0 {
            return false;
        }
        if !output.push(SackBlock { left, right }) { return false; }
        bytes = match bytes.get(8..) {
            Some(rest) => rest,
            None => return false,
        };
    }
    bytes.is_empty()
}

#[derive(Clone, Copy, Debug)]
pub struct TcpWrite<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub urgent_pointer: u16,
    pub options: &'a [u8],
    pub payload: &'a [u8],
}

#[must_use]
pub fn write_tcp(source: IpAddress, destination: IpAddress, write: &TcpWrite<'_>) -> Option<Vec<u8>> {
    let header = tcp_fixed_header(write)?;
    let length = header.len().checked_add(write.options.len())?.checked_add(write.payload.len())?;
    ip_header_len_for_transport(source, destination, length)?;
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(&header);
    out.extend_from_slice(write.options);
    out.extend_from_slice(write.payload);
    let checksum = transport_checksum(source, destination, 6, &out);
    out.get_mut(16..18)?.copy_from_slice(&checksum.to_be_bytes());
    Some(out)
}

fn tcp_fixed_header(write: &TcpWrite<'_>) -> Option<[u8; 20]> {
    // The public flag value must fit the same nine control bits returned by the parser.
    if write.flags.0 & !0x01ff != 0 || write.options.len() > 40 || !write.options.len().is_multiple_of(4) {
        return None;
    }
    let offset = u16::try_from((20 + write.options.len()) / 4).ok()?;
    let mut header = [0; 20];
    header[0..2].copy_from_slice(&write.source_port.to_be_bytes());
    header[2..4].copy_from_slice(&write.destination_port.to_be_bytes());
    header[4..8].copy_from_slice(&write.sequence.to_be_bytes());
    header[8..12].copy_from_slice(&write.acknowledgment.to_be_bytes());
    header[12..14].copy_from_slice(&((offset << 12) | write.flags.0).to_be_bytes());
    header[14..16].copy_from_slice(&write.window.to_be_bytes());
    header[18..20].copy_from_slice(&write.urgent_pointer.to_be_bytes());
    Some(header)
}

#[derive(Clone, Copy, Debug)]
pub struct UdpDatagram<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    #[must_use]
    pub fn parse(source: IpAddress, destination: IpAddress, bytes: &'a [u8], verify_checksum: bool) -> Option<Self> {
        let fixed = bytes.first_chunk::<8>()?;
        let length = usize::from(u16::from_be_bytes([fixed[4], fixed[5]]));
        ip_header_len_for_transport(source, destination, length)?;
        let datagram = bytes.get(..length)?;
        let payload = datagram.get(8..)?;
        if verify_checksum {
            let checksum = u16::from_be_bytes([fixed[6], fixed[7]]);
            if checksum == 0 {
                if matches!(source, IpAddress::V6(_)) { return None; }
            } else if transport_checksum(source, destination, 17, datagram) != 0 {
                return None;
            }
        }
        Some(Self {
            source_port: u16::from_be_bytes([fixed[0], fixed[1]]),
            destination_port: u16::from_be_bytes([fixed[2], fixed[3]]),
            payload,
        })
    }
}

fn udp_checksum(source: IpAddress, destination: IpAddress, bytes: &[u8]) -> u16 {
    nonzero_udp_checksum(transport_checksum(source, destination, 17, bytes))
}

fn nonzero_udp_checksum(checksum: u16) -> u16 {
    if checksum == 0 { u16::MAX } else { checksum }
}

fn udp_fixed_header(source_port: u16, destination_port: u16, length: u16) -> [u8; 8] {
    let mut header = [0; 8];
    header[0..2].copy_from_slice(&source_port.to_be_bytes());
    header[2..4].copy_from_slice(&destination_port.to_be_bytes());
    header[4..6].copy_from_slice(&length.to_be_bytes());
    header
}

#[must_use]
pub fn write_udp(source: IpAddress, destination: IpAddress, source_port: u16, destination_port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(8_usize.checked_add(payload.len())?).ok()?;
    ip_header_len_for_transport(source, destination, usize::from(length))?;
    let mut out = Vec::with_capacity(usize::from(length));
    out.extend_from_slice(&udp_fixed_header(source_port, destination_port, length));
    out.extend_from_slice(payload);
    let checksum = udp_checksum(source, destination, &out);
    out.get_mut(6..8)?.copy_from_slice(&checksum.to_be_bytes());
    Some(out)
}

#[derive(Clone, Copy, Debug)]
pub struct IcmpMessage<'a> {
    pub message_type: u8,
    pub code: u8,
    /// The first four bytes after the checksum, or zero for short RFC 4286 messages.
    /// For short MPL Control and RPL DIS messages, see [`icmpv6_control_fields`].
    pub rest_of_header: [u8; 4],
    /// Empty for IPv6 MRD, whose fixed fields are carried above.
    pub body: &'a [u8],
}

impl<'a> IcmpMessage<'a> {
    #[must_use]
    pub fn parse(source: IpAddress, destination: IpAddress, bytes: &'a [u8], verify_checksum: bool) -> Option<Self> {
        ip_header_len_for_transport(source, destination, bytes.len())?;
        let message_type = *bytes.first()?;
        let code = *bytes.get(1)?;
        let after_checksum = bytes.get(4..)?;
        let (rest_of_header, payload) = if matches!(source, IpAddress::V6(_)) && matches!(message_type, 152 | 153) {
            ([0; 4], &[][..])
        } else if matches!(source, IpAddress::V6(_)) && matches!((message_type, code), (155 | 159, 0)) {
            icmpv6_control_fields(message_type, code, after_checksum)?
        } else {
            (*after_checksum.first_chunk::<4>()?, after_checksum.get(4..)?)
        };
        if verify_checksum && icmp_checksum(source, destination, bytes) != 0 { return None; }
        // RFC 4286 section 2: verify the complete checksum before ignoring
        // any data beyond the fixed message format of an IPv6 MRD message.
        let body = if matches!(source, IpAddress::V6(_)) && matches!(message_type, 151..=153) { &[] } else { payload };
        Some(Self {
            message_type,
            code,
            rest_of_header,
            body,
        })
    }

    #[must_use]
    pub fn packet_too_big_mtu(&self) -> Option<u32> {
        match (self.message_type, self.code) {
            (3, 4) => read_u16(&self.rest_of_header, 2).map(u32::from),
            (2, 0) => Some(u32::from_be_bytes(self.rest_of_header)),
            _ => None,
        }
    }
}

fn icmp_checksum(source: IpAddress, destination: IpAddress, bytes: &[u8]) -> u16 {
    match source {
        IpAddress::V4(_) => checksum_bytes(bytes),
        IpAddress::V6(_) => transport_checksum(source, destination, 58, bytes),
    }
}

fn ip_header_len_for_transport(source: IpAddress, destination: IpAddress, transport_len: usize) -> Option<usize> {
    match (source, destination) {
        (IpAddress::V4(_), IpAddress::V4(_)) if transport_len <= usize::from(u16::MAX) - 20 => Some(20),
        (IpAddress::V6(_), IpAddress::V6(_)) if u16::try_from(transport_len).is_ok() => Some(40),
        _ => None,
    }
}

pub(crate) fn icmp_packet_lengths(source: IpAddress, destination: IpAddress, body_len: usize) -> Option<(usize, usize)> {
    let icmp_len = 8_usize.checked_add(body_len)?;
    Some((ip_header_len_for_transport(source, destination, icmp_len)?, icmp_len))
}

#[must_use]
pub fn write_icmp(source: IpAddress, destination: IpAddress, message_type: u8, code: u8, rest_of_header: [u8; 4], body: &[u8]) -> Option<Vec<u8>> {
    let tail = icmp_header_tail(source, message_type, code, &rest_of_header, body.len())?;
    let icmp_len = (4 + tail.len()).checked_add(body.len())?;
    ip_header_len_for_transport(source, destination, icmp_len)?;
    let mut out = Vec::with_capacity(icmp_len);
    out.extend_from_slice(&[message_type, code, 0, 0]);
    out.extend_from_slice(tail);
    out.extend_from_slice(body);
    let checksum = icmp_checksum(source, destination, &out);
    out.get_mut(2..4)?.copy_from_slice(&checksum.to_be_bytes());
    Some(out)
}


pub(crate) const STANDARD_SLAB_BYTES: usize = 64 * 1024;

fn prepare_slab(slab: &mut BytesMut, required: usize, preferred: impl FnOnce() -> usize) {
    slab.clear();
    if slab.capacity() < required {
        slab.reserve(preferred().max(required));
    }
}

#[must_use]
pub fn write_ip_tcp_packet_into_slab(slab: &mut BytesMut, header: &IpHeader, write: &TcpWrite<'_>) -> Option<Bytes> {
    let pseudo_header_base = pseudo_header_checksum(header.source, header.destination, 6, 0);
    write_ip_tcp_packet_into_slab_with_reserve(slab, header, write, pseudo_header_base, || STANDARD_SLAB_BYTES)
}

pub(crate) fn write_ip_tcp_packet_into_slab_with_reserve(slab: &mut BytesMut, header: &IpHeader, write: &TcpWrite<'_>,
    pseudo_header_base: u32, reserve: impl FnOnce() -> usize,
) -> Option<Bytes> {
    let tcp_header = tcp_fixed_header(write)?;
    let tcp_len = 20_usize.checked_add(write.options.len())?.checked_add(write.payload.len())?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, tcp_len)?;
    prepare_slab(slab, ip_len.checked_add(tcp_len)?, reserve);
    let ip_len = write_ip_header_bytes(slab, header, tcp_len)?;
    write_tcp_fields(slab, pseudo_header_base, write, &tcp_header, ip_len)?;
    Some(slab.split().freeze())
}

/// Encodes a valid wire header while leaving the existing TCP payload in its original buffer.
pub(crate) fn write_ip_tcp_prefix_into_slab(
    slab: &mut BytesMut, header: &IpHeader, write: &TcpWrite<'_>, pseudo_header_base: u32,
    reserve: impl FnOnce() -> usize,
) -> Option<Bytes> {
    let tcp_header = tcp_fixed_header(write)?;
    let tcp_header_len = tcp_header.len() + write.options.len();
    let tcp_len = u16::try_from(tcp_header_len.checked_add(write.payload.len())?).ok()?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, usize::from(tcp_len))?;
    prepare_slab(slab, ip_len + tcp_header_len, reserve);
    write_ip_tcp_prefix_fields(slab, header, write, &tcp_header, tcp_len, pseudo_header_base)?;
    Some(slab.split().freeze())
}

/// Encodes a valid wire header into an exact-capacity buffer without promoting a
/// temporary `BytesMut` through `split()`, avoiding the extra shared-header allocation on mobile.
pub(crate) fn write_ip_tcp_prefix_with_base(
    header: &IpHeader, write: &TcpWrite<'_>, pseudo_header_base: u32,
) -> Option<Bytes> {
    let tcp_header = tcp_fixed_header(write)?;
    let tcp_header_len = tcp_header.len() + write.options.len();
    let tcp_len = u16::try_from(tcp_header_len.checked_add(write.payload.len())?).ok()?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, usize::from(tcp_len))?;
    let mut out = BytesMut::with_capacity(ip_len + tcp_header_len);
    write_ip_tcp_prefix_fields(&mut out, header, write, &tcp_header, tcp_len, pseudo_header_base)?;
    Some(out.freeze())
}

fn write_ip_tcp_prefix_fields(
    out: &mut BytesMut, header: &IpHeader, write: &TcpWrite<'_>, tcp_header: &[u8; 20],
    tcp_len: u16, pseudo_header_base: u32,
) -> Option<()> {
    let ip_len = write_ip_header_bytes(out, header, usize::from(tcp_len))?;
    out.extend_from_slice(tcp_header);
    out.extend_from_slice(write.options);
    // The TCP header and its options end on a word boundary.
    let header_sum = !checksum_with_pseudo_header(pseudo_header_base + u32::from(tcp_len), &out[ip_len..]);
    let checksum = checksum_with_pseudo_header(u32::from(header_sum), write.payload);
    out[ip_len + 16..ip_len + 18].copy_from_slice(&checksum.to_be_bytes());
    Some(())
}

pub(crate) fn join_ip_tcp_packet(
    slab: &mut BytesMut, prefix: &[u8], payload: &[u8], reserve: impl FnOnce() -> usize,
) -> Bytes {
    prepare_slab(slab, prefix.len() + payload.len(), reserve);
    slab.extend_from_slice(prefix);
    slab.extend_from_slice(payload);
    slab.split().freeze()
}

#[must_use]
pub fn write_ip_tcp_packet(header: &IpHeader, write: &TcpWrite<'_>) -> Option<Bytes> {
    let pseudo_header_base = pseudo_header_checksum(header.source, header.destination, 6, 0);
    write_ip_tcp_packet_with_base(header, write, pseudo_header_base)
}

pub(crate) fn write_ip_tcp_packet_with_base(header: &IpHeader, write: &TcpWrite<'_>, pseudo_header_base: u32) -> Option<Bytes> {
    let tcp_header = tcp_fixed_header(write)?;
    let tcp_len = 20_usize.checked_add(write.options.len())?.checked_add(write.payload.len())?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, tcp_len)?;
    let mut out = BytesMut::with_capacity(ip_len.checked_add(tcp_len)?);
    let ip_len = write_ip_header_bytes(&mut out, header, tcp_len)?;
    write_tcp_fields(&mut out, pseudo_header_base, write, &tcp_header, ip_len)?;
    Some(out.freeze())
}

fn write_tcp_fields(out: &mut BytesMut, pseudo_header_base: u32, write: &TcpWrite<'_>, tcp_header: &[u8; 20], ip_len: usize) -> Option<()> {
    out.extend_from_slice(tcp_header);
    out.extend_from_slice(write.options);
    out.extend_from_slice(write.payload);
    let packet = out.get(ip_len..)?;
    // The IP encoder bounds both families' lengths to 16 bits.
    let length = u16::try_from(packet.len()).ok()?;
    let checksum = checksum_with_pseudo_header(pseudo_header_base + u32::from(length), packet);
    out.get_mut(ip_len + 16..ip_len + 18)?.copy_from_slice(&checksum.to_be_bytes());
    Some(())
}

#[must_use]
pub fn write_udp_ip_packet_into_slab(slab: &mut BytesMut, header: &IpHeader, source_port: u16, destination_port: u16, payload: &[u8]) -> Option<Bytes> {
    write_udp_ip_packet_into_sized_slab(slab, header, source_port, destination_port, payload, STANDARD_SLAB_BYTES, None)
}

pub(crate) fn write_udp_ip_packet_into_sized_slab(slab: &mut BytesMut, header: &IpHeader, source_port: u16,
    destination_port: u16, payload: &[u8], reserve: usize, checksum_base: Option<u32>,
) -> Option<Bytes> {
    let udp_len = 8_usize.checked_add(payload.len())?;
    let length = u16::try_from(udp_len).ok()?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, udp_len)?;
    prepare_slab(slab, ip_len.checked_add(udp_len)?, || reserve);
    let ip_len = write_ip_header_bytes(slab, header, udp_len)?;
    slab.extend_from_slice(&udp_fixed_header(source_port, destination_port, length));
    slab.extend_from_slice(payload);
    let datagram = slab.get(ip_len..)?;
    let checksum = checksum_base.map_or_else(
        || udp_checksum(header.source, header.destination, datagram),
        |base| nonzero_udp_checksum(checksum_with_pseudo_header(base + u32::from(length), datagram)),
    );
    slab.get_mut(ip_len + 6..ip_len + 8)?.copy_from_slice(&checksum.to_be_bytes());
    Some(slab.split().freeze())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpUnreachableKind {
    Net,
    Host,
    Protocol,
    Port,
    AdminProhibited,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IcmpReplySpec {
    pub source: IpAddress,
    pub destination: IpAddress,
    pub message_type: u8,
    pub code: u8,
    pub rest_of_header: [u8; 4],
    pub body: Vec<u8>,
}

/// Builds an `ICMPv4` or `ICMPv6` Echo Reply spec from a captured Echo Request.
/// Returns `None` for non-Echo messages, unusable addresses, or bodies beyond the IP length limit.
#[must_use]
pub fn build_icmp_echo_reply(
    source: IpAddress,
    destination: IpAddress,
    message_type: u8,
    code: u8,
    rest_of_header: [u8; 4],
    body: &[u8],
) -> Option<IcmpReplySpec> {
    if source.is_unspecified()
        || source.is_multicast_or_limited_broadcast()
        || destination.is_unspecified()
        || destination.is_multicast_or_limited_broadcast()
        || source.version() != destination.version()
    {
        return None;
    }
    icmp_packet_lengths(source, destination, body.len())?;
    let reply_type = match (source, message_type, code) {
        (IpAddress::V4(_), 8, 0) => 0,
        (IpAddress::V6(_), 128, 0) => 129,
        _ => return None,
    };
    Some(IcmpReplySpec {
        source: destination,
        destination: source,
        message_type: reply_type,
        code: 0,
        rest_of_header,
        body: body.to_vec(),
    })
}

/// Builds an RFC 792 / RFC 4443 ICMP Destination Unreachable reply quoting the
/// offending IP packet. Rejects non-first fragments, unusable addresses, and
/// ICMP error messages to prevent amplification/reflection loops.
#[must_use]
pub fn build_icmp_unreachable_reply(
    original_ip_packet: &[u8],
    kind: IcmpUnreachableKind,
) -> Option<IcmpReplySpec> {
    let packet = IpPacket::parse(original_ip_packet)?;
    if packet.fragment_offset != 0 {
        return None;
    }
    let src = packet.header.source;
    let dst = packet.header.destination;
    if src.is_unspecified()
        || matches!(src, IpAddress::V4([0 | 127 | 240..=255, ..]))
        || src.is_multicast_or_limited_broadcast()
        || dst.is_unspecified()
        || dst.is_multicast_or_limited_broadcast()
    {
        return None;
    }
    match src {
        IpAddress::V4(_) => {
            if packet.header.protocol == 1
                && packet.payload.first().is_none_or(|&t| matches!(t, 3 | 4 | 5 | 11 | 12))
            {
                return None;
            }
            let total_len = usize::from(read_u16(original_ip_packet, 2)?).min(original_ip_packet.len());
            let ihl = usize::from(*original_ip_packet.first()? & 0x0f) * 4;
            let quote_len = ihl.saturating_add(8).min(total_len);
            let code = match kind {
                IcmpUnreachableKind::Net => 0,
                IcmpUnreachableKind::Host => 1,
                IcmpUnreachableKind::Protocol => 2,
                IcmpUnreachableKind::Port => 3,
                IcmpUnreachableKind::AdminProhibited => 13,
            };
            Some(IcmpReplySpec {
                source: dst,
                destination: src,
                message_type: 3,
                code,
                rest_of_header: [0; 4],
                body: original_ip_packet.get(..quote_len)?.to_vec(),
            })
        }
        IpAddress::V6(_) => {
            let total_len = 40 + usize::from(read_u16(original_ip_packet, 4)?);
            let (protocol, pointer, upper_payload) = ipv6_invoking_header(original_ip_packet.get(..total_len)?)?;
            // RFC 4443 §2.4(e) also excludes Neighbor Discovery Redirects.
            if (protocol == 58 && upper_payload.first().is_none_or(|&t| t < 128 || t == 137))
                || (protocol == 59 && kind == IcmpUnreachableKind::Protocol)
            {
                return None;
            }
            // RFC 4443 §2.4: keep total ICMPv6 error packet <= IPv6 min MTU (1280 B).
            let quote_len = total_len.min(1_280 - 48);
            let (message_type, code, rest_of_header) = match kind {
                IcmpUnreachableKind::Net => (1, 0, [0; 4]),
                IcmpUnreachableKind::AdminProhibited => (1, 1, [0; 4]),
                IcmpUnreachableKind::Host => (1, 3, [0; 4]),
                IcmpUnreachableKind::Port => (1, 4, [0; 4]),
                IcmpUnreachableKind::Protocol => (4, 1, u32::try_from(pointer).ok()?.to_be_bytes()),
            };
            Some(IcmpReplySpec {
                source: dst,
                destination: src,
                message_type,
                code,
                rest_of_header,
                body: original_ip_packet.get(..quote_len)?.to_vec(),
            })
        }
    }
}

// The first fragment can contain a final Destination Options header. Inspect its
// successor as well before deciding which ICMP messages are eligible for errors.
fn ipv6_invoking_header(packet: &[u8]) -> Option<(u8, usize, &[u8])> {
    let mut pointer = 6;
    let mut pos = 40;
    // Match the separate pre-Fragment and post-Fragment traversal budgets.
    // The pre-stage includes Fragment; the final iteration resolves the upper protocol.
    let mut headers_left = 8;
    let mut fragment_seen = false;
    for _ in 0..=16 {
        let next = *packet.get(pointer)?;
        let remaining = packet.get(pos..)?;
        let length = match next {
            0 if pos != 40 => return None,
            0 | 43 | 60 => {
                if headers_left == 0 { return None; }
                let (_, span) = ipv6_extension_header(next, remaining)?;
                if span == 0 { return None; }
                headers_left -= 1;
                span
            }
            44 if read_u16(remaining, 2)? & 0xfff8 == 0 => {
                if headers_left == 0 { return None; }
                if fragment_seen {
                    headers_left -= 1;
                } else {
                    fragment_seen = true;
                    headers_left = 8;
                }
                8
            }
            44 => return None,
            _ => return Some((next, pointer, remaining)),
        };
        if length > remaining.len() { return None; }
        pointer = pos;
        pos += length;
    }
    None
}

pub(crate) struct FragmentedUdpParams<'a> {
    pub(crate) header: &'a IpHeader,
    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
    pub(crate) mtu: usize,
    pub(crate) ipv6_frag_id: u32,
    pub(crate) checksum_base: Option<u32>,
}

/// Computes how many IP fragments are required for a UDP datagram of `payload_len`.
/// Returns `None` if the datagram exceeds IP/UDP wire limits, or exceeds `mtu` when
/// `fragment_oversized` is false, or `mtu` is too small to carry a valid fragment.
#[must_use]
pub fn udp_fragment_count(
    source: IpAddress,
    payload_len: usize,
    mtu: Option<u16>,
    fragment_oversized: bool,
) -> Option<usize> {
    let udp_len = 8_usize.checked_add(payload_len)?;
    let _ = u16::try_from(udp_len).ok()?;
    let (ip_header, max_wire) = match source {
        IpAddress::V4(_) => (20_usize, usize::from(u16::MAX)),
        IpAddress::V6(_) => (40_usize, 40_usize + usize::from(u16::MAX)),
    };
    let wire_len = ip_header.checked_add(udp_len)?;
    if wire_len > max_wire {
        return None;
    }
    let Some(mtu) = mtu.map(usize::from) else {
        return Some(1);
    };
    if wire_len <= mtu {
        return Some(1);
    }
    if !fragment_oversized {
        return None;
    }
    let frag_header = match source {
        IpAddress::V4(_) => 20_usize,
        IpAddress::V6(_) => 48_usize,
    };
    let final_capacity = mtu.checked_sub(frag_header)?;
    let aligned_capacity = final_capacity & !7;
    if aligned_capacity < 8 {
        return None;
    }
    // Only fragments followed by another offset must end on an 8-byte boundary.
    Some(1 + (udp_len - final_capacity).div_ceil(aligned_capacity))
}

pub(crate) fn write_fragmented_udp_ip_packets(
    params: &FragmentedUdpParams<'_>,
    payload: &[u8],
    out: &mut Vec<Bytes>,
) -> Option<()> {
    let header = params.header;
    let udp_len = 8_usize.checked_add(payload.len())?;
    let length = u16::try_from(udp_len).ok()?;
    let _ = ip_header_len_for_transport(header.source, header.destination, udp_len)?;
    let mut udp_hdr = udp_fixed_header(params.source_port, params.destination_port, length);
    let base = params
        .checksum_base
        .unwrap_or_else(|| pseudo_header_checksum(header.source, header.destination, 17, 0));
    let header_sum = !checksum_with_pseudo_header(base + u32::from(length), &udp_hdr);
    let checksum = nonzero_udp_checksum(checksum_with_pseudo_header(u32::from(header_sum), payload));
    udp_hdr[6..8].copy_from_slice(&checksum.to_be_bytes());

    match (header.source, header.destination) {
        (IpAddress::V4(src), IpAddress::V4(dst)) => {
            let final_capacity = params.mtu.checked_sub(20)?;
            let aligned_capacity = final_capacity & !7;
            if aligned_capacity < 8 {
                return None;
            }
            let id = u16::try_from(header.identification & 0xffff).unwrap_or(0);
            let mut offset = 0_usize;
            while offset < udp_len {
                let remaining = udp_len - offset;
                let more = remaining > final_capacity;
                let frag_len = if more { aligned_capacity } else { remaining };
                let offset_units = u16::try_from(offset / 8).ok()?;
                if offset_units > 0x1fff {
                    return None;
                }
                let total = u16::try_from(20_usize.checked_add(frag_len)?).ok()?;
                // Each fragment has its own lease and can outlive all the others.
                let mut frame = BytesMut::with_capacity(usize::from(total));
                frame.extend_from_slice(&[0x45, header.traffic_class]);
                frame.extend_from_slice(&total.to_be_bytes());
                frame.extend_from_slice(&id.to_be_bytes());
                let flags_offset = (if more { 0x2000_u16 } else { 0 }) | offset_units;
                frame.extend_from_slice(&flags_offset.to_be_bytes());
                frame.extend_from_slice(&[header.hop_limit, 17, 0, 0]);
                frame.extend_from_slice(&src);
                frame.extend_from_slice(&dst);
                let ip_csum = checksum_bytes(frame.get(..20)?);
                frame.get_mut(10..12)?.copy_from_slice(&ip_csum.to_be_bytes());
                if offset == 0 {
                    frame.extend_from_slice(&udp_hdr);
                    let tail = frag_len - 8;
                    frame.extend_from_slice(payload.get(..tail)?);
                } else {
                    let start = offset - 8;
                    frame.extend_from_slice(payload.get(start..start + frag_len)?);
                }
                out.push(frame.freeze());
                offset += frag_len;
            }
            Some(())
        }
        (IpAddress::V6(src), IpAddress::V6(dst)) => {
            let final_capacity = params.mtu.checked_sub(48)?;
            let aligned_capacity = final_capacity & !7;
            if aligned_capacity < 8 {
                return None;
            }
            let first_word = 0x6000_0000_u32
                | (u32::from(header.traffic_class) << 20)
                | (header.flow_label & 0x000f_ffff);
            let mut offset = 0_usize;
            while offset < udp_len {
                let remaining = udp_len - offset;
                let more = remaining > final_capacity;
                let frag_len = if more { aligned_capacity } else { remaining };
                let offset_units = u16::try_from(offset / 8).ok()?;
                if offset_units > 0x1fff {
                    return None;
                }
                let ipv6_payload_len = u16::try_from(8_usize.checked_add(frag_len)?).ok()?;
                let mut frame = BytesMut::with_capacity(48_usize.checked_add(frag_len)?);
                frame.extend_from_slice(&first_word.to_be_bytes());
                frame.extend_from_slice(&ipv6_payload_len.to_be_bytes());
                frame.extend_from_slice(&[44, header.hop_limit]);
                frame.extend_from_slice(&src);
                frame.extend_from_slice(&dst);
                frame.extend_from_slice(&[17, 0]);
                let offset_flags = (offset_units << 3) | u16::from(more);
                frame.extend_from_slice(&offset_flags.to_be_bytes());
                frame.extend_from_slice(&params.ipv6_frag_id.to_be_bytes());
                if offset == 0 {
                    frame.extend_from_slice(&udp_hdr);
                    let tail = frag_len - 8;
                    frame.extend_from_slice(payload.get(..tail)?);
                } else {
                    let start = offset - 8;
                    frame.extend_from_slice(payload.get(start..start + frag_len)?);
                }
                out.push(frame.freeze());
                offset += frag_len;
            }
            Some(())
        }
        _ => None,
    }
}

#[must_use]
pub fn write_udp_ip_packet(header: &IpHeader, source_port: u16, destination_port: u16, payload: &[u8]) -> Option<Bytes> {
    write_udp_ip_packet_with_checksum_base(header, source_port, destination_port, payload, None)
}

pub(crate) fn write_udp_ip_packet_with_checksum_base(
    header: &IpHeader, source_port: u16, destination_port: u16, payload: &[u8], checksum_base: Option<u32>,
) -> Option<Bytes> {
    let udp_len = 8_usize.checked_add(payload.len())?;
    let length = u16::try_from(udp_len).ok()?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, udp_len)?;
    let mut out = BytesMut::with_capacity(ip_len.checked_add(udp_len)?);
    let ip_len = write_ip_header_bytes(&mut out, header, udp_len)?;
    out.extend_from_slice(&udp_fixed_header(source_port, destination_port, length));
    out.extend_from_slice(payload);
    let datagram = out.get(ip_len..)?;
    let checksum = checksum_base.map_or_else(
        || udp_checksum(header.source, header.destination, datagram),
        |base| nonzero_udp_checksum(checksum_with_pseudo_header(base + u32::from(length), datagram)),
    );
    out.get_mut(ip_len + 6..ip_len + 8)?.copy_from_slice(&checksum.to_be_bytes());
    Some(out.freeze())
}

#[must_use]
pub fn write_icmp_ip_packet_into_slab(slab: &mut BytesMut, header: &IpHeader, message_type: u8, code: u8, rest_of_header: [u8; 4], body: &[u8]) -> Option<Bytes> {
    let tail = icmp_header_tail(header.source, message_type, code, &rest_of_header, body.len())?;
    let icmp_len = (4 + tail.len()).checked_add(body.len())?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, icmp_len)?;
    prepare_slab(slab, ip_len + icmp_len, || STANDARD_SLAB_BYTES);
    let ip_len = write_ip_header_bytes(slab, header, icmp_len)?;
    slab.extend_from_slice(&[message_type, code, 0, 0]);
    slab.extend_from_slice(tail);
    slab.extend_from_slice(body);
    let checksum = icmp_checksum(header.source, header.destination, slab.get(ip_len..)?);
    slab.get_mut(ip_len + 2..ip_len + 4)?.copy_from_slice(&checksum.to_be_bytes());
    Some(slab.split().freeze())
}

// This prefix cannot start a valid 4–7 byte control body. In MPL it declares a
// 16-byte seed ID and a 63-byte bitmap. In DIS it declares a 255-byte option.
const SHORT_CONTROL_FIELDS: [u8; 4] = [0, 0xff, 0xff, 0xff];

fn short_control_length(message_type: u8, code: u8, len: usize) -> bool {
    matches!((message_type, code, len), (159, 0, 0 | 2 | 3) | (155, 0, 2 | 3))
}

/// Splits bytes following the checksum of an IPv6 MPL Control or unsecured RPL DIS
/// message into the fields accepted by the ICMP send APIs. Four or more bytes
/// retain the normal first-four-bytes and remainder split. A shorter message
/// uses an out-of-band value in `rest_of_header` and keeps all its bytes in
/// `body`. Captured fields can be passed directly back to the sender.
/// Returns `None` for other types/codes, unrepresentable short lengths, or a
/// truncated long form that collides with the short representation. A caller
/// supplying those fields directly to a writer requests the short form.
#[must_use]
pub fn icmpv6_control_fields(message_type: u8, code: u8, after_checksum: &[u8]) -> Option<([u8; 4], &[u8])> {
    if !matches!((message_type, code), (155 | 159, 0)) { return None; }
    if let Some((first, body)) = after_checksum.split_first_chunk::<4>() {
        return (!is_short_icmpv6_control(message_type, code, *first, body.len())).then_some((*first, body));
    }
    short_control_length(message_type, code, after_checksum.len()).then_some((SHORT_CONTROL_FIELDS, after_checksum))
}

/// Returns true if `body` contains every byte after the checksum in the short
/// representation returned by [`icmpv6_control_fields`]. For a long message,
/// concatenate `rest_of_header` and `body` to recover the original bytes.
#[must_use]
pub fn is_short_icmpv6_control(message_type: u8, code: u8, rest_of_header: [u8; 4], body_len: usize) -> bool {
    rest_of_header == SHORT_CONTROL_FIELDS && short_control_length(message_type, code, body_len)
}

fn icmp_header_tail(source: IpAddress, message_type: u8, code: u8, rest: &[u8; 4], body_len: usize) -> Option<&[u8]> {
    if matches!(source, IpAddress::V6(_)) && is_short_icmpv6_control(message_type, code, *rest, body_len) { return Some(&[]); }
    if matches!(source, IpAddress::V6(_)) && matches!(message_type, 152 | 153) {
        // RFC 4286 Solicitations and Terminations end after the checksum.
        return (*rest == [0; 4] && body_len == 0).then_some(&[]);
    }
    Some(rest)
}

/// Additional bytes above the standard IP + eight-byte ICMP header allowance.
/// Includes the Router Alert and the four-byte RFC 4286 message format when applicable.
#[doc(hidden)]
#[must_use]
pub fn icmp_send_extra_bytes(source: IpAddress, message_type: u8, rest: [u8; 4], body_len: usize) -> Option<usize> {
    if matches!(source, IpAddress::V6(_)) && matches!(message_type, 130..=132 | 143 | 151..=153) {
        return Some(4 + icmp_header_tail(source, message_type, 0, &rest, body_len)?.len());
    }
    Some(0)
}

/// Exact IP packet size for an outgoing ICMP message, including optional Router Alert.
#[doc(hidden)]
#[must_use]
pub fn icmp_send_packet_len(source: IpAddress, message_type: u8, code: u8, rest: [u8; 4], body_len: usize) -> Option<usize> {
    let extra = icmp_send_extra_bytes(source, message_type, rest, body_len)?;
    let base = if matches!(source, IpAddress::V6(_)) && is_short_icmpv6_control(message_type, code, rest, body_len) { 4 } else { 8 };
    let payload = body_len.checked_add(base + extra)?;
    ip_header_len_for_transport(source, source, payload)?.checked_add(payload)
}

#[must_use]
pub fn write_icmp_ip_packet(header: &IpHeader, message_type: u8, code: u8, rest_of_header: [u8; 4], body: &[u8]) -> Option<Bytes> {
    write_icmp_with_hop_options(header, message_type, code, rest_of_header, body, &[])
}

pub(crate) fn write_icmp_with_hop_options(header: &IpHeader, message_type: u8, code: u8,
    rest_of_header: [u8; 4], body: &[u8], hop_options: &[u8],
) -> Option<Bytes> {
    let tail = icmp_header_tail(header.source, message_type, code, &rest_of_header, body.len())?;
    let icmp_len = (4 + tail.len()).checked_add(body.len())?;
    let payload_len = icmp_len.checked_add(hop_options.len())?;
    let ip_len = ip_header_len_for_transport(header.source, header.destination, payload_len)?;
    let mut out = BytesMut::with_capacity(ip_len + payload_len);
    write_ip_header_bytes(&mut out, header, payload_len)?;
    out.extend_from_slice(hop_options);
    let ip_len = out.len();
    out.extend_from_slice(&[message_type, code, 0, 0]);
    out.extend_from_slice(tail);
    out.extend_from_slice(body);
    let checksum = icmp_checksum(header.source, header.destination, out.get(ip_len..)?);
    out.get_mut(ip_len + 2..ip_len + 4)?.copy_from_slice(&checksum.to_be_bytes());
    Some(out.freeze())
}

#[cfg(test)]
mod deferred_tcp_tests {
    use super::*;

    #[test]
    fn transport_writers_agree_on_address_families_and_wire_limits_before_reserving() {
        let v4 = IpAddress::V4([192, 0, 2, 1]);
        let v6 = IpAddress::V6([1; 16]);
        let data = vec![0x42; 65_536];
        let tcp = TcpWrite {
            source_port: 1234, destination_port: 80, sequence: 0, acknowledgment: 0,
            flags: TcpFlags::ACK, window: 4096, urgent_pointer: 0, options: &[], payload: &[],
        };
        let mut slab = BytesMut::new();
        for (source, destination, tcp_max, udp_max) in [
            (v4, v4, 65_495, 65_507), (v6, v6, 65_515, 65_527),
        ] {
            let header = IpHeader { source, destination, protocol: 6, hop_limit: 64, traffic_class: 0,
                identification: 0, dont_fragment: false, flow_label: 0 };
            let over = TcpWrite { payload: &data[..=tcp_max], ..tcp };
            assert!(write_tcp(source, destination, &over).is_none());
            assert!(write_ip_tcp_packet_into_slab(&mut slab, &header, &over).is_none());
            let udp_header = IpHeader { protocol: 17, ..header };
            assert!(write_udp(source, destination, 1, 2, &data[..=udp_max]).is_none());
            assert!(write_udp_ip_packet_into_slab(&mut slab, &udp_header, 1, 2, &data[..=udp_max]).is_none());
            assert_eq!(slab.capacity(), 0);
            let valid_tcp = write_tcp(source, destination, &TcpWrite { payload: &data[..tcp_max], ..tcp }).unwrap();
            assert_eq!(TcpSegment::parse(source, destination, &valid_tcp, true).unwrap().payload.len(), tcp_max);
            let valid_udp = write_udp(source, destination, 1, 2, &data[..udp_max]).unwrap();
            assert_eq!(UdpDatagram::parse(source, destination, &valid_udp, true).unwrap().payload.len(), udp_max);
        }
        assert!(write_tcp(v4, v6, &tcp).is_none());
        assert!(write_udp(v6, v4, 1, 2, b"datagram").is_none());
        let valid_tcp = write_tcp(v4, v4, &tcp).unwrap();
        let valid_udp = write_udp(v6, v6, 1, 2, b"datagram").unwrap();
        assert!(TcpSegment::parse(v4, v6, &valid_tcp, false).is_none());
        assert!(UdpDatagram::parse(v6, v4, &valid_udp, false).is_none());
    }

    #[test]
    fn icmp_validates_wire_length_before_reserving_slab_space() {
        for (source, destination, max_body) in [
            (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]), 65_507),
            (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]), 65_527),
        ] {
            let protocol = if matches!(source, IpAddress::V4(_)) { 1 } else { 58 };
            let kind = if protocol == 1 { 8 } else { 128 };
            let header = IpHeader { source, destination, protocol, hop_limit: 64, traffic_class: 0,
                identification: 0, dont_fragment: false, flow_label: 0 };
            let body = vec![42; max_body + 1];
            let mut slab = BytesMut::new();
            assert!(write_icmp_ip_packet_into_slab(&mut slab, &header, kind, 0, [0; 4], &body).is_none());
            assert_eq!(slab.capacity(), 0);
            let packet = write_icmp_ip_packet_into_slab(&mut slab, &header, kind, 0, [0; 4], &body[..max_body]).unwrap();
            let ip = crate::wire::IpPacket::parse(&packet).unwrap();
            let message = IcmpMessage::parse(source, destination, ip.payload, true).unwrap();
            assert_eq!(message.body.len(), max_body);
        }
    }

    #[test]
    fn split_and_contiguous_tcp_encoding_match() {
        let addresses = [
            (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([198, 51, 100, 2])),
            (IpAddress::V6([1; 16]), IpAddress::V6([2; 16])),
        ];
        let mut slab = BytesMut::new();
        for (source, destination) in addresses {
            let header = IpHeader {
                source, destination, protocol: 6, hop_limit: 61, traffic_class: 0x2c,
                identification: 0xab12, dont_fragment: true, flow_label: 0x1abcd,
            };
            for payload_len in [512, 513, 1431] {
                let payload: Vec<u8> = (0..payload_len).map(|index| u8::try_from(index % 251).expect("pattern")).collect();
                let write = TcpWrite {
                    source_port: 47_000, destination_port: 443, sequence: 0x0123_4567,
                    acknowledgment: 0x89ab_cdef, flags: TcpFlags::ACK.union(TcpFlags::PSH),
                    window: 15_000, urgent_pointer: 0, options: &[1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 8],
                    payload: &payload,
                };
                let pseudo = pseudo_header_checksum(source, destination, 6, 0);
                let encoded = write_ip_tcp_packet_into_slab(&mut slab, &header, &write).expect("packet");
                let prefix = write_ip_tcp_prefix_into_slab(&mut slab, &header, &write, pseudo, || STANDARD_SLAB_BYTES)
                    .expect("packet prefix");
                let rebuilt = join_ip_tcp_packet(&mut slab, &prefix, &payload, || STANDARD_SLAB_BYTES);
                assert_eq!(rebuilt, encoded);
            }
        }
    }
}

#[cfg(test)]
mod compact_control_tests {
    use super::*;

    #[test]
    fn compact_control_fields_have_one_wire_encoding_across_writers() {
        let source = IpAddress::V6([1; 16]);
        let destination = IpAddress::V6([2; 16]);
        let header = IpHeader { source, destination, protocol: 58, hop_limit: 255, traffic_class: 0,
            identification: 0, dont_fragment: false, flow_label: 0 };
        let mut slab = BytesMut::new();
        for (kind, fields) in [(159, &[][..]), (159, &[9, 4, 0x80]), (155, &[0; 2]), (155, &[0; 4])] {
            let (rest, body) = icmpv6_control_fields(kind, 0, fields).unwrap();
            let raw = write_icmp(source, destination, kind, 0, rest, body).unwrap();
            assert_eq!(&raw[4..], fields);
            let contiguous = write_icmp_ip_packet(&header, kind, 0, rest, body).unwrap();
            let pooled = write_icmp_ip_packet_into_slab(&mut slab, &header, kind, 0, rest, body).unwrap();
            assert_eq!(&contiguous[40..], raw);
            assert_eq!(contiguous, pooled);
            let mut truncated = SHORT_CONTROL_FIELDS.to_vec();
            truncated.extend_from_slice(fields);
            if fields.len() < 4 {
                assert!(icmpv6_control_fields(kind, 0, &truncated).is_none());
            }
        }
    }
}
