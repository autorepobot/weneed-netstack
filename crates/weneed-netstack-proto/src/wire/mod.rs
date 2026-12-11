// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Zero-copy packet parsing and checked packet construction.

use bytes::Bytes;

pub mod checksum;
pub mod fragment;
pub mod ip;
pub mod transport;

pub use fragment::{FragmentReassembler, FragmentReassemblyConfig, FragmentStats};
pub use ip::{IpAddress, IpHeader, IpPacket, IpVersion};
pub use transport::{
    IcmpMessage, IcmpReplySpec, IcmpUnreachableKind, TcpFlags, TcpSegment, UdpDatagram,
    build_icmp_echo_reply, build_icmp_unreachable_reply,
};

/// Returns independently retainable storage with capacity limited to the visible bytes.
#[doc(hidden)]
#[must_use]
pub fn compact_bytes(bytes: Bytes) -> Bytes {
    if bytes.is_empty() {
        return Bytes::new();
    }
    // The Vec conversion recovers the full allocation, including any headroom before
    // a unique slice. Shared and custom owners only contribute their visible bytes.
    Bytes::from(Vec::<u8>::from(bytes).into_boxed_slice())
}

pub(crate) fn with_retainable_frame(frame: Bytes, handle: impl FnOnce(&[u8], Option<&Bytes>)) {
    if frame.is_unique() {
        let allocation = Vec::<u8>::from(frame);
        if allocation.capacity() == allocation.len() {
            let compact = Bytes::from(allocation);
            handle(&compact, Some(&compact));
        } else {
            handle(&allocation, None);
        }
    } else {
        handle(&frame, None);
    }
}

pub(crate) const fn can_retain_packet_payload(packet_len: usize, payload_len: usize) -> bool {
    const MAX_RETAINED_FRAME_OVERHEAD: usize = 128;
    packet_len <= payload_len.saturating_add(MAX_RETAINED_FRAME_OVERHEAD)
}

pub(crate) fn slice_packet_payload(packet: &Bytes, payload: &[u8]) -> Option<Bytes> {
    let start = (payload.as_ptr() as usize).checked_sub(packet.as_ptr() as usize)?;
    let end = start.checked_add(payload.len())?;
    (end <= packet.len()).then(|| packet.slice(start..end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_bytes_recovers_headroom_and_reuses_exact_allocations() {
        let tail = Bytes::from(vec![0x5a; 4096]).slice(4080..);
        let compact = compact_bytes(tail);
        assert_eq!(compact.as_ref(), &[0x5a; 16]);
        assert_eq!(Vec::<u8>::from(compact).capacity(), 16);

        let exact = Bytes::copy_from_slice(b"exact allocation");
        let original = exact.as_ptr();
        assert_eq!(compact_bytes(exact).as_ptr(), original);
    }
}
