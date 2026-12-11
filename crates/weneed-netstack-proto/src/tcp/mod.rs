// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC-oriented TCP state, reliability, recovery, and flow dispatch types.

pub mod flow;
mod input;
mod output;
mod receive_buffer;
mod send_buffer;
pub mod recovery;
pub mod sack;
pub mod seq;
pub mod types;

pub use flow::{TcpEvent, TcpFlow, TcpFlowError, TcpTransmit};
pub use seq::SeqNum;
pub use types::{FlowTuple, IpEndpoint, TcpState};

pub(crate) const PAWS_IDLE_MS: u64 = 24 * 24 * 60 * 60 * 1_000;

pub(crate) fn repeats_closing_fin(segment: &crate::wire::transport::TcpSegment<'_>, next_ack: SeqNum) -> bool {
    use crate::wire::transport::TcpFlags;
    segment.flags.contains(TcpFlags::FIN) && !segment.flags.contains(TcpFlags::SYN)
        && !segment.flags.contains(TcpFlags::RST)
        && SeqNum(segment.sequence).advance(segment.payload.len()) + 1 == next_ack
}

pub(crate) fn segment_timestamp(segment: &crate::wire::transport::TcpSegment<'_>) -> Option<u32> {
    input::parse_peer_options(segment).ok()?.timestamp_value
}
