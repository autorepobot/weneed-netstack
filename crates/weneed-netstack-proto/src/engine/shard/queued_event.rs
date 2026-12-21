// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{FlowEvent, ResetOutput, ShardEvent};
use crate::tcp::{FlowTuple, IpEndpoint};
use crate::wire::ip::IpAddress;

// Keep a reset and its exact enqueue range in the existing event slot on 32-bit targets
// with natural alignment (no #[repr(packed)]).
#[derive(Clone, Copy)]
pub(super) struct QueuedReset {
    local_address: IpAddress,
    remote_address: IpAddress,
    local_port: [u8; 2],
    remote_port: [u8; 2],
    generation: [u8; 8],
    output_start: [u8; 8],
    output_end: [u8; 8],
}

impl QueuedReset {
    fn id(self) -> FlowEvent {
        let flow = FlowTuple::new(
            IpEndpoint::new(self.local_address, u16::from_ne_bytes(self.local_port)),
            IpEndpoint::new(self.remote_address, u16::from_ne_bytes(self.remote_port)),
        );
        FlowEvent { flow, generation: u64::from_ne_bytes(self.generation) }
    }

    fn output(self) -> ResetOutput {
        ResetOutput {
            start: u64::from_ne_bytes(self.output_start),
            end: u64::from_ne_bytes(self.output_end),
        }
    }
}

pub(super) enum QueuedEvent { Event(ShardEvent), Reset(QueuedReset) }

const _: () = assert!(std::mem::size_of::<QueuedEvent>() == std::mem::size_of::<ShardEvent>());

impl QueuedEvent {
    pub(super) fn reset(id: FlowEvent, output: ResetOutput) -> Self {
        Self::Reset(QueuedReset {
            local_address: id.flow.local.address,
            remote_address: id.flow.remote.address,
            local_port: id.flow.local.port.to_ne_bytes(),
            remote_port: id.flow.remote.port.to_ne_bytes(),
            generation: id.generation.to_ne_bytes(),
            output_start: output.start.to_ne_bytes(),
            output_end: output.end.to_ne_bytes(),
        })
    }

    pub(super) fn into_parts(self) -> (ShardEvent, Option<ResetOutput>) {
        match self {
            Self::Event(event) => (event, None),
            Self::Reset(reset) => (ShardEvent::Reset(reset.id()), Some(reset.output())),
        }
    }

    pub(super) fn matches(&self, predicate: impl FnOnce(&ShardEvent) -> bool) -> bool {
        match self {
            Self::Event(event) => predicate(event),
            Self::Reset(reset) => predicate(&ShardEvent::Reset(reset.id())),
        }
    }

    pub(super) fn closes_previous(&self, tuple: FlowTuple, current: u64) -> bool {
        self.matches(|event| matches!(event, ShardEvent::Closed(id) | ShardEvent::Reset(id)
            if id.flow == tuple && id.generation != current))
    }
}
