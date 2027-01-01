// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Optional upper-layer ownership until the device accepts a datagram or the worker drops it.
use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use weneed_netstack_proto::budget::{MemoryCharge, MemoryGovernor};

/// Use the space of an ordinary Bytes payload for the compact bytes and
/// the lifetime handle together. Keep one charge until the worker consumes it.
pub(crate) struct Submission {
    body: Box<[u8]>,
    owner: Arc<dyn Send + Sync>,
    memory: MemoryCharge,
}

const _: () = assert!(
    std::mem::size_of::<Submission>() <= std::mem::size_of::<(bytes::Bytes, MemoryCharge)>()
);

impl Submission {
    pub(crate) fn new(
        governor: &MemoryGovernor,
        frame_bytes: usize,
        body: Vec<u8>,
        owner: Arc<dyn Send + Sync>,
    ) -> Result<Self> {
        let required = frame_bytes
            .checked_add(std::mem::size_of::<Delivery>())
            .ok_or(ErrorKind::WouldBlock)?;
        let memory = governor
            .try_charge(required)
            .map_err(|_| Error::from(ErrorKind::WouldBlock))?;
        Ok(Self {
            body: body.into_boxed_slice(),
            owner,
            memory,
        })
    }

    pub(crate) fn split(mut self) -> Option<(Box<[u8]>, MemoryCharge, Delivery)> {
        let storage = self.memory.split(std::mem::size_of::<Delivery>())?;
        Some((
            self.body,
            self.memory,
            Delivery {
                owner: self.owner,
                _storage: storage,
                last_packet: 0,
            },
        ))
    }
}

pub(crate) struct Delivery {
    owner: Arc<dyn Send + Sync>,
    _storage: MemoryCharge,
    last_packet: u64,
}

#[cfg(test)]
impl Delivery {
    pub(crate) fn reserve(governor: &MemoryGovernor, owner: Arc<dyn Send + Sync>) -> Result<Self> {
        let storage = governor
            .try_charge(std::mem::size_of::<Self>())
            .map_err(|_| Error::from(ErrorKind::WouldBlock))?;
        Ok(Self {
            owner,
            _storage: storage,
            last_packet: 0,
        })
    }
}

#[derive(Default)]
pub(crate) struct Deliveries {
    pending: VecDeque<Delivery>,
}

impl Deliveries {
    pub(crate) fn record(&mut self, mut lease: Delivery, before: u64, after: u64) {
        // Failed encodes have no pending packet. If a fragmented send produced
        // only a prefix, its last emitted packet still owns the lease.
        if before == after {
            return;
        }
        if let Some(previous) = self.pending.back_mut()
            && Arc::ptr_eq(&previous.owner, &lease.owner)
        {
            previous.last_packet = after;
            return;
        }
        lease.last_packet = after;
        self.pending.push_back(lease);
    }

    pub(crate) fn release_through(&mut self, accepted: u64) {
        // Use the same modular ordering as the datagram memory receipts.
        // The bounded output queue spans less than half the sequence space.
        while self
            .pending
            .front()
            .is_some_and(|entry| accepted.wrapping_sub(entry.last_packet) < (1_u64 << 63))
        {
            self.pending.pop_front();
        }
    }

    pub(crate) fn release_idle_storage(&mut self) {
        if self.pending.is_empty() {
            self.pending.shrink_to_fit();
        }
    }
}

#[cfg(test)]
mod tests;
