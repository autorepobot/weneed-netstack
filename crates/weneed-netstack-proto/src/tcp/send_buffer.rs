// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;

use bytes::{Buf, Bytes};
use crate::wire::compact_bytes;
use super::flow::SendAllocation;

#[derive(Debug)]
pub(super) enum SendBuffer {
    Inline(Bytes, u8),
    Queue(VecDeque<Bytes>, u8),
}

impl Default for SendBuffer {
    fn default() -> Self { Self::Inline(Bytes::new(), 0) }
}

impl SendBuffer {
    pub(super) fn push_back(&mut self, payload: Bytes, inline_limit: usize) {
        debug_assert!(!payload.is_empty());
        match self {
            Self::Inline(first, _) if first.is_empty() && payload.len() <= inline_limit => *first = payload,
            Self::Inline(first, order) => {
                let mut chunks = VecDeque::with_capacity(4);
                if !first.is_empty() { chunks.push_back(std::mem::take(first)); }
                chunks.push_back(payload);
                *self = Self::Queue(chunks, *order);
            }
            Self::Queue(chunks, _) => chunks.push_back(payload),
        }
    }

    fn allocation_order_mut(&mut self) -> &mut u8 {
        match self { Self::Inline(_, order) | Self::Queue(_, order) => order }
    }

    pub(super) fn set_allocation_order(&mut self, order: u8) { *self.allocation_order_mut() = order; }
    pub(super) fn reset_allocation_order(&mut self) { self.set_allocation_order(0); }

    pub(super) fn split_front(&mut self, length: usize) -> Option<(Bytes, SendAllocation)> {
        let front = self.front_mut()?;
        let original = front.len();
        let payload = front.split_to(length);
        let tail = front.len();
        let allocation = SendAllocation::after_split(original, tail, self.allocation_order_mut());
        if tail == 0 { self.discard_empty_front(); }
        Some((payload, allocation))
    }

    pub(super) fn advance_accepted_probe(&mut self) -> bool {
        let Some(front) = self.front_mut() else { return false };
        let original = front.len();
        front.advance(1);
        let tail = front.len();
        let cut = SendAllocation::after_split(original, tail, self.allocation_order_mut());
        if tail == 0 {
            self.discard_empty_front();
        } else if cut.needs_shrink() && let Some(front) = self.front_mut() {
            // No in-flight segment exists for an accepted persist peek.
            *front = compact_bytes(std::mem::take(front));
            self.reset_allocation_order();
        }
        true
    }

    pub(super) fn front(&self) -> Option<&Bytes> {
        match self {
            Self::Inline(payload, _) => (!payload.is_empty()).then_some(payload),
            Self::Queue(chunks, _) => chunks.front(),
        }
    }

    pub(super) fn front_mut(&mut self) -> Option<&mut Bytes> {
        match self {
            Self::Inline(payload, _) => (!payload.is_empty()).then_some(payload),
            Self::Queue(chunks, _) => chunks.front_mut(),
        }
    }

    pub(super) fn discard_empty_front(&mut self) {
        self.reset_allocation_order();
        match self {
            Self::Inline(front, _) => {
                debug_assert!(front.is_empty());
                *front = Bytes::new();
            }
            Self::Queue(chunks, _) => {
                debug_assert!(chunks.front().is_some_and(Bytes::is_empty));
                let _ = chunks.pop_front();
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Inline(payload, _) => usize::from(!payload.is_empty()),
            Self::Queue(chunks, _) => chunks.len(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Inline(payload, _) => payload.is_empty(),
            Self::Queue(chunks, _) => chunks.is_empty(),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Inline(_, _) => 0,
            Self::Queue(chunks, _) => chunks.capacity(),
        }
    }

    pub(super) fn clear(&mut self) { *self = Self::default(); }

    pub(super) fn reclaim_sparse_storage(&mut self) {
        let Self::Queue(chunks, order) = self else { return };
        let keep = chunks.len().max(4);
        if chunks.capacity() <= keep.saturating_mul(2) { return; }
        if chunks.len() <= 1 {
            *self = Self::Inline(chunks.pop_front().unwrap_or_default(), *order);
        } else {
            // Keep larger queues eligible for complete retirement after the final ACK.
            chunks.shrink_to(keep.max(8));
        }
    }

    pub(super) fn release_empty_storage(&mut self) {
        if matches!(self, Self::Queue(chunks, _) if chunks.is_empty()) {
            *self = Self::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partly_sent_inline_chunk_precedes_the_heap_tail_and_storage_can_retire() {
        let mut pending = SendBuffer::default();
        pending.push_back(Bytes::from_static(b"first"), 5);
        assert_eq!(pending.capacity(), 0);
        pending.front_mut().expect("inline front").advance(2);
        pending.push_back(Bytes::from_static(b"second"), 6);
        pending.release_empty_storage();
        let front = pending.front_mut().expect("first remainder");
        assert_eq!(front.split_to(3), Bytes::from_static(b"rst"));
        pending.discard_empty_front();
        let front = pending.front_mut().expect("second write");
        assert_eq!(front.split_to(6), Bytes::from_static(b"second"));
        pending.discard_empty_front();
        pending.release_empty_storage();
        assert!(pending.is_empty());
        assert_eq!(pending.capacity(), 0);

        pending.push_back(Bytes::from_static(b"larger"), 5);
        assert!(matches!(pending, SendBuffer::Queue(_, _)));
        assert_eq!(pending.front().map(Bytes::as_ref), Some(b"larger".as_slice()));
    }
}
