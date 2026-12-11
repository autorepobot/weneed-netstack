// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;

use bytes::{Buf, Bytes, BytesMut};
use crate::wire::compact_bytes;

const SMALL_CHUNK_QUEUE_DEPTH: usize = 4;
const SMALL_CHUNK_TAIL_LIMIT: usize = 2 * 1024;

#[derive(Debug)]
pub(super) enum ReceiveBuffer {
    First(Bytes),
    Queue {
        chunks: VecDeque<Bytes>,
        small_tail: Option<Box<BytesMut>>,
    },
}

impl Default for ReceiveBuffer {
    fn default() -> Self { Self::First(Bytes::new()) }
}

impl ReceiveBuffer {
    pub(super) fn push_back(&mut self, payload: Bytes) {
        debug_assert!(!payload.is_empty());
        match self {
            Self::First(first) if first.is_empty() => *first = payload,
            Self::First(first) => {
                let mut chunks = VecDeque::with_capacity(SMALL_CHUNK_QUEUE_DEPTH);
                chunks.push_back(std::mem::take(first));
                chunks.push_back(payload);
                *self = Self::Queue { chunks, small_tail: None };
            }
            Self::Queue { chunks, small_tail } => {
                if let Some(tail) = small_tail.as_deref_mut().filter(|tail| !tail.is_empty()) {
                    chunks.push_back(std::mem::take(tail).freeze());
                }
                chunks.push_back(payload);
            }
        }
    }

    pub(super) fn try_append_small(&mut self, payload: &[u8]) -> bool {
        let Self::Queue { chunks, small_tail } = self else { return false };
        if chunks.len() < SMALL_CHUNK_QUEUE_DEPTH && small_tail.as_ref().is_none_or(|tail| tail.is_empty()) {
            return false;
        }
        let tail = small_tail.get_or_insert_with(Box::default).as_mut();
        if tail.len() + payload.len() > SMALL_CHUNK_TAIL_LIMIT {
            chunks.push_back(std::mem::take(tail).freeze());
        }
        tail.extend_from_slice(payload);
        true
    }

    pub(super) fn take(&mut self, max_bytes: usize) -> Option<Bytes> {
        match self {
            Self::First(first) => {
                if first.is_empty() { return None; }
                Some(if first.len() > max_bytes { Self::take_prefix(first, max_bytes) } else { std::mem::take(first) })
            }
            Self::Queue { chunks, small_tail } => {
                let mut front = chunks.pop_front().or_else(|| {
                    let tail = small_tail.as_deref_mut().filter(|tail| !tail.is_empty())?;
                    Some(std::mem::take(tail).freeze())
                })?;
                if front.len() <= max_bytes { return Some(front); }
                let prefix = Self::take_prefix(&mut front, max_bytes);
                chunks.push_front(front);
                Some(prefix)
            }
        }
    }

    fn take_prefix(front: &mut Bytes, amount: usize) -> Bytes {
        let remaining = front.len() - amount;
        // Either owner may outlive the other. Small reads copy their own prefix.
        // Shrink the retained allocation at powers of two, bounding tail storage
        // while keeping the total cost of successive single-byte reads linear.
        if (front.len() - 1).leading_zeros() == (remaining - 1).leading_zeros() {
            let prefix = Bytes::copy_from_slice(&front[..amount]);
            front.advance(amount);
            prefix
        } else {
            let tail = Bytes::copy_from_slice(&front[amount..]);
            let mut prefix = std::mem::replace(front, tail);
            prefix.truncate(amount);
            compact_bytes(prefix)
        }
    }

    pub(super) fn clear(&mut self) {
        match self {
            Self::First(first) => *first = Bytes::new(),
            Self::Queue { chunks, .. } if chunks.capacity() >= 32 => *self = Self::default(),
            Self::Queue { chunks, small_tail } => {
                chunks.clear();
                *small_tail = None;
            }
        }
    }

    pub(super) fn has_sparse_storage(&self) -> bool {
        matches!(self, Self::Queue { chunks, .. }
            if chunks.capacity() >= 32 && chunks.capacity() > chunks.len().saturating_mul(2))
    }

    pub(super) fn reclaim_terminal_storage(&mut self) {
        if self.has_sparse_storage() || matches!(self, Self::Queue { chunks, .. } if chunks.len() <= 1) {
            self.reclaim_storage();
        }
    }

    pub(super) fn reclaim_storage(&mut self) {
        let Self::Queue { chunks, small_tail } = self else { return };
        if small_tail.as_ref().is_some_and(|tail| tail.is_empty()) {
            *small_tail = None;
        }
        if small_tail.is_none() && chunks.len() <= 1 {
            *self = Self::First(chunks.pop_front().unwrap_or_default());
        } else {
            chunks.shrink_to(1);
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::First(_) => 0,
            Self::Queue { chunks, small_tail } => {
                chunks.capacity() * std::mem::size_of::<Bytes>()
                    + usize::from(small_tail.is_some()) * std::mem::size_of::<BytesMut>()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partially_read_inline_chunk_can_join_and_leave_queue() {
        let mut buffer = ReceiveBuffer::default();
        buffer.push_back(Bytes::from_static(b"first"));
        assert_eq!(buffer.take(2), Some(Bytes::from_static(b"fi")));
        assert_eq!(buffer.heap_bytes(), 0);
        buffer.push_back(Bytes::from_static(b"second"));
        assert_eq!(buffer.take(10), Some(Bytes::from_static(b"rst")));
        buffer.reclaim_storage();
        assert_eq!(buffer.heap_bytes(), 0);
        assert_eq!(buffer.take(10), Some(Bytes::from_static(b"second")));
        assert_eq!(buffer.take(10), None);
    }
}
