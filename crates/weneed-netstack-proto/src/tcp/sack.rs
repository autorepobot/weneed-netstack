// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::seq::SeqNum;
use crate::wire::transport::SackBlock;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeqRange {
    pub left: SeqNum,
    pub right: SeqNum,
}

impl SeqRange {
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.right.wrapping_diff(self.left) > 0
    }

    #[must_use]
    pub const fn contains(self, sequence: SeqNum) -> bool {
        self.left.is_before_or_equal(sequence) && sequence.is_before(self.right)
    }

    #[must_use]
    pub const fn touches(self, other: Self) -> bool {
        self.left.is_before_or_equal(other.right) && other.left.is_before_or_equal(self.right)
    }
}

/// Ordered, coalescing SACK scoreboard with a hard fragment ceiling.
#[derive(Clone, Debug)]
pub struct SackScoreboard {
    ranges: Vec<SeqRange>,
    max_ranges: usize,
}

pub(crate) struct SackUpdate<'a> {
    scoreboard: &'a mut SackScoreboard,
    range: SeqRange,
    first: usize,
}

impl SackUpdate<'_> {
    pub(crate) fn bytes_already_sacked(&self, left: SeqNum, right: SeqNum) -> usize {
        self.scoreboard.bytes_between_from(self.first, left, right)
    }

    pub(crate) fn commit(self) {
        self.scoreboard.insert_at(self.range, self.first);
    }
}

impl SackScoreboard {
    #[must_use]
    pub fn new(max_ranges: usize) -> Self {
        Self { ranges: Vec::new(), max_ranges: max_ranges.clamp(1, 64) }
    }

    #[must_use]
    pub fn ranges(&self) -> &[SeqRange] {
        &self.ranges
    }

    #[must_use]
    pub fn contains(&self, sequence: SeqNum) -> bool {
        self.ranges.iter().any(|range| range.contains(sequence))
    }

    #[must_use]
    pub fn covers(&self, range: SeqRange) -> bool {
        self.ranges.iter().any(|existing| existing.left.is_before_or_equal(range.left) && range.right.is_before_or_equal(existing.right))
    }

    pub fn remove_acked(&mut self, acknowledgment: SeqNum) {
        self.ranges.retain_mut(|range| {
            if !acknowledgment.is_before(range.right) { return false; }
            if range.left.is_before(acknowledgment) {
                range.left = acknowledgment;
            }
            true
        });
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    pub(crate) fn retain_complete_suffix(&mut self, first_sequence: SeqNum) -> bool {
        // A full table may have omitted later receive ranges.
        if self.ranges.len() == self.max_ranges { return false; }
        let Some(first) = self.ranges.iter().position(|range| range.left == first_sequence) else {
            return false;
        };
        if first != 0 { drop(self.ranges.drain(..first)); }
        true
    }

    pub(super) fn release_storage(&mut self) { self.ranges = Vec::new(); }

    pub(crate) fn reclaim_storage(&mut self) {
        self.ranges.shrink_to(4);
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.ranges.capacity()
    }

    pub(crate) fn rebuild_from_sorted(&mut self, ranges: impl IntoIterator<Item = SeqRange>) {
        self.ranges.clear();
        for range in ranges {
            if !self.append_sorted_range(range) { break; }
        }
    }

    #[inline]
    pub(crate) fn append_sorted_range(&mut self, range: SeqRange) -> bool {
        if !range.is_valid() { return true; }
        if let Some(last) = self.ranges.last_mut() && range.left.is_before_or_equal(last.right) {
            if last.right.is_before(range.right) { last.right = range.right; }
            return true;
        }
        if self.ranges.len() == self.max_ranges { return false; }
        self.ranges.push(range);
        true
    }

    pub(crate) fn prepend_disjoint_range(&mut self, range: SeqRange) {
        if !range.is_valid() { return; }
        if let Some(first) = self.ranges.first_mut() && range.right == first.left {
            first.left = range.left;
            return;
        }
        if self.ranges.len() == self.max_ranges { self.ranges.pop(); }
        self.ranges.insert(0, range);
    }

    pub(crate) fn prepare_update(&mut self, range: SeqRange) -> Option<SackUpdate<'_>> {
        let first = self.first_touching_or_after(range.left);
        let existing = self.ranges.get(first);
        if existing.is_some_and(|entry| entry.left.is_before_or_equal(range.left)
            && range.right.is_before_or_equal(entry.right))
        {
            return None;
        }
        if self.ranges.len() == self.max_ranges && existing.is_none_or(|entry| range.right.is_before(entry.left)) {
            return None;
        }
        Some(SackUpdate { scoreboard: self, range, first })
    }

    fn first_touching_or_after(&self, left: SeqNum) -> usize {
        self.ranges.iter().position(|existing| !existing.right.is_before(left)).unwrap_or(self.ranges.len())
    }

    pub fn insert(&mut self, range: SeqRange) {
        if !range.is_valid() { return; }
        self.insert_at(range, self.first_touching_or_after(range.left));
    }

    fn insert_at(&mut self, range: SeqRange, first: usize) {
        let touched = self.ranges[first..].iter().take_while(|existing| existing.left.is_before_or_equal(range.right)).count();
        if touched == 0 {
            if self.ranges.len() < self.max_ranges { self.ranges.insert(first, range); }
            return;
        }
        let last = first + touched - 1;
        let left = self.ranges[first].left;
        let right = self.ranges[last].right;
        self.ranges[first] = SeqRange {
            left: if left.is_before(range.left) { left } else { range.left },
            right: if range.right.is_before(right) { right } else { range.right },
        };
        if touched > 1 { drop(self.ranges.drain(first + 1..=last)); }
    }

    #[must_use]
    pub fn wire_blocks(&self, output: &mut [SackBlock; 4], offset: usize) -> usize {
        self.wire_blocks_with_first(output, offset, None)
    }

    pub(super) fn wire_blocks_with_first(&self, output: &mut [SackBlock; 4], offset: usize, first: Option<SeqRange>) -> usize {
        if offset >= output.len() { return 0; }
        let first = first.or_else(|| if offset == 0 { self.ranges.last().copied() } else { None });
        let mut count = 0;
        if let Some(range) = first {
            output[offset] = SackBlock { left: range.left.0, right: range.right.0 };
            count = 1;
        }
        for range in &self.ranges {
            if offset + count >= output.len() { break; }
            if Some(*range) == first { continue; }
            output[offset + count] = SackBlock { left: range.left.0, right: range.right.0 };
            count += 1;
        }
        count
    }

    #[must_use]
    pub fn bytes_between(&self, left: SeqNum, right: SeqNum) -> usize {
        self.bytes_between_from(0, left, right)
    }

    fn bytes_between_from(&self, first: usize, left: SeqNum, right: SeqNum) -> usize {
        let mut bytes = 0;
        for range in &self.ranges[first..] {
            if !range.left.is_before(right) { break; }
            if !left.is_before(range.right) { continue; }
            let start = if range.left.is_before(left) { left } else { range.left };
            let end = if right.is_before(range.right) { right } else { range.right };
            bytes += start.distance_to(end).unwrap_or(0) as usize;
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_suffix_requires_a_complete_table_and_matching_start() {
        let base = SeqNum(u32::MAX - 8);
        let range = |left, right| SeqRange { left: base.advance(left), right: base.advance(right) };
        let ranges = [range(0, 4), range(8, 12), range(16, 20)];
        let mut complete = SackScoreboard::new(4);
        complete.rebuild_from_sorted(ranges);
        assert!(!complete.retain_complete_suffix(ranges[1].left.advance(1)));
        assert_eq!(complete.ranges(), ranges.as_slice());
        assert!(complete.retain_complete_suffix(ranges[1].left));
        assert_eq!(complete.ranges(), &ranges[1..]);

        let mut capped = SackScoreboard::new(2);
        capped.rebuild_from_sorted(ranges);
        assert!(!capped.retain_complete_suffix(ranges[1].left));
        assert_eq!(capped.ranges(), &ranges[..2]);
    }

    #[test]
    fn prepared_update_counts_old_coverage_and_merges_across_wrap() {
        let base = SeqNum(u32::MAX - 8);
        let range = |left, right| SeqRange { left: base.advance(left), right: base.advance(right) };
        let mut scoreboard = SackScoreboard::new(2);
        scoreboard.insert(range(0, 4));
        scoreboard.insert(range(8, 12));
        assert!(scoreboard.prepare_update(range(1, 3)).is_none());
        assert!(scoreboard.prepare_update(range(16, 20)).is_none());

        let bridge = range(3, 9);
        let update = scoreboard.prepare_update(bridge).expect("partially covered range at capacity");
        assert_eq!(update.bytes_already_sacked(bridge.left, bridge.right), 2);
        update.commit();
        assert_eq!(scoreboard.ranges(), &[range(0, 12)]);
    }

    #[test]
    fn insertion_at_capacity_can_bridge_multiple_ranges_across_wrap() {
        let base = SeqNum(u32::MAX - 8);
        let range = |left, right| SeqRange { left: base.advance(left), right: base.advance(right) };
        let mut scoreboard = SackScoreboard::new(3);
        for (left, right) in [(16, 20), (0, 4), (8, 12), (24, 28)] {
            scoreboard.insert(range(left, right));
        }
        assert_eq!(scoreboard.ranges(), &[range(0, 4), range(8, 12), range(16, 20)]);
        scoreboard.insert(range(3, 17));
        assert_eq!(scoreboard.ranges(), &[range(0, 20)]);
    }

    #[test]
    fn sorted_rebuild_merges_at_the_range_cap_across_sequence_wrap() {
        let base = SeqNum(u32::MAX - 10);
        let ranges = [(0, 4), (8, 12), (12, 16), (20, 24)].map(|(left, right)| {
            SeqRange { left: base.advance(left), right: base.advance(right) }
        });
        let mut scoreboard = SackScoreboard::new(2);
        scoreboard.rebuild_from_sorted(ranges);
        assert_eq!(scoreboard.ranges(), &[ranges[0], SeqRange { left: ranges[1].left, right: ranges[2].right }]);
        let mut appended = SackScoreboard::new(2);
        for range in ranges { appended.append_sorted_range(range); }
        assert_eq!(appended.ranges(), scoreboard.ranges());
        let mut prepended = SackScoreboard::new(2);
        for range in ranges.into_iter().rev() { prepended.prepend_disjoint_range(range); }
        assert_eq!(prepended.ranges(), scoreboard.ranges());
        assert_eq!(scoreboard.bytes_between(base.advance(2), base.advance(14)), 8);
    }

    #[test]
    fn wire_blocks_put_the_latest_range_first_and_the_rest_in_sequence_order() {
        let mut scoreboard = SackScoreboard::new(4);
        for range in [SeqRange { left: SeqNum(1), right: SeqNum(3) }, SeqRange { left: SeqNum(5), right: SeqNum(7) }, SeqRange { left: SeqNum(9), right: SeqNum(11) }] {
            scoreboard.insert(range);
        }
        let mut output = [SackBlock::default(); 4];
        assert_eq!(scoreboard.wire_blocks(&mut output, 0), 3);
        assert_eq!(output[..3].iter().map(|block| (block.left, block.right)).collect::<Vec<_>>(), [(9, 11), (1, 3), (5, 7)]);
        let mut with_dsack = [SackBlock::default(); 4];
        assert_eq!(scoreboard.wire_blocks(&mut with_dsack, 1), 3);
        assert_eq!(with_dsack[1..4].iter().map(|block| (block.left, block.right)).collect::<Vec<_>>(), [(1, 3), (5, 7), (9, 11)]);
    }

}
