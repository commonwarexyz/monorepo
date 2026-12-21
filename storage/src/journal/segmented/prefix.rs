use std::{collections::BTreeMap, ops::Range};

/// Physical prefix retired in the one section that straddles an index boundary.
/// Records can arrive out of index order. Keep later extents until the gap closes.
///
/// ```text
/// index      1  3  2  4
/// position   0  1  2  3
/// prune(3)   x  .  x  .    end = 1, pending = [2, 3)
/// prune(4)   x  x  x  .    end = 3
/// ```
#[derive(Default)]
pub(crate) struct PrunedPrefix {
    end: u64,
    pending: BTreeMap<u64, u64>,
}

impl PrunedPrefix {
    /// A retired record can follow a live one even when the contiguous prefix is empty.
    pub(crate) fn is_empty(&self) -> bool {
        self.end == 0 && self.pending.is_empty()
    }

    pub(crate) const fn end(&self) -> u64 {
        self.end
    }

    /// Retire a nonempty record exactly once. Extents are disjoint and use half-open ranges.
    pub(crate) fn retire(&mut self, extent: Range<u64>) {
        // Absorb the run on the right before extending the prefix or the run on the left.
        let end = self.pending.remove(&extent.end).unwrap_or(extent.end);
        if extent.start == self.end {
            self.end = end;
        } else if let Some((_, left)) = self.pending.range_mut(..extent.start).next_back()
            && *left == extent.start
        {
            *left = end;
        } else {
            self.pending.insert(extent.start, end);
        }
    }

    pub(crate) fn retired(&self, start: u64) -> bool {
        start < self.end
            || self
                .pending
                .range(..=start)
                .next_back()
                .is_some_and(|(_, &end)| start < end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prune_disjoint_frames() {
        // Fill the middle gap before the first live frame is retired.
        let mut prefix = PrunedPrefix::default();
        prefix.retire(5..8);
        prefix.retire(10..20);
        prefix.retire(8..10);
        assert_eq!(prefix.end(), 0);
        assert_eq!(prefix.pending.len(), 1);
        assert!(!prefix.retired(0));
        assert!(prefix.retired(8));
        assert!(!prefix.retired(20));

        // Closing the first gap makes the entire run evictable.
        prefix.retire(0..5);
        assert_eq!(prefix.end(), 20);
        assert!(prefix.pending.is_empty());
    }
}
