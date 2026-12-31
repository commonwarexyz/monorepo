//! Counting of identical answers from distinct members.

use std::{collections::HashMap, hash::Hash};

/// Whether each member of a roster has answered, and the number of members per answer.
///
/// A member is named by its index in the roster. Only its first answer counts.
pub(crate) struct Tally<T> {
    threshold: usize,
    answered: Vec<bool>,
    counts: HashMap<T, usize>,
}

impl<T: Eq + Hash> Tally<T> {
    /// Returns an empty tally over `members` members that decides at `threshold` members.
    pub(crate) fn new(members: usize, threshold: usize) -> Self {
        Self {
            threshold,
            answered: vec![false; members],
            counts: HashMap::new(),
        }
    }

    /// Returns whether `member` has answered. An index outside the roster counts as answered.
    pub(crate) fn answered(&self, member: usize) -> bool {
        self.answered.get(member).copied().unwrap_or(true)
    }

    /// Records the first answer of `member`, and returns whether this answer is the one that
    /// makes `threshold` members give the same value. A later answer of the same member and an
    /// index outside the roster count nothing.
    pub(crate) fn record(&mut self, member: usize, value: T) -> bool {
        if self.answered(member) {
            return false;
        }
        self.answered[member] = true;
        let count = self.counts.entry(value).or_default();
        *count += 1;
        *count == self.threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// At n = 7, W = 3. Fails if the threshold is W - 1, or if a member or a non-member counts
    /// more than it should.
    #[test]
    fn test_tally_decides_at_w_distinct_members() {
        let mut tally = Tally::new(7, 3);
        assert!(!tally.record(0, 'a'));
        assert!(!tally.record(1, 'b'));
        assert!(!tally.record(2, 'a'));
        // A second answer of member 0 counts nothing, for the same or another value.
        assert!(!tally.record(0, 'a'));
        assert!(!tally.record(0, 'b'));
        // A non-member counts nothing.
        assert!(!tally.record(7, 'a'));
        assert!(tally.answered(7));
        // The third distinct member decides, once.
        assert!(tally.record(3, 'a'));
        assert!(!tally.record(4, 'a'));
        assert!(!tally.record(5, 'b'));
        assert!(tally.record(6, 'b'));
    }
}
