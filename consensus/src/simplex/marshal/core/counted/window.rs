//! A window of recent final commitments, by height.

use crate::types::Height;
use std::collections::BTreeMap;

/// A map from height to final commitment with a fixed capacity.
///
/// A commitment enters if the window has room or its height is above the lowest held height.
/// The lowest height leaves first.
pub(crate) struct Window<C> {
    capacity: usize,
    entries: BTreeMap<Height, C>,
}

impl<C: Copy> Window<C> {
    /// Returns an empty window of `capacity` entries.
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: BTreeMap::new(),
        }
    }

    /// Records the final commitment at `height`.
    pub(crate) fn insert(&mut self, height: Height, commitment: C) {
        let room = self.entries.len() < self.capacity;
        let higher = self
            .entries
            .first_key_value()
            .is_some_and(|(lowest, _)| *lowest < height);
        if !room && !higher {
            return;
        }
        self.entries.insert(height, commitment);
        while self.entries.len() > self.capacity {
            self.entries.pop_first();
        }
    }

    /// Returns the commitments of the `len` heights from `start` if the window holds all of them.
    pub(crate) fn get_range(&self, start: Height, last: Height) -> Option<Vec<C>> {
        let len = usize::try_from(last.get() - start.get() + 1).ok()?;
        let commitments: Vec<C> = self.entries.range(start..=last).map(|(_, c)| *c).collect();
        (commitments.len() == len).then_some(commitments)
    }

    /// Removes the heights below `min`.
    pub(crate) fn prune(&mut self, min: Height) {
        self.entries = self.entries.split_off(&min);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_window_keeps_the_highest_heights() {
        let mut window = Window::new(3);
        for h in [5u64, 6, 7] {
            window.insert(Height::new(h), h);
        }
        assert_eq!(
            window.get_range(Height::new(5), Height::new(7)),
            Some(vec![5, 6, 7])
        );

        // A higher height evicts the lowest one.
        window.insert(Height::new(9), 9);
        assert_eq!(window.len(), 3);
        assert_eq!(window.get_range(Height::new(5), Height::new(5)), None);
        assert_eq!(
            window.get_range(Height::new(6), Height::new(7)),
            Some(vec![6, 7])
        );

        // A lower height does not enter a full window.
        window.insert(Height::new(2), 2);
        assert_eq!(window.get_range(Height::new(2), Height::new(2)), None);

        // A hole fails the range.
        assert_eq!(window.get_range(Height::new(7), Height::new(9)), None);

        window.prune(Height::new(9));
        assert_eq!(window.len(), 1);
        window.insert(Height::new(2), 2);
        assert_eq!(
            window.get_range(Height::new(2), Height::new(2)),
            Some(vec![2])
        );
    }
}
