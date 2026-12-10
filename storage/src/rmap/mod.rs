//! A collection that manages disjoint, inclusive ranges `[start, end]`.
//!
//! # Design
//!
//! - Ranges are stored in ascending order of their start points.
//! - Ranges are disjoint; there are no overlapping ranges.
//! - Adjacent ranges are merged (e.g., inserting `5` into `[0,4]` and then inserting `4` results in `[0,5]`).
//! - Each key in the [BTreeMap] represents the inclusive start of a range, and its
//!   corresponding value represents the inclusive end of that range.

use std::collections::BTreeMap;

/// A collection that manages disjoint, inclusive ranges `[start, end]`.
#[derive(Debug, Default, PartialEq)]
pub struct RMap {
    ranges: BTreeMap<u64, u64>,
}

impl RMap {
    /// Creates a new, empty [RMap].
    pub const fn new() -> Self {
        Self {
            ranges: BTreeMap::new(),
        }
    }

    /// Inserts a value into the [RMap].
    ///
    /// # Behavior
    ///
    /// - Create a new range `[value, value]` if `value` is isolated.
    /// - Extend an existing range if `value` is adjacent to it (e.g., inserting `5` into `[1, 4]` results in `[1, 5]`).
    /// - Merge two ranges if `value` bridges them (e.g., inserting `3` into a map with `[1, 2]` and `[4, 5]` results in `[1, 5]`).
    /// - Do nothing if `value` is already covered by an existing range.
    ///
    /// # Complexity
    ///
    /// The time complexity is typically O(log N) due to `BTreeMap` lookups and insertions,
    /// where N is the number of disjoint ranges in the map. In scenarios involving merges,
    /// a few extra map operations (removals, insertions) might occur, but the overall
    /// complexity remains logarithmic.
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// map.insert(1); // Map: [1, 1]
    /// assert_eq!(map.next_gap(0), (None, Some(1)));
    /// map.insert(3); // Map: [1, 1], [3, 3]
    /// assert_eq!(map.next_gap(1), (Some(1), Some(3)));
    /// map.insert(2); // Map: [1, 3]
    /// map.insert(0); // Map: [0, 3]
    /// map.insert(5); // Map: [0, 3], [5, 5]
    /// map.insert(4); // Map: [0, 5]
    /// assert_eq!(map.get(3), Some((0, 5)));
    /// ```
    pub fn insert(&mut self, value: u64) {
        let prev_opt = self
            .ranges
            .range(..=value)
            .next_back()
            .map(|(&s, &e)| (s, e));
        let next_opt = match value {
            u64::MAX => None,
            _ => self.ranges.range(value + 1..).next().map(|(&s, &e)| (s, e)),
        };

        match (prev_opt, next_opt) {
            (Some((p_start, p_end)), Some((n_start, n_end))) => {
                if value <= p_end {
                    // Value is within prev range
                    return;
                }
                if value == p_end + 1 && value + 1 == n_start {
                    // Value bridges prev and next
                    self.ranges.remove(&n_start);
                    self.ranges.insert(p_start, n_end);
                } else if value == p_end + 1 {
                    // Value is adjacent to prev's end
                    self.ranges.insert(p_start, value);
                } else if value + 1 == n_start {
                    // Value is adjacent to next's start
                    self.ranges.remove(&n_start);
                    self.ranges.insert(value, n_end);
                } else {
                    // New isolated range
                    self.ranges.insert(value, value);
                }
            }
            (Some((p_start, p_end)), None) => {
                if value <= p_end {
                    // Value is within prev range
                    return;
                }
                if value == p_end + 1 {
                    // Value is adjacent to prev's end
                    self.ranges.insert(p_start, value);
                } else {
                    // New isolated range
                    self.ranges.insert(value, value);
                }
            }
            (None, Some((n_start, n_end))) => {
                if value + 1 == n_start {
                    // Value is adjacent to next's start
                    self.ranges.remove(&n_start);
                    self.ranges.insert(value, n_end);
                } else {
                    // New isolated range
                    self.ranges.insert(value, value);
                }
            }
            (None, None) => {
                // Map is empty or value is isolated
                self.ranges.insert(value, value);
            }
        }
    }

    /// Returns the range that contains the given value.
    pub fn get(&self, value: u64) -> Option<(u64, u64)> {
        if let Some((&start, &end)) = self.ranges.range(..=value).next_back()
            && value <= end
        {
            return Some((start, end));
        }
        None
    }

    /// Removes a range `[start, end]` (inclusive) from the [RMap].
    ///
    /// # Behavior
    ///
    /// - If the removal range completely covers an existing range, the existing range is removed.
    /// - If the removal range is a sub-range of an existing range, the existing range may be split
    ///   into two (e.g., removing `[3, 4]` from `[1, 6]` results in `[1, 2]` and `[5, 6]`).
    /// - If the removal range overlaps with the start or end of an existing range, the existing
    ///   range is truncated (e.g., removing `[1, 2]` from `[1, 5]` results in `[3, 5]`).
    /// - If the removal range covers multiple existing ranges, all such ranges are affected or removed.
    /// - If `start > end`, the method does nothing.
    /// - If the removal range does not overlap with any existing range, the map remains unchanged.
    ///
    /// # Complexity
    ///
    /// O((M + 1) log N), where N is the number of ranges in the map and M is the number of ranges
    /// overlapping the removal range. Each overlapping range costs one removal, plus at most two
    /// insertions in total for the pieces that stick out.
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// map.insert(1); map.insert(2); map.insert(3); // Map: [1, 3]
    /// map.insert(5); map.insert(6); map.insert(7); // Map: [1, 3], [5, 7]
    ///
    /// map.remove(2, 6); // Results in [1, 1], [7, 7]
    /// assert_eq!(map.get(1), Some((1, 1)));
    /// assert_eq!(map.get(2), None);
    /// assert_eq!(map.get(6), None);
    /// assert_eq!(map.get(7), Some((7, 7)));
    /// ```
    pub fn remove(&mut self, start: u64, end: u64) {
        if start > end {
            return;
        }

        // Every range that overlaps or follows `start`, cut off past `end`.
        let overlapping: Vec<(u64, u64)> = self
            .iter_from(start)
            .take_while(|&(&r_start, _)| r_start <= end)
            .map(|(&r_start, &r_end)| (r_start, r_end))
            .collect();

        // Remove each overlapping range and re-add whatever sticks out on either side.
        for (r_start, r_end) in overlapping {
            self.ranges.remove(&r_start);
            if r_start < start {
                self.ranges.insert(r_start, start - 1);
            }
            if r_end > end {
                self.ranges.insert(end + 1, r_end);
            }
        }
    }

    /// Returns an iterator over the ranges `(start, end)` in the [RMap].
    ///
    /// The ranges are yielded in ascending order of their start points.
    /// Each tuple represents an inclusive range `[start, end]`.
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// map.insert(0); map.insert(1); // Map: [0, 1]
    /// map.insert(3); map.insert(4); // Map: [0, 1], [3, 4]
    ///
    /// let mut iter = map.iter();
    /// assert_eq!(iter.next(), Some((&0, &1)));
    /// assert_eq!(iter.next(), Some((&3, &4)));
    /// assert_eq!(iter.next(), None);
    /// ```
    pub fn iter(&self) -> impl Iterator<Item = (&u64, &u64)> {
        self.ranges.iter()
    }

    /// Returns an iterator over ranges `(start, end)` that overlap or follow `from`.
    ///
    /// A range overlaps `from` if its end >= `from`. Ranges are yielded in
    /// ascending order of their start points.
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// map.insert(0); map.insert(1); // Map: [0, 1]
    /// map.insert(3); map.insert(4); // Map: [0, 1], [3, 4]
    /// map.insert(7); // Map: [0, 1], [3, 4], [7, 7]
    ///
    /// let v: Vec<_> = map.iter_from(2).collect();
    /// assert_eq!(v, vec![(&3, &4), (&7, &7)]);
    ///
    /// let v: Vec<_> = map.iter_from(1).collect();
    /// assert_eq!(v, vec![(&0, &1), (&3, &4), (&7, &7)]);
    ///
    /// let v: Vec<_> = map.iter_from(4).collect();
    /// assert_eq!(v, vec![(&3, &4), (&7, &7)]);
    /// ```
    pub fn iter_from(&self, from: u64) -> impl Iterator<Item = (&u64, &u64)> {
        // The last range whose start <= `from` might contain `from` (if its end >= `from`).
        let candidate = self
            .ranges
            .range(..=from)
            .next_back()
            .filter(|&(_, &end)| end >= from);

        // All ranges starting after `from` are guaranteed to follow.
        let tail = match from {
            u64::MAX => None,
            _ => Some(self.ranges.range(from + 1..)),
        };
        candidate.into_iter().chain(tail.into_iter().flatten())
    }

    /// Retrieve the first index in the [RMap].
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// assert_eq!(map.first_index(), None);
    /// map.insert(3); map.insert(4); // Map: [3, 4]
    /// assert_eq!(map.first_index(), Some(3));
    /// map.insert(1); // Map: [1, 1], [3, 4]
    /// assert_eq!(map.first_index(), Some(1));
    /// ```
    pub fn first_index(&self) -> Option<u64> {
        self.ranges.first_key_value().map(|(&start, _)| start)
    }

    /// Retrieve the last index in the [RMap].
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// assert_eq!(map.last_index(), None);
    /// map.insert(1); map.insert(2); // Map: [1, 2]
    /// assert_eq!(map.last_index(), Some(2));
    /// map.insert(5); // Map: [1, 2], [5, 5]
    /// assert_eq!(map.last_index(), Some(5));
    /// ```
    pub fn last_index(&self) -> Option<u64> {
        self.ranges.last_key_value().map(|(_, &end)| end)
    }

    /// Finds the end of the range containing `value` and the start of the
    /// range succeeding `value`. This method is useful for identifying gaps around a given point.
    ///
    /// # Behavior
    ///
    /// - If `value` falls within an existing range `[r_start, r_end]`, `current_range_end` will be `Some(r_end)`.
    /// - If `value` falls in a gap between two ranges `[..., prev_end]` and `[next_start, ...]`,
    ///   `current_range_end` will be `None` and `next_range_start` will be `Some(next_start)`.
    /// - If `value` is before all ranges in the map, `current_range_end` will be `None`.
    /// - If `value` is after all ranges in the map (or within the last range), `next_range_start` will be `None`.
    /// - If the map is empty, both will be `None`.
    ///
    /// # Arguments
    ///
    /// * `value`: The `u64` value to query around.
    ///
    /// # Returns
    ///
    /// A tuple `(Option<u64>, Option<u64>)` where:
    /// - The first element (`current_range_end`) is `Some(end)` of the range that contains `value`. It's `None` if `value` is before all ranges, the map is empty, or `value` is not in any range.
    /// - The second element (`next_range_start`) is `Some(start)` of the first range that begins strictly after `value`. It's `None` if no range starts after `value` or the map is empty.
    ///
    /// # Complexity
    ///
    /// O(log N) where N is the number of ranges in [RMap].
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// map.insert(1); map.insert(2); // Map: [1, 2]
    /// map.insert(5); map.insert(6); // Map: [1, 2], [5, 6]
    ///
    /// assert_eq!(map.next_gap(0), (None, Some(1)));        // Before all ranges
    /// assert_eq!(map.next_gap(1), (Some(2), Some(5)));     // Value is at the start of a range
    /// assert_eq!(map.next_gap(2), (Some(2), Some(5)));     // Value is at the end of a range
    /// assert_eq!(map.next_gap(3), (None, Some(5)));     // Value is in a gap
    /// assert_eq!(map.next_gap(5), (Some(6), None));        // Value is at the start of the last range
    /// assert_eq!(map.next_gap(6), (Some(6), None));        // Value is at the end of the last range
    /// assert_eq!(map.next_gap(7), (None, None));        // After all ranges
    /// ```
    pub fn next_gap(&self, value: u64) -> (Option<u64>, Option<u64>) {
        let current_range_end = match self.ranges.range(..=value).next_back().map(|(_, &end)| end) {
            Some(end) if end >= value => Some(end),
            _ => None,
        };

        let next_range_start = match value {
            u64::MAX => None,
            _ => self
                .ranges
                .range(value + 1..)
                .next()
                .map(|(&start, _)| start),
        };

        (current_range_end, next_range_start)
    }

    /// Returns up to `max` missing items starting from `start`.
    ///
    /// This method iterates through gaps between existing ranges, collecting missing indices
    /// until either `max` items are found or there are no more gaps to fill.
    ///
    /// # Arguments
    ///
    /// * `start`: The index to start searching from (inclusive).
    /// * `max`: The maximum number of missing items to return.
    ///
    /// # Returns
    ///
    /// A vector containing up to `max` missing indices from gaps between ranges.
    /// The vector may contain fewer than `max` items if there aren't enough gaps.
    /// If there are no more ranges after the current position, no items are returned.
    ///
    /// # Complexity
    ///
    /// O(log N + M) where N is the number of ranges in [RMap] and M is the number of missing items
    /// returned (at most `max`).
    ///
    /// # Example
    ///
    /// ```
    /// use commonware_storage::rmap::RMap;
    ///
    /// let mut map = RMap::new();
    /// map.insert(1); map.insert(2); // Map: [1, 2]
    /// map.insert(5); map.insert(6); // Map: [1, 2], [5, 6]
    /// map.insert(10);                // Map: [1, 2], [5, 6], [10, 10]
    ///
    /// // Starting from 0, find up to 5 missing items
    /// assert_eq!(map.missing_items(0, 5), vec![0, 3, 4, 7, 8]);
    ///
    /// // Starting from 3, find up to 3 missing items
    /// assert_eq!(map.missing_items(3, 3), vec![3, 4, 7]);
    ///
    /// // Starting from 7, find up to 10 missing items (only gaps are returned)
    /// assert_eq!(map.missing_items(7, 10), vec![7, 8, 9]);
    ///
    /// // Starting from 11, there are no more ranges, so no gaps
    /// assert_eq!(map.missing_items(11, 5), Vec::<u64>::new());
    /// ```
    pub fn missing_items(&self, start: u64, max: usize) -> Vec<u64> {
        if max == 0 {
            return Vec::new();
        }
        let mut missing = Vec::with_capacity(max);

        // Each range closes the gap before it. The scan then resumes past it.
        let mut current = start;
        for (&r_start, &r_end) in self.iter_from(start) {
            missing.extend((current..r_start).take(max - missing.len()));
            if missing.len() == max {
                break;
            }
            let Some(next) = r_end.checked_add(1) else {
                break;
            };
            current = next;
        }
        missing
    }
}
