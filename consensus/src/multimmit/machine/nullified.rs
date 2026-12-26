//! The views a node proved nullified.

use crate::types::View;
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, Read, ReadExt as _, Write};
use core::ops::Range;

/// The nullified views a node still needs to know about, as two runs around one gap.
///
/// The current run is `gap.end..current`. A proposal of the current view may skip exactly the views
/// in it. The earlier run is `from..gap.start`. It joins the current run once the gap is proven
/// nullified, so proving the gap never needs an earlier exit again. An empty gap leaves one run,
/// `from..current`.
///
/// The type does not know the current view. Leaving a view through its nullification only moves the
/// current view, so it changes nothing here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NullifiedViews {
    from: View,
    gap: Range<View>,
}

impl NullifiedViews {
    /// Starts one run at `from`.
    pub(crate) const fn starting(from: View) -> Self {
        Self {
            from,
            gap: from..from,
        }
    }

    /// Returns the first view of the current run.
    pub(crate) const fn reach(&self) -> View {
        self.gap.end
    }

    /// Returns whether `view` lies in one of the runs.
    pub(crate) fn contains(&self, view: View, current: View) -> bool {
        (self.from..self.gap.start).contains(&view) || (self.gap.end..current).contains(&view)
    }

    /// Returns whether the current run ends above the view after `anchor`, so the node cannot build
    /// on that anchor.
    pub(crate) fn open_above(&self, anchor: View) -> bool {
        anchor.next() < self.gap.end
    }

    /// Records that the node went from `current` to `entered` without a nullification of the views
    /// between: it skipped them, or it left `current` through a V-QC.
    ///
    /// The run that reaches down to `anchor` stays. It is the current one, or the earlier one while
    /// an older gap is still open. If neither reaches it, the current run stays: an earlier run
    /// that is empty or ends above the anchor proves nothing the node can build on.
    pub(crate) fn skip(&mut self, anchor: View, current: View, entered: View) {
        let earlier = self.from < self.gap.start && self.from <= anchor.next();
        if !(self.open_above(anchor) && earlier) {
            self.from = self.gap.end;
            self.gap.start = current;
        }
        self.gap.end = entered;
    }

    /// Adds the view just below the current run to it.
    pub(crate) fn extend(&mut self) {
        let Some(below) = self.gap.end.previous() else {
            return;
        };
        if self.gap.is_empty() {
            *self = Self::starting(below);
        } else if below == self.gap.start {
            *self = Self::starting(self.from);
        } else {
            self.gap.end = below;
        }
    }

    /// Returns whether both runs lie in order below `current`.
    pub(crate) fn valid(&self, current: View) -> bool {
        let ordered = !self.from.is_zero()
            && self.from <= self.gap.start
            && self.gap.start <= self.gap.end
            && self.gap.end <= current;
        ordered && (!self.gap.is_empty() || self.gap.start == self.from)
    }
}

impl Write for NullifiedViews {
    fn write(&self, buf: &mut impl BufMut) {
        self.from.write(buf);
        self.gap.start.write(buf);
        self.gap.end.write(buf);
    }
}

impl EncodeSize for NullifiedViews {
    fn encode_size(&self) -> usize {
        self.from.encode_size() + self.gap.start.encode_size() + self.gap.end.encode_size()
    }
}

impl Read for NullifiedViews {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self {
            from: View::read(buf)?,
            gap: View::read(buf)?..View::read(buf)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use std::collections::BTreeSet;

    /// Returns the runs after a node at `current` that holds `nullified` skips to `entered`.
    fn skipped(
        mut nullified: NullifiedViews,
        anchor: u64,
        current: u64,
        entered: u64,
    ) -> NullifiedViews {
        nullified.skip(View::new(anchor), View::new(current), View::new(entered));
        assert!(nullified.valid(View::new(entered)));
        nullified
    }

    fn runs(from: u64, gap: Range<u64>) -> NullifiedViews {
        NullifiedViews {
            from: View::new(from),
            gap: View::new(gap.start)..View::new(gap.end),
        }
    }

    #[test]
    fn a_skip_keeps_the_run_that_reaches_the_anchor() {
        // The earlier run 3..5 reaches the anchor, so the current run 8..10 goes.
        assert_eq!(skipped(runs(3, 5..8), 2, 10, 12), runs(3, 5..12));

        // The current run 4..6 reaches the anchor.
        assert_eq!(skipped(runs(1, 1..4), 3, 6, 7), runs(4, 6..7));
    }

    #[test]
    fn a_skip_keeps_the_current_run_if_no_run_reaches_the_anchor() {
        // No view is proven below the gap, so the views 4 and 5 stay proven.
        assert_eq!(skipped(runs(1, 1..4), 0, 6, 7), runs(4, 6..7));

        // The one run 4..7 ends above the anchor.
        assert_eq!(skipped(runs(4, 4..4), 0, 7, 9), runs(4, 7..9));

        // The earlier run 4..6 ends above the anchor, as the current run 7..9 does.
        assert_eq!(skipped(runs(4, 6..7), 0, 9, 12), runs(7, 9..12));
    }

    /// Applies every sequence of moves and compares the runs with the plain set of nullified views.
    #[test]
    fn one_open_gap_loses_no_proof() {
        const MOVES: usize = 7;
        for case in 0..4usize.pow(MOVES as u32) {
            let mut nullified = NullifiedViews::starting(View::new(1));
            let mut known = BTreeSet::new();
            let mut current = 1;
            for step in 0..MOVES {
                let anchored = !nullified.open_above(View::zero());
                match case / 4usize.pow(step as u32) % 4 {
                    // The node leaves its view through a nullification.
                    0 => {
                        known.insert(current);
                        current += 1;
                    }
                    // It skips views while no gap is open.
                    distance @ (1 | 2) if anchored => {
                        let entered = current + distance as u64;
                        nullified.skip(View::zero(), View::new(current), View::new(entered));
                        current = entered;
                    }
                    // It learns the nullification it needs next.
                    3 if nullified.reach() > View::new(1) => {
                        known.insert(nullified.reach().get() - 1);
                        nullified.extend();
                    }
                    _ => {}
                }
                assert!(nullified.valid(View::new(current)));
                let decoded = NullifiedViews::decode(nullified.encode()).unwrap();
                assert_eq!(decoded, nullified);
                for view in 1..current {
                    assert_eq!(
                        nullified.contains(View::new(view), View::new(current)),
                        known.contains(&view)
                    );
                }
                for anchor in 0..current {
                    let proven = (anchor + 1..current).all(|view| known.contains(&view));
                    assert_eq!(!nullified.open_above(View::new(anchor)), proven);
                }
            }
        }
    }
}
