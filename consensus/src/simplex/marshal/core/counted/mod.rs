//! Counted pages for non-transferable schemes. The rules are in [the channel's
//! docs](crate::simplex::marshal::counted).

mod pages;
pub(crate) use pages::Pages;
mod tally;
mod window;
pub(crate) use window::Window;
pub(crate) mod wire;
use crate::types::Height;
use commonware_cryptography::Digest;
use std::time::Duration;
pub(crate) use wire::{Message, Range};

/// The largest number of heights in a page.
pub const PAGE_MAX: usize = 32;

/// The largest number of pages held at a time.
pub const PAGES_OPEN: usize = 4;

/// The shortest gap for which the first page opens. The parent walk fills a shorter gap in as
/// many round trips as a page needs.
pub(crate) const PAGE_MIN_GAP: u64 = 3;

/// The number of final commitments held in memory to answer reads without archive reads.
pub(crate) const COMMITMENT_CACHE: usize = 16_384;

/// Returns whether a member may answer for a range that ends at `last`. The end must be at or below
/// its finalized tip `tip` and below the lowest finalized-archive write that may not be durable
/// yet.
pub(crate) fn servable(last: Height, tip: Height, barrier: Option<Height>) -> bool {
    last <= tip && barrier.is_none_or(|barrier| last < barrier)
}

/// Returns the lowest `limit` heights above `processed` and at or below `tip` that have no stored
/// block, found by jumps over the stored ranges that `next_gap` reports (see
/// [`crate::simplex::marshal::store::Blocks::next_gap`]).
pub(crate) fn window(
    processed: Height,
    tip: Height,
    limit: usize,
    next_gap: impl Fn(Height) -> (Option<Height>, Option<Height>),
) -> Vec<Height> {
    let mut window = Vec::new();
    let mut cursor = processed.get().checked_add(1);
    while let Some(height) = cursor
        && height <= tip.get()
        && window.len() < limit
    {
        let (end, next) = next_gap(Height::new(height));
        if let Some(end) = end {
            cursor = end.get().checked_add(1);
            continue;
        }
        let gap_end = next.map_or(tip.get(), |next| next.get() - 1).min(tip.get());
        let take = (gap_end - height + 1).min((limit - window.len()) as u64);
        window.extend((height..=height + (take - 1)).map(Height::new));
        cursor = gap_end.checked_add(1);
    }
    window
}

/// Returns the start `m` and the gap end `g` of the next page. The start is the lowest height
/// above `processed` and at or below `tip` that has no stored block and is in no queued page,
/// and `g` is the height below the next height above `m` that is stored or in a queued page,
/// and never above `tip`. Returns `None` if there is no such height, or if the queue is empty
/// and the gap is shorter than [`PAGE_MIN_GAP`].
pub(crate) fn next_page<P: commonware_utils::Array, C: Digest>(
    processed: Height,
    tip: Height,
    pages: &Pages<P, C>,
    next_gap: impl Fn(Height) -> (Option<Height>, Option<Height>),
) -> Option<(Height, Height)> {
    let mut cursor = processed.get().checked_add(1);
    let m = loop {
        let height = cursor.filter(|height| *height <= tip.get())?;
        if let Some(end) = next_gap(Height::new(height)).0 {
            cursor = end.get().checked_add(1);
        } else if let Some(range) = pages.containing(Height::new(height)) {
            cursor = range.last().get().checked_add(1);
        } else {
            break Height::new(height);
        }
    };
    let mut g = tip.get();
    if let Some(next) = next_gap(m).1 {
        g = g.min(next.get() - 1);
    }
    if let Some(next) = pages.next_start_above(m) {
        g = g.min(next.get() - 1);
    }
    if pages.is_empty() && g - m.get() < PAGE_MIN_GAP - 1 {
        return None;
    }
    Some((m, Height::new(g)))
}

/// The state of the counted channel in the actor.
pub(crate) struct State<P, C> {
    /// The interval after which an open read asks again.
    pub(crate) retry: Duration,
    pub(crate) pages: Pages<P, C>,
    pub(crate) window: Window<C>,
}

impl<P: commonware_utils::Array, C: Digest> State<P, C> {
    pub(crate) fn new(retry: Duration) -> Self {
        Self {
            retry,
            pages: Pages::default(),
            window: Window::new(COMMITMENT_CACHE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::sha256::Digest as D;

    /// Fails if the rule serves a range above the tip, a range that reaches the barrier, or
    /// underflows at a barrier of height 0.
    #[test]
    fn test_servable_rule() {
        let h = Height::new;
        assert!(servable(h(10), h(10), None));
        assert!(!servable(h(11), h(10), None));
        assert!(servable(h(4), h(10), Some(h(5))));
        assert!(!servable(h(5), h(10), Some(h(5))));
        assert!(!servable(h(0), h(10), Some(h(0))));
        assert!(servable(h(0), h(0), None));
        assert!(servable(h(u64::MAX), h(u64::MAX), None));
    }

    /// A model of `next_gap` over stored ranges.
    fn gaps(ranges: &[(u64, u64)]) -> impl Fn(Height) -> (Option<Height>, Option<Height>) + '_ {
        move |value| {
            let v = value.get();
            let current = ranges
                .iter()
                .find(|(s, e)| *s <= v && v <= *e)
                .map(|(_, e)| Height::new(*e));
            let next = ranges
                .iter()
                .filter(|(s, _)| *s > v)
                .map(|(s, _)| Height::new(*s))
                .min();
            (current, next)
        }
    }

    /// The window jumps over stored ranges, stops at the tip and holds at most `limit` heights.
    /// Fails if scheduled or stored heights shift it, or if it reaches above the tip.
    #[test]
    fn test_window_is_the_lowest_missing_heights_up_to_the_tip() {
        let h = Height::new;
        let stored = [(0, 2), (5, 6), (40, 40)];
        assert_eq!(
            window(h(0), h(40), 5, gaps(&stored)),
            vec![h(3), h(4), h(7), h(8), h(9)]
        );
        assert_eq!(
            window(h(0), h(8), 10, gaps(&stored)),
            vec![h(3), h(4), h(7), h(8)]
        );
        // A block stored above the tip adds nothing above the tip.
        let above = [(0, 0), (50, 50)];
        assert_eq!(window(h(0), h(3), 10, gaps(&above)), vec![h(1), h(2), h(3)]);
        // The top of the height space does not overflow.
        let top = [(0, 0)];
        let max = h(u64::MAX);
        assert_eq!(
            window(h(u64::MAX - 2), max, 10, gaps(&top)),
            vec![h(u64::MAX - 1), max]
        );
        assert!(window(max, max, 10, gaps(&top)).is_empty());
    }

    /// The next page starts at the lowest missing height outside queued pages, and its gap ends
    /// below the next stored height or queued page, never above the tip. A short gap opens the
    /// first page only by the gap's length. Fails if the gap end ignores queued pages, the tip or
    /// the top of the height space, or if the short-page rule uses the page length.
    #[test]
    fn test_next_page_bounds() {
        use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
        use commonware_utils::ordered::Set;
        type K = commonware_cryptography::ed25519::PublicKey;
        let h = Height::new;
        let roster = Set::from_iter_dedup((0..7u64).map(|i| PrivateKey::from_seed(i).public_key()));
        let now = std::time::SystemTime::UNIX_EPOCH;
        let mut pages = Pages::<K, D>::default();

        // The walk fills a two-block gap when the queue is empty.
        let stored = [(0, 0), (3, 10)];
        assert_eq!(next_page(h(0), h(10), &pages, gaps(&stored)), None);
        // A gap of 3 opens a page.
        let stored = [(0, 0), (4, 10)];
        assert_eq!(
            next_page(h(0), h(10), &pages, gaps(&stored)),
            Some((h(1), h(3)))
        );

        // The gap runs from the processed block at 98 to the stored block at 5100.
        let stored = [(0, 98), (5100, 5100)];
        assert_eq!(
            next_page(h(98), h(5100), &pages, gaps(&stored)),
            Some((h(99), h(5099)))
        );

        // The gap ends at the finalized tip of 50 even with a stored block at 60.
        let stored = [(0, 0), (60, 60)];
        assert_eq!(
            next_page(h(0), h(50), &pages, gaps(&stored)),
            Some((h(1), h(50)))
        );

        // After dropping [1, 32], the new page must stop before the queued page [33, 64], even
        // with a short gap behind a queued page.
        let stored = [(0, 0), (100, 100)];
        pages
            .open(h(33), h(99), h(1000), &roster, Some(0), now)
            .unwrap();
        assert_eq!(
            next_page(h(0), h(100), &pages, gaps(&stored)),
            Some((h(1), h(32)))
        );
        let stored_short = [(0, 30), (100, 100)];
        assert_eq!(
            next_page(h(0), h(100), &pages, gaps(&stored_short)),
            Some((h(31), h(32)))
        );
        // Above the queued page.
        let stored = [(0, 32), (100, 100)];
        assert_eq!(
            next_page(h(0), h(100), &pages, gaps(&stored)),
            Some((h(65), h(99)))
        );

        // The top of the height space.
        let mut pages = Pages::<K, D>::default();
        let stored = [(0, 0)];
        let max = h(u64::MAX);
        assert_eq!(
            next_page(h(u64::MAX - 10), max, &pages, gaps(&stored)),
            Some((h(u64::MAX - 9), max))
        );
        pages
            .open(h(u64::MAX - 9), max, max, &roster, Some(0), now)
            .unwrap();
        assert_eq!(
            next_page(h(u64::MAX - 10), max, &pages, gaps(&stored)),
            None
        );
    }
}
