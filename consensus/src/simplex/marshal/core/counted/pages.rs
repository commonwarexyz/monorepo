//! The queue of counted reads for ranges of finalized commitments.
//!
//! This module holds the rules of a page and performs no I/O. The actor sends the requests that
//! it returns.

use super::{PAGE_MAX, PAGES_OPEN, tally::Tally, wire::Range};
use crate::{simplex::types::with_encoded_digest, types::Height};
use commonware_cryptography::{Digest, Hasher as _, Sha256, sha256};
use commonware_utils::{
    Array, N3f1,
    ordered::{Quorum as _, Set},
};
use std::time::{Duration, SystemTime};

/// Tracks replies from the committee until a page decides.
struct Read<P> {
    roster: Set<P>,
    me: Option<usize>,
    tally: Tally<sha256::Digest>,
    asked_at: SystemTime,
}

impl<P: Array> Read<P> {
    /// Returns the members other than this node that have not answered.
    fn silent(&self) -> Vec<P> {
        (0..self.roster.len())
            .filter(|&member| Some(member) != self.me && !self.tally.answered(member))
            .map(|member| self.roster[member].clone())
            .collect()
    }
}

enum State<P, C> {
    Asking(Box<Read<P>>),
    Decided { commitments: Vec<C>, next: usize },
}

struct Page<P, C> {
    range: Range,
    state: State<P, C>,
}

/// At most `PAGES_OPEN` pages.
pub(crate) struct Pages<P, C> {
    queue: Vec<Page<P, C>>,
}

impl<P, C> Default for Pages<P, C> {
    fn default() -> Self {
        Self { queue: Vec::new() }
    }
}

/// Returns the hash that identifies a page's commitments in a tally.
fn hash<C: Digest>(commitments: &[C]) -> sha256::Digest {
    let mut hasher = Sha256::default();
    for commitment in commitments {
        with_encoded_digest(commitment, |bytes| {
            hasher.update(bytes);
        });
    }
    hasher.finalize().1
}

impl<P: Array, C: Digest> Pages<P, C> {
    /// Returns whether the queue has room for another page.
    pub(crate) const fn has_room(&self) -> bool {
        self.queue.len() < PAGES_OPEN
    }

    /// Returns whether the queue is empty.
    pub(crate) const fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Returns the range of the queued page that holds `height`.
    pub(crate) fn containing(&self, height: Height) -> Option<Range> {
        self.queue
            .iter()
            .map(|page| page.range)
            .find(|range| range.contains(height))
    }

    /// Returns the lowest start of a queued page above `height`.
    pub(crate) fn next_start_above(&self, height: Height) -> Option<Height> {
        self.queue
            .iter()
            .map(|page| page.range.start())
            .filter(|start| *start > height)
            .min()
    }

    /// Opens the page that starts at `m` and ends at the lowest of `m + PAGE_MAX - 1`, `g` and
    /// `epoch_last`, counted over `roster`, and returns the range and all members
    /// except this node, whose index is `me`.
    ///
    /// Returns `None` and opens nothing if the range is empty or fewer than `W` members are
    /// remote, so no answer can decide it.
    pub(crate) fn open(
        &mut self,
        m: Height,
        g: Height,
        epoch_last: Height,
        roster: &Set<P>,
        me: Option<usize>,
        now: SystemTime,
    ) -> Option<(Range, Vec<P>)> {
        assert!(self.has_room(), "page queue is full");
        let last = m
            .get()
            .saturating_add(PAGE_MAX as u64 - 1)
            .min(g.get())
            .min(epoch_last.get());
        let range = Range::inclusive(m, Height::new(last))?;
        if roster.is_empty() {
            return None;
        }
        let threshold = roster.max_faults::<N3f1>() as usize + 1;
        let read = Read {
            roster: roster.clone(),
            me,
            tally: Tally::new(roster.len(), threshold),
            asked_at: now,
        };
        let recipients = read.silent();
        if recipients.len() < threshold {
            return None;
        }
        self.queue.push(Page {
            range,
            state: State::Asking(Box::new(read)),
        });
        Some((range, recipients))
    }

    /// Records the page of `sender` for `range`. Returns `true` when this is
    /// the `W`-th identical page from distinct members of the roster. A page from outside the
    /// roster, from this node, for a range that no queued page asks for, or after the member's
    /// first page counts nothing and is not hashed.
    pub(crate) fn on_answer(&mut self, sender: &P, range: Range, commitments: Vec<C>) -> bool {
        let Some(page) = self.queue.iter_mut().find(|page| page.range == range) else {
            return false;
        };
        let State::Asking(read) = &mut page.state else {
            return false;
        };
        let Some(member) = read.roster.position(sender) else {
            return false;
        };
        if Some(member) == read.me || read.tally.answered(member) {
            return false;
        }
        if !read.tally.record(member, hash(&commitments)) {
            return false;
        }
        page.state = State::Decided {
            commitments,
            next: 0,
        };
        true
    }

    /// Returns the range of the page whose retry is due earliest, if it is due at `now`, and the
    /// members that have not answered it. One page asks again per call.
    pub(crate) fn on_retry(&mut self, now: SystemTime, retry: Duration) -> Option<(Range, Vec<P>)> {
        let (range, read) = self
            .queue
            .iter_mut()
            .filter_map(|page| match &mut page.state {
                State::Asking(read) => Some((page.range, read)),
                State::Decided { .. } => None,
            })
            .min_by_key(|(_, read)| read.asked_at)?;
        if read.asked_at.checked_add(retry).is_none_or(|due| due > now) {
            return None;
        }
        read.asked_at = now;
        Some((range, read.silent()))
    }

    /// Returns the earliest time at which a page that is still asking is due to ask again. A
    /// time beyond the clock's range is never due.
    pub(crate) fn next_deadline(&self, retry: Duration) -> Option<SystemTime> {
        self.queue
            .iter()
            .filter_map(|page| match &page.state {
                State::Asking(read) => read.asked_at.checked_add(retry),
                State::Decided { .. } => None,
            })
            .min()
    }

    /// Returns the highest end of a decided page that still has bodies to schedule.
    pub(crate) fn schedule_end(&self) -> Option<Height> {
        self.queue
            .iter()
            .filter_map(|page| match &page.state {
                State::Decided { next, .. } if *next < page.range.len() => Some(page.range.last()),
                _ => None,
            })
            .max()
    }

    /// Takes a commitment once. The scheduler visits missing heights in ascending order, so
    /// every earlier height in this page is processed, stored or already scheduled.
    pub(crate) fn take(&mut self, height: Height) -> Option<C> {
        let page = self
            .queue
            .iter_mut()
            .find(|page| page.range.contains(height))?;
        let State::Decided { commitments, next } = &mut page.state else {
            return None;
        };
        let offset = (height.get() - page.range.start().get()) as usize;
        if offset < *next {
            return None;
        }
        *next = offset + 1;
        Some(commitments[offset])
    }

    /// Removes every page for which `done` holds.
    pub(crate) fn prune(&mut self, mut done: impl FnMut(Range) -> bool) {
        self.queue.retain(|page| !done(page.range));
    }

    /// Removes the page that holds `height`.
    pub(crate) fn drop_containing(&mut self, height: Height) {
        self.queue.retain(|page| !page.range.contains(height));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex::mocks::digest::Tagged;
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey, sha256::Digest as D};

    type K = commonware_cryptography::ed25519::PublicKey;

    const RETRY: Duration = Duration::from_secs(1);

    fn roster(n: u64) -> Set<K> {
        Set::from_iter_dedup((0..n).map(|i| PrivateKey::from_seed(i).public_key()))
    }

    fn chain(len: u64, salt: &[u8]) -> Vec<D> {
        (1..=len)
            .map(|h| Sha256::hash(&[salt, &h.to_be_bytes()]))
            .collect()
    }

    fn t(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn h(height: u64) -> Height {
        Height::new(height)
    }

    // A single member cannot change the first commitment by changing only its tag.
    #[test]
    fn test_page_tally_binds_encoded_tags() {
        let roster = roster(4);
        let mut pages = Pages::default();
        let (range, asked) = pages
            .open(h(1), h(4), h(4), &roster, Some(0), t(0))
            .unwrap();
        let honest: Vec<_> = (1..=4).map(|i| Tagged([0, i])).collect();
        let mut forged = honest.clone();
        forged[0] = Tagged([1, 1]);
        assert!(!pages.on_answer(&asked[0], range, honest.clone()));
        assert!(!pages.on_answer(&asked[1], range, forged));
        assert!(pages.on_answer(&asked[2], range, honest.clone()));
        assert_eq!(pages.take(h(1)), Some(honest[0]));
    }

    /// Opens the page [1, 32] at n = 7 with member 0 as this node, and returns its range and the
    /// members asked.
    fn open(pages: &mut Pages<K, D>, roster: &Set<K>, now: SystemTime) -> (Range, Vec<K>) {
        pages
            .open(h(1), h(100), h(1000), roster, Some(0), now)
            .expect("page opens")
    }

    /// Every member other than this node is asked. The page ends at the gap, the epoch or
    /// PAGE_MAX, with no overflow at the top of the height space. Fails if this node is asked or
    /// a member is left out.
    #[test]
    fn test_every_remote_member_is_asked() {
        let roster = roster(7);
        for me in [None, Some(0), Some(6)] {
            let mut pages = Pages::<K, D>::default();
            let (_, asked) = pages
                .open(h(1), h(100), h(1000), &roster, me, t(0))
                .unwrap();
            let expected: Vec<K> = (0..7)
                .filter(|&i| Some(i) != me)
                .map(|i| roster[i].clone())
                .collect();
            assert_eq!(asked, expected);
        }
        let cases = [
            (1u64, 100u64, 1000u64, 32u64),
            (1, 10, 1000, 10),
            (99, 5100, 100, 100),
            (u64::MAX - 3, u64::MAX, u64::MAX, u64::MAX),
        ];
        for (m, g, epoch_last, last) in cases {
            let mut pages = Pages::<K, D>::default();
            let (range, _) = pages
                .open(h(m), h(g), h(epoch_last), &roster, Some(0), t(0))
                .unwrap();
            assert_eq!((range.start(), range.last()), (h(m), h(last)));
        }

        // Opening a page requires at least W remote members.
        let mut pages = Pages::<K, D>::default();
        let alone = Set::from_iter_dedup(roster.iter().take(1).cloned());
        assert!(
            pages
                .open(h(1), h(10), h(10), &alone, Some(0), t(0))
                .is_none()
        );
        assert!(pages.is_empty());
    }

    /// The first W - 1 matching pages do not decide the read. The W-th decides it. Pages that
    /// differ in any commitment count apart, a member's second page counts nothing, and neither a
    /// non-member nor this node counts. Fails with a threshold of W - 1, if a member counts twice,
    /// or if two different pages count together.
    #[test]
    fn test_w_identical_pages_decide() {
        let roster = roster(7);
        let honest = chain(32, b"a");
        let forged = chain(32, b"b");
        let mut pages = Pages::<K, D>::default();
        let (range, asked) = open(&mut pages, &roster, t(0));

        // Two faulty members send forged pages, one of which differs from the honest page only
        // in its last commitment, and one of them sends the honest page too.
        let mut tail = honest.clone();
        tail[31] = forged[31];
        assert!(!pages.on_answer(&asked[0], range, forged));
        assert!(!pages.on_answer(&asked[1], range, tail));
        assert!(!pages.on_answer(&asked[1], range, honest.clone()));
        // A non-member and this node do not count.
        let outsider = PrivateKey::from_seed(100).public_key();
        assert!(!pages.on_answer(&outsider, range, honest.clone()));
        assert!(!pages.on_answer(&roster[0], range, honest.clone()));

        assert!(!pages.on_answer(&asked[2], range, honest.clone()));
        assert!(!pages.on_answer(&asked[3], range, honest.clone()));
        assert_eq!(pages.take(h(1)), None);
        assert!(pages.on_answer(&asked[4], range, honest.clone()));
        assert_eq!(pages.schedule_end(), Some(h(32)));
        assert_eq!(pages.take(h(1)), Some(honest[0]));
        assert_eq!(pages.take(h(1)), None);
        assert_eq!(pages.take(h(32)), Some(honest[31]));
        assert_eq!(pages.schedule_end(), None);
        assert_eq!(pages.containing(h(1)), Some(range));

        // A decided page takes no more answers and asks nothing again.
        assert!(!pages.on_answer(&asked[5], range, honest));
        assert_eq!(pages.next_deadline(RETRY), None);
        assert!(pages.on_retry(t(10), RETRY).is_none());
    }

    /// A page for a range that no queued page asks for counts nothing, also with the same start.
    /// Fails if answers are matched by start alone.
    #[test]
    fn test_page_for_another_range_does_not_count() {
        let roster = roster(4);
        let mut pages = Pages::<K, D>::default();
        let (range, asked) = pages
            .open(h(1), h(100), h(1000), &roster, Some(0), t(0))
            .unwrap();
        let shorter = Range::new(h(1), 31).unwrap();
        let commitments = chain(31, b"a");
        assert!(!pages.on_answer(&asked[0], shorter, commitments.clone()));
        assert!(!pages.on_answer(&asked[1], shorter, commitments));
        assert_eq!(pages.take(h(1)), None);
        // The members can still answer the asked range.
        let commitments = chain(32, b"a");
        assert!(!pages.on_answer(&asked[0], range, commitments.clone()));
        assert!(pages.on_answer(&asked[1], range, commitments));
    }

    /// The retry asks again exactly the members that have not answered, once per retry interval.
    /// Fails if a dropped request is never asked again.
    #[test]
    fn test_retry_asks_the_members_that_have_not_answered() {
        let roster = roster(7);
        let mut pages = Pages::<K, D>::default();
        let (range, asked) = open(&mut pages, &roster, t(0));
        pages.on_answer(&asked[0], range, chain(32, b"a"));
        pages.on_answer(&asked[1], range, chain(32, b"b"));
        assert_eq!(pages.next_deadline(RETRY), Some(t(1)));
        assert!(pages.on_retry(t(0), RETRY).is_none());
        assert_eq!(
            pages.on_retry(t(1), RETRY),
            Some((range, asked[2..].to_vec()))
        );
        assert!(pages.on_retry(t(1), RETRY).is_none());
        assert_eq!(pages.next_deadline(RETRY), Some(t(2)));
    }

    /// A retry interval beyond the clock's range never comes due and does not panic. Fails if
    /// the deadline addition is unchecked.
    #[test]
    fn test_retry_beyond_the_clock_never_comes_due() {
        let roster = roster(7);
        let mut pages = Pages::<K, D>::default();
        open(&mut pages, &roster, t(0));
        assert_eq!(pages.next_deadline(Duration::MAX), None);
        assert!(pages.on_retry(t(1_000_000), Duration::MAX).is_none());
    }

    /// A page opened later does not postpone the retry of an older page. Fails if all pages
    /// share one deadline.
    #[test]
    fn test_later_page_does_not_postpone_an_older_retry() {
        let roster = roster(7);
        let mut pages = Pages::<K, D>::default();
        let (first, _) = open(&mut pages, &roster, t(0));
        pages
            .open(h(33), h(100), h(1000), &roster, Some(0), t(1))
            .unwrap();
        let retry = Duration::from_secs(2);
        assert_eq!(pages.next_deadline(retry), Some(t(2)));
        assert_eq!(pages.on_retry(t(2), retry).unwrap().0, first);
        assert!(pages.on_retry(t(2), retry).is_none());
        assert_eq!(pages.next_deadline(retry), Some(t(3)));
        assert_eq!(pages.on_retry(t(3), retry).unwrap().0.start(), h(33));
    }

    #[test]
    fn test_queue_lookup_prune_and_drop() {
        let roster = roster(7);
        let mut pages = Pages::<K, D>::default();
        for m in [1u64, 33, 65, 97] {
            pages
                .open(h(m), h(1000), h(1000), &roster, Some(0), t(0))
                .unwrap();
        }
        assert!(!pages.has_room());
        assert_eq!(pages.containing(h(40)).map(|r| r.start()), Some(h(33)));
        assert_eq!(pages.next_start_above(h(40)), Some(h(65)));
        assert_eq!(pages.next_start_above(h(97)), None);
        pages.drop_containing(h(1));
        assert!(pages.containing(h(1)).is_none());
        pages.prune(|range| range.start() == h(65));
        assert!(pages.containing(h(70)).is_none());
        assert!(pages.has_room());
    }
}
