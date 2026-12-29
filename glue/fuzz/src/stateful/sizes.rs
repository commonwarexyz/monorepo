//! Storage, mailbox and sync sizes drawn per run.
//!
//! Small sizes turn rare boundaries into common ones: a Simplex journal
//! section per view or two, a Marshal archive section per block or two, a
//! page cache of one page, one repair at a time, a mailbox of one, an
//! acknowledgement window of one block and sync batches of one operation. A
//! driver arms a plan over its input's bytes ([`arm`]) before it builds its
//! runtime; while the guard lives, the stack and the checks read their sizes
//! through this module, and with no plan armed every read returns the
//! default, so unarmed runs and tests are unchanged.
//!
//! A plan is fixed for its run, so every incarnation of an engine reopens its
//! stores with the same layout. Every value is one the production
//! configuration accepts.

use super::{MAILBOX_SIZE, PAGE_CACHE_SIZE};
use commonware_glue::stateful::db::SyncEngineConfig;
use commonware_utils::{FuzzRng, NZU64, NZUsize};
use rand::RngExt as _;
use std::{
    cell::Cell,
    num::{NonZeroU64, NonZeroUsize},
};

/// Mixed into every byte of a run's input for its size plan ([`arm`]).
pub(crate) const SIZES_TAG: u8 = 0x8d;

/// Views per Simplex journal section without a plan.
pub(crate) const VIEWS_PER_SECTION: NonZeroU64 = NZU64!(16);

/// Items per Marshal archive section without a plan.
pub(crate) const SECTION_ITEMS: NonZeroU64 = NZU64!(10);

/// Missing heights a Marshal actor repairs at once without a plan.
pub(crate) const MAX_REPAIR: NonZeroUsize = NZUsize!(10);

/// The acknowledgement window of every Marshal actor without a plan.
pub(crate) const MAX_PENDING_ACKS: NonZeroUsize = NZUsize!(2);

/// The views per section a plan may give every Simplex journal.
const SMALL_VIEWS_PER_SECTION: [NonZeroU64; 2] = [NZU64!(1), NZU64!(2)];

/// The items per section a plan may give every Marshal archive.
const SMALL_SECTION_ITEMS: [NonZeroU64; 2] = [NZU64!(1), NZU64!(2)];

/// The mailbox capacities a plan may give every actor of the stack.
const SMALL_MAILBOXES: [NonZeroUsize; 2] = [NZUsize!(1), NZUsize!(4)];

/// The acknowledgement windows a plan may give every Marshal actor.
const OTHER_PENDING_ACKS: [NonZeroUsize; 2] = [NZUsize!(1), NZUsize!(4)];

/// The fetch batch sizes a plan may give a sync engine of fixed tuning.
const SMALL_FETCH_BATCHES: [NonZeroU64; 2] = [NZU64!(1), NZU64!(2)];

/// One run's sizes. `None` (or `false`) keeps the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sizes {
    views_per_section: Option<NonZeroU64>,
    one_page_cache: bool,
    section_items: Option<NonZeroU64>,
    one_repair: bool,
    mailbox: Option<NonZeroUsize>,
    max_pending_acks: Option<NonZeroUsize>,
    fetch_batch: Option<NonZeroU64>,
    one_apply: bool,
}

impl Sizes {
    /// Draws a plan from `bytes` through a stream of its own (each byte XOR
    /// [`SIZES_TAG`]): each size keeps its default in half the plans and takes
    /// one of its other values otherwise.
    pub(crate) fn draw(bytes: &[u8]) -> Self {
        let mut stream = FuzzRng::new(bytes.iter().map(|byte| byte ^ SIZES_TAG).collect());
        // The index of another value among `len`, in half the draws.
        let mut pick = |len: usize| -> Option<usize> {
            if stream.random_bool(0.5) {
                Some(stream.random_range(0..len))
            } else {
                None
            }
        };
        let views_per_section = pick(2).map(|i| SMALL_VIEWS_PER_SECTION[i]);
        let one_page_cache = pick(1).is_some();
        let section_items = pick(2).map(|i| SMALL_SECTION_ITEMS[i]);
        let one_repair = pick(1).is_some();
        let mailbox = pick(2).map(|i| SMALL_MAILBOXES[i]);
        let max_pending_acks = pick(2).map(|i| OTHER_PENDING_ACKS[i]);
        let fetch_batch = pick(2).map(|i| SMALL_FETCH_BATCHES[i]);
        let one_apply = pick(1).is_some();
        Self {
            views_per_section,
            one_page_cache,
            section_items,
            one_repair,
            mailbox,
            max_pending_acks,
            fetch_batch,
            one_apply,
        }
    }
}

#[cfg(test)]
impl Sizes {
    /// The smallest value of every size.
    pub(crate) const SMALLEST: Self = Self {
        views_per_section: Some(SMALL_VIEWS_PER_SECTION[0]),
        one_page_cache: true,
        section_items: Some(SMALL_SECTION_ITEMS[0]),
        one_repair: true,
        mailbox: Some(SMALL_MAILBOXES[0]),
        max_pending_acks: Some(OTHER_PENDING_ACKS[0]),
        fetch_batch: Some(SMALL_FETCH_BATCHES[0]),
        one_apply: true,
    };

    /// The names of the sizes, in the order [`Self::with_smallest`] indexes
    /// them.
    pub(crate) const NAMES: [&str; 8] = [
        "views_per_section",
        "one_page_cache",
        "section_items",
        "one_repair",
        "mailbox",
        "max_pending_acks",
        "fetch_batch",
        "one_apply",
    ];

    /// This plan with the size `index` of [`Self::NAMES`] at its value in
    /// [`Self::SMALLEST`].
    ///
    /// # Panics
    ///
    /// Panics if `index` names no size.
    pub(crate) const fn with_smallest(self, index: usize) -> Self {
        let smallest = Self::SMALLEST;
        match index {
            0 => Self {
                views_per_section: smallest.views_per_section,
                ..self
            },
            1 => Self {
                one_page_cache: smallest.one_page_cache,
                ..self
            },
            2 => Self {
                section_items: smallest.section_items,
                ..self
            },
            3 => Self {
                one_repair: smallest.one_repair,
                ..self
            },
            4 => Self {
                mailbox: smallest.mailbox,
                ..self
            },
            5 => Self {
                max_pending_acks: smallest.max_pending_acks,
                ..self
            },
            6 => Self {
                fetch_batch: smallest.fetch_batch,
                ..self
            },
            7 => Self {
                one_apply: smallest.one_apply,
                ..self
            },
            _ => panic!("no size of that index"),
        }
    }

    /// Whether the size `index` of [`Self::NAMES`] holds its value in
    /// [`Self::SMALLEST`].
    pub(crate) fn is_smallest(&self, index: usize) -> bool {
        self.with_smallest(index) == *self
    }
}

thread_local! {
    /// Whether a forced plan ([`force`]) is in place, so drivers' arms keep it.
    static FORCED: Cell<bool> = const { Cell::new(false) };
    // Thread-local as the run-scoped sync suspension: the deterministic runtime
    // runs every task of a run, and so builds every store, on the thread that
    // started it.
    static SIZES: Cell<Sizes> = const {
        Cell::new(Sizes {
            views_per_section: None,
            one_page_cache: false,
            section_items: None,
            one_repair: false,
            mailbox: None,
            max_pending_acks: None,
            fetch_batch: None,
            one_apply: false,
        })
    };
}

/// Restores every default when dropped, unless it is the guard of an arm
/// inside a plan a test forced (`force`).
pub(crate) struct SizesGuard {
    restores: bool,
}

impl Drop for SizesGuard {
    fn drop(&mut self) {
        if self.restores {
            SIZES.set(Sizes::default());
            FORCED.set(false);
        }
    }
}

/// Puts `sizes` in place until the returned guard drops, for tests: the arms
/// of the runs inside keep it instead of drawing their own.
#[cfg(test)]
pub(crate) fn force(sizes: Sizes) -> SizesGuard {
    SIZES.set(sizes);
    FORCED.set(true);
    SizesGuard { restores: true }
}

/// Arms the size plan of one run over `bytes` ([`Sizes::draw`]) until the
/// returned guard drops. Empty bytes keep every default, and a forced plan
/// (`force`) stays in place.
pub(crate) fn arm(bytes: &[u8]) -> SizesGuard {
    if FORCED.get() {
        return SizesGuard { restores: false };
    }
    if !bytes.is_empty() {
        SIZES.set(Sizes::draw(bytes));
    }
    SizesGuard { restores: true }
}

/// The armed plan, or every default.
pub(crate) fn current() -> Sizes {
    SIZES.get()
}

/// Views per section of every Simplex journal.
pub(crate) fn views_per_section() -> NonZeroU64 {
    current().views_per_section.unwrap_or(VIEWS_PER_SECTION)
}

/// Pages of every store's page cache.
pub(crate) fn page_cache() -> NonZeroUsize {
    if current().one_page_cache {
        NZUsize!(1)
    } else {
        PAGE_CACHE_SIZE
    }
}

/// Items per section of every Marshal archive.
pub(crate) fn section_items() -> NonZeroU64 {
    current().section_items.unwrap_or(SECTION_ITEMS)
}

/// Missing heights a Marshal actor repairs at once.
pub(crate) fn max_repair() -> NonZeroUsize {
    if current().one_repair {
        NZUsize!(1)
    } else {
        MAX_REPAIR
    }
}

/// Mailbox capacity of every actor of the stack.
pub(crate) fn mailbox() -> NonZeroUsize {
    current().mailbox.unwrap_or(MAILBOX_SIZE)
}

/// The acknowledgement window of every Marshal actor of the stack, which the
/// retention and durability checks read too.
pub(crate) fn max_pending_acks() -> NonZeroUsize {
    current().max_pending_acks.unwrap_or(MAX_PENDING_ACKS)
}

/// `tuning` with the plan's batch sizes.
pub(crate) fn sync_config(tuning: SyncEngineConfig) -> SyncEngineConfig {
    let sizes = current();
    SyncEngineConfig {
        fetch_batch_size: sizes.fetch_batch.unwrap_or(tuning.fetch_batch_size),
        apply_batch_size: if sizes.one_apply {
            NZU64!(1)
        } else {
            tuning.apply_batch_size
        },
        ..tuning
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_take_every_value_and_unarmed_runs_keep_the_defaults() {
        assert_eq!(current(), Sizes::default());
        assert_eq!(max_pending_acks(), MAX_PENDING_ACKS);
        {
            let _guard = arm(&[]);
            assert_eq!(current(), Sizes::default());
        }
        let tape = |seed: u8| [seed, seed.wrapping_mul(31), 7, seed ^ 0x55];
        let plans: Vec<_> = (0..=u8::MAX).map(|seed| Sizes::draw(&tape(seed))).collect();
        for value in SMALL_VIEWS_PER_SECTION.map(Some).into_iter().chain([None]) {
            assert!(plans.iter().any(|plan| plan.views_per_section == value));
        }
        for value in OTHER_PENDING_ACKS.map(Some).into_iter().chain([None]) {
            assert!(plans.iter().any(|plan| plan.max_pending_acks == value));
        }
        for value in SMALL_MAILBOXES.map(Some).into_iter().chain([None]) {
            assert!(plans.iter().any(|plan| plan.mailbox == value));
        }
        let seed = (0..=u8::MAX)
            .find(|seed| plans[usize::from(*seed)].max_pending_acks.is_some())
            .expect("some plan changes the acknowledgement window");
        {
            let _guard = arm(&tape(seed));
            assert_ne!(max_pending_acks(), MAX_PENDING_ACKS);
        }
        assert_eq!(current(), Sizes::default());
        assert_ne!(SIZES_TAG, super::super::stack::PIPELINE_TAG);
    }
}
