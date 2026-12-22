//! Storage, mailbox and batch sizes drawn per run.
//!
//! Small sizes turn rare boundaries into common ones: a journal section per
//! view or two rolls over and prunes in every run, a buffer of two pages
//! flushes every few records, a cache of one page evicts on every read, one
//! repair fetches one height at a time and a mailbox of one overflows. A
//! runner arms a plan over its input's bytes ([`arm`]) before it builds its
//! runtime; while the guard lives, every harness site that builds a store,
//! an actor or a sync engine reads its size through this module, and with no
//! plan armed each read returns the site's default, so unarmed runs and tests
//! are unchanged.
//!
//! A plan is fixed for its run, so every engine of a partition, every restart
//! and every harness reader of a store sees the same on-disk layout. Every
//! value is one the production configuration accepts.

use crate::PAGE_SIZE;
use commonware_utils::{FuzzRng, NZU64, NZUsize};
use rand::RngExt as _;
use std::{
    cell::Cell,
    num::{NonZeroU64, NonZeroUsize},
};

/// Mixed into every byte of a run's input for its size plan ([`arm`]).
pub const SIZES_TAG: u8 = 0x8d;

/// The views per journal section a plan may give every Simplex engine.
pub const VIEWS_PER_SECTION: [NonZeroU64; 2] = [NZU64!(1), NZU64!(2)];

/// The items per archive section a plan may give every Marshal archive.
pub const ITEMS_PER_SECTION: [NonZeroU64; 2] = [NZU64!(1), NZU64!(2)];

/// The mailbox capacities a plan may give every Marshal and glue actor and
/// every Simplex engine of their stacks.
pub const MAILBOX_SIZES: [NonZeroUsize; 2] = [NZUsize!(1), NZUsize!(4)];

/// The acknowledgement windows a plan may give every Marshal actor of a
/// runner that does not draw its own.
pub const MAX_PENDING_ACKS: [NonZeroUsize; 3] = [NZUsize!(1), NZUsize!(2), NZUsize!(8)];

/// The fetch batch sizes a plan may give a glue sync engine of fixed
/// configuration.
pub const SYNC_FETCH_BATCHES: [NonZeroU64; 2] = [NZU64!(1), NZU64!(2)];

/// The replay buffer of a store under a plan with small buffers: one page.
pub const SMALL_REPLAY_BUFFER: NonZeroUsize = NZUsize!(PAGE_SIZE.get() as usize);

/// The write buffer of a store under a plan with small buffers: two pages,
/// the smallest the runtime's paged writer keeps without raising it.
pub const SMALL_WRITE_BUFFER: NonZeroUsize = NZUsize!(2 * PAGE_SIZE.get() as usize);

/// One run's sizes. `None` (or `false`) keeps a site's default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sizes {
    /// Views per journal section of every Simplex engine.
    pub views_per_section: Option<NonZeroU64>,
    /// Whether the Simplex engines' journals take [`SMALL_REPLAY_BUFFER`] and
    /// [`SMALL_WRITE_BUFFER`].
    pub small_buffers: bool,
    /// Whether every store's page cache holds one page.
    pub one_page_cache: bool,
    /// Items per section of every Marshal archive.
    pub items_per_section: Option<NonZeroU64>,
    /// Whether every Marshal actor repairs one height at a time.
    pub one_repair: bool,
    /// Mailbox capacity of every Marshal and glue actor and of the Simplex
    /// engines of their stacks.
    pub mailbox: Option<NonZeroUsize>,
    /// The acknowledgement window of every Marshal actor whose runner does not
    /// draw its own.
    pub max_pending_acks: Option<NonZeroUsize>,
    /// Fetch batch size of a glue sync engine of fixed configuration.
    pub sync_fetch_batch: Option<NonZeroU64>,
    /// Whether that sync engine applies one operation per batch.
    pub one_apply: bool,
}

impl Sizes {
    /// Draws a plan from `bytes` through a stream of its own (each byte XOR
    /// [`SIZES_TAG`]): each size keeps its default in half the plans and takes
    /// one of its small values otherwise.
    pub fn draw(bytes: &[u8]) -> Self {
        let mut stream = FuzzRng::new(bytes.iter().map(|byte| byte ^ SIZES_TAG).collect());
        // The index of a small value among `len`, in half the draws.
        let mut pick = |len: usize| -> Option<usize> {
            if stream.random_bool(0.5) {
                Some(stream.random_range(0..len))
            } else {
                None
            }
        };
        let views_per_section = pick(VIEWS_PER_SECTION.len()).map(|i| VIEWS_PER_SECTION[i]);
        let small_buffers = pick(1).is_some();
        let one_page_cache = pick(1).is_some();
        let items_per_section = pick(ITEMS_PER_SECTION.len()).map(|i| ITEMS_PER_SECTION[i]);
        let one_repair = pick(1).is_some();
        let mailbox = pick(MAILBOX_SIZES.len()).map(|i| MAILBOX_SIZES[i]);
        let max_pending_acks = pick(MAX_PENDING_ACKS.len()).map(|i| MAX_PENDING_ACKS[i]);
        let sync_fetch_batch = pick(SYNC_FETCH_BATCHES.len()).map(|i| SYNC_FETCH_BATCHES[i]);
        let one_apply = pick(1).is_some();
        Self {
            views_per_section,
            small_buffers,
            one_page_cache,
            items_per_section,
            one_repair,
            mailbox,
            max_pending_acks,
            sync_fetch_batch,
            one_apply,
        }
    }
}

impl Sizes {
    /// The smallest value of every size.
    pub const SMALLEST: Self = Self {
        views_per_section: Some(VIEWS_PER_SECTION[0]),
        small_buffers: true,
        one_page_cache: true,
        items_per_section: Some(ITEMS_PER_SECTION[0]),
        one_repair: true,
        mailbox: Some(MAILBOX_SIZES[0]),
        max_pending_acks: Some(MAX_PENDING_ACKS[0]),
        sync_fetch_batch: Some(SYNC_FETCH_BATCHES[0]),
        one_apply: true,
    };
}

thread_local! {
    /// Whether a forced plan ([`force`]) is in place, so runners' arms keep it.
    static FORCED: Cell<bool> = const { Cell::new(false) };
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run, and so builds every store, on the thread that
    // started it.
    static SIZES: Cell<Sizes> = const {
        Cell::new(Sizes {
            views_per_section: None,
            small_buffers: false,
            one_page_cache: false,
            items_per_section: None,
            one_repair: false,
            mailbox: None,
            max_pending_acks: None,
            sync_fetch_batch: None,
            one_apply: false,
        })
    };
}

/// Restores every default when dropped, unless it is the guard of an arm
/// inside a forced plan ([`force`]).
pub struct SizesGuard {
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

/// Puts `sizes` in place until the returned guard drops, for tests and
/// triage: the arms of the runs inside keep it instead of drawing their own.
pub fn force(sizes: Sizes) -> SizesGuard {
    SIZES.set(sizes);
    FORCED.set(true);
    SizesGuard { restores: true }
}

/// Arms the size plan of one run over `bytes` ([`Sizes::draw`]) until the
/// returned guard drops. Empty bytes keep every default, and a forced plan
/// ([`force`]) stays in place. With [`crate::FUZZ_LOG_ENV`] set it prints the
/// plan.
pub fn arm(bytes: &[u8]) -> SizesGuard {
    if FORCED.get() {
        return SizesGuard { restores: false };
    }
    if !bytes.is_empty() {
        let sizes = Sizes::draw(bytes);
        SIZES.set(sizes);
        if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
            eprintln!("sizes: {sizes:?}");
        }
    }
    SizesGuard { restores: true }
}

/// The armed plan, or every default.
pub fn current() -> Sizes {
    SIZES.get()
}

/// Views per journal section of a Simplex engine whose default is `default`.
pub fn views_per_section(default: NonZeroU64) -> NonZeroU64 {
    current().views_per_section.unwrap_or(default)
}

/// Replay buffer of a Simplex engine's journal whose default is `default`.
pub fn replay_buffer(default: NonZeroUsize) -> NonZeroUsize {
    if current().small_buffers {
        SMALL_REPLAY_BUFFER.min(default)
    } else {
        default
    }
}

/// Write buffer of a Simplex engine's journal whose default is `default`.
pub fn write_buffer(default: NonZeroUsize) -> NonZeroUsize {
    if current().small_buffers {
        SMALL_WRITE_BUFFER.min(default)
    } else {
        default
    }
}

/// Pages of a store's page cache whose default is `default`.
pub fn page_cache(default: NonZeroUsize) -> NonZeroUsize {
    if current().one_page_cache {
        NZUsize!(1)
    } else {
        default
    }
}

/// Items per section of a Marshal archive whose default is `default`.
pub fn items_per_section(default: NonZeroU64) -> NonZeroU64 {
    current().items_per_section.unwrap_or(default)
}

/// `max_repair` of a Marshal actor whose default is `default`.
pub fn max_repair(default: NonZeroUsize) -> NonZeroUsize {
    if current().one_repair {
        NZUsize!(1)
    } else {
        default
    }
}

/// Mailbox capacity of an actor whose default is `default`.
pub fn mailbox(default: NonZeroUsize) -> NonZeroUsize {
    current().mailbox.unwrap_or(default)
}

/// Acknowledgement window of a Marshal actor whose default is `default`.
pub fn max_pending_acks(default: NonZeroUsize) -> NonZeroUsize {
    current().max_pending_acks.unwrap_or(default)
}

/// Fetch batch size of a glue sync engine whose default is `default`.
pub fn sync_fetch_batch(default: NonZeroU64) -> NonZeroU64 {
    current().sync_fetch_batch.unwrap_or(default)
}

/// Apply batch size of a glue sync engine whose default is `default`.
pub fn sync_apply_batch(default: usize) -> usize {
    if current().one_apply { 1 } else { default }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_take_every_value_and_unarmed_runs_keep_the_defaults() {
        let default = NZUsize!(100);
        assert_eq!(current(), Sizes::default());
        {
            let _guard = arm(&[]);
            assert_eq!(current(), Sizes::default());
        }
        let plans: Vec<_> = (0..=u8::MAX)
            .map(|seed| Sizes::draw(&[seed, seed.wrapping_mul(31), 7, seed ^ 0x55]))
            .collect();
        for values in VIEWS_PER_SECTION.iter().map(|v| Some(*v)).chain([None]) {
            assert!(plans.iter().any(|plan| plan.views_per_section == values));
        }
        for values in MAILBOX_SIZES.iter().map(|v| Some(*v)).chain([None]) {
            assert!(plans.iter().any(|plan| plan.mailbox == values));
        }
        for values in MAX_PENDING_ACKS.iter().map(|v| Some(*v)).chain([None]) {
            assert!(plans.iter().any(|plan| plan.max_pending_acks == values));
        }
        assert!(plans.iter().any(|plan| plan.small_buffers));
        assert!(plans.iter().any(|plan| !plan.small_buffers));

        let plan = plans
            .iter()
            .position(|plan| plan.mailbox.is_some() && plan.one_page_cache)
            .expect("some plan shrinks the mailbox and the cache");
        let seed = u8::try_from(plan).unwrap();
        {
            let _guard = arm(&[seed, seed.wrapping_mul(31), 7, seed ^ 0x55]);
            assert_eq!(current(), plans[plan]);
            assert_ne!(mailbox(default), default);
            assert_eq!(page_cache(default), NZUsize!(1));
        }
        assert_eq!(mailbox(default), default);
        assert_eq!(current(), Sizes::default());
    }

    #[test]
    fn a_forced_plan_outlives_the_arms_inside_it() {
        {
            let _forced = force(Sizes::SMALLEST);
            {
                let _armed = arm(&[1, 2, 3, 4]);
                assert_eq!(current(), Sizes::SMALLEST);
            }
            assert_eq!(current(), Sizes::SMALLEST);
        }
        assert_eq!(current(), Sizes::default());
        let _armed = arm(&[1, 2, 3, 4]);
        assert_eq!(current(), Sizes::draw(&[1, 2, 3, 4]));
    }

    #[test]
    fn small_buffers_never_grow_a_smaller_default() {
        SIZES.set(Sizes {
            small_buffers: true,
            ..Sizes::default()
        });
        assert_eq!(replay_buffer(NZUsize!(1 << 20)), SMALL_REPLAY_BUFFER);
        assert_eq!(write_buffer(NZUsize!(1 << 20)), SMALL_WRITE_BUFFER);
        assert_eq!(write_buffer(NZUsize!(1024)), NZUsize!(1024));
        SIZES.set(Sizes::default());
    }
}
