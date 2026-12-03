//! Shared input generators, model checks, crash-recovery flows, and raw-image oracles for
//! storage fuzz targets.

use arbitrary::{Arbitrary, Unstructured};
use commonware_invariants::draw::Draw as _;
use commonware_runtime::{
    deterministic::{self, PartialWriteMode},
    mocks::PendingSyncs,
};
use commonware_storage::journal::authenticated::ResidentHeight;
use commonware_utils::{Probability, probability};
use futures::future::poll_immediate;
use rand::{Rng, RngExt as _};
use std::{fmt::Debug, future::Future, ops::Range};

pub mod floor;

/// A position in a log whose bounds are not known when the position is drawn.
///
/// The operations of a plan are all drawn before any of them runs, so a position drawn as a
/// number has nothing to do with what the log holds by the time it is used: a random `u64` all
/// but never lies in a log of a few items, and an operation on it does nothing. A `Position` is
/// drawn as where to look instead, and [resolved](Self::resolve) against the bounds of the log
/// when its operation runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// The first position that the log holds.
    First,
    /// The last position that the log holds.
    Last,
    /// The position after the last, where the next item goes.
    End,
    /// The position before the first, which the log no longer holds.
    BeforeFirst,
    /// A position that the log holds.
    Inside(u64),
    /// This position, whatever the log holds.
    Anywhere(u64),
}

impl Arbitrary<'_> for Position {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(match u.weighted(&[2, 2, 2, 1, 6, 3])? {
            0 => Self::First,
            1 => Self::Last,
            2 => Self::End,
            3 => Self::BeforeFirst,
            4 => Self::Inside(u.arbitrary()?),
            _ => Self::Anywhere(u.arbitrary()?),
        })
    }
}

impl Position {
    /// Returns the position in a log that holds the positions in `bounds`.
    ///
    /// In an empty log, where nothing is first, last or inside, those are all the position where
    /// the first item goes. Before the first position of a log that starts at 0 is 0.
    pub const fn resolve(self, bounds: &Range<u64>) -> u64 {
        let len = bounds.end.saturating_sub(bounds.start);
        match self {
            Self::First | Self::Last | Self::Inside(_) if len == 0 => bounds.start,
            Self::First => bounds.start,
            Self::Last => bounds.end - 1,
            Self::End => bounds.end,
            Self::BeforeFirst => bounds.start.saturating_sub(1),
            Self::Inside(at) => bounds.start + at % len,
            Self::Anywhere(at) => at,
        }
    }
}

/// Check strict, non-wrapping neighbors against the model's live keys.
pub fn assert_ordered_neighbors<K: Ord + Debug>(
    keys: impl IntoIterator<Item = K>,
    query: &K,
    prev: Option<K>,
    next: Option<K>,
) {
    let mut expected_prev = None;
    let mut expected_next = None;
    for key in keys {
        if key < *query && expected_prev.as_ref().is_none_or(|prev| key > *prev) {
            expected_prev = Some(key);
        } else if key > *query && expected_next.as_ref().is_none_or(|next| key < *next) {
            expected_next = Some(key);
        }
    }
    assert_eq!(prev, expected_prev, "incorrect predecessor for {query:?}");
    assert_eq!(next, expected_next, "incorrect successor for {query:?}");
}

/// Complete the oldest parked durability completion, if any.
///
/// Interrupted-sync arms call this between polls so each iteration advances the
/// interrupted future one durability barrier deeper before the crash cuts it. The
/// final release may stay unobserved, leaving that barrier's data volatile.
pub fn release_oldest_pending_sync(pending: &PendingSyncs) {
    let released = {
        let mut parked = pending.lock();
        if parked.is_empty() {
            None
        } else {
            Some(parked.remove(0))
        }
    };
    if let Some(sync) = released {
        let _ = sync.release.send(Ok(()));
    }
}

/// Poll `fut` up to `polls` times, completing the oldest parked durability barrier between
/// unfinished polls.
///
/// Returns the output when the future completes within the budget. Otherwise returns `None`
/// and drops the abandoned future, so the crash lands between its internal barriers. The caller
/// arms the pending gate and updates its durability expectations from the returned output.
pub async fn poll_interrupted<F: Future>(
    pending: &PendingSyncs,
    fut: F,
    polls: usize,
) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    for _ in 0..polls {
        if let Some(output) = poll_immediate(fut.as_mut()).await {
            return Some(output);
        }
        release_oldest_pending_sync(pending);
    }
    None
}

/// Draw one faulted recovery attempt's fault config from `rng`.
///
/// Separate draws select the mutation (write, sync, resize, or remove failures), its
/// failure rate, the crash retention rate, the resize partial rate, and the partial-write
/// mode, so each knob stays independently steerable by the fuzzer. Crash retention and
/// mode stay live for every mutation so the crash after the attempt can still tear
/// whatever the attempt wrote.
fn recovery_fault_config(rng: &mut impl Rng) -> deterministic::FaultConfig {
    fn rate(rng: &mut impl Rng, from: u64) -> Probability {
        Probability::new(rng.random_range(from..=100), 100)
            .expect("a percentage in 0..=100 is valid")
    }

    let mutation: u8 = rng.random_range(0..4);
    let failure_rate = rate(rng, 1);
    let mut config = deterministic::FaultConfig {
        write_rate: Some(deterministic::WriteConfig {
            failure_rate: if mutation == 0 {
                failure_rate
            } else {
                probability!(0, 1)
            },
            retention_rate: rate(rng, 0),
            mode: if rng.random_range(0..2) == 0 {
                PartialWriteMode::Prefix
            } else {
                PartialWriteMode::Subset
            },
        }),
        ..Default::default()
    };
    match mutation {
        0 => {}
        1 => config.sync_rate = Some(failure_rate),
        2 => {
            config.resize_rate = Some(deterministic::ResizeConfig {
                failure_rate,
                partial_rate: rate(rng, 0),
            });
        }
        3 => config.remove_rate = Some(failure_rate),
        _ => unreachable!("the draw range spans four mutations"),
    }
    config
}

/// Run a chain of 1..=4 recovery attempts, each with a mutable storage fault enabled and
/// each crashing into the next, then return the final crash image.
///
/// The chain draws from the runtime rng, which the checkpoint carries across attempts: the
/// first attempt draws the chain depth, and every attempt draws its fault selector
/// (mutation, failure and retention rates, and partial-write mode) before its faults arm.
/// Chaining interrupts the recovery of an already-interrupted recovery, so images
/// reachable only through repeated repair interruption are also explored.
///
/// Each attempt's recovered object or error is discarded because mutable-operation errors
/// retire the instance. The fault config is cleared before each crash (retention policies
/// bind when a write is issued), so the returned checkpoint recovers fault-free.
pub fn faulted_recovery<F, Fut, T, E>(
    mut checkpoint: deterministic::Checkpoint,
    recover: F,
) -> deterministic::Checkpoint
where
    F: Fn(deterministic::Context) -> Fut + Clone,
    Fut: Future<Output = Result<T, E>>,
{
    let mut remaining = None;
    loop {
        let recover = recover.clone();
        let (left, next) = deterministic::Runner::from(checkpoint).start_and_recover(
            move |mut context| async move {
                // The first attempt draws the chain depth, later attempts count down.
                // Both draws land before the faults arm.
                let left: u32 = match remaining {
                    None => context.random_range(1..=4u32) - 1,
                    Some(left) => left - 1,
                };
                let fault_config = recovery_fault_config(&mut context);
                let config = context.storage_fault_config();
                *config.write() = fault_config;
                drop(recover(context).await);
                *config.write() = deterministic::FaultConfig::default();
                left
            },
        );
        checkpoint = next;
        if left == 0 {
            break;
        }
        remaining = Some(left);
    }
    checkpoint
}

/// Generate a logical page size in `1..=256`.
pub fn bounded_page_size(u: &mut Unstructured<'_>) -> arbitrary::Result<u16> {
    u.int_in_range(1..=256)
}

/// Generate a page-cache size in `1..=16`.
pub fn bounded_page_cache_size(u: &mut Unstructured<'_>) -> arbitrary::Result<usize> {
    u.int_in_range(1..=16)
}

/// Generate an item count in `1..=64`.
pub fn bounded_items(u: &mut Unstructured<'_>) -> arbitrary::Result<u64> {
    u.int_in_range(1..=64)
}

/// A low resident height, so small databases rebuild digests from their operations.
pub const fn low_resident_height() -> ResidentHeight {
    ResidentHeight::new(2).unwrap()
}

/// Generate a buffer size in `1..=2048`.
pub fn bounded_buffer(u: &mut Unstructured<'_>) -> arbitrary::Result<usize> {
    u.int_in_range(1..=2048)
}

/// Generate a nonzero failure rate in `(0, 1]` at percentage granularity.
pub fn bounded_nonzero_rate(u: &mut Unstructured<'_>) -> arbitrary::Result<Probability> {
    let percent: u8 = u.int_in_range(1..=100)?;
    Ok(probability!(u64::from(percent), 100))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_invariants::minifuzz;

    #[test]
    fn position_resolves_against_bounds() {
        let held = 3..8;
        assert_eq!(Position::First.resolve(&held), 3);
        assert_eq!(Position::Last.resolve(&held), 7);
        assert_eq!(Position::End.resolve(&held), 8);
        assert_eq!(Position::BeforeFirst.resolve(&held), 2);
        assert_eq!(Position::Inside(u64::MAX).resolve(&held), 3);
        assert_eq!(Position::Inside(9).resolve(&held), 7);
        assert_eq!(Position::Anywhere(42).resolve(&held), 42);

        let empty = 5..5;
        for position in [
            Position::First,
            Position::Last,
            Position::End,
            Position::Inside(7),
        ] {
            assert_eq!(position.resolve(&empty), 5);
        }
        assert_eq!(Position::BeforeFirst.resolve(&(0..4)), 0);
    }

    /// A position should lie in a log about as often as not, and at each of its edges in some
    /// case, whatever the log holds by the time it is resolved.
    #[test]
    fn position_is_held_and_at_every_edge() {
        let (mut held, mut cases) = (0u32, 0u32);
        let mut edges = [false; 4];
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                let start = u.int(0..=1000u64)?;
                let bounds = start..start + u.int(1..=1000u64)?;
                let position = u.arbitrary::<Position>()?.resolve(&bounds);
                cases += 1;
                held += u32::from(bounds.contains(&position));
                edges[0] |= position == bounds.start;
                edges[1] |= position == bounds.end - 1;
                edges[2] |= position == bounds.end;
                edges[3] |= position.checked_add(1) == Some(bounds.start);
                Ok(())
            });
        assert!(held >= cases / 3, "held {held} of {cases}");
        assert_eq!(edges, [true; 4]);
    }
}
