//! Shared input generators, model checks, crash-recovery flows, and raw-image oracles for
//! storage fuzz targets.

use arbitrary::Unstructured;
use commonware_runtime::{
    deterministic::{self, PartialWriteMode},
    mocks::PendingSyncs,
};
use commonware_storage::journal::authenticated::ResidentHeight;
use commonware_utils::{Probability, probability};
use rand::{Rng, RngExt as _};
use std::{
    fmt::Debug,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

pub mod floor;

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

/// Waker flag used by [poll_interrupted] to distinguish self-waking deferred mutations from a
/// durability barrier parked on [PendingSyncs].
struct FlagWaker(AtomicBool);

impl Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

/// Advance `fut` across up to `polls` parked durability barriers, releasing the oldest parked
/// barrier after each stall.
///
/// Self-waking yields (such as deferred storage writes under mutation reordering) are re-polled
/// within the same barrier step so `polls` counts durability barriers rather than deferred writes.
/// Returns the output when the future completes within the budget. Otherwise returns `None`
/// and drops the abandoned future, so the crash lands between its internal barriers.
pub async fn poll_interrupted<F: Future>(
    pending: &PendingSyncs,
    fut: F,
    polls: usize,
) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    let woken = Arc::new(FlagWaker(AtomicBool::new(false)));
    let waker = Waker::from(woken.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..polls {
        loop {
            woken.0.store(false, Ordering::Release);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return Some(output),
                Poll::Pending if woken.0.load(Ordering::Acquire) => continue,
                Poll::Pending => break,
            }
        }
        release_oldest_pending_sync(pending);
    }
    None
}

/// Draw one faulted recovery attempt's fault config from `rng`.
///
/// Separate draws select the mutation (write, sync, resize, or remove failures), its
/// failure rate, the crash retention rate, the resize partial rate, the partial-write
/// mode, and the rate at which pending mutations are reordered, so each knob stays
/// independently steerable by the fuzzer. Crash retention and mode stay live for every
/// mutation so the crash after the attempt can still tear whatever the attempt wrote.
/// Reordering lets the recovery's truncations, rewrites, and syncs land in any order the
/// [`commonware_runtime::Blob`] contract allows, including after their futures drop.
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

    // Drawn last so the earlier knobs keep their draws. Zero keeps call order, and the 0.75 cap
    // bounds the expected deferral delay per pending mutation.
    config.reorder_rate =
        Probability::new(rng.random_range(0..=75), 100).expect("a percentage in 0..=75 is valid");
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
