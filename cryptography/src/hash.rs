//! Batched hashing, searches and chains for signature schemes.
//!
//! Batch widths count independent inputs to a single hash kernel. Use the search and chain
//! routines only when the winning counter and chain lengths may be disclosed.

use crate::hash_batches;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_parallel::Strategy;
use core::{num::NonZeroUsize, ops::RangeInclusive};

/// Hash independent messages in input order. Workers split the input between whole
/// groups of `lanes` messages. The last group may be short. Each kernel call must fill
/// one byte array per message in order.
pub fn hash_many_bytes<D, M, const BYTES: usize>(
    messages: &[M],
    lanes: NonZeroUsize,
    strategy: &impl Strategy,
    hash: impl Fn(&[M], &mut [[u8; BYTES]]) + Sync,
) -> Vec<D>
where
    D: Clone + Send + From<[u8; BYTES]>,
    M: AsRef<[u8]> + Sync,
{
    hash_batches(messages, lanes.get(), strategy, |batch| {
        let mut out = vec![[0; BYTES]; batch.len()];
        hash(batch, &mut out);
        out.into_iter().map(Into::into).collect()
    })
}

/// Returns the first accepted counter and value, or `None` on exhaustion.
///
/// `hash(first, count)` evaluates consecutive counters. It may return `None` to reject the
/// entire batch. Otherwise `accept` sees offsets in counter order, including after a rejection.
///
/// ```text
///     width 4, counters 7..=12
///     first   count   offsets   counters
///         7       4   0 1 2 3   7 8 9 10
///        11       2   0 1       11 12
/// ```
///
/// # Panics
///
/// Panics if `width` is zero.
#[inline(always)]
pub fn find_counter<B, T>(
    counters: RangeInclusive<u32>,
    width: usize,
    mut hash: impl FnMut(u32, usize) -> Option<B>,
    mut accept: impl FnMut(&B, usize) -> Option<T>,
) -> Option<(u32, T)> {
    // Count from the last offset so even 0..=u32::MAX fits on 32-bit targets.
    let end = *counters.end();
    for first in counters.step_by(width) {
        let count = ((end - first) as usize).min(width - 1) + 1;
        let Some(batch) = hash(first, count) else {
            continue;
        };

        // A single compression can supply several candidates per lane.
        for offset in 0..count {
            if let Some(value) = accept(&batch, offset) {
                return Some((first + offset as u32, value));
            }
        }
    }
    None
}

/// Maximum simultaneous chains in [run_chains].
pub const MAX_LANES: usize = 16;

/// A hash kernel that advances independent chains in parallel.
///
/// Each job occupies one lane until completion. [run_chains] can reuse that lane immediately.
pub trait LaneKernel {
    /// Number of chains hashed by [Self::step], between one and [MAX_LANES].
    fn lanes(&self) -> usize;

    /// Places the starting node in `lane` and returns the job's public step count.
    /// A zero count leaves the destination untouched and frees the lane immediately.
    fn load(&mut self, lane: usize, job: usize) -> u32;

    /// Hashes all lanes once. Outputs of idle lanes are ignored.
    fn step(&mut self);

    /// Prepares the next step of an unfinished chain from the latest output.
    fn advance(&mut self, lane: usize, job: usize);

    /// Writes a completed chain's last output to its destination.
    fn save(&mut self, lane: usize, job: usize);
}

// A lane can consume several zero-step jobs without hashing.
#[inline(always)]
fn refill(
    kernel: &mut impl LaneKernel,
    pending: &mut impl Iterator<Item = usize>,
    lane: usize,
) -> (usize, u32) {
    for job in pending.by_ref() {
        let steps = kernel.load(lane, job);
        if steps != 0 {
            return (job, steps);
        }
    }
    (0, 0)
}

/// Runs jobs in the supplied order, refilling each lane as its chain finishes.
///
/// ```text
///     job length     A = 5    B = 3    C = 2
///     step           1 2 3 4 5
///     lane 0         A A A A A
///     lane 1         B B B C C
/// ```
///
/// # Panics
///
/// Panics if the kernel reports zero lanes or more than [MAX_LANES].
#[inline(always)]
pub fn run_chains(kernel: &mut impl LaneKernel, jobs: impl IntoIterator<Item = usize>) {
    let lanes = kernel.lanes();
    assert!((1..=MAX_LANES).contains(&lanes));

    // Keep each job's index until its output has been saved.
    let mut pending = jobs.into_iter();
    let mut job = [0; MAX_LANES];
    let mut remaining = [0; MAX_LANES];
    let mut live = 0;
    for lane in 0..lanes {
        (job[lane], remaining[lane]) = refill(kernel, &mut pending, lane);
        live += usize::from(remaining[lane] != 0);
    }

    // A completed lane can take its next job before the next compression.
    while live != 0 {
        kernel.step();
        for lane in 0..lanes {
            if remaining[lane] == 0 {
                continue;
            }
            remaining[lane] -= 1;
            if remaining[lane] != 0 {
                kernel.advance(lane, job[lane]);
                continue;
            }
            kernel.save(lane, job[lane]);
            (job[lane], remaining[lane]) = refill(kernel, &mut pending, lane);
            live -= usize::from(remaining[lane] == 0);
        }
    }
}

/// Advances a fixed group of chains, keeping each in its original lane.
///
/// `step` receives the zero-based step and whether every lane is still active.
/// Once a lane finishes, the kernel must preserve its last value. `record` sees
/// the initial state and each successor. An empty group makes no calls.
///
/// ```text
///     lengths [2, 4]    initial   step 0   step 1   step 2   step 3
///     all active                     yes      yes       no       no
///     recorded values    A0 B0     A1 B1    A2 B2    A2 B3    A2 B4
/// ```
#[inline(always)]
pub fn run_lockstep<T>(
    state: &mut T,
    lengths: impl IntoIterator<Item = u32>,
    mut step: impl FnMut(&mut T, u32, bool),
    mut record: impl FnMut(&T, u32),
) {
    // The common prefix needs no per-lane masks.
    let mut lengths = lengths.into_iter();
    let Some(first) = lengths.next() else {
        return;
    };
    let (shortest, longest) = lengths.fold((first, first), |(min, max), len| {
        (min.min(len), max.max(len))
    });

    // Each row counts completed steps, including the starting nodes at zero.
    record(state, 0);
    for i in 0..longest {
        step(state, i, i < shortest);
        record(state, i + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockstep_preserves_lanes_and_records_the_initial_state() {
        // Include an empty group, zero-length chains and both kinds of tail.
        for lengths in [&[][..], &[0, 0], &[0, 3], &[2, 2], &[3, 1, 2]] {
            let mut rows = Vec::new();
            let mut state = vec![0; lengths.len()];
            run_lockstep(
                &mut state,
                lengths.iter().copied(),
                |state, step, all_active| {
                    assert_eq!(all_active, lengths.iter().all(|&len| step < len));
                    for (value, &len) in state.iter_mut().zip(lengths) {
                        *value += u32::from(all_active || step < len);
                    }
                },
                |state, row| {
                    assert_eq!(row as usize, rows.len());
                    rows.push(state.clone());
                },
            );

            // Every completed lane stays at its terminal value in subsequent rows.
            let expected = lengths.iter().max().map_or(0, |&len| len as usize + 1);
            assert_eq!(rows.len(), expected);
            for (i, row) in rows.iter().enumerate() {
                for (&value, &len) in row.iter().zip(lengths) {
                    assert_eq!(value, len.min(i as u32));
                }
            }
        }
    }

    #[test]
    fn counter_order_and_exhaustion() {
        // Reject one entire batch, then reject the first candidate of the next batch.
        let mut batches = Vec::new();
        let mut checked = Vec::new();
        let found = find_counter(
            7..=15,
            3,
            |first, count| {
                batches.push((first, count));
                (first != 7).then_some(first)
            },
            |first, offset| {
                let value = *first + offset as u32;
                checked.push(value);
                (value >= 11).then_some(value * 2)
            },
        );
        assert_eq!(found, Some((11, 22)));
        assert_eq!(batches, [(7, 3), (10, 3)]);
        assert_eq!(checked, [10, 11]);

        // Count through the final partial group without retrying a wrapped counter.
        let end = u32::MAX;
        for width in [1, 3, 4, 8, 16, 64] {
            let mut next = end - 6..=end;
            let found = find_counter(
                next.clone(),
                width,
                |first, count| Some((first, count)),
                |&(first, count), offset| {
                    assert!(offset < count);
                    assert_eq!(next.next(), Some(first + offset as u32));
                    None::<()>
                },
            );
            assert_eq!(found, None);
            assert_eq!(next.next(), None);
        }
    }

    #[test]
    fn refill_skips_empty_chains_and_keeps_output_order() {
        // Track lane reuse separately from output order with a two-lane kernel.
        struct Chains {
            values: [u32; 2],
            outputs: [u32; 5],
            rounds: usize,
        }

        impl LaneKernel for Chains {
            fn lanes(&self) -> usize {
                2
            }

            fn load(&mut self, lane: usize, job: usize) -> u32 {
                self.values[lane] = 10 * job as u32;
                [0, 3, 2, 0, 5][job]
            }

            fn step(&mut self) {
                self.rounds += 1;
                for value in &mut self.values {
                    *value += 1;
                }
            }

            fn advance(&mut self, lane: usize, _: usize) {
                self.values[lane] += 100;
            }

            fn save(&mut self, lane: usize, job: usize) {
                self.outputs[job] = self.values[lane];
            }
        }

        // The second lane finishes jobs 1 and 2 while the first advances job 4.
        let mut chains = Chains {
            values: [0; 2],
            outputs: [u32::MAX; 5],
            rounds: 0,
        };
        run_chains(&mut chains, [0, 4, 1, 3, 2]);
        assert_eq!(chains.rounds, 5);
        assert_eq!(chains.outputs, [u32::MAX, 213, 122, u32::MAX, 445]);
    }
}
