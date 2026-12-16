//! Batched searches and chains for signature schemes.
//!
//! Batch widths count independent inputs to a single hash kernel. Only use these routines
//! when the winning counter and chain lengths may be disclosed.

use core::ops::RangeInclusive;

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

#[cfg(test)]
mod tests {
    use super::*;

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
