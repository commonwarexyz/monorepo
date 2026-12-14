//! Schedule independent tweakable hashes across SIMD lanes.
//!
//! [run] starts the longest chains first and refills a lane when its current chain ends. Each step
//! in a WOTS+ chain uses the preceding output and increments the hash address for the next step.
//! The step counts come from public data.
//!
//! ```text
//!     Chains A, B and C need 5, 3 and 2 steps.
//!
//!     step      1 2 3 4 5
//!     lane 0    A A A A A
//!     lane 1    B B B C C
//! ```

use super::{Adrs, MAX_N};
use core::ops::Range;

/// Maximum jobs per call to [run]. [chunks] splits longer lists.
pub(crate) const MAX_JOBS: usize = 512;

/// Maximum number of simultaneous jobs in a kernel.
pub(crate) const MAX_LANES: usize = 16;

/// Step counts for jobs that hash once.
pub(crate) const ONE_STEP: [u8; MAX_JOBS] = [1; MAX_JOBS];

/// Splits `len` jobs into ranges of at most [MAX_JOBS].
pub(crate) fn chunks(len: usize) -> impl Iterator<Item = Range<usize>> {
    (0..len)
        .step_by(MAX_JOBS)
        .map(move |start| start..len.min(start + MAX_JOBS))
}

/// Messages of a job list.
pub(crate) enum Msgs<'a> {
    /// Job `j` hashes `vals[j][..n]` and replaces it with the output, once per step.
    Chain(&'a mut [[u8; MAX_N]]),

    /// For a one-step job, hash `input[2 * j][..n] || input[2 * j + 1][..n]` into `out[j][..n]`.
    Pairs {
        input: &'a [[u8; MAX_N]],
        out: &'a mut [[u8; MAX_N]],
    },
}

impl Msgs<'_> {
    /// Number of jobs.
    pub(crate) const fn len(&self) -> usize {
        match self {
            Self::Chain(vals) => vals.len(),
            Self::Pairs { out, .. } => out.len(),
        }
    }

    /// Returns whether each message holds two nodes.
    pub(crate) const fn is_pairs(&self) -> bool {
        matches!(self, Self::Pairs { .. })
    }

    /// Returns a chain value and an empty slice, or two `n`-byte nodes for a pair.
    #[inline(always)]
    pub(crate) fn message(&self, job: usize, n: usize) -> [&[u8]; 2] {
        match self {
            Self::Chain(vals) => [&vals[job][..n], &[]],
            Self::Pairs { input, .. } => [&input[2 * job][..n], &input[2 * job + 1][..n]],
        }
    }

    /// Returns job `job`'s output slot.
    #[inline(always)]
    pub(crate) const fn output(&mut self, job: usize) -> &mut [u8; MAX_N] {
        match self {
            Self::Chain(vals) => &mut vals[job],
            Self::Pairs { out, .. } => &mut out[job],
        }
    }

    /// Checks that `adrs` and `steps` hold one entry per job and that pair jobs hash at most
    /// once.
    pub(crate) fn check(&self, adrs: &[Adrs], steps: &[u8]) {
        assert!(adrs.len() == self.len() && steps.len() == self.len());
        if let Self::Pairs { input, .. } = self {
            assert!(input.len() >= 2 * self.len());
            assert!(steps.iter().all(|&s| s <= 1));
        }
    }
}

/// A multi-lane hash kernel driven by [run].
pub(crate) trait LaneKernel {
    /// Number of lanes hashed by one [Self::step], at most [MAX_LANES].
    fn lanes(&self) -> usize;

    /// Places job `job`'s address and message in `lane`.
    fn load(&mut self, lane: usize, job: usize);

    /// Writes `lane`'s latest output to job `job`.
    fn save(&mut self, lane: usize, job: usize);

    /// Prepares the next step using the latest output and the next hash address.
    fn advance(&mut self, lane: usize);

    /// Hashes all lanes once. Results from idle lanes are ignored.
    fn step(&mut self);
}

/// Runs up to [MAX_JOBS] jobs. Each job takes `steps[j]` hashes and writes to its own output slot.
/// A zero-step job leaves that slot untouched.
#[inline(always)]
pub(crate) fn run<K: LaneKernel>(kernel: &mut K, steps: &[u8]) {
    let lanes = kernel.lanes();
    assert!(steps.len() <= MAX_JOBS && lanes <= MAX_LANES);

    // Insertion sort is linear when the step counts agree. Zero-step jobs end up at the back.
    let mut order = [0u16; MAX_JOBS];
    for (i, &s) in steps.iter().enumerate() {
        let mut k = i;
        while k > 0 && steps[order[k - 1] as usize] < s {
            order[k] = order[k - 1];
            k -= 1;
        }
        order[k] = i as u16;
    }
    let mut pending = order[..steps.iter().filter(|&&s| s > 0).count()]
        .iter()
        .map(|&j| j as usize);

    // Retain each job index so completions can write results in the original order.
    let mut job = [0usize; MAX_LANES];
    let mut remaining = [0u8; MAX_LANES];
    let mut live = 0usize;
    for lane in 0..lanes {
        if let Some(j) = pending.next() {
            job[lane] = j;
            remaining[lane] = steps[j];
            live += 1;
            kernel.load(lane, j);
        }
    }

    // Advance unfinished chains. Save a completed lane before assigning it another job.
    while live > 0 {
        kernel.step();
        for lane in 0..lanes {
            if remaining[lane] == 0 {
                continue;
            }
            remaining[lane] -= 1;
            if remaining[lane] > 0 {
                kernel.advance(lane);
                continue;
            }
            kernel.save(lane, job[lane]);
            if let Some(j) = pending.next() {
                job[lane] = j;
                remaining[lane] = steps[j];
                kernel.load(lane, j);
            } else {
                live -= 1;
            }
        }
    }
}
