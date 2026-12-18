//! Schedule independent tweakable hashes across SIMD lanes.
//!
//! Run the longest public chains first. Keep the original job indices so completed
//! chains can write their outputs in message order.

use super::{Adrs, MAX_N};
use commonware_cryptography_traits::hash::{LaneKernel, run_chains};
use core::ops::Range;

/// Maximum jobs per call to [run]. [chunks] splits longer lists.
pub(crate) const MAX_JOBS: usize = 512;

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

/// Runs up to [MAX_JOBS] jobs with public lengths from 0 to 15.
/// A zero-step job leaves its output untouched.
#[inline(always)]
pub(crate) fn run<K: LaneKernel>(kernel: &mut K, steps: &[u8]) {
    assert!(steps.len() <= MAX_JOBS);

    // A PRF, a parent hash or a full WOTS+ chain uses the same length in every lane.
    let mut order = [0u16; MAX_JOBS];
    let mut count = steps.len();
    if steps.iter().all(|&s| s == steps[0]) {
        for (i, slot) in order[..count].iter_mut().enumerate() {
            *slot = i as u16;
        }
    } else {
        // A WOTS+ digit selects at most 15 steps. Compute the end of each
        // length's range, longest first, leaving zero-step jobs out.
        let mut ends = [0usize; 16];
        for &s in steps {
            ends[usize::from(s)] += 1;
        }
        for s in (1..15).rev() {
            ends[s] += ends[s + 1];
        }
        count = ends[1];

        // Fill backwards to retain input order among equal lengths.
        for (i, &s) in steps.iter().enumerate().rev() {
            if s != 0 {
                let end = &mut ends[usize::from(s)];
                *end -= 1;
                order[*end] = i as u16;
            }
        }
    }

    // The scheduler writes results back by job index.
    run_chains(kernel, order[..count].iter().map(|&j| usize::from(j)));
}
