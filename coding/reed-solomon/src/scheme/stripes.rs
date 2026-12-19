//! Parallel coding over disjoint byte ranges with a shared immutable plan.

use crate::{
    Error, Plan, Workspace,
    plan::{Apply, CHUNK_BYTES, DIRECT_TILES},
};
use commonware_parallel::{Batches, Strategy};
use commonware_simd::{Operation, Simd, dispatch};
use commonware_utils::{Cached, NZUsize};
use std::{mem::MaybeUninit, ops::Range};

commonware_utils::thread_local_cache!(static WORKSPACE: Workspace);

/// Empty this thread's cache and return the capacity it held in bytes.
#[cfg(test)]
pub(super) fn drain_cached_bytes() -> usize {
    WORKSPACE.with(|slot| {
        let work = slot.borrow_mut().1.take();
        work.map_or(0, |work| work.capacity_bytes())
    })
}

/// Target working set for combining a worker's writes to each output shard.
const MAX_STRIPE_WORK_BYTES: usize = 2 * 1024 * 1024;

/// A stride 64 bytes short of 4 KiB spreads adjacent rows across cache sets.
const COPY_TILE_BYTES: usize = 4096 - CHUNK_BYTES;

type Stripe<'a> = (Range<usize>, Vec<&'a mut [MaybeUninit<u8>]>);

/// Each worker borrows one column of every output. Only the last column
/// includes the partial chunk at the end of a shard.
///
/// ```text
///             stripe 0       stripe 1
/// output 0  [columns[0][0] | columns[1][0]]
/// output 1  [columns[0][1] | columns[1][1]]
/// ```
fn columns(shards: &mut [Vec<u8>], width: usize, ranges: Vec<Range<usize>>) -> Vec<Stripe<'_>> {
    // Convert chunk ranges to byte ranges and give the final stripe any trailing bytes.
    let mut stripes: Vec<_> = ranges
        .into_iter()
        .map(|range| {
            let end = if range.end == width / CHUNK_BYTES {
                width
            } else {
                range.end * CHUNK_BYTES
            };
            (
                range.start * CHUNK_BYTES..end,
                Vec::with_capacity(shards.len()),
            )
        })
        .collect();

    // Restrict each shard to its wire width even if the allocator reserved more.
    for shard in shards {
        let mut remaining = &mut shard.spare_capacity_mut()[..width];
        for (range, parts) in &mut stripes {
            parts.push(
                remaining
                    .split_off_mut(..range.len())
                    .expect("stripe must fit in the remaining shard"),
            );
        }
    }
    stripes
}

/// Return the number of bytes initialized across this stripe's outputs.
fn write<S: Simd>(
    simd: S,
    plan: &Plan,
    inputs: &[&[u8]],
    copies: &[&[u8]],
    (range, mut parts): Stripe<'_>,
) -> Result<usize, Error> {
    // Prefer direct writes of a few KiB per shard. When that would require
    // joining tiles, combine the whole stripe if it fits the working set.
    let max_chunks = MAX_STRIPE_WORK_BYTES / CHUNK_BYTES / plan.work_count();
    let tile = if range.len() == inputs[0].len() {
        plan.tile()
    } else if COPY_TILE_BYTES <= DIRECT_TILES * plan.tile() {
        COPY_TILE_BYTES
    } else if range.len() <= max_chunks * CHUNK_BYTES {
        range.len()
    } else {
        plan.tile()
    };

    // Only the allocation is cached. The plan supplies all input positions and weights.
    let mut work = Cached::take(&WORKSPACE, || Ok(Workspace::default()), |_| Ok(()))?;

    // Copies of borrowed originals come first. The transform fills the remaining outputs
    // with parity during encoding and with all missing shards during recovery.
    let mut written = 0;
    let (originals, outputs) = parts.split_at_mut(copies.len());
    for (part, source) in originals.iter_mut().zip(copies) {
        written += part.write_copy_of_slice(&source[range.clone()]).len();
    }

    // Consume each written prefix so it contributes to the count exactly once.
    for start in range.clone().step_by(tile) {
        let end = (start + tile).min(range.end);
        let output = simd.execute(Apply {
            plan,
            shards: inputs,
            range: start..end,
            work: &mut work,
        })?;
        for (part, (_, bytes)) in outputs.iter_mut().zip(output.shards()) {
            written += part
                .split_off_mut(..bytes.len())
                .expect("tile must fit in the remaining stripe")
                .write_copy_of_slice(bytes)
                .len();
        }
    }
    Ok(written)
}

/// Select one backend for all stripes. Each worker enters it through [Simd::execute].
struct Stripes<'a, P: Strategy> {
    plan: &'a Plan,
    inputs: &'a [&'a [u8]],
    copies: &'a [&'a [u8]],
    batches: Batches<'a, P>,
}

impl<S: Simd, P: Strategy> Operation<S> for Stripes<'_, P> {
    type Output = Result<Vec<Vec<u8>>, Error>;

    fn portable(self, simd: S) -> Self::Output {
        // The plan produces m missing shards in addition to any borrowed originals to copy.
        let Self {
            plan,
            inputs,
            copies,
            batches,
        } = self;
        let width = inputs[0].len();
        let count = copies.len() + plan.layout.m;

        // Each allocation belongs to one shard, independent of the other outputs.
        let mut shards: Vec<_> = (0..count).map(|_| Vec::with_capacity(width)).collect();
        let written = batches.try_map_collect_vec(
            |ranges| columns(&mut shards, width, ranges),
            |stripe| write(simd, plan, inputs, copies, stripe),
        )?;

        // Check complete coverage before exposing any initialized bytes.
        let total = count.checked_mul(width).expect("size must fit usize");
        assert_eq!(written.into_iter().sum::<usize>(), total);
        for shard in &mut shards {
            // SAFETY: Each write counts a disjoint prefix within the first
            // `width` slots. Only fully initialized shards can reach `total`.
            unsafe {
                shard.set_len(width);
            }
        }
        Ok(shards)
    }
}

/// Return independent copies of the requested inputs followed by the plan's outputs.
pub fn apply(
    plan: &Plan,
    inputs: &[&[u8]],
    copies: &[&[u8]],
    strategy: &impl Strategy,
) -> Result<Vec<Vec<u8>>, Error> {
    strategy.try_run_batches(
        inputs[0].len() / CHUNK_BYTES,
        NZUsize!(plan.tile() / CHUNK_BYTES),
        CHUNK_BYTES * (plan.layout.k + plan.layout.m),
        |batches| {
            dispatch(Stripes {
                plan,
                inputs,
                copies,
                batches,
            })
        },
    )
}
