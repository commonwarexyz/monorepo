//! Hash the chunk ranges chosen by a [Strategy] and join their BLAKE3 subtrees.

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use blake3::{CHUNK_LEN, hazmat::ChainingValue};
use commonware_parallel::Strategy;
use core::{iter::Peekable, num::NonZeroUsize, ops::Range};

/// Both backends use the same tree shape and distinguish the root compression.
pub(super) trait Backend: Hasher<Digest = Digest> {
    fn subtree<'a>(offset: u64, parts: impl Iterator<Item = &'a [u8]>) -> ChainingValue;
    fn merge(left: &ChainingValue, right: &ChainingValue, root: bool) -> ChainingValue;
}

/// The remaining parts and the byte offset of the first one in the message.
#[derive(Clone, Copy)]
struct Input<'a> {
    parts: &'a [&'a [u8]],
    base: usize,
}

impl<'a> Input<'a> {
    // Both the batch boundaries and the subtrees within a batch arrive in order.
    fn seek(&mut self, offset: usize) {
        while self.base + self.parts[0].len() <= offset {
            self.base += self.parts[0].len();
            self.parts = &self.parts[1..];
        }
    }

    fn bytes(&mut self, offset: usize, len: usize) -> impl Iterator<Item = &'a [u8]> {
        self.seek(offset);
        let first = &self.parts[0][offset - self.base..];
        core::iter::once(first)
            .chain(self.parts[1..].iter().copied())
            .scan(len, |remaining, part| {
                if *remaining == 0 {
                    return None;
                }
                let take = part.len().min(*remaining);
                *remaining -= take;
                Some(&part[..take])
            })
    }

    /// A batch can cross tree boundaries. Hash the largest aligned subtree
    /// that fits at each offset, counting a short final chunk as one chunk.
    ///
    /// ```text
    /// ranges     0..5     5..10      10..14
    /// subtrees   4 + 1    1 + 2 + 2  2 + 2
    /// ```
    fn hash<B: Backend>(
        mut self,
        mut range: Range<usize>,
        len: usize,
    ) -> impl Iterator<Item = (usize, ChainingValue)> {
        // The last batch also owns the bytes after the last complete chunk.
        if range.end == len / CHUNK_LEN {
            range.end = len.div_ceil(CHUNK_LEN);
        }
        let mut next = |range: &mut Range<usize>| {
            let count = 1usize << range.start.trailing_zeros().min(range.len().ilog2());
            let offset = range.start * CHUNK_LEN;
            let bytes = (len - offset).min(count * CHUNK_LEN);
            let value = B::subtree(offset as u64, self.bytes(offset, bytes));
            range.start += count;
            (count, value)
        };

        // Keep the first result inline so an aligned subtree needs no allocation.
        let first = next(&mut range);
        let mut rest = Vec::new();
        while !range.is_empty() {
            rest.push(next(&mut range));
        }
        core::iter::once(first).chain(rest)
    }
}

/// Consume one BLAKE3 subtree from the ordered batch results.
fn reduce<B: Backend>(
    nodes: &mut Peekable<impl Iterator<Item = (usize, ChainingValue)>>,
    chunks: usize,
    root: bool,
) -> ChainingValue {
    if let Some((_, value)) = nodes.next_if(|(count, _)| *count == chunks) {
        return value;
    }

    // The left child is the largest power of two strictly below the parent size.
    let left = 1usize << (chunks - 1).ilog2();
    let l = reduce::<B>(nodes, left, false);
    let r = reduce::<B>(nodes, chunks - left, false);
    B::merge(&l, &r, root)
}

pub(super) fn hash_across<B: Backend>(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
    // Aliased parts can have a total length that only the streaming hasher can count.
    let Some(len) = parts
        .iter()
        .try_fold(0usize, |n, part| n.checked_add(part.len()))
    else {
        return B::hash(parts);
    };
    if len <= CHUNK_LEN {
        return B::hash(parts);
    }

    // Plan over complete chunks. Counting a short tail as a full chunk
    // can misalign every batch after the first.
    let full = len / CHUNK_LEN;
    strategy.run_batches(full, NonZeroUsize::MIN, len.div_ceil(full), |batches| {
        if batches.is_whole() {
            return B::hash(parts);
        }

        // Locate each batch in one pass over the parts. Workers borrow the message.
        let mut input = Input { parts, base: 0 };
        let batches = batches.map_collect_vec(
            |ranges| {
                ranges.into_iter().map(move |range| {
                    input.seek(range.start * CHUNK_LEN);
                    (input, range)
                })
            },
            |(input, range)| input.hash::<B>(range, len),
        );

        // Batch order is message order, regardless of which worker finished first.
        let mut nodes = batches.into_iter().flatten().peekable();
        Digest(reduce::<B>(&mut nodes, len.div_ceil(CHUNK_LEN), true))
    })
}
