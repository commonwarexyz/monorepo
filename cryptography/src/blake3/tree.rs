//! Hash the chunk ranges chosen by a [Strategy] and join their BLAKE3 subtrees.

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use blake3::{CHUNK_LEN, hazmat::ChainingValue};
use commonware_parallel::Strategy;
use core::{iter::Peekable, num::NonZeroUsize, ops::Range};

/// Hash independent messages in order. `hash` must return one digest per whole
/// message in input order, using the same BLAKE3 mode as `H`.
pub fn hash_many<H: Backend, M: AsRef<[u8]> + Sync>(
    messages: &[M],
    hash: impl Fn(&[M]) -> Vec<Digest> + Sync,
    strategy: &impl Strategy,
) -> Vec<Digest> {
    // Keep the single-message path and the whole-message kernels for short inputs.
    if let [message] = messages {
        return Vec::from([H::hash_across(&[message.as_ref()], strategy)]);
    }
    if messages.iter().all(|m| m.as_ref().len() < 2 * CHUNK_LEN) {
        return crate::hash_batches(messages, 1, strategy, hash);
    }

    // A partial chunk stays with the last complete chunk. Empty messages take
    // no units, so appending one leaves the other messages' boundaries intact.
    //
    //   message   A A A A | A B B B
    //   unit      0 1 2 3 | 4 5 6 7
    //   batch     0..4    | 4..8
    let mut inputs = Vec::with_capacity(messages.len());
    let mut units = 0usize;
    for message in messages {
        let bytes = message.as_ref();
        let count = (bytes.len() / CHUNK_LEN).max(usize::from(!bytes.is_empty()));
        let Some(end) = units.checked_add(count) else {
            // Overlapping inputs can exceed the address space in aggregate.
            return crate::hash_batches(messages, 1, strategy, hash);
        };
        inputs.push((units..end, bytes));
        units = end;
    }

    strategy.run_batches(units, NonZeroUsize::MIN, CHUNK_LEN, |batches| {
        if batches.is_whole() {
            return hash(messages);
        }

        // A batch owns messages ending in its range, including empty messages
        // at its right edge. The first batch also owns any leading empty inputs.
        let batches = batches.map_collect_vec(
            |ranges| ranges,
            |range| {
                let mut first =
                    inputs.partition_point(|(span, _)| range.start != 0 && span.end <= range.start);
                let end = inputs.partition_point(|(span, _)| span.end <= range.end);

                // Only the first and last messages can be partial. Both cuts
                // can fall in the same message, which then ends in a later batch.
                let fragment = |i: usize| {
                    let (span, bytes) = &inputs[i];
                    let start = range.start.saturating_sub(span.start);
                    let stop = range.end.min(span.end) - span.start;
                    let input = Input {
                        parts: &[*bytes],
                        base: 0,
                    };
                    (
                        i,
                        stop == span.len(),
                        input.hash::<H>(start..stop, bytes.len()),
                    )
                };
                let mut parts = Vec::new();
                if first < end && inputs[first].0.start < range.start {
                    parts.push(fragment(first));
                    first += 1;
                }
                if end < inputs.len() && inputs[end].0.start < range.end {
                    parts.push(fragment(end));
                }

                // Whole messages stay together for the batch kernel.
                let whole = first..end;
                let digests = if whole.is_empty() {
                    Vec::new()
                } else {
                    hash(&messages[whole.clone()])
                };
                (whole, digests, parts)
            },
        );

        // In batch order only one tree at a time can be incomplete.
        let mut out = vec![Digest([0; blake3::OUT_LEN]); messages.len()];
        let mut nodes = Vec::new();
        for (whole, digests, parts) in batches {
            out[whole].copy_from_slice(&digests);
            for (i, last, part) in parts {
                nodes.extend(part);
                if last {
                    let chunks = inputs[i].1.len().div_ceil(CHUNK_LEN);
                    out[i] = Digest(reduce::<H>(&mut nodes.drain(..).peekable(), chunks, true));
                }
            }
        }
        out
    })
}

/// BLAKE3 subtree operations. Each subtree starts at a whole chunk.
pub trait Backend: Hasher<Digest = Digest> {
    /// Start at the absolute byte offset of the first chunk in the message.
    fn start(offset: u64) -> Self;

    /// Return the chaining value of a non-root subtree.
    fn finish(self) -> ChainingValue;

    /// Hash a nonempty, contiguous subtree without the root flag. The byte offset
    /// must be chunk-aligned. At a nonzero offset, the input length cannot exceed
    /// the largest power of two that divides the offset.
    fn hash_subtree(input: &[u8], offset: u64) -> ChainingValue {
        let mut hasher = Self::start(offset);
        hasher.update(input);
        hasher.finish()
    }

    /// Combine two child chaining values. Set the BLAKE3 root flag only for the final digest.
    fn merge(left: &ChainingValue, right: &ChainingValue, root: bool) -> ChainingValue;
}

/// The remaining parts and the byte offset of the first one in the message.
#[derive(Clone, Copy)]
struct Input<'a> {
    parts: &'a [&'a [u8]],
    base: usize,
}

impl Input<'_> {
    // Both the batch boundaries and the subtrees within a batch arrive in order.
    fn seek(&mut self, offset: usize) -> &[u8] {
        while self.base + self.parts[0].len() <= offset {
            self.base += self.parts[0].len();
            self.parts = &self.parts[1..];
        }
        &self.parts[0][offset - self.base..]
    }

    fn subtree<H: Backend>(
        &mut self,
        offset: usize,
        len: usize,
        scratch: &mut Vec<u8>,
    ) -> ChainingValue {
        // A contiguous subtree can reduce all its chunks in one pass.
        let part = self.seek(offset);
        if let Some(input) = part.get(..len) {
            return H::hash_subtree(input, offset as u64);
        }

        // Split only where a part boundary cuts the tree. Two vectors of
        // sixteen chunks fill the widest kernel.
        const GROUP: usize = 32 * CHUNK_LEN;
        if len > GROUP {
            let left = left_len(len);
            let l = self.subtree::<H>(offset, left, scratch);
            let r = self.subtree::<H>(offset + left, len - left, scratch);
            return H::merge(&l, &r, false);
        }

        // Gather one split group so even a short prefix can share the SIMD pass.
        scratch.clear();
        scratch.reserve(len);
        scratch.extend_from_slice(part);
        while scratch.len() < len {
            let part = self.seek(offset + scratch.len());
            scratch.extend_from_slice(&part[..part.len().min(len - scratch.len())]);
        }
        H::hash_subtree(scratch, offset as u64)
    }

    /// A batch can cross tree boundaries. Hash the largest aligned subtree
    /// that fits at each offset, counting a short final chunk as one chunk.
    ///
    /// ```text
    /// ranges     0..5     5..10      10..14
    /// subtrees   4 + 1    1 + 2 + 2  2 + 2
    /// ```
    fn hash<H: Backend>(
        mut self,
        mut range: Range<usize>,
        len: usize,
    ) -> impl Iterator<Item = (usize, ChainingValue)> + use<H> {
        // The last batch also owns the bytes after the last complete chunk.
        if range.end == len / CHUNK_LEN {
            range.end = len.div_ceil(CHUNK_LEN);
        }

        // Reuse one buffer per batch. Contiguous subtrees never allocate it.
        let mut scratch = Vec::new();
        let mut next = |range: &mut Range<usize>| {
            let count = 1usize << range.start.trailing_zeros().min(range.len().ilog2());
            let offset = range.start * CHUNK_LEN;
            let bytes = (len - offset).min(count * CHUNK_LEN);
            let value = self.subtree::<H>(offset, bytes, &mut scratch);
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

// The left child is the largest power of two strictly below the parent size,
// whether measured in bytes or chunks.
fn left_len(len: usize) -> usize {
    1usize << (len - 1).ilog2()
}

/// Consume one BLAKE3 subtree from the ordered batch results.
fn reduce<H: Backend>(
    nodes: &mut Peekable<impl Iterator<Item = (usize, ChainingValue)>>,
    chunks: usize,
    root: bool,
) -> ChainingValue {
    if let Some((_, value)) = nodes.next_if(|(count, _)| *count == chunks) {
        return value;
    }

    // Consume the left subtree before the right one.
    let left = left_len(chunks);
    let l = reduce::<H>(nodes, left, false);
    let r = reduce::<H>(nodes, chunks - left, false);

    // Only the final merge sets the BLAKE3 root flag.
    H::merge(&l, &r, root)
}

/// Hash the concatenated parts with `H`, splitting at chunk boundaries chosen by the
/// strategy. Whole-message plans use [Hasher::hash] directly.
pub fn hash_across<H: Backend>(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
    // Aliased parts can have a total length that only the streaming hasher can count.
    let Some(len) = parts
        .iter()
        .try_fold(0usize, |n, part| n.checked_add(part.len()))
    else {
        return H::hash(parts);
    };
    if len <= CHUNK_LEN {
        return H::hash(parts);
    }

    // Plan over complete chunks. Counting a short tail as a full chunk
    // can misalign every batch after the first.
    let full = len / CHUNK_LEN;
    strategy.run_batches(full, NonZeroUsize::MIN, len.div_ceil(full), |batches| {
        if batches.is_whole() {
            return H::hash(parts);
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
            |(input, range)| input.hash::<H>(range, len),
        );

        // Batch order is message order, regardless of which worker finished first.
        let mut nodes = batches.into_iter().flatten().peekable();
        Digest(reduce::<H>(&mut nodes, len.div_ceil(CHUNK_LEN), true))
    })
}
