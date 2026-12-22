//! Hash the chunk ranges chosen by a [Strategy] and join their BLAKE3 subtrees.

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use blake3::{CHUNK_LEN, hazmat::ChainingValue};
use commonware_parallel::Strategy;
use core::{iter::Peekable, num::NonZeroUsize, ops::Range};

/// Hash independent messages in order. `hash` returns one digest per whole message.
/// Only messages cut by a batch boundary need subtree merges.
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

    // Give each message one unit per complete chunk, at least one even when empty.
    // As in hash_across, the last unit owns any trailing bytes.
    //
    //   message   A A A A | A B C C    B is empty
    //   unit      0 1 2 3 | 4 5 6 7
    //   batch     0..4    | 4..8
    let mut inputs = Vec::with_capacity(messages.len());
    let mut units = 0usize;
    for message in messages {
        let bytes = message.as_ref();
        let Some(end) = units.checked_add((bytes.len() / CHUNK_LEN).max(1)) else {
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

        // Only the first and last messages can be partial. Keep whole messages
        // together for kernels that hash several at once.
        let batches = batches.map_collect_vec(
            |ranges| ranges,
            |range| {
                let mut i = inputs.partition_point(|(span, _)| span.end <= range.start);
                let mut nodes = Vec::new();
                while i < inputs.len() && inputs[i].0.start < range.end {
                    let (span, bytes) = &inputs[i];
                    if span.start >= range.start && span.end <= range.end {
                        let end = inputs.partition_point(|(span, _)| span.end <= range.end);
                        let digests = hash(&messages[i..end]);
                        assert_eq!(digests.len(), end - i, "expected one digest per message");
                        nodes.extend(
                            inputs[i..end]
                                .iter()
                                .zip(digests)
                                .map(|((_, m), d)| (m.len().div_ceil(CHUNK_LEN), d.0)),
                        );
                        i = end;
                    } else {
                        let start = range.start.saturating_sub(span.start);
                        let end = range.end.min(span.end) - span.start;
                        let input = Input {
                            parts: &[*bytes],
                            base: 0,
                        };
                        nodes.extend(input.hash::<H>(start..end, bytes.len()));
                        i += 1;
                    }
                }
                nodes
            },
        );

        // Each complete digest already covers its message. Reassemble only split roots.
        let mut nodes = batches.into_iter().flatten().peekable();
        inputs
            .iter()
            .map(|(_, m)| Digest(reduce::<H>(&mut nodes, m.len().div_ceil(CHUNK_LEN), true)))
            .collect()
    })
}

/// BLAKE3 subtree operations for [hash_across]. Each subtree starts at a whole chunk.
pub trait Backend: Hasher<Digest = Digest> {
    /// Start at the absolute byte offset of the first chunk in the message.
    fn start(offset: u64) -> Self;

    /// Return the chaining value of a non-root subtree.
    fn finish(self) -> ChainingValue;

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
    fn seek(&mut self, offset: usize) {
        while self.base + self.parts[0].len() <= offset {
            self.base += self.parts[0].len();
            self.parts = &self.parts[1..];
        }
    }

    fn subtree<H: Backend>(&mut self, mut offset: usize, mut len: usize) -> ChainingValue {
        // Chunk counters start at the subtree's position in the full message.
        let mut hasher = H::start(offset as u64);

        // A part can span several subtrees or end in the middle of a chunk.
        while len > 0 {
            self.seek(offset);
            let part = &self.parts[0][offset - self.base..];
            let take = part.len().min(len);
            hasher.update(&part[..take]);
            offset += take;
            len -= take;
        }
        hasher.finish()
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
    ) -> impl Iterator<Item = (usize, ChainingValue)> {
        // The last batch also owns the bytes after the last complete chunk.
        if range.end == len / CHUNK_LEN {
            range.end = len.div_ceil(CHUNK_LEN);
        }
        let mut next = |range: &mut Range<usize>| {
            let count = 1usize << range.start.trailing_zeros().min(range.len().ilog2());
            let offset = range.start * CHUNK_LEN;
            let bytes = (len - offset).min(count * CHUNK_LEN);
            let value = self.subtree::<H>(offset, bytes);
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
fn reduce<H: Backend>(
    nodes: &mut Peekable<impl Iterator<Item = (usize, ChainingValue)>>,
    chunks: usize,
    root: bool,
) -> ChainingValue {
    if let Some((_, value)) = nodes.next_if(|(count, _)| *count == chunks) {
        return value;
    }

    // The left child is the largest power of two strictly below the parent size.
    let left = 1usize << (chunks - 1).ilog2();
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
