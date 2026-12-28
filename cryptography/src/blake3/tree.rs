//! Hash the chunk ranges chosen by a [Strategy] and join their BLAKE3 subtrees.

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use blake3::{CHUNK_LEN, hazmat::ChainingValue};
use commonware_parallel::Strategy;
use core::{iter::Peekable, num::NonZeroUsize, ops::Range};

// Keep a partial chunk with the last complete one. Empty messages take no
// units, so appending one leaves the other messages' boundaries intact.
fn message_units(len: usize) -> usize {
    (len / CHUNK_LEN).max(usize::from(len != 0))
}

// Estimate bytes per unit independently of where the batch can split.
fn batch_work<M: AsRef<[u8]>>(messages: &[M]) -> Option<(usize, usize)> {
    if messages.iter().all(|m| m.as_ref().len() < 2 * CHUNK_LEN) {
        return None;
    }

    let mut units = 0usize;
    let mut bytes = 0usize;
    for message in messages {
        let len = message.as_ref().len();
        units = units.checked_add(message_units(len))?;
        bytes = bytes.saturating_add(len);
    }
    Some((units, bytes.div_ceil(units)))
}

/// Hash independent messages in order. `hash` must return one digest per whole
/// message in input order, using the same BLAKE3 mode as `H`.
pub fn hash_many<H: Backend, M: AsRef<[u8]> + Sync>(
    messages: &[M],
    hash: impl Fn(&[M]) -> Vec<Digest> + Sync,
    strategy: &impl Strategy,
) -> Vec<Digest> {
    // Use whole messages when none can split or overlapping inputs overflow the unit count.
    if let [message] = messages {
        return Vec::from([H::hash_across(&[message.as_ref()], strategy)]);
    }
    let Some((units, multiplier)) = batch_work(messages) else {
        return crate::hash_batches(messages, 1, strategy, hash);
    };

    strategy.run_batches(units, NonZeroUsize::MIN, multiplier, |batches| {
        if batches.is_whole() {
            return hash(messages);
        }

        // Walk the ordered cuts once. A batch owns each message ending in its
        // range, including empty messages at the cut and any leading empties.
        //
        //   message   A A A A | A B B B
        //   unit      0 1 2 3 | 4 5 6 7
        //   batch     0..4    | 4..8
        let batches = batches.map_collect_vec(
            |ranges| {
                let mut next = 0;
                let mut base = 0;
                ranges.into_iter().map(move |range| {
                    let first = next;
                    let first_base = base;
                    while let Some(message) = messages.get(next) {
                        let end = base + message_units(message.as_ref().len());
                        if end > range.end {
                            break;
                        }
                        base = end;
                        next += 1;
                    }
                    (range, first..next, first_base, base)
                })
            },
            |(range, mut whole, first_base, end_base)| {
                // Only the first and last messages can be partial. Both cuts
                // can fall in the same message, which then ends in a later batch.
                let fragment = |i: usize, base| {
                    let bytes = messages[i].as_ref();
                    let full = bytes.len() / CHUNK_LEN;
                    let start = range.start.saturating_sub(base);
                    let stop = (range.end - base).min(full);
                    let input = Input {
                        parts: &[bytes],
                        base: 0,
                    };
                    (
                        i,
                        (stop == full).then(|| bytes.len().div_ceil(CHUNK_LEN)),
                        input.hash::<H>(start..stop, bytes.len()),
                    )
                };
                let mut parts = Vec::new();
                if !whole.is_empty() && first_base < range.start {
                    parts.push(fragment(whole.start, first_base));
                    whole.start += 1;
                }
                if end_base < range.end {
                    parts.push(fragment(whole.end, end_base));
                }

                // Whole messages stay together for the batch kernel.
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
            for (i, chunks, part) in parts {
                nodes.extend(part);
                if let Some(chunks) = chunks {
                    out[i] = Digest(reduce::<H>(&mut nodes.drain(..).peekable(), chunks, true));
                }
            }
        }
        out
    })
}

/// BLAKE3 subtree operations. Each subtree starts at a whole chunk.
pub trait Backend: Hasher<Digest = Digest> {
    /// Most chunks of a fragmented subtree worth copying into one buffer for a single
    /// [Backend::hash_subtree] call. Larger fragmented subtrees are split in two.
    const MAX_GATHER_CHUNKS: NonZeroUsize;

    /// Start at the absolute byte offset of the first chunk in the message.
    fn start(offset: u64) -> Self;

    /// Return the chaining value of a non-root subtree.
    fn finish(self) -> ChainingValue;

    /// Hash a nonempty, contiguous subtree without the root flag. The byte offset
    /// must be chunk-aligned. At a nonzero offset, the input length cannot exceed
    /// the largest power of two that divides the offset.
    fn hash_subtree(input: &[u8], offset: u64) -> ChainingValue;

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

        // Split only where a part boundary cuts the tree.
        if len.div_ceil(CHUNK_LEN) > H::MAX_GATHER_CHUNKS.get() {
            let left = left_len(len);
            let l = self.subtree::<H>(offset, left, scratch);
            let r = self.subtree::<H>(offset + left, len - left, scratch);
            return H::merge(&l, &r, false);
        }

        // Gather the subtree so even a short prefix can share the backend's pass.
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
const fn left_len(len: usize) -> usize {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake3::Blake3;
    use commonware_parallel::Sequential;
    use std::cell::RefCell;

    thread_local! {
        /// Input length of each [Backend::hash_subtree] call to a [Probe].
        static SUBTREES: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    /// Hashes like [Blake3] with its own gather limit.
    #[derive(Default)]
    struct Probe<const CHUNKS: usize>(Blake3);

    impl<const CHUNKS: usize> Hasher for Probe<CHUNKS> {
        type Digest = Digest;

        fn hash(parts: &[&[u8]]) -> Digest {
            Blake3::hash(parts)
        }

        fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
            Blake3::hash_pair(left, right, &Sequential)
        }

        fn update(&mut self, bytes: &[u8]) -> &mut Self {
            self.0.update(bytes);
            self
        }

        fn finalize(self) -> (Self, Digest) {
            let (hasher, digest) = self.0.finalize();
            (Self(hasher), digest)
        }
    }

    impl<const CHUNKS: usize> Backend for Probe<CHUNKS> {
        const MAX_GATHER_CHUNKS: NonZeroUsize = NonZeroUsize::new(CHUNKS).unwrap();

        fn start(offset: u64) -> Self {
            Self(Blake3::start(offset))
        }

        fn finish(self) -> ChainingValue {
            self.0.finish()
        }

        fn hash_subtree(input: &[u8], offset: u64) -> ChainingValue {
            SUBTREES.with_borrow_mut(|subtrees| subtrees.push(input.len()));
            Blake3::hash_subtree(input, offset)
        }

        fn merge(left: &ChainingValue, right: &ChainingValue, root: bool) -> ChainingValue {
            Blake3::merge(left, right, root)
        }
    }

    /// The backend chooses how much of a fragmented subtree reaches it in one call.
    #[test]
    fn gathers_up_to_backend_limit() {
        fn check<const CHUNKS: usize>(data: &[u8], parts: &[&[u8]], gathered: usize) {
            let chunks = data.len() / CHUNK_LEN;
            let input = Input { parts, base: 0 };
            let nodes: Vec<_> = input.hash::<Probe<CHUNKS>>(0..chunks, data.len()).collect();
            assert_eq!(nodes, [(chunks, Blake3::hash_subtree(data, 0))]);
            assert_eq!(
                SUBTREES.take(),
                vec![gathered * CHUNK_LEN; chunks / gathered]
            );
        }

        // No part holds a whole chunk, so every subtree must be gathered.
        let data: Vec<_> = (0..64 * CHUNK_LEN).map(|i| (i % 251) as u8).collect();
        let parts: Vec<_> = data.chunks(CHUNK_LEN - 1).collect();
        check::<1>(&data, &parts, 1);
        check::<3>(&data, &parts, 2);
        check::<16>(&data, &parts, 16);
        check::<64>(&data, &parts, 64);

        // A contiguous subtree needs no copy and ignores the limit.
        check::<1>(&data, &[&data], 64);
    }

    #[test]
    fn mixed_batches_use_average_bytes_per_unit() {
        let data = [0; 2 * CHUNK_LEN];
        assert_eq!(batch_work(&[&data[..32], &[], &data[1..]]), None);
        let work = |len| batch_work(&[&data[..len], &[], &data]);
        assert_eq!(work(32), Some((3, (2 * CHUNK_LEN + 32).div_ceil(3))));
        assert_eq!(work(CHUNK_LEN), Some((3, CHUNK_LEN)));
        assert_eq!(work(0), Some((2, CHUNK_LEN)));
    }
}
