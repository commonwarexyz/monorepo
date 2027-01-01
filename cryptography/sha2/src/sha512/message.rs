//! Incremental SHA-512 and single-message hashing.

use super::{IV, arm, batch, compress::scalar, x86};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::{fmt, slice};
use zeroize::{Zeroize, optimization_barrier};

/// Incremental SHA-512. The byte count includes the buffered partial block.
#[derive(Clone, Zeroize)]
pub struct Hasher {
    state: [u64; 8],
    block: [u8; 128],
    bytes: u128,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher").finish_non_exhaustive()
    }
}

/// The chaining state and the padded end of a message, in the buffers that produce its digest.
struct Scratch {
    state: [u64; 8],
    /// The bytes after the message are zero.
    tail: [[u8; 128]; 2],
}

impl Scratch {
    const fn new() -> Self {
        Self {
            state: [0; 8],
            tail: [[0; 128]; 2],
        }
    }
}

impl Zeroize for Scratch {
    fn zeroize(&mut self) {
        *self = Self::new();
        optimization_barrier(self);
    }
}

impl Hasher {
    /// Starts an empty message.
    pub const fn new() -> Self {
        Self {
            state: IV,
            block: [0; 128],
            bytes: 0,
        }
    }

    /// Discards the previous message.
    pub const fn reset(&mut self) -> &mut Self {
        *self = Self::new();
        self
    }

    /// Appends bytes to the current message.
    ///
    /// # Panics
    ///
    /// Panics before modifying the state if the bit length would exceed `u128::MAX`.
    #[inline]
    pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
        // Check the length before committing any part of the update.
        let used = self.bytes as usize % 128;
        self.bytes = total(self.bytes, input.len());

        // Complete the buffered block before processing the input in place.
        if used != 0 {
            let n = input.len().min(128 - used);
            self.block[used..used + n].copy_from_slice(&input[..n]);
            if used + n < 128 {
                return self;
            }
            dispatch(Blocks(&mut self.state, slice::from_ref(&self.block)));
            input = &input[n..];
        }

        // Retain only the unfinished block.
        let (blocks, tail) = input.as_chunks::<128>();
        if !blocks.is_empty() {
            dispatch(Blocks(&mut self.state, blocks));
        }
        self.block[..tail.len()].copy_from_slice(tail);
        self
    }

    /// Returns the digest and leaves the state available for further updates.
    #[inline]
    pub fn finalize(&self) -> [u8; 64] {
        finish(
            self.state,
            &self.block[..self.bytes as usize % 128],
            self.bytes,
        )
    }

    /// Returns the digest like [Self::finalize] and clears the buffers that it was computed in.
    pub(crate) fn snapshot(&self) -> [u8; 64] {
        self.snapshot_in(&mut Scratch::new())
    }

    /// Computes a [Self::snapshot] in a blank `scratch`, and wipes it on return and unwind.
    fn snapshot_in(&self, scratch: &mut Scratch) -> [u8; 64] {
        let mut scratch = WipeOnDrop::new(scratch);
        let Scratch { state, tail } = &mut *scratch;
        *state = self.state;
        let used = self.bytes as usize % 128;
        tail[0][..used].copy_from_slice(&self.block[..used]);
        tail[0][used] = 0x80;
        let last = usize::from(used >= 112);
        tail[last][112..].copy_from_slice(&(self.bytes << 3).to_be_bytes());
        dispatch(Blocks(state, &tail[..=last]));
        digest(state)
    }

    /// Hashes the current message followed by each suffix, preserving order.
    /// A block-aligned prefix lets equal-length suffixes share the batch kernel.
    ///
    /// # Panics
    ///
    /// Panics if the slice lengths differ or a bit length would exceed `u128::MAX`.
    pub fn finalize_many<M: AsRef<[u8]>>(&self, suffixes: &[M], out: &mut [[u8; 64]]) {
        if self.bytes.is_multiple_of(128) {
            batch::hash_from(self.state, self.bytes, suffixes, out);
        } else {
            assert_eq!(
                suffixes.len(),
                out.len(),
                "each message requires one digest"
            );
            for (suffix, dst) in suffixes.iter().zip(out) {
                *dst = self.clone().update(suffix.as_ref()).finalize();
            }
        }
    }
}

/// Hashes one contiguous message.
#[inline]
pub fn hash(input: &[u8]) -> [u8; 64] {
    let mut state = IV;
    let (blocks, tail) = input.as_chunks::<128>();
    if !blocks.is_empty() {
        dispatch(Blocks(&mut state, blocks));
    }
    finish(state, tail, input.len() as u128)
}

/// Hashes the concatenation of the parts without separators.
///
/// # Panics
///
/// Panics if the bit length would exceed `u128::MAX`.
#[inline]
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 64] {
    if let [message] = parts {
        return hash(message);
    }

    // Pad short multipart messages directly in their final one or two blocks.
    let mut blocks = [[0; 128]; 2];
    let Some(used) = gather(parts, blocks.as_flattened_mut()) else {
        let mut h = Hasher::new();
        for part in parts {
            h.update(part);
        }
        return h.finalize();
    };
    let last = usize::from(used >= 112);
    blocks.as_flattened_mut()[used] = 0x80;
    blocks[last][112..].copy_from_slice(&((used as u128) << 3).to_be_bytes());
    let mut state = IV;
    dispatch(Blocks(&mut state, &blocks[..=last]));
    digest(&state)
}

/// Leave room for the delimiter and the 128-bit length.
#[inline]
pub(super) fn gather(parts: &[&[u8]], block: &mut [u8]) -> Option<usize> {
    let mut used = 0;
    for part in parts {
        if part.len() > block.len() - 17 - used {
            return None;
        }
        block[used..used + part.len()].copy_from_slice(part);
        used += part.len();
    }
    Some(used)
}

#[inline]
pub(super) const fn total(prefix: u128, len: usize) -> u128 {
    // A valid prefix leaves at least three high bits free for the bit length.
    let bytes = prefix + len as u128;
    assert!(bytes <= u128::MAX / 8, "SHA-512 bit length exceeds u128");
    bytes
}

#[inline(always)]
pub(super) fn digest(state: &[u64; 8]) -> [u8; 64] {
    let mut out = [0; 64];
    for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

/// Pad the final partial block and append the full message length in bits.
///
/// ```text
///   0..111 bytes    tail | 80 | zeros | length[16]
/// 112..127 bytes    tail | 80 | zeros
///                   zeros             | length[16]
/// ```
#[inline(always)]
pub(super) fn pad(tail: &[u8], bytes: u128) -> [[u8; 128]; 2] {
    let mut blocks = [[0; 128]; 2];
    blocks[0][..tail.len()].copy_from_slice(tail);
    blocks[0][tail.len()] = 0x80;
    blocks[usize::from(tail.len() >= 112)][112..].copy_from_slice(&(bytes << 3).to_be_bytes());
    blocks
}

#[inline(always)]
fn finish(mut state: [u64; 8], tail: &[u8], bytes: u128) -> [u8; 64] {
    if tail.len() < 112 {
        let mut block = [0; 128];
        block[..tail.len()].copy_from_slice(tail);
        block[tail.len()] = 0x80;
        block[112..].copy_from_slice(&(bytes << 3).to_be_bytes());
        dispatch(Blocks(&mut state, slice::from_ref(&block)));
    } else {
        dispatch(Blocks(&mut state, &pad(tail, bytes)));
    }
    digest(&state)
}

pub(super) struct Blocks<'a>(pub &'a mut [u64; 8], pub &'a [[u8; 128]]);

impl<S: Simd> Operation<S> for Blocks<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, _: S) {
        for block in self.1 {
            scalar(self.0, block);
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        x86::blocks(simd, self.0, self.1);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let mut regs = [arm::load(simd, self.0)];
        for block in self.1 {
            arm::compress(simd, &mut regs, [block]);
        }
        *self.0 = arm::store(simd, regs[0]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn bit_length_limit() {
        // Set the high length word without allocating the preceding complete blocks.
        let len = u128::MAX / 8;
        let blocks = pad(&[0; 127], len);
        assert_eq!(blocks[0][127], 0x80);
        assert_eq!(blocks[1][112..], (u128::MAX - 7).to_be_bytes());

        // An overflowing update must fail before changing the retained message.
        let mut h = Hasher {
            bytes: len,
            ..Hasher::new()
        };
        let expected = h.finalize();
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                h.update(&[1]);
            }))
            .is_err()
        );
        assert_eq!(h.finalize(), expected);
    }
}

#[cfg(test)]
mod snapshots {
    use super::*;

    #[test]
    fn snapshot_matches_and_wipes_its_scratch() {
        // Cover an empty tail and both sides of the length field.
        for len in [0, 100, 111, 112, 127, 128, 300] {
            let mut hasher = Hasher::new();
            hasher.update(&vec![7; len]);
            let mut scratch = Scratch::new();
            assert_eq!(hasher.snapshot_in(&mut scratch), hasher.finalize());
            assert_eq!(scratch.state, [0; 8]);
            assert_eq!(scratch.tail, [[0; 128]; 2]);
        }
    }
}
