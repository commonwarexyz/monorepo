use super::{
    IV, check_length,
    message::{compress_blocks, init, leave, load},
};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{Operation, Simd, dispatch, emulated::EmulatedScalar};
use core::fmt;
use zeroize::{Zeroize, optimization_barrier};

/// Incremental SHA-256. Only the unfinished block is buffered between updates.
#[derive(Clone, Zeroize)]
pub struct Hasher {
    state: [u32; 8],
    block: [u8; 64],
    bytes: u64,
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

struct Blocks<'a>(&'a mut [u32; 8], &'a [[u8; 64]]);

impl<S: Simd> Operation<S> for Blocks<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        // Keep the state in registers across full blocks.
        let mut state = [init(simd, self.0)];
        for block in self.1 {
            state = compress_blocks::<_, 1, false>(simd, &state, [load(simd, block)]);
        }
        let [lo, hi] = leave(simd, state[0]);
        simd.u32x4_store(lo, self.0);
        simd.u32x4_store(hi, &mut self.0[4..]);
    }

    #[inline(always)]
    fn wasm(self, _: S) {
        EmulatedScalar.execute(self)
    }
}

/// The chaining state and the padded end of a message, in the buffers that produce its digest.
struct Scratch {
    state: [u32; 8],
    /// The bytes after the message are zero.
    tail: [[u8; 64]; 2],
}

impl Scratch {
    const fn new() -> Self {
        Self {
            state: IV,
            tail: [[0; 64]; 2],
        }
    }
}

impl Zeroize for Scratch {
    fn zeroize(&mut self) {
        *self = Self {
            state: [0; 8],
            tail: [[0; 64]; 2],
        };
        optimization_barrier(self);
    }
}

impl Hasher {
    /// Starts an empty message.
    pub const fn new() -> Self {
        Self {
            state: IV,
            block: [0; 64],
            bytes: 0,
        }
    }

    /// Starts a new message with the initial state.
    pub const fn reset(&mut self) -> &mut Self {
        *self = Self::new();
        self
    }

    /// Appends bytes to the current message.
    ///
    /// # Panics
    ///
    /// Panics before changing the state if the message would reach 2^61 bytes.
    #[inline]
    pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
        // The input slice is at most isize::MAX bytes. Adding it to a valid
        // byte count fits in u64 even when the resulting bit count would overflow.
        let bytes = self.bytes + input.len() as u64;
        check_length(bytes);
        let used = self.bytes as usize % 64;
        self.bytes = bytes;

        // Complete a partial block before consuming input in place.
        if used != 0 {
            let n = input.len().min(64 - used);
            self.block[used..used + n].copy_from_slice(&input[..n]);
            if used + n < 64 {
                return self;
            }
            dispatch(Blocks(&mut self.state, core::slice::from_ref(&self.block)));
            input = &input[n..];
        }

        // Retain only the tail. Its length is the low six bits of the byte count.
        let (blocks, tail) = input.as_chunks::<64>();
        if !blocks.is_empty() {
            dispatch(Blocks(&mut self.state, blocks));
        }
        self.block[..tail.len()].copy_from_slice(tail);
        self
    }

    /// Returns the digest without consuming the current state.
    pub fn finalize(&self) -> [u8; 32] {
        let mut state = self.state;
        self.finalize_in(&mut state, &mut [[0; 64]; 2])
    }

    /// Returns the digest like [Self::finalize] and clears the buffers that it was computed in. The
    /// caller wipes the hasher itself.
    pub fn snapshot(&self) -> [u8; 32] {
        self.snapshot_in(&mut Scratch::new())
    }

    /// Computes a [Self::snapshot] in a new `scratch`, and wipes it on return and unwind.
    fn snapshot_in(&self, scratch: &mut Scratch) -> [u8; 32] {
        let mut scratch = WipeOnDrop::new(scratch);
        let Scratch { state, tail } = &mut *scratch;
        *state = self.state;
        self.finalize_in(state, tail)
    }

    /// Computes the digest in a copy of the state and two zeroed blocks.
    fn finalize_in(&self, state: &mut [u32; 8], tail: &mut [[u8; 64]; 2]) -> [u8; 32] {
        let used = self.bytes as usize % 64;
        tail[0][..used].copy_from_slice(&self.block[..used]);
        finish(state, tail, used, self.bytes)
    }
}

/// Short multipart messages fit in two blocks, including the delimiter and bit length.
#[inline(never)]
pub(super) fn hash_general(parts: &[&[u8]]) -> [u8; 32] {
    // Reserve one byte for the delimiter and eight for the bit length.
    let mut tail = [[0u8; 64]; 2];
    let mut used = 0;
    for (i, part) in parts.iter().enumerate() {
        if part.len() > 2 * 64 - 9 - used {
            let mut hasher = Hasher::new();
            hasher.update(&tail.as_flattened()[..used]);
            for part in &parts[i..] {
                hasher.update(part);
            }
            return hasher.finalize();
        }
        tail.as_flattened_mut()[used..used + part.len()].copy_from_slice(part);
        used += part.len();
    }
    let mut state = IV;
    finish(&mut state, &mut tail, used, used as u64)
}

/// Complete a zero-padded tail. The byte count includes all previously compressed blocks.
#[inline(always)]
fn finish(state: &mut [u32; 8], tail: &mut [[u8; 64]; 2], used: usize, bytes: u64) -> [u8; 32] {
    // The length occupies the last eight bytes of the final block.
    let last = usize::from(used >= 56);
    tail.as_flattened_mut()[used] = 0x80;
    tail[last][56..].copy_from_slice(&(bytes << 3).to_be_bytes());

    // Emit the chaining words in digest order.
    dispatch(Blocks(state, &tail[..=last]));
    let mut out = [0u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_wipes_its_scratch() {
        let mut hasher = Hasher::new();
        hasher.update(&[7; 100]);
        let mut scratch = Scratch::new();
        assert_eq!(hasher.snapshot_in(&mut scratch), hasher.finalize());
        assert_eq!(scratch.state, [0; 8]);
        assert_eq!(scratch.tail, [[0; 64]; 2]);
    }

    #[test]
    #[should_panic(expected = "SHA-256 bit length exceeds u64")]
    fn bit_length_cannot_wrap() {
        // Start at the largest whole-byte count the length field can represent.
        let mut hasher = Hasher {
            bytes: u64::MAX / 8,
            ..Hasher::new()
        };
        hasher.update(&[0]);
    }
}
