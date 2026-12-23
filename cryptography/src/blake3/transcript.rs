use super::{Blake3, CoreBlake3};
use crate::{Hasher as _, Secret, SecretHasher, secret::Stack, transcript};
use blake3::BLOCK_LEN;
use core::convert::Infallible;
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

impl SecretHasher for Blake3 {
    fn stack(len: usize) -> Stack {
        // The implementation recurses once for every doubling of the input.
        match len {
            0..=1024 => Stack::bytes::<{ 8 << 10 }>(),
            1025..=65536 => Stack::bytes::<{ 13 << 10 }>(),
            _ => Stack::bytes::<{ 48 << 10 }>(),
        }
    }

    fn snapshot(&self) -> Self::Digest {
        self.hasher.finalize().into()
    }
}

impl transcript::Hasher for Blake3 {
    fn derive_stack(len: usize) -> Stack {
        match len {
            0..=1024 => Stack::bytes::<{ 16 << 10 }>(),
            _ => Stack::bytes::<{ 48 << 10 }>(),
        }
    }

    fn derive(tag: u8, parent: &[u8; 32]) -> Self {
        // The parent serves as the BLAKE3 key, leaving the first block for data.
        let mut state = Self {
            hasher: CoreBlake3::new_keyed(parent),
        };
        state.update(&[tag]);
        state
    }

    fn noise(
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        let mut state = Zeroizing::new(Self::derive(tag, parent));
        state.update(label).update(length);
        state.hasher.finalize_xof().into_rng()
    }
}

/// A BLAKE3 output stream for transcript noise.
pub trait XofReader: Zeroize + Send + Sync + Sized {
    /// Fill `dest` with the next bytes of the stream.
    fn fill(&mut self, dest: &mut [u8]);

    /// Draw bytes and little-endian integers from the same stream without skipping bytes.
    /// Secret draws require a secret, unpredictable key.
    fn into_rng(self) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync {
        Rng {
            inner: Secret::new(self),
            buf: [0; BLOCK_LEN],
            start: BLOCK_LEN,
        }
    }
}

impl XofReader for blake3::OutputReader {
    fn fill(&mut self, dest: &mut [u8]) {
        Self::fill(self, dest);
    }
}

/// Buffer small reads so each BLAKE3 output block is compressed only once.
#[derive(ZeroizeOnDrop)]
struct Rng<R: XofReader> {
    // Moving a reader also moves its padding, which can hold what was on the stack. A [Secret]
    // clears the padding too.
    #[zeroize(skip)]
    inner: Secret<R>,
    buf: [u8; BLOCK_LEN],
    start: usize,
}

impl<R: XofReader> TryRng for Rng<R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        // Drain the previous block before reading any new output.
        let cached = &self.buf[self.start..];
        let (head, dest) = dest.split_at_mut(cached.len().min(dest.len()));
        head.copy_from_slice(&cached[..head.len()]);
        self.start += head.len();

        // Write whole blocks directly and keep the unused suffix of the last block.
        let (blocks, tail) = dest.as_chunks_mut::<BLOCK_LEN>();
        if !blocks.is_empty() {
            self.inner
                .expose_mut(|inner| inner.fill(blocks.as_flattened_mut()));
        }
        if !tail.is_empty() {
            self.inner.expose_mut(|inner| inner.fill(&mut self.buf));
            tail.copy_from_slice(&self.buf[..tail.len()]);
            self.start = tail.len();
        }
        Ok(())
    }
}

impl<R: XofReader> TryCryptoRng for Rng<R> {}
