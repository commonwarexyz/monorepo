use super::{Blake3, CoreBlake3};
use crate::{Hasher as _, Secret, SecretHasher, secret::WipeOnDrop, transcript};
use blake3::BLOCK_LEN;
use core::convert::Infallible;
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use zeroize::ZeroizeOnDrop;

impl SecretHasher for Blake3 {
    fn snapshot(&self) -> Self::Digest {
        self.hasher.finalize().into()
    }
}

impl transcript::Hasher for Blake3 {
    fn derive(&mut self, tag: u8, parent: &[u8; 32]) {
        // The parent serves as the BLAKE3 key, leaving the first block for data. The `blake3` crate
        // sets a key only in a hasher that it returns.
        self.hasher = CoreBlake3::new_keyed(parent);
        self.update(&[tag]);
    }

    fn noise(
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        let mut state = Self::default();
        let mut state = WipeOnDrop::new(&mut state);
        let empty = state.hasher.finalize_xof();
        state.derive(tag, parent);
        state.update(label).update(length);
        XofRng::new(empty, |reader| *reader = state.hasher.finalize_xof())
    }
}

/// A BLAKE3 output stream for transcript noise.
///
/// [XofRng] wipes the storage of its reader. A reader that keeps state outside its storage must wipe
/// that state in its own destructor.
pub trait XofReader: Send + Sync {
    /// Fill `dest` with the next bytes of the stream.
    fn fill(&mut self, dest: &mut [u8]);
}

impl XofReader for blake3::OutputReader {
    fn fill(&mut self, dest: &mut [u8]) {
        Self::fill(self, dest);
    }
}

/// Draws bytes and little-endian integers from one [XofReader] without skipping bytes.
///
/// Small reads are buffered, so each output block is compressed only once. Secret draws require a
/// secret, unpredictable key.
#[derive(ZeroizeOnDrop)]
pub struct XofRng<R: XofReader>(Secret<Buffered<R>>);

impl<R: XofReader> XofRng<R> {
    /// Moves `reader`, which must hold no secret, to its final place and lets `init` write the
    /// secret stream there.
    pub fn new(reader: R, init: impl FnOnce(&mut R)) -> Self {
        // The reader is public until `init` runs.
        #[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]
        let mut stream = Secret::new(Buffered {
            inner: reader,
            buf: [0; BLOCK_LEN],
            start: BLOCK_LEN,
        });
        stream.expose_mut(|stream| init(&mut stream.inner));
        Self(stream)
    }
}

/// A reader with its unread output. The [Secret] of [XofRng] wipes both.
struct Buffered<R: XofReader> {
    inner: R,
    buf: [u8; BLOCK_LEN],
    start: usize,
}

impl<R: XofReader> Buffered<R> {
    fn fill(&mut self, dest: &mut [u8]) {
        // Drain the previous block before reading any new output.
        let cached = &self.buf[self.start..];
        let (head, dest) = dest.split_at_mut(cached.len().min(dest.len()));
        head.copy_from_slice(&cached[..head.len()]);
        self.start += head.len();

        // Write whole blocks directly and keep the unused suffix of the last block.
        let (blocks, tail) = dest.as_chunks_mut::<BLOCK_LEN>();
        if !blocks.is_empty() {
            self.inner.fill(blocks.as_flattened_mut());
        }
        if !tail.is_empty() {
            self.inner.fill(&mut self.buf);
            tail.copy_from_slice(&self.buf[..tail.len()]);
            self.start = tail.len();
        }
    }

    /// Returns the next bytes if the previous block still holds all of them.
    fn buffered<const N: usize>(&mut self) -> Option<[u8; N]> {
        let bytes = *self.buf[self.start..].first_chunk()?;
        self.start += N;
        Some(bytes)
    }
}

impl<R: XofReader> TryRng for XofRng<R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0.expose_mut(Buffered::buffered).map_or_else(
            || next_word_via_fill(self),
            |bytes| Ok(u32::from_le_bytes(bytes)),
        )
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0.expose_mut(Buffered::buffered).map_or_else(
            || next_word_via_fill(self),
            |bytes| Ok(u64::from_le_bytes(bytes)),
        )
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.expose_mut(|reader| reader.fill(dest));
        Ok(())
    }
}

impl<R: XofReader> TryCryptoRng for XofRng<R> {}
