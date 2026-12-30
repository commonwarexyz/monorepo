use super::{Blake3, CoreBlake3};
use crate::{
    Hasher as _, SecretHasher,
    secret::{Scrub, Stack, updates},
    transcript,
};
use blake3::BLOCK_LEN;
use core::convert::Infallible;
use rand_core::{CryptoRng, TryCryptoRng, TryRng, utils::next_word_via_fill};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

impl SecretHasher for Blake3 {
    fn stack(len: usize) -> Stack {
        // The implementation recurses once for every doubling of the input.
        match len {
            0..=1024 => Stack::bytes::<{ 8 << 10 }>(),
            1025..=65536 => Stack::bytes::<{ 16 << 10 }>(),
            _ => Stack::bytes::<{ 24 << 10 }>(),
        }
    }

    fn snapshot(&self, _: Scrub<'_>) -> Self::Digest {
        self.hasher.finalize().into()
    }
}

impl transcript::Hasher for Blake3 {
    fn label_stack(len: usize) -> Stack {
        match len {
            0..=1024 => Stack::bytes::<{ 16 << 10 }>(),
            _ => Stack::bytes::<{ 24 << 10 }>(),
        }
    }

    fn derive(_: Scrub<'_>, tag: u8, parent: &[u8; 32]) -> Self {
        // The parent serves as the BLAKE3 key, leaving the first block for data.
        let mut state = Self {
            hasher: CoreBlake3::new_keyed(parent),
        };
        state.update(&[tag]);
        state
    }

    fn noise(
        scrub: Scrub<'_>,
        tag: u8,
        parent: &[u8; 32],
        [label, length]: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<> {
        let mut state = Zeroizing::new(Self::derive(scrub, tag, parent));
        for piece in updates(&[label, length]) {
            state.update(piece);
        }
        state.hasher.finalize_xof().into_rng(scrub)
    }
}

/// A BLAKE3 output stream for transcript noise.
pub trait XofReader: Zeroize + Send + Sync + Sized {
    /// Fill `dest` with the next bytes of the stream.
    fn fill(&mut self, dest: &mut [u8]);

    /// Draw bytes and little-endian integers from the same stream without skipping bytes.
    /// Secret draws require a secret, unpredictable key.
    ///
    /// The stream holds its state in place and wipes it on drop. Let it end inside the scrub or
    /// move it into a [Secret](crate::Secret) there, because any other move leaves a copy.
    fn into_rng(
        self,
        _scrub: Scrub<'_>,
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<Self> {
        Rng {
            inner: self,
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
struct Rng<R: XofReader> {
    inner: R,
    buf: [u8; BLOCK_LEN],
    start: usize,
}

impl<R: XofReader> Drop for Rng<R> {
    fn drop(&mut self) {
        // Clear the block first, because the reader can unwind.
        self.buf.zeroize();
        self.start.zeroize();
        self.inner.zeroize();
    }
}

impl<R: XofReader> ZeroizeOnDrop for Rng<R> {}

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
            self.inner.fill(blocks.as_flattened_mut());
        }
        if !tail.is_empty() {
            self.inner.fill(&mut self.buf);
            tail.copy_from_slice(&self.buf[..tail.len()]);
            self.start = tail.len();
        }
        Ok(())
    }
}

impl<R: XofReader> TryCryptoRng for Rng<R> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{secret::scrubbed, transcript::Hasher as _};
    use commonware_macros::test_group;
    use core::mem::{MaybeUninit, needs_drop};
    use rand_core::Rng as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// Keeps its key outside its storage and has no destructor.
    struct Borrowed<'a>(&'a mut [u8; 32]);

    impl Zeroize for Borrowed<'_> {
        fn zeroize(&mut self) {
            self.0.zeroize();
        }
    }

    impl XofReader for Borrowed<'_> {
        fn fill(&mut self, dest: &mut [u8]) {
            dest.fill(self.0[0]);
        }
    }

    #[test]
    fn drop_clears_a_reader_without_destructor() {
        assert!(!needs_drop::<Borrowed<'_>>());
        let mut key = [7u8; 32];
        scrubbed(Blake3::label_stack(0), |scrub| {
            let mut rng = Borrowed(&mut key).into_rng(scrub);
            assert_eq!(rng.next_u32(), 0x0707_0707);
        });
        assert_eq!(key, [0; 32]);
    }

    /// Clears its key and then unwinds.
    struct Unwinds([u8; 32]);

    impl Zeroize for Unwinds {
        fn zeroize(&mut self) {
            self.0.zeroize();
            panic!("test reader must unwind");
        }
    }

    impl XofReader for Unwinds {
        fn fill(&mut self, dest: &mut [u8]) {
            dest.fill(self.0[0]);
        }
    }

    #[test_group("miri")]
    #[test]
    fn drop_clears_the_buffer_if_the_reader_unwinds() {
        let mut rng = Rng {
            inner: Unwinds([7; 32]),
            buf: [0; BLOCK_LEN],
            start: BLOCK_LEN,
        };
        let mut byte = [0];
        rng.fill_bytes(&mut byte);
        assert_eq!(byte, [7]);
        assert_eq!(rng.buf, [7; BLOCK_LEN]);

        let mut slot = MaybeUninit::new(rng);
        let result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `slot` holds an initialized value. This is its only drop.
            unsafe { slot.assume_init_drop() };
        }));
        assert!(result.is_err());

        // SAFETY: The slot still owns the storage, and dropping an integer or an array of them
        // leaves it initialized.
        let (buf, start) = unsafe {
            let rng = slot.as_ptr();
            ((*rng).buf, (*rng).start)
        };
        assert_eq!(buf, [0; BLOCK_LEN]);
        assert_eq!(start, 0);
    }
}
