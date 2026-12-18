//! Adapt equal-length slots to kernels that take a slice per message.

use crate::{Hasher, StridedLayout, check_strided};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::num::NonZeroUsize;

/// Messages per group on each backend with a specialized kernel.
pub struct Width {
    /// Number of messages processed together on x86-v4c.
    pub x86_v4c: usize,
    /// Number of messages processed together on Armv9.
    pub arm_v9: usize,
}

impl<S: Simd> Operation<S> for Width {
    type Output = usize;

    #[inline(always)]
    fn portable(self, _: S) -> usize {
        1
    }

    #[inline(always)]
    fn x86_v4c(self, _: S) -> usize
    where
        S: X86V4C,
    {
        self.x86_v4c
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> usize
    where
        S: ArmV9,
    {
        self.arm_v9
    }
}

impl Width {
    /// Select the current CPU's width and return a [layout] for unpadded slots.
    pub fn layout(self, len: usize, minimum: usize) -> Option<StridedLayout> {
        layout(len, dispatch(self), minimum)
    }
}

/// Group `width` messages of `len` bytes each, with no scratch space between them.
/// Returns `None` for scalar kernels, invalid widths or groups too large for a slice.
pub fn layout(len: usize, width: usize, minimum: usize) -> Option<StridedLayout> {
    if width < 2 || minimum > width || len > isize::MAX as usize / width {
        return None;
    }
    Some(StridedLayout::new(
        len,
        NonZeroUsize::new(width)?,
        NonZeroUsize::new(minimum)?,
    ))
}

/// Borrow the message prefix of each slot. Short tails and unsupported lengths use single hashes.
pub(crate) fn hash<'a, H: Hasher, const N: usize>(
    buffer: &'a [u8],
    stride: usize,
    len: usize,
    out: &mut [H::Digest],
    mut batch: impl FnMut(&[&'a [u8]], &mut [H::Digest]),
) {
    // Indexing by message also covers any number of zero-byte slots.
    check_strided(buffer.len(), stride, len, out.len());
    let message = |i: usize| &buffer[i * stride..][..len];
    let mut done = 0;
    if let Some(layout) = H::strided_layout(len) {
        let mut inputs: [&[u8]; N] = [&[]; N];
        for dst in out.chunks_mut(layout.width().get()) {
            if dst.len() < layout.min_width().get() {
                break;
            }
            let group = &mut inputs[..dst.len()];
            for (i, src) in group.iter_mut().enumerate() {
                *src = message(done + i);
            }
            batch(group, dst);
            done += dst.len();
        }
    }

    // A short group is cheaper to finish one message at a time.
    for (i, dst) in out.iter_mut().enumerate().skip(done) {
        *dst = H::hash(&[message(i)]);
    }
}

/// Feed groups of borrowed message prefixes to a kernel that writes digest bytes.
/// Groups below the minimum width use [Hasher::hash]. The kernel must write one digest
/// per message in order.
///
/// # Panics
///
/// Panics on invalid [Hasher::hash_strided] dimensions or if a group contains more
/// than `N` messages.
pub fn hash_bytes<'a, H: Hasher, const N: usize, const BYTES: usize>(
    buffer: &'a [u8],
    stride: usize,
    len: usize,
    out: &mut [H::Digest],
    mut batch: impl FnMut(&[&'a [u8]], &mut [[u8; BYTES]]),
) where
    H::Digest: From<[u8; BYTES]>,
{
    hash::<H, N>(buffer, stride, len, out, |inputs, dst| {
        let mut hashes = [[0; BYTES]; N];
        batch(inputs, &mut hashes[..dst.len()]);
        for (digest, hash) in dst.iter_mut().zip(&hashes) {
            *digest = (*hash).into();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Digest as _, Sha256, sha256};
    use commonware_parallel::Strategy;
    use core::cell::Cell;

    std::thread_local! {
        static SCALARS: Cell<usize> = const { Cell::new(0) };
    }

    /// A fixed layout makes the group boundaries independent of CPU features.
    #[derive(Default)]
    struct Hinted(Sha256);

    impl Hasher for Hinted {
        type Digest = sha256::Digest;

        fn strided_layout(len: usize) -> Option<StridedLayout> {
            layout(len, 4, 3)
        }

        fn hash(parts: &[&[u8]]) -> Self::Digest {
            SCALARS.set(SCALARS.get() + 1);
            Sha256::hash(parts)
        }

        fn hash_pair(
            left: &[&[u8]],
            right: &[&[u8]],
            strategy: &impl Strategy,
        ) -> (Self::Digest, Self::Digest) {
            Sha256::hash_pair(left, right, strategy)
        }

        fn update(&mut self, bytes: &[u8]) -> &mut Self {
            self.0.update(bytes);
            self
        }

        fn finalize(self) -> (Self, Self::Digest) {
            let (hasher, digest) = self.0.finalize();
            (Self(hasher), digest)
        }
    }

    #[rstest::rstest]
    // Three messages meet the minimum for a second group.
    #[case::batched_tail(7, &[4, 3], 0)]
    // Two messages fall below the minimum and hash individually.
    #[case::scalar_tail(6, &[4], 2)]
    fn test_strided_callback_groups_and_scalar_tail(
        #[case] count: usize,
        #[case] groups: &[usize],
        #[case] scalars: usize,
    ) {
        // Each slot contains one distinct message byte and one scratch byte.
        let buffer: Vec<_> = (0..count).flat_map(|i| [i as u8, 0xff]).collect();
        let mut out = vec![sha256::Digest::EMPTY; count];
        let mut calls = Vec::new();
        hash::<Hinted, 4>(&buffer, 2, 1, &mut out, |inputs, dst| {
            calls.push(inputs.len());
            for (input, digest) in inputs.iter().zip(dst) {
                *digest = Sha256::hash(&[input]);
            }
        });

        // Check dispatch separately from the digest in each slot.
        assert_eq!(calls, groups);
        assert_eq!(SCALARS.replace(0), scalars);
        for (i, digest) in out.iter().enumerate() {
            assert_eq!(*digest, Sha256::hash(&[&[i as u8]]));
        }
    }
}
