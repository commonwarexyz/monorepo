//! Adapt equal-length slots to kernels that take a slice per message.

use crate::{Hasher, StridedLayout, check_strided};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
use core::num::NonZeroUsize;

/// Messages per group on each backend with a specialized kernel.
pub struct Width {
    /// Messages per group on x86-64-v4 with the required extensions.
    pub x86_v4c: usize,
    /// Messages per group on Armv9.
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
    /// Return a layout when the selected backend batches messages.
    pub fn layout(self, len: usize, minimum: usize) -> Option<StridedLayout> {
        layout(len, dispatch(self), minimum)
    }
}

/// These kernels supply their own padding and need no space after each message.
pub fn layout(len: usize, width: usize, minimum: usize) -> Option<StridedLayout> {
    if width < 2 || len > isize::MAX as usize / width {
        return None;
    }
    Some(StridedLayout::new(
        len,
        NonZeroUsize::new(width)?,
        NonZeroUsize::new(minimum)?,
    ))
}

/// Borrow each message prefix. Short tails and unsupported lengths use single hashes.
///
/// # Panics
///
/// Panics if the slots do not fill the buffer, a message exceeds its slot, or a group exceeds
/// the scratch capacity `N`.
pub fn hash<'a, H: Hasher, const N: usize>(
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

/// Adapt a kernel that writes one byte array per message in digest order.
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
