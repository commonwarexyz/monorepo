//! Independent messages with a common, block-aligned prefix.

use super::{
    IV, arm,
    compress::REVERSE,
    compress_many, hash_parts,
    message::{Blocks, digest, gather, pad, total},
};
use crate::native::batch::for_each_group;
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch, transpose::transpose_8x8};

/// Hashes independent messages, preserving input order. The inputs may overlap.
///
/// # Panics
///
/// Panics if the number of destinations differs from the number of messages.
pub fn hash_many<M: AsRef<[u8]>>(messages: &[M], out: &mut [[u8; 64]]) {
    hash_from(IV, 0, messages, out);
}

/// Hashes two independent multipart messages in left-to-right order.
///
/// # Panics
///
/// Panics if either bit length would exceed `u128::MAX`.
pub fn hash_pair_parts(left: &[&[u8]], right: &[&[u8]]) -> ([u8; 64], [u8; 64]) {
    // Merkle parents with 32-byte or 64-byte children fit in two blocks.
    let mut a = [0; 256];
    let mut b = [0; 256];
    if let (Some(n), Some(m)) = (gather(left, &mut a), gather(right, &mut b))
        && n == m
    {
        let mut out = [[0; 64]; 2];
        dispatch(Group {
            state: IV,
            bytes: n as u128,
            messages: &[&a[..n], &b[..n]],
            out: &mut out,
        });
        return (out[0], out[1]);
    }
    (hash_parts(left), hash_parts(right))
}

pub(super) fn hash_from<M: AsRef<[u8]>>(
    state: [u64; 8],
    prefix: u128,
    messages: &[M],
    out: &mut [[u8; 64]],
) {
    for_each_group::<8, _>(messages, out, |messages, out| {
        dispatch(Group {
            state,
            bytes: total(prefix, messages[0].len()),
            messages,
            out,
        });
    });
}

struct Group<'a> {
    state: [u64; 8],
    bytes: u128,
    messages: &'a [&'a [u8]],
    out: &'a mut [[u8; 64]],
}

impl<S: Simd> Operation<S> for Group<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        for (message, dst) in self.messages.iter().zip(self.out) {
            let mut state = self.state;
            let (blocks, tail) = message.as_chunks::<128>();
            simd.execute(Blocks(&mut state, blocks));
            let last = pad(tail, self.bytes);
            simd.execute(Blocks(&mut state, &last[..=usize::from(tail.len() >= 112)]));
            *dst = digest(state);
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        // Interleave pairs. A singleton tail uses the same instructions one stream at a time.
        let (pairs, tail) = self.messages.as_chunks::<2>();
        let (dst, rest) = self.out.as_chunks_mut::<2>();
        for (pair, output) in pairs.iter().zip(dst) {
            let mut state = [arm::load(simd, &self.state); 2];
            let (a, x) = pair[0].as_chunks::<128>();
            let (b, y) = pair[1].as_chunks::<128>();
            for (l, r) in a.iter().zip(b) {
                arm::compress(simd, &mut state, [l, r]);
            }
            let left = pad(x, self.bytes);
            let right = pad(y, self.bytes);
            for i in 0..=usize::from(x.len() >= 112) {
                arm::compress(simd, &mut state, [&left[i], &right[i]]);
            }
            *output = state.map(
                #[inline(always)]
                |s| digest(arm::store(simd, s)),
            );
        }
        if !tail.is_empty() {
            Self {
                messages: tail,
                out: rest,
                ..self
            }
            .portable(simd);
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        if self.messages.len() == 1 {
            self.portable(simd);
            return;
        }

        // Fill spare lanes with a valid message and discard their digests.
        let mut inputs = [self.messages[0]; 8];
        inputs[..self.messages.len()].copy_from_slice(self.messages);
        let len = inputs[0].len();
        let mut state = [simd.u64_splat(0); 8];
        for (dst, &word) in state.iter_mut().zip(&self.state) {
            *dst = simd.u64_splat(word);
        }
        let reverse = simd.u8_load([REVERSE; 4].as_flattened());

        // Expand each row inline to keep every load in the AVX-512 target-feature scope.
        macro_rules! rows {
            ($m:ident => $body:expr) => {{
                [
                    {
                        let $m = inputs[0];
                        $body
                    },
                    {
                        let $m = inputs[1];
                        $body
                    },
                    {
                        let $m = inputs[2];
                        $body
                    },
                    {
                        let $m = inputs[3];
                        $body
                    },
                    {
                        let $m = inputs[4];
                        $body
                    },
                    {
                        let $m = inputs[5];
                        $body
                    },
                    {
                        let $m = inputs[6];
                        $body
                    },
                    {
                        let $m = inputs[7];
                        $body
                    },
                ]
            }};
        }

        // Each half block is an 8 x 8 matrix of words. Transpose into compression order.
        let full = len / 128 * 128;
        for start in (0..full).step_by(128) {
            let mut block = [simd.u64_splat(0); 16];
            for (i, half) in block.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                *half = transpose_8x8(
                    simd,
                    rows!(m => {
                        simd.u8_as_u64(
                            simd.u8_shuffle128(simd.u8_load(&m[start + i * 64..]), reverse),
                        )
                    }),
                );
            }
            state = compress_many(simd, &state, block);
        }

        // Add the delimiter once, including at exact block and half-block boundaries.
        let rem = len - full;
        let mut block = [simd.u64_splat(0); 16];
        if rem >= 64 {
            let first = rows!(m => simd
                .u8_as_u64(simd.u8_shuffle128(simd.u8_load(&m[full..]), reverse)));
            block[..8].copy_from_slice(&transpose_8x8(simd, first));
        }
        let start = full + rem / 64 * 64;
        let half = rem / 64 * 8;
        if rem.is_multiple_of(64) {
            block[half] = simd.u64_splat(1 << 63);
        } else {
            let mut delimiter = [0; 64];
            delimiter[rem % 64] = 0x80;
            let pad = simd.u8_load(&delimiter);
            let rows = rows!(m => {
                simd.u8_as_u64(
                    simd.u8_shuffle128(simd.u8_or(simd.u8_load_partial(&m[start..]), pad), reverse),
                )
            });
            block[half..half + 8].copy_from_slice(&transpose_8x8(simd, rows));
        }

        // A tail of 112 bytes or more leaves no room for the full bit length.
        if rem >= 112 {
            state = compress_many(simd, &state, block);
            block = [simd.u64_splat(0); 16];
        }
        block[14] = simd.u64_splat((self.bytes >> 61) as u64);
        block[15] = simd.u64_splat((self.bytes as u64) << 3);
        state = compress_many(simd, &state, block);

        // Transpose back to message order and store only the requested digests.
        let rows = transpose_8x8(simd, state);
        for (dst, row) in self.out.iter_mut().zip(rows) {
            simd.u8_store(simd.u8_shuffle128(simd.u64_as_u8(row), reverse), dst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::sha512::hash;
    use commonware_simd::{check_consistent, test_dispatch};
    use core::array;

    struct Check<'a>(&'a [&'a [u8]], u128);

    impl<S: Simd> Operation<S> for Check<'_> {
        type Output = Vec<[u8; 64]>;

        fn portable(self, simd: S) -> Self::Output {
            let mut out = vec![[0; 64]; self.0.len()];
            simd.execute(Group {
                state: IV,
                bytes: self.1,
                messages: self.0,
                out: &mut out,
            });
            out
        }
    }

    #[commonware_macros::test_group("miri")]
    #[test]
    fn partial_groups_on_every_backend() {
        // Different offsets distinguish messages even when every lane uses the same padding.
        let data: [u8; 528] = array::from_fn(|i| (i % 251) as u8);
        for len in [
            0, 1, 63, 64, 65, 70, 86, 111, 112, 127, 128, 129, 239, 240, 513,
        ] {
            let group: [&[u8]; 8] = array::from_fn(|i| &data[i..i + len]);
            let expected = group.map(hash);
            for n in 1..=8 {
                let input = &group[..n];
                check_consistent(|| Check(input, len as u128));
                assert_eq!(test_dispatch(Check(input, len as u128)), expected[..n]);
            }

            // A block-aligned prefix can set both halves of the 128-bit length field.
            let bytes = (1 << 125) - 1024 + len as u128;
            check_consistent(|| Check(&group, bytes));
        }
    }
}
