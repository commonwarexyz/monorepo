//! Repeated keyed hashes of independent, zero-prefixed 64-byte messages.

use crate::{
    compress::{CHUNK_END, CHUNK_START, IV, KEYED_HASH, ROOT, unroll_rounds},
    simd::{g4_vec, xor_rotate},
};
#[cfg(lawful)]
use commonware_simd::Execute as _;
use commonware_simd::{ArmV9, Operation, Simd};

/// Keyed BLAKE3 for one full block per lane. The last `WORDS` little-endian words
/// vary with each call. The preceding bytes are zeros and count toward the message length.
///
/// Each group holds one key and message per SIMD lane. Use two groups to interleave
/// independent compressions. The same keys can serve many calls to [Self::hash].
///
/// ```text
/// WORDS = 5       lane 0       lane 1
/// keys[0][0]      key A[0]     key B[0]
/// keys[0][7]      key A[7]     key B[7]
/// tail[0][0]      block A[11]  block B[11]
/// tail[0][4]      block A[15]  block B[15]
/// ```
pub struct KeyedBlocks<S: Simd, const WORDS: usize, const GROUPS: usize = 1> {
    simd: S,
    keys: [[S::U32; 8]; GROUPS],
    initial: [[S::U32; 16]; GROUPS],
}

impl<S: Simd, const WORDS: usize, const GROUPS: usize> KeyedBlocks<S, WORDS, GROUPS> {
    /// Prepares the keys for block suffixes of at most 16 words.
    #[inline(always)]
    pub fn new(simd: S, keys: [[S::U32; 8]; GROUPS]) -> Self {
        const { assert!(WORDS <= 16) };

        // The first output block always has counter zero and both chunk flags.
        let zero = simd.u32_splat(0);
        let mut initial = [[zero; 16]; GROUPS];
        for (v, key) in initial.iter_mut().zip(&keys) {
            v[..8].copy_from_slice(key);
            for i in 0..4 {
                v[8 + i] = simd.u32_splat(IV[i]);
            }
            v[14] = simd.u32_splat(64);
            v[15] = simd.u32_splat(KEYED_HASH | CHUNK_START | CHUNK_END | ROOT);

            // Round zero's columns depend only on the key when words 0..8 are zero.
            if WORDS <= 8 {
                g4_vec!(
                    xor_rotate; simd, v, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    zero, zero, zero, zero, zero, zero, zero, zero
                );
            }
        }
        Self {
            simd,
            keys,
            initial,
        }
    }

    /// Returns the first 64 output bytes per message in the same little-endian lane layout.
    /// The first eight words of each lane are its [crate::keyed_hash] digest.
    #[inline(always)]
    pub fn hash(&self, tail: &[[S::U32; WORDS]; GROUPS]) -> [[S::U32; 16]; GROUPS] {
        self.simd.execute(Compress(self, tail))
    }

    /// Returns the first `OUT` little-endian digest words (`OUT <= 8`) per message.
    ///
    /// Callers that only need a truncated digest avoid materializing the upper XOF words and get
    /// a separate `Operation` specialization from [Self::hash].
    #[inline(always)]
    pub fn hash_prefix<const OUT: usize>(
        &self,
        tail: &[[S::U32; WORDS]; GROUPS],
    ) -> [[S::U32; OUT]; GROUPS] {
        const { assert!(OUT <= 8) };
        self.simd
            .execute(CompressPrefix::<S, WORDS, GROUPS, OUT>(self, tail))
    }
}

struct Compress<'a, S: Simd, const W: usize, const G: usize>(
    &'a KeyedBlocks<S, W, G>,
    &'a [[S::U32; W]; G],
);

struct CompressPrefix<'a, S: Simd, const W: usize, const G: usize, const OUT: usize>(
    &'a KeyedBlocks<S, W, G>,
    &'a [[S::U32; W]; G],
);

#[inline(always)]
fn xar<S: ArmV9, const N: u32>(simd: S, a: S::U32, b: S::U32) -> S::U32 {
    simd.u32_xor_rotate_right::<N>(a, b)
}

// Use the block schedule shared by all BLAKE3 kernels. Fixed indices let the compiler
// remove additions of zero and interleave independent groups within each half round.
macro_rules! compress_rounds {
    ($op:ident, $simd:ident, $rotate:ident) => {{
        macro_rules! round {
            ($state:expr; $m:expr,
             $s0:literal, $s1:literal, $s2:literal, $s3:literal,
             $s4:literal, $s5:literal, $s6:literal, $s7:literal,
             $s8:literal, $s9:literal, $s10:literal, $s11:literal,
             $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
                // Only round zero starts with message word zero.
                if W > 8 || $s0 != 0 {
                    for (v, m) in $state.iter_mut().zip(&$m) {
                        g4_vec!(
                            $rotate; $simd, v, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                            m[$s0], m[$s2], m[$s4], m[$s6], m[$s1], m[$s3], m[$s5], m[$s7]
                        );
                    }
                }
                for (v, m) in $state.iter_mut().zip(&$m) {
                    g4_vec!(
                        $rotate; $simd, v, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14,
                        m[$s8], m[$s10], m[$s12], m[$s14], m[$s9], m[$s11], m[$s13], m[$s15]
                    );
                }
            };
        }

        // Right-align each suffix in a full block.
        let mut messages = [[$simd.u32_splat(0); 16]; G];
        for (m, tail) in messages.iter_mut().zip($op.1) {
            m[16 - W..].copy_from_slice(tail);
        }
        let mut state = $op.0.initial;
        unroll_rounds!(round, state; messages);
        state
    }};
}

macro_rules! compress {
    ($op:ident, $simd:ident, $rotate:ident) => {{
        let mut state = compress_rounds!($op, $simd, $rotate);

        // The upper half of the output also depends on the original key.
        for (v, key) in state.iter_mut().zip(&$op.0.keys) {
            for i in 0..8 {
                v[i] = $simd.u32_xor(v[i], v[8 + i]);
                v[8 + i] = $simd.u32_xor(v[8 + i], key[i]);
            }
        }
        state
    }};
}

macro_rules! compress_prefix {
    ($op:ident, $simd:ident, $rotate:ident, $out:ident) => {{
        let state = compress_rounds!($op, $simd, $rotate);
        let mut out = [[$simd.u32_splat(0); $out]; G];
        for (dst, v) in out.iter_mut().zip(&state) {
            for i in 0..$out {
                dst[i] = $simd.u32_xor(v[i], v[8 + i]);
            }
        }
        out
    }};
}

impl<S: Simd, const W: usize, const G: usize> Operation<S> for Compress<'_, S, W, G> {
    type Output = [[S::U32; 16]; G];

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        compress!(self, simd, xor_rotate)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        compress!(self, simd, xar)
    }
}

impl<S: Simd, const W: usize, const G: usize, const OUT: usize> Operation<S>
    for CompressPrefix<'_, S, W, G, OUT>
{
    type Output = [[S::U32; OUT]; G];

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        compress_prefix!(self, simd, xor_rotate, OUT)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        compress_prefix!(self, simd, xar, OUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{check_consistent, dispatch};
    use core::array;

    struct Check;

    fn compare<S: Simd, const W: usize, const G: usize>(simd: S) {
        // Give each lane a distinct key, including the all-zero key in lane zero.
        let keys: [[[u32; 16]; 8]; G] = array::from_fn(|g| {
            array::from_fn(|w| array::from_fn(|lane| ((g * 16 + lane) * (w + 1)) as u32))
        });
        let kernel = KeyedBlocks::<S, W, G>::new(
            simd,
            keys.map(|group| group.map(|row| simd.u32_load(&row))),
        );

        // Reuse the prepared keys for an all-zero block and a nonzero suffix.
        for factor in [0, 0x0102_0304u32] {
            let tails: [[[u32; 16]; W]; G] = array::from_fn(|g| {
                array::from_fn(|w| {
                    array::from_fn(|lane| factor.wrapping_mul((g * 16 + lane + w + 1) as u32))
                })
            });
            let tail_vecs = tails.map(|group| group.map(|row| simd.u32_load(&row)));
            let output = kernel.hash(&tail_vecs);
            let prefix4 = kernel.hash_prefix::<4>(&tail_vecs);
            let prefix8 = kernel.hash_prefix::<8>(&tail_vecs);
            for g in 0..G {
                for w in 0..8 {
                    let mut full_row = [0; 16];
                    let mut p8_row = [0; 16];
                    simd.u32_store(output[g][w], &mut full_row);
                    simd.u32_store(prefix8[g][w], &mut p8_row);
                    assert_eq!(p8_row[..S::U32_LANES], full_row[..S::U32_LANES]);
                    if w < 4 {
                        let mut p4_row = [0; 16];
                        simd.u32_store(prefix4[g][w], &mut p4_row);
                        assert_eq!(p4_row[..S::U32_LANES], full_row[..S::U32_LANES]);
                    }
                }
            }

            // Reconstruct each complete message independently of the vector layout.
            for g in 0..G {
                let words = output[g].map(|word| {
                    let mut row = [0; 16];
                    simd.u32_store(word, &mut row);
                    row
                });
                for lane in 0..S::U32_LANES {
                    let key = keys[g].map(|row| row[lane].to_le_bytes());
                    let mut block = [0; 64];
                    for (dst, row) in block[64 - 4 * W..]
                        .as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .zip(tails[g])
                    {
                        *dst = row[lane].to_le_bytes();
                    }
                    let mut expected = [0; 64];
                    blake3::Hasher::new_keyed(key.as_flattened().try_into().unwrap())
                        .update(&block)
                        .finalize_xof()
                        .fill(&mut expected);
                    let actual = words.map(|row| row[lane].to_le_bytes());
                    assert_eq!(
                        actual.as_flattened(),
                        expected,
                        "suffix words={W}, group={g}, lane={lane}"
                    );
                }
            }
        }
    }

    impl<S: Simd> Operation<S> for Check {
        type Output = ();

        fn portable(self, simd: S) {
            // The ninth suffix word is the first to affect the initial columns.
            compare::<_, 0, 1>(simd);
            compare::<_, 8, 2>(simd);
            compare::<_, 9, 1>(simd);
            compare::<_, 16, 1>(simd);
        }
    }

    #[test]
    fn keyed_blocks_match_reference_xof() {
        // Each backend checks its own lane count against the reference.
        check_consistent(|| Check);
        dispatch(Check);
    }
}
