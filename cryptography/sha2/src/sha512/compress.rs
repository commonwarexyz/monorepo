//! FIPS 180-4, section 6.4.2. A lane holds one independent compression.

use commonware_simd::{Simd, emulated::EmulatedScalar};
use core::array;

/// Convert a pair of big-endian words to little-endian lanes or back.
pub(super) const REVERSE: [u8; 16] = [7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8];

/// Initial chaining words in digest order.
#[rustfmt::skip]
pub const IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

/// SHA-512 round constants (FIPS 180-4, section 4.2.3).
#[rustfmt::skip]
pub(super) const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Advances each state by one block. Vector `i` holds word `i` of every state
/// or message. Decode block words as big-endian and supply any padding.
#[inline(always)]
pub fn compress_many<S: Simd>(simd: S, state: &[S::U64; 8], mut w: [S::U64; 16]) -> [S::U64; 8] {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    // The first 16 rounds read the input directly. Each later round replaces
    // W[t-16] after its last use. Literal indices keep the ring in registers.
    macro_rules! rounds {
        ($constants:expr, $expand:expr, $($i:literal),*) => {$({
            if $expand {
                let x = w[($i + 1) & 15];
                let y = w[($i + 14) & 15];
                let s0 = simd.u64_xor3(
                    simd.u64_rotate_right::<1>(x),
                    simd.u64_rotate_right::<8>(x),
                    simd.u64_shr::<7>(x),
                );
                let s1 = simd.u64_xor3(
                    simd.u64_rotate_right::<19>(y),
                    simd.u64_rotate_right::<61>(y),
                    simd.u64_shr::<6>(y),
                );
                w[$i] = simd.u64_add(
                    simd.u64_add(w[$i], s0),
                    simd.u64_add(w[($i + 9) & 15], s1),
                );
            }

            // Compute H + W + K independently of the preceding round's A and E.
            let partial = simd.u64_add(simd.u64_add(h, w[$i]), simd.u64_splat($constants[$i]));
            let s1 = simd.u64_xor3(
                simd.u64_rotate_right::<14>(e),
                simd.u64_rotate_right::<18>(e),
                simd.u64_rotate_right::<41>(e),
            );
            let t1 = simd.u64_add(partial, simd.u64_add(s1, simd.u64_select(e, f, g)));
            let s0 = simd.u64_xor3(
                simd.u64_rotate_right::<28>(a),
                simd.u64_rotate_right::<34>(a),
                simd.u64_rotate_right::<39>(a),
            );
            let maj = simd.u64_select(simd.u64_xor(a, b), c, a);
            let t2 = simd.u64_add(s0, maj);
            [a, b, c, d, e, f, g, h] = [simd.u64_add(t1, t2), a, b, c, simd.u64_add(d, t1), e, f, g];
        })*};
    }

    // Each group traverses the ring exactly once.
    let (constants, _) = K.as_chunks::<16>();
    rounds!(
        constants[0],
        false,
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        15
    );
    for k in &constants[1..] {
        rounds!(
            k, true, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        );
    }
    [
        simd.u64_add(state[0], a),
        simd.u64_add(state[1], b),
        simd.u64_add(state[2], c),
        simd.u64_add(state[3], d),
        simd.u64_add(state[4], e),
        simd.u64_add(state[5], f),
        simd.u64_add(state[6], g),
        simd.u64_add(state[7], h),
    ]
}

/// A one-lane schedule needs no broadcasts or transposition.
#[inline]
pub(super) fn scalar(state: &mut [u64; 8], block: &[u8; 128]) {
    let words = block.as_chunks::<8>().0;
    let input = array::from_fn(|i| [u64::from_be_bytes(words[i])]);
    *state = compress_many(EmulatedScalar, &state.map(|w| [w]), input).map(|[word]| word);
}
