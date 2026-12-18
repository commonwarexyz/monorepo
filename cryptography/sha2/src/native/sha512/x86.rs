//! Generate two schedule words at a time, ahead of the serial state updates.

use super::compress::{K, REVERSE};
use commonware_simd::X86V4C;

#[inline(always)]
const fn round(s: &mut [u64; 8], wk: u64) {
    let [a, b, c, d, e, f, g, h] = *s;
    let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
    let ch = g ^ (e & (f ^ g));
    let t1 = h.wrapping_add(wk).wrapping_add(ch).wrapping_add(s1);

    // Adjacent rounds share b ^ c in this form of the majority function.
    let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
    let maj = b ^ ((a ^ b) & (b ^ c));
    let t2 = s0.wrapping_add(maj);
    *s = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
}

/// Join adjacent schedule pairs at the odd word shared by the two windows.
#[inline(always)]
fn odd<S: X86V4C>(simd: S, a: S::U64, b: S::U64) -> S::U64 {
    simd.u32_as_u64(simd.u32_shuffle2_128::<0x4e>(simd.u64_as_u32(a), simd.u64_as_u32(b)))
}

#[inline(always)]
pub(super) fn blocks<S: X86V4C>(simd: S, state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let reverse = simd.u8_load([REVERSE; 4].as_flattened());
    for block in blocks {
        // Each register carries one consecutive pair of schedule words.
        let mut w = [simd.u64_splat(0); 8];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<16>().0) {
            let pair = simd.u32_broadcast_u32x4(simd.u32x4_load_le(bytes));
            *word = simd.u8_as_u64(simd.u8_shuffle128(simd.u32_as_u8(pair), reverse));
        }

        // Expand in pairs. Both words depend only on earlier pairs.
        //
        //   vector 0      vector 1           vector 7
        //   W0  W1        W2  W3       ...   W14  W15
        //   W16 W17       W18 W19      ...   W30  W31
        let mut s = *state;
        macro_rules! pairs {
            ($k:expr, $expand:expr, $($i:literal),*) => {$({
                if $expand {
                    let x = odd(simd, w[$i], w[($i + 1) & 7]);
                    let y = w[($i + 7) & 7];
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
                    let plus9 = odd(simd, w[($i + 4) & 7], w[($i + 5) & 7]);
                    w[$i] = simd.u64_add(simd.u64_add(w[$i], plus9), simd.u64_add(s0, s1));
                }
                let k0 = $k[2 * $i];
                let k1 = $k[2 * $i + 1];
                let wk = simd.u64_add(w[$i], simd.u64_load(&[k0, k1, k0, k1, k0, k1, k0, k1]));
                round(&mut s, simd.u64_extract::<0>(wk));
                round(&mut s, simd.u64_extract::<1>(wk));
            })*};
        }
        let (constants, _) = K.as_chunks::<16>();
        pairs!(constants[0], false, 0, 1, 2, 3, 4, 5, 6, 7);
        for k in &constants[1..] {
            pairs!(k, true, 0, 1, 2, 3, 4, 5, 6, 7);
        }

        // Feed the resulting state into the next block.
        for (dst, word) in state.iter_mut().zip(s) {
            *dst = dst.wrapping_add(word);
        }
    }
}
