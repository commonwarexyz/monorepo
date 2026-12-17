//! Arm SHA-512 advances one message by two rounds per instruction pair.

use super::compress::{K, REVERSE};
use commonware_simd::ArmV9;
use core::hint::black_box;

#[inline(always)]
pub(super) fn load<S: ArmV9>(simd: S, state: &[u64; 8]) -> [S::U64; 4] {
    [
        simd.u64_load(&state[0..]),
        simd.u64_load(&state[2..]),
        simd.u64_load(&state[4..]),
        simd.u64_load(&state[6..]),
    ]
}

#[inline(always)]
pub(super) fn store<S: ArmV9>(simd: S, state: [S::U64; 4]) -> [u64; 8] {
    let mut out = [0; 8];
    for (pair, words) in state.into_iter().zip(out.as_chunks_mut::<2>().0) {
        simd.u64_store(pair, words);
    }
    out
}

/// Interleave independent messages so the second can advance while the
/// first waits for the previous round. The schedule holds eight word pairs.
#[inline(always)]
pub(super) fn compress<S: ArmV9, const N: usize>(
    simd: S,
    state: &mut [[S::U64; 4]; N],
    blocks: [&[u8; 128]; N],
) {
    // Each register holds consecutive big-endian words in message order.
    let reverse = simd.u8_load(&REVERSE);
    let mut w = [[simd.u64_splat(0); 8]; N];
    for (input, words) in blocks.iter().zip(&mut w) {
        for (dst, pair) in words.iter_mut().zip(input.as_chunks::<16>().0) {
            *dst = simd.u8_as_u64(simd.u8_table_lookup(simd.u8_table(simd.u8_load(pair)), reverse));
        }
    }
    let mut s = *state;

    // Each pair of rounds rotates the state by one register.
    //
    //   before   [A, B]   [C, D]   [E, F]   [G, H]
    //   after    [A, B]   [E'', E']  [E, F]   [A'', A']
    //
    // The next pair reads A and B from the last register.
    macro_rules! rounds {
        ($k:expr, $expand:expr, $($j:literal),*) => {$({
            let k = simd.u64_load(&$k[2 * $j..]);
            for lane in 0..N {
                let w = &mut w[lane];
                if $expand {
                    w[$j] = simd.sha512_su1(
                        simd.sha512_su0(w[$j], w[($j + 1) % 8]),
                        w[($j + 7) % 8],
                        simd.u64_ext(w[($j + 4) % 8], w[($j + 5) % 8]),
                    );
                }
                let s = &mut s[lane];
                let ab = s[(8 - $j) % 4];
                let cd = s[(9 - $j) % 4];
                let ef = s[(10 - $j) % 4];
                let gh = s[(11 - $j) % 4];
                let kw = simd.u64_add(k, w[$j]);

                // Add C and D before SHA512H so it returns the next E and F
                // directly. Its high lane already contains D, so the D input
                // used between the two rounds must be zero.
                //
                //   high = H + K0 + W0 + D + Sigma1(E) + Ch(E,F,G) = E'
                //   low  = G + K1 + W1 + C + Sigma1(E') + Ch(E',E,F) = E''
                //
                // Only SHA512H2 needs the unadjusted T1 sums. Recover them
                // in parallel with the next pair's input shuffles.
                let next = simd.sha512_h(
                    simd.u64_add(simd.u64_add(gh, simd.u64_ext(kw, kw)), cd),
                    simd.u64_ext(ef, gh),
                    simd.u64_ext(simd.u64_splat(0), ef),
                );
                s[(11 - $j) % 4] = simd.sha512_h2(simd.u64_sub(next, cd), cd, ab);
                s[(9 - $j) % 4] = next;
            }
        })*};
    }

    // Keep the constants in one table. Materializing pairs with SVE INDEX
    // consumes vector registers that the message schedules need.
    let (constants, _) = black_box(&K).as_chunks::<16>();
    rounds!(constants[0], false, 0, 1, 2, 3, 4, 5, 6, 7);
    if N == 1 {
        rounds!(constants[1], true, 0, 1, 2, 3, 4, 5, 6, 7);
        rounds!(constants[2], true, 0, 1, 2, 3, 4, 5, 6, 7);
        rounds!(constants[3], true, 0, 1, 2, 3, 4, 5, 6, 7);
        rounds!(constants[4], true, 0, 1, 2, 3, 4, 5, 6, 7);
    } else {
        for k in &constants[1..] {
            rounds!(k, true, 0, 1, 2, 3, 4, 5, 6, 7);
        }
    }

    // Eighty rounds leave all four register pairs in their original order.
    for lane in 0..N {
        for i in 0..4 {
            state[lane][i] = simd.u64_add(state[lane][i], s[lane][i]);
        }
    }
}
