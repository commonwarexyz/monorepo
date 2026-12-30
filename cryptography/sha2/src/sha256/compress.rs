use commonware_simd::{Neon, Simd, X86V4C, emulated::EmulatedScalar};

/// Initial chaining words in SHA-256 digest order.
pub const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants in schedule order.
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Advances one SHA-256 state by a block of big-endian words without adding padding.
// Keep the scalar rounds out of line so dispatch wrappers stay small.
#[inline(never)]
pub fn compress_scalar(state: [u32; 8], block: [u32; 16]) -> [u32; 8] {
    // Broadcast one block to reuse the same rounds as the vector backends.
    let simd = EmulatedScalar;
    let mid = state.map(|word| simd.u32_splat(word));
    let words = block.map(|word| simd.u32_splat(word));
    compress_many(simd, &mid, words).map(|row| row[0])
}

/// Compresses one block per lane. Each vector holds one word across all messages.
#[inline(always)]
pub fn compress_many<S: Simd>(simd: S, state: &[S::U32; 8], block: [S::U32; 16]) -> [S::U32; 8] {
    rounds::<S, 1, 0, false, false>(
        simd,
        &[*state],
        [*state],
        [block],
        #[inline(always)]
        |a, b, c| simd.u32_xor(simd.u32_xor(a, b), c),
        #[inline(always)]
        |e, f, g| simd.u32_select(e, f, g),
        #[inline(always)]
        |a, b, c| simd.u32_select(simd.u32_xor(a, b), c, a),
    )[0]
}

/// Compresses sixteen blocks in parallel with AVX-512 ternary logic.
#[inline(always)]
pub fn compress_many_x86_v4c<S: X86V4C>(
    simd: S,
    state: &[S::U32; 8],
    block: [S::U32; 16],
) -> [S::U32; 8] {
    compress_many_x86_v4c_groups::<S, 1>(simd, &[*state], [block])[0]
}

/// Compresses `GROUPS` independent 16-lane AVX-512 groups interleaved round by round to overlap
/// the serial `a`/`e` critical paths across groups.
#[inline(always)]
pub fn compress_many_x86_v4c_groups<S: X86V4C, const GROUPS: usize>(
    simd: S,
    mid: &[[S::U32; 8]; GROUPS],
    w: [[S::U32; 16]; GROUPS],
) -> [[S::U32; 8]; GROUPS] {
    x86_rounds::<S, GROUPS, 0, false, false>(simd, mid, *mid, w)
}

/// Use the compact schedule for groups of independent messages.
#[cfg_attr(not(debug_assertions), inline(always))]
pub(super) fn batch_block<S: X86V4C>(
    simd: S,
    state: &[S::U32; 8],
    block: [S::U32; 16],
) -> [S::U32; 8] {
    // Debug builds share a frame across blocks to limit stack use. Re-enter
    // the target-feature scope when the rounds can run out of line.
    if cfg!(debug_assertions) {
        simd.execute(
            #[inline(always)]
            move |simd| batch_rounds(simd, state, block),
        )
    } else {
        batch_rounds(simd, state, block)
    }
}

#[inline(always)]
fn batch_rounds<S: X86V4C>(simd: S, state: &[S::U32; 8], block: [S::U32; 16]) -> [S::U32; 8] {
    x86_rounds::<S, 1, 0, true, false>(simd, &[*state], [*state], [block])[0]
}

/// Apply the precomputed padding block for 64-byte inputs.
#[inline(always)]
pub(super) fn batch_padding<S: X86V4C>(simd: S, state: &[S::U32; 8]) -> [S::U32; 8] {
    let zero = [simd.u32_splat(0); 16];
    x86_rounds::<S, 1, 0, true, true>(simd, &[*state], [*state], [zero])[0]
}

#[inline(always)]
fn x86_rounds<
    S: X86V4C,
    const GROUPS: usize,
    const SKIP: usize,
    const COMPACT: bool,
    const FIXED: bool,
>(
    simd: S,
    mid: &[[S::U32; 8]; GROUPS],
    state: [[S::U32; 8]; GROUPS],
    w: [[S::U32; 16]; GROUPS],
) -> [[S::U32; 8]; GROUPS] {
    // VPTERNLOGD indexes the parity, choose and majority tables by 4a + 2b + c.
    rounds::<S, GROUPS, SKIP, COMPACT, FIXED>(
        simd,
        mid,
        state,
        w,
        #[inline(always)]
        |a, b, c| simd.u32_ternary::<0x96>(a, b, c),
        #[inline(always)]
        |a, b, c| simd.u32_ternary::<0xca>(a, b, c),
        #[inline(always)]
        |a, b, c| simd.u32_ternary::<0xe8>(a, b, c),
    )
}

/// Precomputed SHA-256 initial rounds for a shared midstate and `PREFIX` constant leading words.
///
/// Advances one scalar state through rounds `0..PREFIX` once in [Self::new]. Each call to
/// [Self::compress] overwrites `blocks[g][..PREFIX]` with the bound prefix and runs rounds
/// `PREFIX..64` across `GROUPS` independent 16-lane AVX-512 groups.
pub struct PreparedBlock<S: X86V4C, const PREFIX: usize> {
    simd: S,
    mid: [S::U32; 8],
    state: [S::U32; 8],
    prefix: [S::U32; PREFIX],
}

impl<S: X86V4C, const PREFIX: usize> PreparedBlock<S, PREFIX> {
    /// Precomputes the working state after `PREFIX` initial rounds (`PREFIX <= 16`).
    #[inline(always)]
    pub fn new(simd: S, mid: [u32; 8], prefix: [u32; PREFIX]) -> Self {
        const { assert!(PREFIX <= 16, "PREFIX must not exceed the initial 16 rounds") };
        let start = advance_rounds_scalar(mid, &prefix);
        let zero = simd.u32_splat(0);
        let mut mid_v = [zero; 8];
        let mut state_v = [zero; 8];
        for i in 0..8 {
            mid_v[i] = simd.u32_splat(mid[i]);
            state_v[i] = simd.u32_splat(start[i]);
        }
        let mut prefix_v = [zero; PREFIX];
        for i in 0..PREFIX {
            prefix_v[i] = simd.u32_splat(prefix[i]);
        }
        Self {
            simd,
            mid: mid_v,
            state: state_v,
            prefix: prefix_v,
        }
    }

    /// Compresses `GROUPS` 16-lane groups, overwriting each block's leading `PREFIX` words with
    /// the bound prefix before running rounds `PREFIX..64`.
    #[inline(always)]
    pub fn compress<const GROUPS: usize>(
        &self,
        mut blocks: [[S::U32; 16]; GROUPS],
    ) -> [[S::U32; 8]; GROUPS] {
        for block in &mut blocks {
            block[..PREFIX].copy_from_slice(&self.prefix);
        }
        let mids = [self.mid; GROUPS];
        let states = [self.state; GROUPS];
        x86_rounds::<S, GROUPS, PREFIX, false, false>(self.simd, &mids, states, blocks)
    }
}

/// Advances one SHA-256 working state through the first `words.len()` initial rounds
/// (`words.len() <= 16`) without adding the final feed-forward.
#[inline]
fn advance_rounds_scalar(state: [u32; 8], words: &[u32]) -> [u32; 8] {
    assert!(words.len() <= 16, "initial rounds require at most 16 words");
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    for (r, &w) in words.iter().enumerate() {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[r])
            .wrapping_add(w);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    [a, b, c, d, e, f, g, h]
}

#[inline(always)]
fn rounds<
    S: Simd,
    const GROUPS: usize,
    const SKIP: usize,
    const COMPACT: bool,
    const FIXED: bool,
>(
    simd: S,
    mid: &[[S::U32; 8]; GROUPS],
    mut state: [[S::U32; 8]; GROUPS],
    mut w: [[S::U32; 16]; GROUPS],
    xor3: impl Fn(S::U32, S::U32, S::U32) -> S::U32,
    choose: impl Fn(S::U32, S::U32, S::U32) -> S::U32,
    majority: impl Fn(S::U32, S::U32, S::U32) -> S::U32,
) -> [[S::U32; 8]; GROUPS] {
    const { assert!(SKIP <= 16, "SKIP must not exceed the initial 16 rounds") };

    // The circular schedule overwrites a word only after its last use.
    macro_rules! round {
        ($q:expr, $r:expr) => {{
            if 16 * $q + $r >= SKIP {
                let k = if FIXED { 0 } else { SHA256_K[16 * $q + $r] };
                let k = simd.u32_splat(k);
                if !FIXED && $q > 0 {
                    for g in 0..GROUPS {
                        let w15 = w[g][($r + 1) & 15];
                        let w2 = w[g][($r + 14) & 15];
                        let s0 = xor3(
                            simd.u32_rotate_right::<7>(w15),
                            simd.u32_rotate_right::<18>(w15),
                            simd.u32_shr::<3>(w15),
                        );
                        let s1 = xor3(
                            simd.u32_rotate_right::<17>(w2),
                            simd.u32_rotate_right::<19>(w2),
                            simd.u32_shr::<10>(w2),
                        );
                        w[g][$r] = simd.u32_add(
                            simd.u32_add(w[g][$r], s0),
                            simd.u32_add(w[g][($r + 9) & 15], s1),
                        );
                    }
                }
                for g in 0..GROUPS {
                    let [a, b, c, d, e, f, g_w, h] = state[g];
                    let partial = simd.u32_add(simd.u32_add(h, w[g][$r]), k);
                    let s1 = xor3(
                        simd.u32_rotate_right::<6>(e),
                        simd.u32_rotate_right::<11>(e),
                        simd.u32_rotate_right::<25>(e),
                    );
                    let t1 = simd.u32_add(partial, simd.u32_add(s1, choose(e, f, g_w)));
                    let s0 = xor3(
                        simd.u32_rotate_right::<2>(a),
                        simd.u32_rotate_right::<13>(a),
                        simd.u32_rotate_right::<22>(a),
                    );
                    let t2 = simd.u32_add(s0, majority(a, b, c));
                    state[g] = [
                        simd.u32_add(t1, t2),
                        a,
                        b,
                        c,
                        simd.u32_add(d, t1),
                        e,
                        f,
                        g_w,
                    ];
                }
            }
        }};
    }

    // The first window consumes the input words. Splitting it out lets the
    // remaining windows expand the schedule unconditionally.
    macro_rules! window {
        ($q:expr) => {{
            round!($q, 0);
            round!($q, 1);
            round!($q, 2);
            round!($q, 3);
            round!($q, 4);
            round!($q, 5);
            round!($q, 6);
            round!($q, 7);
            round!($q, 8);
            round!($q, 9);
            round!($q, 10);
            round!($q, 11);
            round!($q, 12);
            round!($q, 13);
            round!($q, 14);
            round!($q, 15);
        }};
    }

    // FINAL_64 includes the round constants. Load a window before the rounds so
    // the CPU can add each word to h independently of the rotations of e.
    if FIXED {
        for (q, words) in FINAL_64.as_chunks::<16>().0.iter().enumerate() {
            for row in &mut w {
                for (dst, &word) in row.iter_mut().zip(words) {
                    *dst = simd.u32_splat(word);
                }
            }
            window!(q);
        }
    } else {
        window!(0);
        if COMPACT {
            for q in 1..4 {
                window!(q);
            }
        } else {
            window!(1);
            window!(2);
            window!(3);
        }
    }

    // Add the incoming chaining words to the working state.
    for g in 0..GROUPS {
        for i in 0..8 {
            state[g][i] = simd.u32_add(state[g][i], mid[g][i]);
        }
    }
    state
}

/// Schedule plus round constants for the padding block after a 64-byte message.
/// Every unprefixed Merkle parent has this same second block.
const FINAL_64: [u32; 64] = {
    let mut w = [0u32; 64];
    w[0] = 0x8000_0000;
    w[15] = 512;

    // Expand all 64 words before folding the round constants into them.
    let mut i = 16;
    while i < 64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }

    i = 0;
    while i < 64 {
        w[i] = w[i].wrapping_add(SHA256_K[i]);
        i += 1;
    }
    w
};

/// Compresses one block per independent SHA-256 stream using Arm SHA2 instructions. Interleaving
/// four-round groups lets one stream advance while another waits for its state.
#[inline(always)]
pub fn compress_neon<S: Neon, const L: usize>(
    simd: S,
    state: &[[S::U32x4; 2]; L],
    w: [[S::U32x4; 4]; L],
) -> [[S::U32x4; 2]; L] {
    arm_rounds::<_, L, false, false>(simd, state, w)
}

#[inline(always)]
pub(super) fn arm_rounds<S: Neon, const L: usize, const FIXED: bool, const REPEATED: bool>(
    simd: S,
    state: &[[S::U32x4; 2]; L],
    mut w: [[S::U32x4; 4]; L],
) -> [[S::U32x4; 2]; L] {
    let zero_init = simd.u32x4_load(&[0; 4]);
    let mut abcd = [zero_init; L];
    let mut efgh = [zero_init; L];
    for s in 0..L {
        abcd[s] = state[s][0];
        efgh[s] = state[s][1];
    }

    // SHA256H overwrites ABCD and SHA256H2 still needs the original. Hide
    // the zero so LLVM copies the input for SHA256H2 without a move between
    // dependent SHA256H instructions. Inside the block loop, hide a single
    // word and broadcast it to avoid spilling a vector on every iteration.
    //
    //     ABCD ---------> SHA256H  -> next ABCD
    //        +-> copy --> SHA256H2 -> next EFGH
    let zero = if L <= 2 && REPEATED {
        simd.u32x4_load(&[core::hint::black_box(0); 4])
    } else if L <= 2 {
        core::hint::black_box(zero_init)
    } else {
        zero_init
    };
    let schedule = if FIXED { &FINAL_64 } else { &SHA256_K };

    // Interleave streams within each group of four rounds.
    for q in 0..4 {
        for r in 0..4 {
            let k = simd.u32x4_load(&schedule[16 * q + 4 * r..]);
            for ((w, abcd), efgh) in w.iter_mut().zip(&mut abcd).zip(&mut efgh) {
                if !FIXED && q > 0 {
                    let s0 = simd.sha256_su0(w[r], w[(r + 1) % 4]);
                    w[r] = simd.sha256_su1(s0, w[(r + 2) % 4], w[(r + 3) % 4]);
                }
                let wk = if FIXED { k } else { simd.u32x4_add(w[r], k) };
                let prev = simd.u32x4_add(*abcd, zero);
                *abcd = simd.sha256_h(*abcd, *efgh, wk);
                *efgh = simd.sha256_h2(*efgh, prev, wk);
            }
        }
    }

    // Add the incoming chaining words to the working state.
    let mut out = [[zero_init; 2]; L];
    for s in 0..L {
        out[s] = [
            simd.u32x4_add(abcd[s], state[s][0]),
            simd.u32x4_add(efgh[s], state[s][1]),
        ];
    }
    out
}

/// Compresses one block per stream with SHA-NI. Both input and output use digest order.
///
/// Callers mixing wide AVX or AVX-512 code in the same function should call [X86V4C::zero_upper]
/// once before each SHA-NI burst (consecutive SHA-NI blocks with only 128-bit code between them).
///
/// ```text
/// SHA256RNDS2    [H G D C] [F E B A]  ->  [F' E' B' A']
/// after 2 rounds [F E B A]            ->  [H' G' D' C']
/// ```
#[inline(always)]
pub fn compress_sha_ni<S: X86V4C, const L: usize>(
    simd: S,
    state: &[[S::U32x4; 2]; L],
    w: [[S::U32x4; 4]; L],
) -> [[S::U32x4; 2]; L] {
    // Convert at the block boundary for callers that store words in digest order.
    let zero = simd.u32x4_load(&[0; 4]);
    let mut initial = [[zero; 2]; L];
    for (dst, &words) in initial.iter_mut().zip(state) {
        *dst = sha_ni_load(simd, words);
    }
    let rounded = intel_rounds::<_, L, false>(simd, &initial, w);
    let mut out = [[zero; 2]; L];
    for (dst, words) in out.iter_mut().zip(rounded) {
        *dst = sha_ni_store(simd, words);
    }
    out
}

/// Keep ABEF and CDGH in instruction order between consecutive blocks.
#[inline(always)]
pub(super) fn sha_ni_load<S: X86V4C>(simd: S, state: [S::U32x4; 2]) -> [S::U32x4; 2] {
    let abcd = simd.u32x4_shuffle::<0x1b>(state[0]);
    let efgh = simd.u32x4_shuffle::<0x1b>(state[1]);
    [
        simd.u32x4_zip64_hi(efgh, abcd),
        simd.u32x4_zip64_lo(efgh, abcd),
    ]
}

#[inline(always)]
pub(super) fn sha_ni_store<S: X86V4C>(simd: S, state: [S::U32x4; 2]) -> [S::U32x4; 2] {
    let x = simd.u32x4_shuffle::<0x1b>(state[0]);
    let y = simd.u32x4_shuffle::<0x1b>(state[1]);
    [simd.u32x4_zip64_lo(x, y), simd.u32x4_zip64_hi(x, y)]
}

#[inline(always)]
pub(super) fn intel_rounds<S: X86V4C, const L: usize, const FIXED: bool>(
    simd: S,
    initial: &[[S::U32x4; 2]; L],
    mut w: [[S::U32x4; 4]; L],
) -> [[S::U32x4; 2]; L] {
    let zero = simd.u32x4_load(&[0; 4]);
    let mut abef = [zero; L];
    let mut cdgh = [zero; L];
    for s in 0..L {
        abef[s] = initial[s][0];
        cdgh[s] = initial[s][1];
    }

    // Constant schedule indices keep the four words of each group in registers.
    // Interleave the first two rounds of every stream before the next two.
    macro_rules! group {
        ($g:expr) => {{
            let schedule = if FIXED { &FINAL_64 } else { &SHA256_K };
            let k = simd.u32x4_load(&schedule[4 * $g..]);
            let mut work = [k; L];
            for s in 0..L {
                if !FIXED && $g >= 4 {
                    let first = simd.sha256_msg1(w[s][$g % 4], w[s][($g + 1) % 4]);
                    let last = w[s][($g + 3) % 4];
                    let middle = simd.u32x4_align::<1>(w[s][($g + 2) % 4], last);
                    w[s][$g % 4] = simd.sha256_msg2(simd.u32x4_add(first, middle), last);
                }
                let wk = if FIXED {
                    k
                } else {
                    simd.u32x4_add(w[s][$g % 4], k)
                };
                work[s] = wk;
                cdgh[s] = simd.sha256_rounds2(cdgh[s], abef[s], wk);
            }
            for s in 0..L {
                abef[s] =
                    simd.sha256_rounds2(abef[s], cdgh[s], simd.u32x4_shuffle::<0x0e>(work[s]));
            }
        }};
    }

    // Only groups after the first four need to expand the schedule.
    group!(0);
    group!(1);
    group!(2);
    group!(3);
    for q in 1..4 {
        group!(q * 4);
        group!(q * 4 + 1);
        group!(q * 4 + 2);
        group!(q * 4 + 3);
    }

    // Feed the working words back into the corresponding chaining words.
    let mut out = [[zero; 2]; L];
    for s in 0..L {
        out[s] = [
            simd.u32x4_add(abef[s], initial[s][0]),
            simd.u32x4_add(cdgh[s], initial[s][1]),
        ];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{Operation, check_consistent, dispatch};
    use core::array;

    // Distinct chaining values and block words expose lane or register swaps.
    fn state(lane: usize) -> [u32; 8] {
        array::from_fn(|i| IV[i].wrapping_add((lane * 8 + i) as u32))
    }

    fn block(lane: usize) -> [u32; 16] {
        array::from_fn(|i| ((lane * 16 + i) as u32).wrapping_mul(0x9e37_79b9))
    }

    struct Check;

    impl<S: Simd> Operation<S> for Check {
        type Output = ();

        fn portable(self, simd: S) {
            check_words(simd, compress_many);
        }

        fn neon(self, simd: S)
        where
            S: Neon,
        {
            self.portable(simd);
            check_streams::<S, 4>(simd, compress_neon);
        }

        fn x86_v4c(self, simd: S)
        where
            S: X86V4C,
        {
            self.portable(simd);
            check_words(simd, compress_many_x86_v4c);
            check_words_groups::<S, 0>(simd);
            check_words_groups::<S, 2>(simd);
            check_prepared::<S, 0, 0>(simd);
            check_prepared::<S, 0, 1>(simd);
            check_prepared::<S, 0, 2>(simd);
            check_prepared::<S, 3, 1>(simd);
            check_prepared::<S, 3, 2>(simd);
            check_prepared::<S, 5, 1>(simd);
            check_prepared::<S, 5, 2>(simd);
            check_prepared::<S, 7, 1>(simd);
            check_prepared::<S, 7, 2>(simd);
            check_prepared::<S, 16, 1>(simd);
            check_prepared::<S, 16, 2>(simd);
            check_streams::<S, 2>(simd, compress_sha_ni);
        }
    }

    fn check_words<S: Simd>(
        simd: S,
        compress: impl Fn(S, &[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) {
        // Group the same word of each independent message.
        let load = |words: [u32; 16]| simd.u32_load(&words);
        let states = array::from_fn(|w| load(array::from_fn(|lane| state(lane)[w])));
        let blocks = array::from_fn(|w| load(array::from_fn(|lane| block(lane)[w])));

        // Recover each message's result and compare it to one scalar stream.
        let words = compress(simd, &states, blocks).map(|word| {
            let mut row = [0; 16];
            simd.u32_store(word, &mut row);
            row
        });
        for lane in 0..S::U32_LANES {
            assert_eq!(
                words.map(|row| row[lane]),
                compress_scalar(state(lane), block(lane))
            );
        }
    }

    fn check_words_groups<S: X86V4C, const GROUPS: usize>(simd: S) {
        let load = |words: [u32; 16]| simd.u32_load(&words);
        let mids: [[S::U32; 8]; GROUPS] = array::from_fn(|g| {
            array::from_fn(|w| load(array::from_fn(|lane| state(g * 16 + lane)[w])))
        });
        let blocks: [[S::U32; 16]; GROUPS] = array::from_fn(|g| {
            array::from_fn(|w| load(array::from_fn(|lane| block(g * 16 + lane)[w])))
        });
        let out = compress_many_x86_v4c_groups::<S, GROUPS>(simd, &mids, blocks);
        for (g, group) in out.into_iter().enumerate() {
            let words = group.map(|word| {
                let mut row = [0; 16];
                simd.u32_store(word, &mut row);
                row
            });
            for lane in 0..S::U32_LANES {
                assert_eq!(
                    words.map(|row| row[lane]),
                    compress_scalar(state(g * 16 + lane), block(g * 16 + lane)),
                    "groups={GROUPS} group={g} lane={lane}"
                );
            }
        }
    }

    fn check_prepared<S: X86V4C, const PREFIX: usize, const GROUPS: usize>(simd: S) {
        let mid = state(3);
        let prefix: [u32; PREFIX] = array::from_fn(|i| 0x1357_9bdfu32.wrapping_mul((i + 1) as u32));
        let prepared = PreparedBlock::<S, PREFIX>::new(simd, mid, prefix);

        // Put mismatched sentinels in blocks[g][..PREFIX] to verify compress overwrites them.
        let load = |words: [u32; 16]| simd.u32_load(&words);
        let blocks: [[S::U32; 16]; GROUPS] = array::from_fn(|g| {
            array::from_fn(|w| {
                if w < PREFIX {
                    simd.u32_splat(0xDEAD_BEEF ^ (g as u32))
                } else {
                    load(array::from_fn(|lane| block(g * 16 + lane)[w]))
                }
            })
        });
        let out = prepared.compress::<GROUPS>(blocks);
        for (g, group) in out.into_iter().enumerate() {
            let words = group.map(|word| {
                let mut row = [0; 16];
                simd.u32_store(word, &mut row);
                row
            });
            for lane in 0..S::U32_LANES {
                let mut expected_block = block(g * 16 + lane);
                expected_block[..PREFIX].copy_from_slice(&prefix);
                assert_eq!(
                    words.map(|row| row[lane]),
                    compress_scalar(mid, expected_block),
                    "prepared prefix={PREFIX} groups={GROUPS} group={g} lane={lane}"
                );
            }
        }
    }

    fn check_streams<S: Simd, const L: usize>(
        simd: S,
        compress: impl Fn(S, &[[S::U32x4; 2]; L], [[S::U32x4; 4]; L]) -> [[S::U32x4; 2]; L],
    ) {
        // Each register now holds four consecutive words of one message.
        let states = array::from_fn(|i| array::from_fn(|j| simd.u32x4_load(&state(i)[4 * j..])));
        let blocks = array::from_fn(|i| array::from_fn(|j| simd.u32x4_load(&block(i)[4 * j..])));

        // Both hardware instruction sets must return the same word order.
        for (i, [abcd, efgh]) in compress(simd, &states, blocks).into_iter().enumerate() {
            let mut words = [0; 8];
            simd.u32x4_store(abcd, &mut words);
            simd.u32x4_store(efgh, &mut words[4..]);
            assert_eq!(words, compress_scalar(state(i), block(i)));
        }
    }

    #[test]
    fn independent_blocks_match_scalar() {
        check_consistent(|| Check);
        dispatch(Check);
    }
}
