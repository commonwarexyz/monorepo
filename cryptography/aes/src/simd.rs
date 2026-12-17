//! VAES (`X86V4C`) and ARMv8 Crypto (`Neon`) AES kernels built on `commonware-simd`,
//! with constant-time portable fallbacks.

use crate::cipher::{
    AES_ROUNDS_128, AES_ROUNDS_192, AES_ROUNDS_256, BLOCK_SIZE, RCON, encrypt_block_portable,
    encrypt_with_trace, expand_key_words,
};
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
use zeroize::Zeroize;

/// Maximum bytes producible by a single AES-CTR stream with a 32-bit block counter (64 GiB).
const MAX_CTR_BYTES: u64 = (1u64 << 32) * (BLOCK_SIZE as u64);

/// Shifts each 128-bit lane by one word with zeros in the low bytes.
const SHUF_SHL4: [u8; 64] = tile16([0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);

/// Shifts each 128-bit lane by two words with zeros in the low bytes.
const SHUF_SHL8: [u8; 64] = tile16([
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4, 5, 6, 7,
]);

/// Broadcasts the rotated last word in each AES lane before substitution.
const SHUF_ROT_W3: [u8; 64] = tile16([
    13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
]);

/// Broadcasts the unrotated last word for the extra AES-256 substitution.
const SHUF_SUB_W3: [u8; 64] = tile16([
    12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15,
]);

/// Rotates and broadcasts the second word of the AES-192 tail.
const SHUF_ROT_W1: [u8; 64] = tile16([5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4]);

/// Adds 1 to the low word of each of four independent counters.
const CTR_INC1_U32: [u32; 16] = [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];

/// Offsets for four consecutive blocks from the same stream.
const CTR_INIT4_U32: [u32; 16] = [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];

/// Adds 4 to the low word of each of four independent counters.
const CTR_INC4_U32: [u32; 16] = [4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0];

/// Adds 8 to the low word of each of four independent counters.
const CTR_INC8_U32: [u32; 16] = [8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0];

/// Adds 2 to the low word of each of four independent counters.
const CTR_INC2_U32: [u32; 16] = [2, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0];

/// Adds 3 to the low word of each of four independent counters.
const CTR_INC3_U32: [u32; 16] = [3, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0];

/// Adds 12 to the low word of each of four independent counters.
const CTR_INC12_U32: [u32; 16] = [12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0];

/// Adds 16 to the low word of one counter without carrying into the IV.
const CTR_INC16_U32: [u32; 16] = [16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0];

/// Moves each of the first three key words up one position and clears the low word.
const NEON_SHL4: [u8; 16] = [0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

/// Moves the low half of the key to the high half and clears the low half.
const NEON_SHL8: [u8; 16] = [
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4, 5, 6, 7,
];

/// Selects the rotated last word after `AESE(k, 0)` substitutes bytes and shifts rows.
///
/// ```text
/// word     input bytes       after ShiftRows
///   3      12 13 14 15   ->   12 9  6  3
///   1       4  5  6  7   ->    4 1 14 11
/// ```
const NEON_ROT_W3: [u8; 16] = [9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12];

/// Collects the substituted last word in its original byte order for AES-256.
const NEON_SUB_W3: [u8; 16] = [12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3];

/// Collects the rotated second word of the AES-192 tail after AESE.
const NEON_ROT_W1: [u8; 16] = [1, 14, 11, 4, 1, 14, 11, 4, 1, 14, 11, 4, 1, 14, 11, 4];

/// Broadcasts the last expanded word when extending the AES-192 tail.
const NEON_W3_SPLAT: [u8; 16] = [
    12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15,
];

/// Keeps the low two words and clears the high half for AES-192 packing.
const NEON_LO_IN_LO: [u8; 16] = [
    0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
];

/// Moves the high two words into the low half for AES-192 packing.
const NEON_HI_IN_LO: [u8; 16] = [
    8, 9, 10, 11, 12, 13, 14, 15, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
];

/// Adds 1 to the low word of one counter without carrying into the IV.
const NEON_CTR_INC1: [u32; 4] = [1, 0, 0, 0];

/// Adds 2 to the low word of one counter without carrying into the IV.
const NEON_CTR_INC2: [u32; 4] = [2, 0, 0, 0];

/// Adds 4 to the low word of one counter without carrying into the IV.
const NEON_CTR_INC4: [u32; 4] = [4, 0, 0, 0];

/// Adds 8 to the low word of one counter without carrying into the IV.
const NEON_CTR_INC8: [u32; 4] = [8, 0, 0, 0];

/// Parameters for a tweaked AES-CTR batch.
///
/// For entry `i` and block `j`, treat the first and last words of `iv` as little-endian integers.
/// Both additions wrap modulo `2^32`.
///
/// ```text
/// bytes     0..4           4..12          12..16
///           iv[0..4] + j   unchanged      iv[12..16] + base_tweak + i * tweak_step
/// ```
///
/// Each (key, counter block) pair must be unique across entries and calls. A tweak can repeat after
/// wrapping. A zero step is useful with distinct keys.
#[derive(Clone, Copy, Debug)]
pub struct TweakedCtr {
    /// Base 16-byte initialization vector.
    pub iv: [u8; BLOCK_SIZE],

    /// Starting tweak added to `iv[12..16]` for entry 0.
    pub base_tweak: u32,

    /// Per-entry tweak increment added to `base_tweak`.
    pub tweak_step: u32,
}

const fn tile16(pat: [u8; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = pat[i % 16];
        i += 1;
    }
    out
}

/// Returns `true` if `len` fits within `2^32` AES-CTR blocks (64 GiB).
#[inline]
pub(crate) const fn ctr_len_valid(len: u64) -> bool {
    len <= MAX_CTR_BYTES
}

impl TweakedCtr {
    #[inline(always)]
    fn counter(&self, index: usize) -> [u8; BLOCK_SIZE] {
        let mut out = self.iv;
        let tweak = self
            .base_tweak
            .wrapping_add((index as u32).wrapping_mul(self.tweak_step));
        let last = u32::from_le_bytes(out[12..].try_into().unwrap()).wrapping_add(tweak);
        out[12..].copy_from_slice(&last.to_le_bytes());
        out
    }
}

#[inline(always)]
fn increment_iv_le32(iv: &mut [u8; BLOCK_SIZE]) {
    let w0 = u32::from_le_bytes(iv[0..4].try_into().unwrap()).wrapping_add(1);
    iv[0..4].copy_from_slice(&w0.to_le_bytes());
}

#[inline(always)]
fn ctr_le32_single_portable<const RK: usize>(
    round_keys: &[[u32; 4]; RK],
    mut ctr: [u8; BLOCK_SIZE],
    out: &mut [u8],
) {
    let full = out.len() / BLOCK_SIZE;
    for b in 0..full {
        encrypt_block_portable(
            round_keys,
            &ctr,
            &mut out[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE],
        );
        increment_iv_le32(&mut ctr);
    }
    let rem = out.len() % BLOCK_SIZE;
    if rem != 0 {
        let mut last = [0u8; BLOCK_SIZE];
        encrypt_block_portable(round_keys, &ctr, &mut last);
        out[full * BLOCK_SIZE..].copy_from_slice(&last[..rem]);
        last.zeroize();
    }
}

/// One VAES register holds four keys. One Arm vector holds a single key. Passing round keys
/// directly to both counter blocks lets a two-block stream skip storing the expanded schedule.
trait Schedule<S: Simd> {
    fn shift4(simd: S, x: S::U8) -> S::U8;
    fn shift8(simd: S, x: S::U8) -> S::U8;
    fn sub_word(simd: S, x: S::U8, word: Word) -> S::U8;
    fn splat_last(simd: S, x: S::U8) -> S::U8;
    fn pack(simd: S, tail: S::U8, lo: S::U8, hi: S::U8) -> (S::U8, S::U8);

    #[inline(always)]
    fn prefix(simd: S, x: S::U8) -> S::U8 {
        let y = simd.u8_xor(x, Self::shift4(simd, x));
        simd.u8_xor(y, Self::shift8(simd, y))
    }
}

#[derive(Clone, Copy)]
enum Word {
    RotateSecond,
    RotateLast,
    Last,
}

struct Vaes;

impl<S: X86V4C> Schedule<S> for Vaes {
    #[inline(always)]
    fn shift4(simd: S, x: S::U8) -> S::U8 {
        simd.u8_shuffle128(x, simd.u8_load(&SHUF_SHL4))
    }

    #[inline(always)]
    fn shift8(simd: S, x: S::U8) -> S::U8 {
        simd.u8_shuffle128(x, simd.u8_load(&SHUF_SHL8))
    }

    #[inline(always)]
    fn sub_word(simd: S, x: S::U8, word: Word) -> S::U8 {
        // Repeating one word in all four columns makes ShiftRows a no-op.
        let indices = match word {
            Word::RotateSecond => &SHUF_ROT_W1,
            Word::RotateLast => &SHUF_ROT_W3,
            Word::Last => &SHUF_SUB_W3,
        };
        simd.aes_enc_last(
            simd.u8_shuffle128(x, simd.u8_load(indices)),
            simd.u8_splat(0),
        )
    }

    #[inline(always)]
    fn splat_last(simd: S, x: S::U8) -> S::U8 {
        simd.u8_shuffle128(x, simd.u8_load(&SHUF_SUB_W3))
    }

    #[inline(always)]
    fn pack(simd: S, tail: S::U8, lo: S::U8, hi: S::U8) -> (S::U8, S::U8) {
        let lo = simd.u8_as_u32(lo);
        (
            simd.u32_as_u8(simd.u32_unpacklo64(simd.u8_as_u32(tail), lo)),
            simd.u32_as_u8(simd.u32_shuffle2_128::<0x4e>(lo, simd.u8_as_u32(hi))),
        )
    }
}

struct Arm;

impl<S: Neon> Schedule<S> for Arm {
    #[inline(always)]
    fn shift4(simd: S, x: S::U8) -> S::U8 {
        simd.u8_table_lookup(simd.u8_table(x), simd.u8_load(&NEON_SHL4))
    }

    #[inline(always)]
    fn shift8(simd: S, x: S::U8) -> S::U8 {
        simd.u8_table_lookup(simd.u8_table(x), simd.u8_load(&NEON_SHL8))
    }

    #[inline(always)]
    fn sub_word(simd: S, x: S::U8, word: Word) -> S::U8 {
        // The indices select the requested word after AESE has shifted the rows.
        let indices = match word {
            Word::RotateSecond => &NEON_ROT_W1,
            Word::RotateLast => &NEON_ROT_W3,
            Word::Last => &NEON_SUB_W3,
        };
        let sub = simd.aes_enc(x, simd.u8_splat(0));
        simd.u8_table_lookup(simd.u8_table(sub), simd.u8_load(indices))
    }

    #[inline(always)]
    fn splat_last(simd: S, x: S::U8) -> S::U8 {
        simd.u8_table_lookup(simd.u8_table(x), simd.u8_load(&NEON_W3_SPLAT))
    }

    #[inline(always)]
    fn pack(simd: S, tail: S::U8, lo: S::U8, hi: S::U8) -> (S::U8, S::U8) {
        let left = simd.u8_table_lookup(simd.u8_table(tail), simd.u8_load(&NEON_LO_IN_LO));
        let right = simd.u8_table_lookup(simd.u8_table(lo), simd.u8_load(&NEON_HI_IN_LO));
        (
            simd.u8_xor(left, Self::shift8(simd, lo)),
            simd.u8_xor(right, Self::shift8(simd, hi)),
        )
    }
}

/// Keep independent key expansions in registers so the processor can overlap them.
#[inline(always)]
fn for_keys<const L: usize>(mut apply: impl FnMut(usize)) {
    const { assert!(matches!(L, 1 | 2 | 4)) };
    apply(0);
    if L >= 2 {
        apply(1);
    }
    if L == 4 {
        apply(2);
        apply(3);
    }
}

/// Expands `L` independent registers of keys in lockstep.
#[inline(always)]
fn expand<S: Simd, const K: usize, B: Schedule<S>, const RK: usize, const L: usize>(
    simd: S,
    mut lo: [S::U8; L],
    mut hi: [S::U8; L],
    mut emit: impl FnMut(usize, [S::U8; L]),
) {
    // AES uses six more rounds than the number of key words, plus an initial key.
    const { assert!(matches!(K, 16 | 24 | 32) && RK == K / 4 + 7) };
    let nk = K / 4;
    emit(0, lo);

    // AES-192 advances by six words at a time. Two steps emit three round keys.
    //
    //      key 1        key 2        key 3
    //   [ 4  5  6  7 | 8  9 10 11 | 12 13 14 15 ]
    //     tail  +--- lo ---+ hi     +--- lo ---+
    //           +---- step 1 ----+  +-- step 2 -+
    if nk == 6 {
        for i in 0..4 {
            let mut first = lo;
            let mut second = hi;
            for j in 0..2 {
                let rc = simd.u32_as_u8(simd.u32_splat(u32::from(RCON[2 * i + j])));
                for_keys::<L>(
                    #[inline(always)]
                    |l| {
                        let tail = hi[l];
                        let sub = B::sub_word(simd, tail, Word::RotateSecond);
                        lo[l] = simd.u8_xor(B::prefix(simd, lo[l]), simd.u8_xor(sub, rc));
                        let prefix = simd.u8_xor(tail, B::shift4(simd, tail));
                        hi[l] = simd.u8_xor(prefix, B::splat_last(simd, lo[l]));
                        if j == 0 {
                            (first[l], second[l]) = B::pack(simd, tail, lo[l], hi[l]);
                        }
                    },
                );
            }
            emit(3 * i + 1, first);
            emit(3 * i + 2, second);
            emit(3 * i + 3, lo);
        }
        return;
    }

    // AES-256 alternates rotated and unrotated substitutions. AES-128
    // feeds each new round key back into the rotated substitution.
    if nk == 8 {
        emit(1, hi);
    }
    let mut r = nk / 4;
    for &rc in &RCON[..(RK - 1) * 4 / nk] {
        let rc = simd.u32_as_u8(simd.u32_splat(u32::from(rc)));
        for_keys::<L>(
            #[inline(always)]
            |l| {
                let prev = if nk == 8 { hi[l] } else { lo[l] };
                let sub = B::sub_word(simd, prev, Word::RotateLast);
                lo[l] = simd.u8_xor(B::prefix(simd, lo[l]), simd.u8_xor(sub, rc));
            },
        );
        emit(r, lo);
        r += 1;
        if nk == 8 && r < RK {
            for_keys::<L>(
                #[inline(always)]
                |l| {
                    let sub = B::sub_word(simd, lo[l], Word::Last);
                    hi[l] = simd.u8_xor(B::prefix(simd, hi[l]), sub);
                },
            );
            emit(r, hi);
            r += 1;
        }
    }
}

#[inline(always)]
fn fill_schedule<S: Simd, const K: usize, B: Schedule<S>, const RK: usize>(
    simd: S,
    lo: S::U8,
    hi: S::U8,
    keys: &mut [S::U8; RK],
) {
    expand::<S, K, B, RK, 1>(
        simd,
        [lo],
        [hi],
        #[inline(always)]
        |r, [key]| keys[r] = key,
    );
}

#[inline(always)]
fn encrypt_x8_rounds<S: X86V4C, const RK: usize>(
    simd: S,
    b0: S::U8,
    b1: S::U8,
    rk: &[S::U8; RK],
) -> (S::U8, S::U8) {
    let rk0 = rk[0];
    let mut s0 = simd.u8_xor(b0, rk0);
    let mut s1 = simd.u8_xor(b1, rk0);
    let mut r = 1;
    while r < RK - 1 {
        let rkr = rk[r];
        s0 = simd.aes_enc_round(s0, rkr);
        s1 = simd.aes_enc_round(s1, rkr);
        r += 1;
    }
    let rkl = rk[RK - 1];
    (simd.aes_enc_last(s0, rkl), simd.aes_enc_last(s1, rkl))
}

#[inline(always)]
fn encrypt_x1_neon<S: Neon, const RK: usize>(simd: S, mut s: S::U8, rk: &[S::U8; RK]) -> S::U8 {
    let mut r = 0;
    while r < RK - 2 {
        s = simd.aes_mix_columns(simd.aes_enc(s, rk[r]));
        r += 1;
    }
    simd.u8_xor(simd.aes_enc(s, rk[RK - 2]), rk[RK - 1])
}

#[inline(always)]
fn encrypt_x4_neon<S: Neon, const RK: usize>(
    simd: S,
    mut s: [S::U8; 4],
    rk: &[S::U8; RK],
) -> [S::U8; 4] {
    let mut r = 0;
    while r < RK - 2 {
        let k = rk[r];
        s[0] = simd.aes_mix_columns(simd.aes_enc(s[0], k));
        s[1] = simd.aes_mix_columns(simd.aes_enc(s[1], k));
        s[2] = simd.aes_mix_columns(simd.aes_enc(s[2], k));
        s[3] = simd.aes_mix_columns(simd.aes_enc(s[3], k));
        r += 1;
    }
    let kp = rk[RK - 2];
    let kl = rk[RK - 1];
    [
        simd.u8_xor(simd.aes_enc(s[0], kp), kl),
        simd.u8_xor(simd.aes_enc(s[1], kp), kl),
        simd.u8_xor(simd.aes_enc(s[2], kp), kl),
        simd.u8_xor(simd.aes_enc(s[3], kp), kl),
    ]
}

#[inline(always)]
fn encrypt_x8_neon<S: Neon, const RK: usize>(
    simd: S,
    mut s: [S::U8; 8],
    rk: &[S::U8; RK],
) -> [S::U8; 8] {
    let mut r = 0;
    while r < RK - 2 {
        let k = rk[r];
        s[0] = simd.aes_mix_columns(simd.aes_enc(s[0], k));
        s[1] = simd.aes_mix_columns(simd.aes_enc(s[1], k));
        s[2] = simd.aes_mix_columns(simd.aes_enc(s[2], k));
        s[3] = simd.aes_mix_columns(simd.aes_enc(s[3], k));
        s[4] = simd.aes_mix_columns(simd.aes_enc(s[4], k));
        s[5] = simd.aes_mix_columns(simd.aes_enc(s[5], k));
        s[6] = simd.aes_mix_columns(simd.aes_enc(s[6], k));
        s[7] = simd.aes_mix_columns(simd.aes_enc(s[7], k));
        r += 1;
    }
    let kp = rk[RK - 2];
    let kl = rk[RK - 1];
    [
        simd.u8_xor(simd.aes_enc(s[0], kp), kl),
        simd.u8_xor(simd.aes_enc(s[1], kp), kl),
        simd.u8_xor(simd.aes_enc(s[2], kp), kl),
        simd.u8_xor(simd.aes_enc(s[3], kp), kl),
        simd.u8_xor(simd.aes_enc(s[4], kp), kl),
        simd.u8_xor(simd.aes_enc(s[5], kp), kl),
        simd.u8_xor(simd.aes_enc(s[6], kp), kl),
        simd.u8_xor(simd.aes_enc(s[7], kp), kl),
    ]
}

#[inline(always)]
fn encrypt_4keys_x2_neon<S: Neon, const RK: usize>(
    simd: S,
    mut a: [S::U8; 4],
    mut b: [S::U8; 4],
    rk: &[[S::U8; 4]; RK],
) -> ([S::U8; 4], [S::U8; 4]) {
    let mut r = 0;
    while r < RK - 2 {
        a[0] = simd.aes_mix_columns(simd.aes_enc(a[0], rk[r][0]));
        b[0] = simd.aes_mix_columns(simd.aes_enc(b[0], rk[r][0]));
        a[1] = simd.aes_mix_columns(simd.aes_enc(a[1], rk[r][1]));
        b[1] = simd.aes_mix_columns(simd.aes_enc(b[1], rk[r][1]));
        a[2] = simd.aes_mix_columns(simd.aes_enc(a[2], rk[r][2]));
        b[2] = simd.aes_mix_columns(simd.aes_enc(b[2], rk[r][2]));
        a[3] = simd.aes_mix_columns(simd.aes_enc(a[3], rk[r][3]));
        b[3] = simd.aes_mix_columns(simd.aes_enc(b[3], rk[r][3]));
        r += 1;
    }
    for l in 0..4 {
        a[l] = simd.u8_xor(simd.aes_enc(a[l], rk[RK - 2][l]), rk[RK - 1][l]);
        b[l] = simd.u8_xor(simd.aes_enc(b[l], rk[RK - 2][l]), rk[RK - 1][l]);
    }
    (a, b)
}

#[inline(always)]
fn encrypt_4keys_x1_neon<S: Neon, const RK: usize>(
    simd: S,
    mut a: [S::U8; 4],
    rk: &[[S::U8; 4]; RK],
) -> [S::U8; 4] {
    let mut r = 0;
    while r < RK - 2 {
        a[0] = simd.aes_mix_columns(simd.aes_enc(a[0], rk[r][0]));
        a[1] = simd.aes_mix_columns(simd.aes_enc(a[1], rk[r][1]));
        a[2] = simd.aes_mix_columns(simd.aes_enc(a[2], rk[r][2]));
        a[3] = simd.aes_mix_columns(simd.aes_enc(a[3], rk[r][3]));
        r += 1;
    }
    for l in 0..4 {
        a[l] = simd.u8_xor(simd.aes_enc(a[l], rk[RK - 2][l]), rk[RK - 1][l]);
    }
    a
}

#[inline(always)]
fn load_round_keys_neon<S: Neon, const RK: usize>(
    simd: S,
    round_keys: &[[u32; 4]; RK],
) -> [S::U8; RK] {
    let mut keys = [simd.u8_splat(0); RK];
    for (dst, words) in keys.iter_mut().zip(round_keys) {
        *dst = simd.u32_as_u8(simd.u32_load(words));
    }
    keys
}

#[inline(always)]
fn run_tweaked_single_x8_neon<S: Neon, const RK: usize>(
    simd: S,
    rk: &[S::U8; RK],
    mut ctr: S::U32,
    out: &mut [u8],
) {
    let inc1 = simd.u32_load(&NEON_CTR_INC1);
    let inc2 = simd.u32_load(&NEON_CTR_INC2);
    let inc4 = simd.u32_load(&NEON_CTR_INC4);
    let inc8 = simd.u32_load(&NEON_CTR_INC8);

    let (chunks, rem) = out.as_chunks_mut::<128>();
    for chunk in chunks {
        let c0 = ctr;
        let c1 = simd.u32_add(c0, inc1);
        let c2 = simd.u32_add(c0, inc2);
        let c3 = simd.u32_add(c1, inc2);
        let c4 = simd.u32_add(c0, inc4);
        let c5 = simd.u32_add(c1, inc4);
        let c6 = simd.u32_add(c2, inc4);
        let c7 = simd.u32_add(c3, inc4);
        let cts = encrypt_x8_neon(
            simd,
            [
                simd.u32_as_u8(c0),
                simd.u32_as_u8(c1),
                simd.u32_as_u8(c2),
                simd.u32_as_u8(c3),
                simd.u32_as_u8(c4),
                simd.u32_as_u8(c5),
                simd.u32_as_u8(c6),
                simd.u32_as_u8(c7),
            ],
            rk,
        );
        for i in 0..8 {
            simd.u8_store(cts[i], &mut chunk[i * 16..(i + 1) * 16]);
        }
        ctr = simd.u32_add(ctr, inc8);
    }
    let (chunks4, rem) = rem.as_chunks_mut::<64>();
    for chunk in chunks4 {
        let c0 = ctr;
        let c1 = simd.u32_add(c0, inc1);
        let c2 = simd.u32_add(c0, inc2);
        let c3 = simd.u32_add(c1, inc2);
        let cts = encrypt_x4_neon(
            simd,
            [
                simd.u32_as_u8(c0),
                simd.u32_as_u8(c1),
                simd.u32_as_u8(c2),
                simd.u32_as_u8(c3),
            ],
            rk,
        );
        for i in 0..4 {
            simd.u8_store(cts[i], &mut chunk[i * 16..(i + 1) * 16]);
        }
        ctr = simd.u32_add(ctr, inc4);
    }
    for chunk in rem.chunks_mut(16) {
        let ct = encrypt_x1_neon(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store_partial(ct, chunk);
        ctr = simd.u32_add(ctr, inc1);
    }
}

#[inline(always)]
fn run_tweaked_batch_x4_neon<S: Neon, const RK: usize>(
    simd: S,
    rk: &[[S::U8; 4]; RK],
    mut ctrs: [S::U32; 4],
    outs: &mut [u8],
    out_stride: usize,
) {
    let inc1 = simd.u32_load(&NEON_CTR_INC1);
    let inc2 = simd.u32_load(&NEON_CTR_INC2);
    let full = out_stride / BLOCK_SIZE;
    let rem = out_stride % BLOCK_SIZE;
    let mut b = 0usize;
    while b + 2 <= full {
        let a = [
            simd.u32_as_u8(ctrs[0]),
            simd.u32_as_u8(ctrs[1]),
            simd.u32_as_u8(ctrs[2]),
            simd.u32_as_u8(ctrs[3]),
        ];
        let b_in = [
            simd.u32_as_u8(simd.u32_add(ctrs[0], inc1)),
            simd.u32_as_u8(simd.u32_add(ctrs[1], inc1)),
            simd.u32_as_u8(simd.u32_add(ctrs[2], inc1)),
            simd.u32_as_u8(simd.u32_add(ctrs[3], inc1)),
        ];
        let (ct_a, ct_b) = encrypt_4keys_x2_neon(simd, a, b_in, rk);
        let off = b * BLOCK_SIZE;
        for l in 0..4 {
            let base = l * out_stride + off;
            simd.u8_store(ct_a[l], &mut outs[base..base + 16]);
            simd.u8_store(ct_b[l], &mut outs[base + 16..base + 32]);
            ctrs[l] = simd.u32_add(ctrs[l], inc2);
        }
        b += 2;
    }
    if b < full {
        let ct = encrypt_4keys_x1_neon(
            simd,
            [
                simd.u32_as_u8(ctrs[0]),
                simd.u32_as_u8(ctrs[1]),
                simd.u32_as_u8(ctrs[2]),
                simd.u32_as_u8(ctrs[3]),
            ],
            rk,
        );
        let off = b * BLOCK_SIZE;
        for l in 0..4 {
            let base = l * out_stride + off;
            simd.u8_store(ct[l], &mut outs[base..base + 16]);
            ctrs[l] = simd.u32_add(ctrs[l], inc1);
        }
    }
    if rem != 0 {
        let ct = encrypt_4keys_x1_neon(
            simd,
            [
                simd.u32_as_u8(ctrs[0]),
                simd.u32_as_u8(ctrs[1]),
                simd.u32_as_u8(ctrs[2]),
                simd.u32_as_u8(ctrs[3]),
            ],
            rk,
        );
        let off = full * BLOCK_SIZE;
        for (l, &ct_l) in ct.iter().enumerate() {
            let base = l * out_stride + off;
            simd.u8_store_partial(ct_l, &mut outs[base..base + rem]);
        }
    }
}

#[inline(always)]
fn encrypt_x4_rounds<S: X86V4C, const RK: usize>(simd: S, block: S::U8, rk: &[S::U8; RK]) -> S::U8 {
    let mut s = simd.u8_xor(block, rk[0]);
    let mut r = 1;
    while r < RK - 1 {
        s = simd.aes_enc_round(s, rk[r]);
        r += 1;
    }
    simd.aes_enc_last(s, rk[RK - 1])
}

#[inline(always)]
fn encrypt_x16_rounds<S: X86V4C, const RK: usize>(
    simd: S,
    b0: S::U8,
    b1: S::U8,
    b2: S::U8,
    b3: S::U8,
    rk: &[S::U8; RK],
) -> (S::U8, S::U8, S::U8, S::U8) {
    let rk0 = rk[0];
    let mut s0 = simd.u8_xor(b0, rk0);
    let mut s1 = simd.u8_xor(b1, rk0);
    let mut s2 = simd.u8_xor(b2, rk0);
    let mut s3 = simd.u8_xor(b3, rk0);
    let mut r = 1;
    while r < RK - 1 {
        let rkr = rk[r];
        s0 = simd.aes_enc_round(s0, rkr);
        s1 = simd.aes_enc_round(s1, rkr);
        s2 = simd.aes_enc_round(s2, rkr);
        s3 = simd.aes_enc_round(s3, rkr);
        r += 1;
    }
    let rkl = rk[RK - 1];
    (
        simd.aes_enc_last(s0, rkl),
        simd.aes_enc_last(s1, rkl),
        simd.aes_enc_last(s2, rkl),
        simd.aes_enc_last(s3, rkl),
    )
}

#[inline(always)]
fn broadcast_round_keys<S: X86V4C, const RK: usize>(
    simd: S,
    round_keys: &[[u32; 4]; RK],
) -> [S::U8; RK] {
    let mut out = [simd.u8_splat(0); RK];
    for (key, words) in out.iter_mut().zip(round_keys) {
        *key = simd.u32_as_u8(simd.u32_broadcast_u32x4(simd.u32x4_load(words)));
    }
    out
}

pub(crate) struct TraceOp<'a, const RK: usize> {
    pub(crate) round_keys: &'a [[u32; 4]; RK],
    pub(crate) plaintext: &'a [u8; BLOCK_SIZE],
    pub(crate) even_states: &'a mut [u8],
}

impl<S: Simd, const RK: usize> Operation<S> for TraceOp<'_, RK> {
    type Output = [u8; BLOCK_SIZE];

    fn portable(self, _: S) -> Self::Output {
        let mut out = [0; BLOCK_SIZE];
        encrypt_with_trace(self.round_keys, self.plaintext, &mut out, self.even_states);
        out
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        // AESENCLAST with a zero key exposes the state just before MixColumns.
        let key = |i: usize| {
            simd.u32_as_u8(simd.u32_broadcast_u32x4(simd.u32x4_load(&self.round_keys[i])))
        };
        let mut state = simd.u8_xor(simd.u8_load_partial(self.plaintext), key(0));
        let (states, _) = self.even_states.as_chunks_mut::<BLOCK_SIZE>();
        for (i, out) in states.iter_mut().enumerate() {
            state = simd.aes_enc_round(state, key(2 * i + 1));
            simd.u8_store_partial(simd.aes_enc_last(state, simd.u8_splat(0)), out);
            state = simd.aes_enc_round(state, key(2 * i + 2));
        }

        // Finish the last two rounds from the state that produced the trace.
        state = simd.aes_enc_round(state, key(RK - 2));
        state = simd.aes_enc_last(state, key(RK - 1));
        let mut out = [0; BLOCK_SIZE];
        simd.u8_store_partial(state, &mut out);
        out
    }

    #[inline(always)]
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        // AESE adds the preceding key before SubBytes and ShiftRows.
        let key = |i: usize| simd.u32_as_u8(simd.u32_load(&self.round_keys[i]));
        let mut state = simd.u8_load(self.plaintext);
        let (states, _) = self.even_states.as_chunks_mut::<BLOCK_SIZE>();
        for (i, out) in states.iter_mut().enumerate() {
            state = simd.aes_mix_columns(simd.aes_enc(state, key(2 * i)));
            state = simd.aes_enc(state, key(2 * i + 1));
            simd.u8_store(state, out);
            state = simd.aes_mix_columns(state);
        }

        // The final key is the only one applied after ShiftRows.
        state = simd.aes_mix_columns(simd.aes_enc(state, key(RK - 3)));
        state = simd.u8_xor(simd.aes_enc(state, key(RK - 2)), key(RK - 1));
        let mut out = [0; BLOCK_SIZE];
        simd.u8_store(state, &mut out);
        out
    }
}

/// Clear the whole buffer before the barrier so the stores can be vectorized.
#[inline(always)]
fn clear_buffer<T: Copy, const N: usize>(buffer: &mut [T; N], zero: T) {
    buffer.fill(zero);
    zeroize::optimization_barrier(buffer);
}

pub(crate) struct EcbOp<'a, const RK: usize> {
    pub(crate) round_keys: &'a [[u32; 4]; RK],
    pub(crate) blocks: &'a mut [[u8; BLOCK_SIZE]],
}

impl<S: Simd, const RK: usize> Operation<S> for EcbOp<'_, RK> {
    type Output = ();

    fn portable(self, _simd: S) {
        for blk in self.blocks.iter_mut() {
            let mut pt = *blk;
            encrypt_block_portable(self.round_keys, &pt, blk);
            pt.zeroize();
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let mut rks = broadcast_round_keys(simd, self.round_keys);
        let bytes = self.blocks.as_flattened_mut();
        let (chunks, rem) = bytes.as_chunks_mut::<256>();
        for chunk in chunks {
            let (c0, c1, c2, c3) = encrypt_x16_rounds(
                simd,
                simd.u8_load(&chunk[0..64]),
                simd.u8_load(&chunk[64..128]),
                simd.u8_load(&chunk[128..192]),
                simd.u8_load(&chunk[192..256]),
                &rks,
            );
            simd.u8_store(c0, &mut chunk[0..64]);
            simd.u8_store(c1, &mut chunk[64..128]);
            simd.u8_store(c2, &mut chunk[128..192]);
            simd.u8_store(c3, &mut chunk[192..256]);
        }
        for chunk in rem.chunks_mut(64) {
            let ct = encrypt_x4_rounds(simd, simd.u8_load_partial(chunk), &rks);
            simd.u8_store_partial(ct, chunk);
        }
        clear_buffer(&mut rks, simd.u8_splat(0));
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        let mut rks = load_round_keys_neon(simd, self.round_keys);
        let bytes = self.blocks.as_flattened_mut();
        let (chunks8, rem) = bytes.as_chunks_mut::<128>();
        for chunk in chunks8 {
            let cts = encrypt_x8_neon(
                simd,
                [
                    simd.u8_load(&chunk[0..16]),
                    simd.u8_load(&chunk[16..32]),
                    simd.u8_load(&chunk[32..48]),
                    simd.u8_load(&chunk[48..64]),
                    simd.u8_load(&chunk[64..80]),
                    simd.u8_load(&chunk[80..96]),
                    simd.u8_load(&chunk[96..112]),
                    simd.u8_load(&chunk[112..128]),
                ],
                &rks,
            );
            for i in 0..8 {
                simd.u8_store(cts[i], &mut chunk[i * 16..(i + 1) * 16]);
            }
        }
        let (chunks4, rem) = rem.as_chunks_mut::<64>();
        for chunk in chunks4 {
            let cts = encrypt_x4_neon(
                simd,
                [
                    simd.u8_load(&chunk[0..16]),
                    simd.u8_load(&chunk[16..32]),
                    simd.u8_load(&chunk[32..48]),
                    simd.u8_load(&chunk[48..64]),
                ],
                &rks,
            );
            for i in 0..4 {
                simd.u8_store(cts[i], &mut chunk[i * 16..(i + 1) * 16]);
            }
        }
        for chunk in rem.chunks_mut(16) {
            let ct = encrypt_x1_neon(simd, simd.u8_load(chunk), &rks);
            simd.u8_store(ct, chunk);
        }
        clear_buffer(&mut rks, simd.u8_splat(0));
    }
}

pub(crate) fn encrypt_blocks_ecb<const RK: usize>(
    round_keys: &[[u32; 4]; RK],
    blocks: &mut [[u8; BLOCK_SIZE]],
) {
    dispatch(EcbOp { round_keys, blocks });
}

#[inline(always)]
fn run_tweaked_single_x16<S: X86V4C, const RK: usize>(
    simd: S,
    rk: &[S::U8; RK],
    mut ctr: S::U32,
    out: &mut [u8],
) {
    let inc4 = simd.u32_load(&CTR_INC4_U32);
    let inc8 = simd.u32_load(&CTR_INC8_U32);
    let inc12 = simd.u32_load(&CTR_INC12_U32);
    let inc16 = simd.u32_load(&CTR_INC16_U32);
    let (chunks, rem) = out.as_chunks_mut::<256>();
    for chunk in chunks {
        let ctr1 = simd.u32_add(ctr, inc4);
        let ctr2 = simd.u32_add(ctr, inc8);
        let ctr3 = simd.u32_add(ctr, inc12);
        let (c0, c1, c2, c3) = encrypt_x16_rounds(
            simd,
            simd.u32_as_u8(ctr),
            simd.u32_as_u8(ctr1),
            simd.u32_as_u8(ctr2),
            simd.u32_as_u8(ctr3),
            rk,
        );
        simd.u8_store(c0, &mut chunk[0..64]);
        simd.u8_store(c1, &mut chunk[64..128]);
        simd.u8_store(c2, &mut chunk[128..192]);
        simd.u8_store(c3, &mut chunk[192..256]);
        ctr = simd.u32_add(ctr, inc16);
    }
    for chunk in rem.chunks_mut(64) {
        let ct = encrypt_x4_rounds(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store_partial(ct, chunk);
        ctr = simd.u32_add(ctr, inc4);
    }
}

#[inline(always)]
fn run_tweaked_batch_x4<S: X86V4C, const RK: usize>(
    simd: S,
    rk: &[S::U8; RK],
    mut ctr: S::U32,
    outs: &mut [u8],
    out_stride: usize,
    lanes: usize,
    blks: &mut [[u8; 64]; 4],
) {
    let inc1 = simd.u32_load(&CTR_INC1_U32);
    let inc2 = simd.u32_load(&CTR_INC2_U32);
    let inc3 = simd.u32_load(&CTR_INC3_U32);
    let inc4 = simd.u32_load(&CTR_INC4_U32);
    let full = out_stride / BLOCK_SIZE;
    let rem = out_stride % BLOCK_SIZE;

    let mut b = 0usize;
    while b + 4 <= full {
        let c1 = simd.u32_add(ctr, inc1);
        let c2 = simd.u32_add(ctr, inc2);
        let c3 = simd.u32_add(ctr, inc3);
        let (ct0, ct1, ct2, ct3) = encrypt_x16_rounds(
            simd,
            simd.u32_as_u8(ctr),
            simd.u32_as_u8(c1),
            simd.u32_as_u8(c2),
            simd.u32_as_u8(c3),
            rk,
        );
        simd.u8_store(ct0, &mut blks[0]);
        simd.u8_store(ct1, &mut blks[1]);
        simd.u8_store(ct2, &mut blks[2]);
        simd.u8_store(ct3, &mut blks[3]);
        let off = b * BLOCK_SIZE;
        for lane in 0..lanes {
            let base = lane * out_stride + off;
            let lo = lane * 16;
            outs[base..base + 16].copy_from_slice(&blks[0][lo..lo + 16]);
            outs[base + 16..base + 32].copy_from_slice(&blks[1][lo..lo + 16]);
            outs[base + 32..base + 48].copy_from_slice(&blks[2][lo..lo + 16]);
            outs[base + 48..base + 64].copy_from_slice(&blks[3][lo..lo + 16]);
        }
        ctr = simd.u32_add(ctr, inc4);
        b += 4;
    }
    while b + 2 <= full {
        let c1 = simd.u32_add(ctr, inc1);
        let (ct0, ct1) = encrypt_x8_rounds(simd, simd.u32_as_u8(ctr), simd.u32_as_u8(c1), rk);
        simd.u8_store(ct0, &mut blks[0]);
        simd.u8_store(ct1, &mut blks[1]);
        let off = b * BLOCK_SIZE;
        for lane in 0..lanes {
            let base = lane * out_stride + off;
            let lo = lane * 16;
            outs[base..base + 16].copy_from_slice(&blks[0][lo..lo + 16]);
            outs[base + 16..base + 32].copy_from_slice(&blks[1][lo..lo + 16]);
        }
        ctr = simd.u32_add(ctr, inc2);
        b += 2;
    }
    while b < full {
        let ct = encrypt_x4_rounds(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store(ct, &mut blks[0]);
        let off = b * BLOCK_SIZE;
        for lane in 0..lanes {
            outs[lane * out_stride + off..lane * out_stride + off + BLOCK_SIZE]
                .copy_from_slice(&blks[0][lane * 16..(lane + 1) * 16]);
        }
        ctr = simd.u32_add(ctr, inc1);
        b += 1;
    }
    if rem != 0 {
        let ct = encrypt_x4_rounds(simd, simd.u32_as_u8(ctr), rk);
        simd.u8_store(ct, &mut blks[0]);
        let off = full * BLOCK_SIZE;
        for lane in 0..lanes {
            outs[lane * out_stride + off..lane * out_stride + off + rem]
                .copy_from_slice(&blks[0][lane * 16..lane * 16 + rem]);
        }
    }
}

struct TweakedBatchOp<'a, const K: usize, const RK: usize> {
    keys: &'a [u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &'a mut [u8],
    out_stride: usize,
    count: usize,
}

fn validate_batch_bounds(
    key_bytes: usize,
    keys_len: usize,
    key_stride: usize,
    outs_len: usize,
    out_stride: usize,
    count: usize,
) {
    assert!(
        ctr_len_valid(out_stride as u64),
        "AES-CTR out_stride must not exceed 2^32 blocks (64 GiB)"
    );
    let required_out = count
        .checked_mul(out_stride)
        .expect("AES-CTR batch output size must not overflow");
    assert!(
        outs_len >= required_out,
        "AES-CTR batch output buffer must be at least count * out_stride bytes"
    );
    if count > 0 {
        let required_keys = (count - 1)
            .checked_mul(key_stride)
            .and_then(|off| off.checked_add(key_bytes))
            .expect("AES-CTR batch key size must not overflow");
        assert!(
            keys_len >= required_keys,
            "AES-CTR batch key buffer must cover every key in the batch"
        );
    }
}

pub(crate) struct ExpandKeyOp<'a, const K: usize, const RK: usize>(pub(crate) &'a [u8; K]);

/// Extracts the low 128-bit round key from each register, in AES column order.
#[inline(always)]
fn round_key_words<S: Simd, const K: usize, B: Schedule<S>, const RK: usize>(
    simd: S,
    lo: S::U8,
    hi: S::U8,
) -> [[u32; 4]; RK] {
    let mut words = [[0; 4]; RK];
    expand::<S, K, B, RK, 1>(
        simd,
        [lo],
        [hi],
        #[inline(always)]
        |r, [key]| {
            let lanes = simd.u8_as_u64(key);
            let lo = simd.u64_extract::<0>(lanes);
            let hi = simd.u64_extract::<1>(lanes);
            words[r] = [lo as u32, (lo >> 32) as u32, hi as u32, (hi >> 32) as u32];
        },
    );
    words
}

impl<S: Simd, const K: usize, const RK: usize> Operation<S> for ExpandKeyOp<'_, K, RK> {
    type Output = [[u32; 4]; RK];

    fn portable(self, _: S) -> Self::Output {
        expand_key_words(self.0, K / 4)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        let lo = simd.u8_load_partial(&self.0[..BLOCK_SIZE]);
        let hi = simd.u8_load_partial(&self.0[BLOCK_SIZE..]);
        round_key_words::<S, K, Vaes, _>(simd, lo, hi)
    }

    #[inline(always)]
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        let lo = simd.u8_load(self.0);
        let hi = simd.u8_load_partial(&self.0[BLOCK_SIZE..]);
        round_key_words::<S, K, Arm, _>(simd, lo, hi)
    }
}

impl<const K: usize, const RK: usize> TweakedBatchOp<'_, K, RK> {
    /// Gather up to four strided keys and their initial counters. Replicating
    /// the last key fills unused lanes and broadcasts a lone stream.
    #[inline(always)]
    fn load_four<S: X86V4C>(
        &self,
        simd: S,
        idx: usize,
        lanes: usize,
        buffers: &mut [[u8; 64]; 3],
    ) -> (S::U8, S::U8, S::U8) {
        // The same key width applies to every group. Unused high bytes stay zero.
        let [lo, hi, iv] = buffers;
        for lane in 0..4 {
            let i = idx + lane.min(lanes - 1);
            let key = self.key(i);
            let off = lane * BLOCK_SIZE;
            lo[off..off + BLOCK_SIZE].copy_from_slice(&key[..BLOCK_SIZE]);
            hi[off..off + K - BLOCK_SIZE].copy_from_slice(&key[BLOCK_SIZE..]);
            iv[off..off + BLOCK_SIZE].copy_from_slice(&self.ctr.counter(i));
        }
        (simd.u8_load(lo), simd.u8_load(hi), simd.u8_load(iv))
    }

    #[inline(always)]
    fn key(&self, index: usize) -> &[u8] {
        let start = index * self.key_stride;
        &self.keys[start..start + K]
    }
}

impl<S: Simd, const K: usize, const RK: usize> Operation<S> for TweakedBatchOp<'_, K, RK> {
    type Output = ();

    fn portable(self, _simd: S) {
        for idx in 0..self.count {
            let mut rks = expand_key_words::<4, RK>(self.key(idx), K / 4);
            let iv = self.ctr.counter(idx);
            let dst = &mut self.outs[idx * self.out_stride..(idx + 1) * self.out_stride];
            ctr_le32_single_portable(&rks, iv, dst);
            rks.zeroize();
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // Each VAES register holds one block from each of four streams.
        let mut buffers = [[0u8; 64]; 3];
        let mut idx = 0;
        if self.out_stride == 2 * BLOCK_SIZE {
            let inc1 = simd.u32_load(&CTR_INC1_U32);
            let first = simd.u32_load(&[0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 20, 21, 22, 23]);
            let last =
                simd.u32_load(&[8, 9, 10, 11, 24, 25, 26, 27, 12, 13, 14, 15, 28, 29, 30, 31]);
            while idx + 8 <= self.count {
                // Both counter blocks consume the same key in each round.
                let (lo0, hi0, iv0) = self.load_four(simd, idx, 4, &mut buffers);
                let (lo1, hi1, iv1) = self.load_four(simd, idx + 4, 4, &mut buffers);
                let lo = [lo0, lo1];
                let hi = [hi0, hi1];
                let mut a = [iv0, iv1];
                let mut b = [
                    simd.u32_as_u8(simd.u32_add(simd.u8_as_u32(a[0]), inc1)),
                    simd.u32_as_u8(simd.u32_add(simd.u8_as_u32(a[1]), inc1)),
                ];
                expand::<S, K, Vaes, RK, 2>(
                    simd,
                    lo,
                    hi,
                    #[inline(always)]
                    |r, keys| {
                        for i in 0..2 {
                            if r == 0 {
                                a[i] = simd.u8_xor(a[i], keys[i]);
                                b[i] = simd.u8_xor(b[i], keys[i]);
                            } else if r == RK - 1 {
                                a[i] = simd.aes_enc_last(a[i], keys[i]);
                                b[i] = simd.aes_enc_last(b[i], keys[i]);
                            } else {
                                a[i] = simd.aes_enc_round(a[i], keys[i]);
                                b[i] = simd.aes_enc_round(b[i], keys[i]);
                            }
                        }
                    },
                );

                // Interleave whole blocks so each stream occupies 32 adjacent bytes.
                //
                //      a = [a0 a1 a2 a3]     b = [b0 b1 b2 b3]
                //    out = [a0 b0 a1 b1]         [a2 b2 a3 b3]
                let out = &mut self.outs[idx * 32..(idx + 8) * 32];
                for (i, group) in out.as_chunks_mut::<128>().0.iter_mut().enumerate() {
                    let a = simd.u8_as_u32(a[i]);
                    let b = simd.u8_as_u32(b[i]);
                    simd.u8_store(simd.u32_as_u8(simd.u32_permute2(a, b, first)), group);
                    simd.u8_store(
                        simd.u32_as_u8(simd.u32_permute2(a, b, last)),
                        &mut group[64..],
                    );
                }
                idx += 8;
            }
        }

        // Reuse the schedule storage for longer streams and partial groups.
        if idx < self.count {
            let mut rk = [simd.u8_splat(0); RK];
            let mut blks = [[0; 64]; 4];
            while idx < self.count {
                let lanes = (self.count - idx).min(4);
                let (lo, hi, iv) = self.load_four(simd, idx, lanes, &mut buffers);
                fill_schedule::<S, K, Vaes, RK>(simd, lo, hi, &mut rk);
                let ctr = simd.u8_as_u32(iv);
                let out = &mut self.outs[idx * self.out_stride..(idx + lanes) * self.out_stride];
                if lanes == 1 {
                    // Broadcast one key and run four consecutive counters per register.
                    let ctr = simd.u32_add(ctr, simd.u32_load(&CTR_INIT4_U32));
                    run_tweaked_single_x16(simd, &rk, ctr, out);
                } else {
                    run_tweaked_batch_x4(simd, &rk, ctr, out, self.out_stride, lanes, &mut blks);
                }
                idx += lanes;
            }
            clear_buffer(&mut rk, simd.u8_splat(0));
            clear_buffer(&mut blks, [0; 64]);
        }

        // Erase the key bytes staged for the last group.
        clear_buffer(&mut buffers, [0; 64]);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        // Longer streams reuse all four keys from each round. Every group
        // replaces the full schedule, so clear it once after the loop.
        let zero = [simd.u8_splat(0); 4];
        let mut rk = [zero; RK];
        let mut idx = 0usize;
        while idx + 4 <= self.count {
            let mut k0s = [simd.u8_splat(0); 4];
            let mut k1s = [simd.u8_splat(0); 4];
            let mut ctrs = [simd.u32_splat(0); 4];
            for lane in 0..4 {
                let i = idx + lane;
                let key = self.key(i);
                k0s[lane] = simd.u8_load(key);
                k1s[lane] = simd.u8_load_partial(&key[BLOCK_SIZE..]);
                ctrs[lane] = simd.u8_as_u32(simd.u8_load(&self.ctr.counter(i)));
            }

            // AESE consumes the preceding key. Only the final XOR follows ShiftRows.
            let out = &mut self.outs[idx * self.out_stride..(idx + 4) * self.out_stride];
            if self.out_stride == 2 * BLOCK_SIZE {
                let inc = simd.u32_load(&NEON_CTR_INC1);
                let mut a = [
                    simd.u32_as_u8(ctrs[0]),
                    simd.u32_as_u8(ctrs[1]),
                    simd.u32_as_u8(ctrs[2]),
                    simd.u32_as_u8(ctrs[3]),
                ];
                let mut b = [
                    simd.u32_as_u8(simd.u32_add(ctrs[0], inc)),
                    simd.u32_as_u8(simd.u32_add(ctrs[1], inc)),
                    simd.u32_as_u8(simd.u32_add(ctrs[2], inc)),
                    simd.u32_as_u8(simd.u32_add(ctrs[3], inc)),
                ];
                expand::<S, K, Arm, RK, 4>(
                    simd,
                    k0s,
                    k1s,
                    #[inline(always)]
                    |r, keys| {
                        for_keys::<4>(
                            #[inline(always)]
                            |i| {
                                if r == RK - 1 {
                                    a[i] = simd.u8_xor(a[i], keys[i]);
                                    b[i] = simd.u8_xor(b[i], keys[i]);
                                } else if r == RK - 2 {
                                    a[i] = simd.aes_enc(a[i], keys[i]);
                                    b[i] = simd.aes_enc(b[i], keys[i]);
                                } else {
                                    a[i] = simd.aes_mix_columns(simd.aes_enc(a[i], keys[i]));
                                    b[i] = simd.aes_mix_columns(simd.aes_enc(b[i], keys[i]));
                                }
                            },
                        );
                    },
                );
                for i in 0..4 {
                    simd.u8_store(a[i], &mut out[i * 32..]);
                    simd.u8_store(b[i], &mut out[i * 32 + 16..]);
                }
            } else {
                expand::<S, K, Arm, RK, 4>(
                    simd,
                    k0s,
                    k1s,
                    #[inline(always)]
                    |r, keys| rk[r] = keys,
                );
                run_tweaked_batch_x4_neon(simd, &rk, ctrs, out, self.out_stride);
            }
            idx += 4;
        }
        if idx != 0 && self.out_stride != 2 * BLOCK_SIZE {
            clear_buffer(&mut rk, zero);
        }

        // Finish the remaining streams with one key at a time.
        while idx < self.count {
            let key = self.key(idx);
            let k0 = simd.u8_load(key);
            let k1 = simd.u8_load_partial(&key[BLOCK_SIZE..]);
            let ctr = simd.u8_as_u32(simd.u8_load(&self.ctr.counter(idx)));
            let mut rk = [simd.u8_splat(0); RK];
            fill_schedule::<S, K, Arm, RK>(simd, k0, k1, &mut rk);
            run_tweaked_single_x8_neon(
                simd,
                &rk,
                ctr,
                &mut self.outs[idx * self.out_stride..(idx + 1) * self.out_stride],
            );
            clear_buffer(&mut rk, simd.u8_splat(0));
            idx += 1;
        }
    }
}

/// Evaluates `count` AES-128-CTR streams with per-entry tweaks. [TweakedCtr] specifies how to keep
/// counter blocks distinct under each key.
///
/// Entry `i` reads a 16-byte key at `keys[i * key_stride..i * key_stride + 16]` and writes
/// `out_stride` bytes at `outs[i * out_stride..(i + 1) * out_stride]`.
///
/// # Panics
///
/// Panics before writing any byte if `out_stride > 2^32 * 16`, `outs.len() < count * out_stride`,
/// or `count > 0 && keys.len() < (count - 1) * key_stride + 16`.
pub fn ctr_le32_tweaked_batch_128(
    keys: &[u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
) {
    validate_batch_bounds(16, keys.len(), key_stride, outs.len(), out_stride, count);
    if count == 0 || out_stride == 0 {
        return;
    }
    dispatch(TweakedBatchOp::<16, { AES_ROUNDS_128 + 1 }> {
        keys,
        key_stride,
        ctr,
        outs,
        out_stride,
        count,
    });
}

/// Evaluates `count` AES-192-CTR streams with per-entry tweaks. [TweakedCtr] specifies how to keep
/// counter blocks distinct under each key.
///
/// Entry `i` reads a 24-byte key at `keys[i * key_stride..i * key_stride + 24]` and writes
/// `out_stride` bytes at `outs[i * out_stride..(i + 1) * out_stride]`.
///
/// # Panics
///
/// Panics before writing any byte if `out_stride > 2^32 * 16`, `outs.len() < count * out_stride`,
/// or `count > 0 && keys.len() < (count - 1) * key_stride + 24`.
pub fn ctr_le32_tweaked_batch_192(
    keys: &[u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
) {
    validate_batch_bounds(24, keys.len(), key_stride, outs.len(), out_stride, count);
    if count == 0 || out_stride == 0 {
        return;
    }
    dispatch(TweakedBatchOp::<24, { AES_ROUNDS_192 + 1 }> {
        keys,
        key_stride,
        ctr,
        outs,
        out_stride,
        count,
    });
}

/// Evaluates `count` AES-256-CTR streams with per-entry tweaks. [TweakedCtr] specifies how to keep
/// counter blocks distinct under each key.
///
/// Entry `i` reads a 32-byte key at `keys[i * key_stride..i * key_stride + 32]` and writes
/// `out_stride` bytes at `outs[i * out_stride..(i + 1) * out_stride]`.
///
/// # Panics
///
/// Panics before writing any byte if `out_stride > 2^32 * 16`, `outs.len() < count * out_stride`,
/// or `count > 0 && keys.len() < (count - 1) * key_stride + 32`.
pub fn ctr_le32_tweaked_batch_256(
    keys: &[u8],
    key_stride: usize,
    ctr: TweakedCtr,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
) {
    validate_batch_bounds(32, keys.len(), key_stride, outs.len(), out_stride, count);
    if count == 0 || out_stride == 0 {
        return;
    }
    dispatch(TweakedBatchOp::<32, { AES_ROUNDS_256 + 1 }> {
        keys,
        key_stride,
        ctr,
        outs,
        out_stride,
        count,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Aes128, Aes192, Aes256};
    use commonware_simd::{check_consistent, test_dispatch};
    use core::array;
    use std::panic;

    /// All three AES key sizes must reproduce the FIPS 197 Appendix C ciphertexts.
    #[test]
    fn fips_197_appendix_c_vectors() {
        // All three Appendix C vectors use the same plaintext and increasing key bytes.
        let pt: [u8; 16] = array::from_fn(|i| (i as u8) * 0x11);

        let k128: [u8; 16] = array::from_fn(|i| i as u8);
        assert_eq!(
            Aes128::new(&k128).encrypt_block(&pt),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a,
            ]
        );

        let k192: [u8; 24] = array::from_fn(|i| i as u8);
        assert_eq!(
            Aes192::new(&k192).encrypt_block(&pt),
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91,
            ]
        );

        let k256: [u8; 32] = array::from_fn(|i| i as u8);
        assert_eq!(
            Aes256::new(&k256).encrypt_block(&pt),
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ]
        );
    }

    struct Trace<'a, const K: usize, const RK: usize, const N: usize> {
        key: &'a [u8; K],
        block: &'a [u8; BLOCK_SIZE],
    }

    impl<'a, S: Simd, const K: usize, const RK: usize, const N: usize> Operation<S>
        for &Trace<'a, K, RK, N>
    {
        type Output = ([[u32; 4]; RK], [u8; N], [u8; BLOCK_SIZE]);

        fn portable(self, simd: S) -> Self::Output {
            let keys = simd.execute(ExpandKeyOp::<K, RK>(self.key));
            let mut trace = [0; N];
            let ciphertext = simd.execute(TraceOp {
                round_keys: &keys,
                plaintext: self.block,
                even_states: &mut trace,
            });
            (keys, trace, ciphertext)
        }
    }

    /// Compare round keys, intermediate states and ciphertext across backends.
    #[test]
    fn schedules_and_complete_traces_match_across_profiles() {
        // Use distinct bytes so a permutation error is visible in the round trace.
        let block = array::from_fn(|i| (i as u8).wrapping_mul(29));
        macro_rules! check {
            ($cipher:ty, $trace:literal) => {{
                let key = array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(1));
                let op = Trace::<{ <$cipher>::KEY_SIZE }, { <$cipher>::ROUNDS + 1 }, $trace> {
                    key: &key,
                    block: &block,
                };
                check_consistent(|| &op);
                let expected = test_dispatch(&op);
                assert_eq!(dispatch(&op), expected);

                // Check the trace through the penultimate even round and compare the final
                // ciphertext.
                let cipher = <$cipher>::new(&key);
                let mut trace = [0; $trace];
                let ciphertext = cipher.trace_even_shift_rows(&block, &mut trace);
                assert_eq!((*cipher.round_keys(), trace, ciphertext), expected);
                assert_eq!(ciphertext, cipher.encrypt_block(&block));
            }};
        }
        check!(Aes128, 64);
        check!(Aes192, 80);
        check!(Aes256, 96);
    }

    struct Ecb<'a> {
        keys: &'a [[u32; 4]; 11],
        blocks: &'a [[u8; BLOCK_SIZE]],
    }

    impl<S: Simd> Operation<S> for &Ecb<'_> {
        type Output = Vec<[u8; BLOCK_SIZE]>;

        fn portable(self, simd: S) -> Self::Output {
            let mut blocks = self.blocks.to_vec();
            simd.execute(EcbOp {
                round_keys: self.keys,
                blocks: &mut blocks,
            });
            blocks
        }
    }

    struct Batch<'a, const K: usize, const RK: usize> {
        keys: &'a [u8],
        key_stride: usize,
        ctr: TweakedCtr,
        out_stride: usize,
        count: usize,
    }

    impl<S: Simd, const K: usize, const RK: usize> Operation<S> for &Batch<'_, K, RK> {
        type Output = Vec<u8>;

        fn portable(self, simd: S) -> Self::Output {
            let mut outs = vec![0; self.count * self.out_stride];
            simd.execute(TweakedBatchOp::<K, RK> {
                keys: self.keys,
                key_stride: self.key_stride,
                ctr: self.ctr,
                outs: &mut outs,
                out_stride: self.out_stride,
                count: self.count,
            });
            outs
        }
    }

    /// Compare block encryption and tweaked counter streams across backends and group sizes.
    #[test]
    fn production_ecb_ctr_and_batches_consistent_across_profiles() {
        // Check complete 16-block groups, partial groups and empty input.
        let key = array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(1));
        let cipher = Aes128::new(&key);
        for n in [0usize, 1, 3, 4, 5, 8, 16, 17, 37] {
            let blocks: Vec<[u8; 16]> = (0..n)
                .map(|b| array::from_fn(|i| ((b * 16 + i) as u8).wrapping_mul(13)))
                .collect();
            let op = Ecb {
                keys: cipher.round_keys(),
                blocks: &blocks,
            };
            check_consistent(|| &op);
            let expected = test_dispatch(&op);
            let mut actual = blocks.clone();
            cipher.encrypt_blocks(&mut actual);
            assert_eq!(actual, expected);
            for (block, encrypted) in blocks.iter().zip(actual) {
                assert_eq!(cipher.encrypt_block(block), encrypted);
            }
        }

        // Exercise wraparound in both the initial block counter and the tweak.
        let ctr = TweakedCtr {
            iv: [
                0xff, 0xff, 0xff, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xfe, 0xff,
                0xff, 0xff,
            ],
            base_tweak: 0xffff_fffe,
            tweak_step: 3,
        };
        let keys: [u8; 35 * 9] = array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));

        // Cover the two-block fast path, wide single-stream loop and partial groups.
        macro_rules! check_batch {
            ($cipher:ty, $api:ident) => {
                for (count, out_stride, gap) in [
                    (1, 300, 0),
                    (2, 1, 0),
                    (4, 31, 3),
                    (5, 37, 3),
                    (6, 48, 1),
                    (7, 64, 0),
                    (7, 135, 0),
                    (8, 32, 0),
                    (8, 96, 0),
                    (9, 32, 3),
                    (9, 300, 3),
                ] {
                    let width = <$cipher>::KEY_SIZE;
                    let key_stride = width + gap;
                    let keys = &keys[..(count - 1) * key_stride + width];
                    let op = Batch::<{ <$cipher>::KEY_SIZE }, { <$cipher>::ROUNDS + 1 }> {
                        keys,
                        key_stride,
                        ctr,
                        out_stride,
                        count,
                    };
                    check_consistent(|| &op);
                    let mut actual = vec![0; count * out_stride];
                    $api(keys, key_stride, ctr, &mut actual, out_stride, count);
                    assert_eq!(actual, test_dispatch(&op));

                    // Reconstruct each counter block independently of the batch layout.
                    for (i, stream) in actual.chunks(out_stride).enumerate() {
                        let start = i * key_stride;
                        let key = keys[start..start + width].try_into().unwrap();
                        let cipher = <$cipher>::new(key);

                        // The IV and base tweak each contribute -2 modulo 2^32.
                        let mut block = ctr.iv;
                        let last = (3 * i as u32).wrapping_sub(4);
                        block[12..].copy_from_slice(&last.to_le_bytes());
                        for (j, bytes) in stream.chunks(BLOCK_SIZE).enumerate() {
                            let first = (j as u32).wrapping_sub(1);
                            block[..4].copy_from_slice(&first.to_le_bytes());
                            assert_eq!(bytes, &cipher.encrypt_block(&block)[..bytes.len()]);
                        }
                    }
                }
            };
        }
        check_batch!(Aes128, ctr_le32_tweaked_batch_128);
        check_batch!(Aes192, ctr_le32_tweaked_batch_192);
        check_batch!(Aes256, ctr_le32_tweaked_batch_256);
    }

    /// Counter and buffer limits must be checked before writing any output.
    #[test]
    fn ctr_bounds_and_zero_stride_preflight() {
        // A 32-bit counter addresses exactly 2^32 blocks of 16 bytes.
        assert!(ctr_len_valid(1u64 << 36));
        assert!(!ctr_len_valid((1u64 << 36) + 1));

        // Zero strides let one key cover any count without iterating over empty outputs.
        let key = [0x42u8; 16];
        let ctr = TweakedCtr {
            iv: [0u8; 16],
            base_tweak: 0,
            tweak_step: 1,
        };
        ctr_le32_tweaked_batch_128(&key, 0, ctr, &mut [], 0, usize::MAX);

        // Short key buffer panics before writing any byte to outs.
        let mut outs = [0xaau8; 32];
        let res = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            ctr_le32_tweaked_batch_128(&key, 16, ctr, &mut outs, 16, 2);
        }));
        assert!(res.is_err());
        assert_eq!(outs, [0xaau8; 32]);

        // Short output buffer panics before writing any byte to outs.
        let keys2 = [0x42u8; 32];
        let mut short_out = [0xbbu8; 31];
        let res = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            ctr_le32_tweaked_batch_128(&keys2, 16, ctr, &mut short_out, 16, 2);
        }));
        assert!(res.is_err());
        assert_eq!(short_out, [0xbbu8; 31]);
    }
}
