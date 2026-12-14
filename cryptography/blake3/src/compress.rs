//! Scalar and 128-bit row-wise SIMD single-block / single-chunk BLAKE3 compression.
//!
//! All routines operate through `commonware-simd`.

use commonware_simd::{ArmV9, Neon, Operation, Simd};

pub(crate) const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

pub(crate) const CHUNK_START: u32 = 1 << 0;
pub(crate) const CHUNK_END: u32 = 1 << 1;
pub(crate) const PARENT: u32 = 1 << 2;
pub(crate) const ROOT: u32 = 1 << 3;
pub(crate) const KEYED_HASH: u32 = 1 << 4;
pub(crate) const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
pub(crate) const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

/// Statically unrolls all 7 BLAKE3 rounds with compile-time message word indices.
macro_rules! unroll_rounds {
    ($round:ident, $($arg:expr),+ ; $m:expr) => {
        $round!($($arg),+ ; $m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        $round!($($arg),+ ; $m, 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8);
        $round!($($arg),+ ; $m, 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1);
        $round!($($arg),+ ; $m, 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6);
        $round!($($arg),+ ; $m, 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4);
        $round!($($arg),+ ; $m, 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7);
        $round!($($arg),+ ; $m, 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13);
    };
}
pub(crate) use unroll_rounds;

#[inline(always)]
pub(crate) const fn words_from_le_bytes_64(b: &[u8; 64]) -> [u32; 16] {
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
        u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
        u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
        u32::from_le_bytes([b[32], b[33], b[34], b[35]]),
        u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
        u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
        u32::from_le_bytes([b[44], b[45], b[46], b[47]]),
        u32::from_le_bytes([b[48], b[49], b[50], b[51]]),
        u32::from_le_bytes([b[52], b[53], b[54], b[55]]),
        u32::from_le_bytes([b[56], b[57], b[58], b[59]]),
        u32::from_le_bytes([b[60], b[61], b[62], b[63]]),
    ]
}

#[inline(always)]
pub(crate) const fn words_from_le_bytes_32(b: &[u8; 32]) -> [u32; 8] {
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
        u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
        u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
    ]
}

#[inline(always)]
pub(crate) fn le_bytes_from_words_32(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[inline(always)]
pub(crate) const fn g_scalar(
    state: &mut [u32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: u32,
    my: u32,
) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) const fn round_scalar_idx(
    state: &mut [u32; 16],
    m: &[u32; 16],
    s0: usize,
    s1: usize,
    s2: usize,
    s3: usize,
    s4: usize,
    s5: usize,
    s6: usize,
    s7: usize,
    s8: usize,
    s9: usize,
    s10: usize,
    s11: usize,
    s12: usize,
    s13: usize,
    s14: usize,
    s15: usize,
) {
    g_scalar(state, 0, 4, 8, 12, m[s0], m[s1]);
    g_scalar(state, 1, 5, 9, 13, m[s2], m[s3]);
    g_scalar(state, 2, 6, 10, 14, m[s4], m[s5]);
    g_scalar(state, 3, 7, 11, 15, m[s6], m[s7]);
    g_scalar(state, 0, 5, 10, 15, m[s8], m[s9]);
    g_scalar(state, 1, 6, 11, 12, m[s10], m[s11]);
    g_scalar(state, 2, 7, 8, 13, m[s12], m[s13]);
    g_scalar(state, 3, 4, 9, 14, m[s14], m[s15]);
}

/// Statically unrolled portable scalar 32-byte chaining value compression.
#[inline(always)]
pub(crate) const fn compress_cv_scalar(
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let words = words_from_le_bytes_64(block);
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    macro_rules! r {
        ($st:expr ; $mw:expr, $($i:literal),+) => {
            round_scalar_idx($st, $mw, $($i),+);
        };
    }
    unroll_rounds!(r, &mut state ; &words);
    [
        state[0] ^ state[8],
        state[1] ^ state[9],
        state[2] ^ state[10],
        state[3] ^ state[11],
        state[4] ^ state[12],
        state[5] ^ state[13],
        state[6] ^ state[14],
        state[7] ^ state[15],
    ]
}

#[inline(always)]
fn g_scalar_32b<const SX: usize, const SY: usize>(
    state: &mut [u32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    m: &[u32; 8],
) {
    let sa = if SX < 8 {
        state[a].wrapping_add(m[SX])
    } else {
        state[a]
    };
    state[a] = sa.wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    let sa2 = if SY < 8 {
        state[a].wrapping_add(m[SY])
    } else {
        state[a]
    };
    state[a] = sa2.wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

macro_rules! round_scalar_32b {
    ($st:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g_scalar_32b::<$s0, $s1>($st, 0, 4, 8, 12, $m);
        g_scalar_32b::<$s2, $s3>($st, 1, 5, 9, 13, $m);
        g_scalar_32b::<$s4, $s5>($st, 2, 6, 10, 14, $m);
        g_scalar_32b::<$s6, $s7>($st, 3, 7, 11, 15, $m);
        g_scalar_32b::<$s8, $s9>($st, 0, 5, 10, 15, $m);
        g_scalar_32b::<$s10, $s11>($st, 1, 6, 11, 12, $m);
        g_scalar_32b::<$s12, $s13>($st, 2, 7, 8, 13, $m);
        g_scalar_32b::<$s14, $s15>($st, 3, 4, 9, 14, $m);
    };
}

/// Scalar 32-byte input compression with compile-time zero-word elision for words 8..15.
#[inline(always)]
pub(crate) fn compress_cv_scalar_32b(
    cv: &[u32; 8],
    input: &[u8; 32],
    counter: u64,
    flags: u32,
) -> [u32; 8] {
    let words = words_from_le_bytes_32(input);
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        32,
        flags,
    ];
    unroll_rounds!(round_scalar_32b, &mut state ; &words);
    [
        state[0] ^ state[8],
        state[1] ^ state[9],
        state[2] ^ state[10],
        state[3] ^ state[11],
        state[4] ^ state[12],
        state[5] ^ state[13],
        state[6] ^ state[14],
        state[7] ^ state[15],
    ]
}

/// Single-chunk (<= 1024 B) scalar GPR compression, fastest single-chunk path on AArch64
/// where 1-cycle integer ADD/EOR/ROR beats 128-bit vector latency for a single serial chain.
#[inline(always)]
pub(crate) fn hash_single_chunk_scalar(
    key: &[u32; 8],
    input: &[u8],
    chunk_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    let root_flag = if is_root { ROOT } else { 0 };
    let len = input.len();
    if len <= 64 {
        let f = flags | CHUNK_START | CHUNK_END | root_flag;
        let cv = if len == 64 {
            let blk: &[u8; 64] = input.try_into().unwrap();
            compress_cv_scalar(key, blk, chunk_counter, 64, f)
        } else if len == 32 {
            let blk: &[u8; 32] = input.try_into().unwrap();
            compress_cv_scalar_32b(key, blk, chunk_counter, f)
        } else {
            let mut last = [0u8; 64];
            last[..len].copy_from_slice(input);
            compress_cv_scalar(key, &last, chunk_counter, len as u32, f)
        };
        return le_bytes_from_words_32(&cv);
    }

    let mut cv = *key;
    let full_before_last = (len - 1) / 64;
    for b in 0..full_before_last {
        let blk: &[u8; 64] = input[b * 64..(b + 1) * 64].try_into().unwrap();
        let bf = if b == 0 { flags | CHUNK_START } else { flags };
        cv = compress_cv_scalar(&cv, blk, chunk_counter, 64, bf);
    }

    let rem = &input[full_before_last * 64..];
    let last_flags = flags | CHUNK_END | root_flag;
    cv = if rem.len() == 64 {
        let blk: &[u8; 64] = rem.try_into().unwrap();
        compress_cv_scalar(&cv, blk, chunk_counter, 64, last_flags)
    } else {
        let mut last = [0u8; 64];
        last[..rem.len()].copy_from_slice(rem);
        compress_cv_scalar(&cv, &last, chunk_counter, rem.len() as u32, last_flags)
    };
    le_bytes_from_words_32(&cv)
}

#[inline(always)]
fn round_u32x4_portable<S: Simd>(
    simd: S,
    r0: &mut S::U32x4,
    r1: &mut S::U32x4,
    r2: &mut S::U32x4,
    r3: &mut S::U32x4,
    b: [S::U32x4; 4],
) {
    // Add the message word to r0 before r1 so r0 + b[k] overlaps with r1's prior rotation.
    // Keep r1 unrotated across the diagonal step because r1 finishes last in each half-round.
    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[0]), *r1);
    *r3 = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(*r3, *r0));
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(*r1, *r2));
    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[1]), *r1);
    *r3 = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(*r3, *r0));
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(*r1, *r2));

    *r0 = simd.u32x4_shuffle::<0x93>(*r0);
    *r3 = simd.u32x4_shuffle::<0x4E>(*r3);
    *r2 = simd.u32x4_shuffle::<0x39>(*r2);

    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[2]), *r1);
    *r3 = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(*r3, *r0));
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(*r1, *r2));
    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[3]), *r1);
    *r3 = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(*r3, *r0));
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(*r1, *r2));

    *r0 = simd.u32x4_shuffle::<0x39>(*r0);
    *r3 = simd.u32x4_shuffle::<0x4E>(*r3);
    *r2 = simd.u32x4_shuffle::<0x93>(*r2);
}

#[inline(always)]
fn round_u32x4_arm_v9<S: ArmV9>(
    simd: S,
    r0: &mut S::U32x4,
    r1: &mut S::U32x4,
    r2: &mut S::U32x4,
    r3: &mut S::U32x4,
    b: [S::U32x4; 4],
) {
    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[0]), *r1);
    *r3 = simd.u32x4_xor_rotate_right::<16>(*r3, *r0);
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_xor_rotate_right::<12>(*r1, *r2);
    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[1]), *r1);
    *r3 = simd.u32x4_xor_rotate_right::<8>(*r3, *r0);
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_xor_rotate_right::<7>(*r1, *r2);

    *r0 = simd.u32x4_shuffle::<0x93>(*r0);
    *r3 = simd.u32x4_shuffle::<0x4E>(*r3);
    *r2 = simd.u32x4_shuffle::<0x39>(*r2);

    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[2]), *r1);
    *r3 = simd.u32x4_xor_rotate_right::<16>(*r3, *r0);
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_xor_rotate_right::<12>(*r1, *r2);
    *r0 = simd.u32x4_add(simd.u32x4_add(*r0, b[3]), *r1);
    *r3 = simd.u32x4_xor_rotate_right::<8>(*r3, *r0);
    *r2 = simd.u32x4_add(*r2, *r3);
    *r1 = simd.u32x4_xor_rotate_right::<7>(*r1, *r2);

    *r0 = simd.u32x4_shuffle::<0x39>(*r0);
    *r3 = simd.u32x4_shuffle::<0x4E>(*r3);
    *r2 = simd.u32x4_shuffle::<0x93>(*r2);
}

#[inline(always)]
fn permute_u32x4_msg<S: Simd>(simd: S, b: &mut [S::U32x4; 4]) {
    let u01 = simd.u32x4_unzip_hi(b[0], b[1]);
    let nb0 = simd.u32x4_blend::<0b1000>(
        simd.u32x4_shuffle::<0x38>(u01),
        simd.u32x4_align::<3>(b[0], b[0]),
    );
    let t1 = simd.u32x4_shuffle::<0x0F>(b[0]);
    let t2 = simd.u32x4_shuffle::<0xF0>(simd.u32x4_zip_hi(b[2], b[3]));
    let nb1 = simd.u32x4_blend::<0b1010>(t1, t2);
    let t3 = simd.u32x4_zip64_lo(b[3], b[1]);
    let t4 = simd.u32x4_blend::<0b1000>(t3, b[2]);
    let nb2 = simd.u32x4_shuffle::<0x78>(t4);
    let t5 = simd.u32x4_zip_hi(b[1], b[3]);
    let t6 = simd.u32x4_zip_lo(b[2], t5);
    let nb3 = simd.u32x4_shuffle::<0x1E>(t6);
    b[0] = nb0;
    b[1] = nb1;
    b[2] = nb2;
    b[3] = nb3;
}

/// Runs all 7 BLAKE3 rounds from (m0, m1, m2, m3) with the iterative message schedule
/// matching the r1-fixed diagonal layout.
macro_rules! run_u32x4_7_rounds {
    ($round_fn:ident, $simd:expr, $r0:expr, $r1:expr, $r2:expr, $r3:expr, $m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
        let mut b = [
            $simd.u32x4_unzip_lo($m0, $m1),
            $simd.u32x4_unzip_hi($m0, $m1),
            $simd.u32x4_shuffle::<0x93>($simd.u32x4_unzip_lo($m2, $m3)),
            $simd.u32x4_shuffle::<0x93>($simd.u32x4_unzip_hi($m2, $m3)),
        ];
        for r in 0..7 {
            $round_fn($simd, $r0, $r1, $r2, $r3, b);
            if r < 6 {
                permute_u32x4_msg($simd, &mut b);
            }
        }
    }};
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_block_u32x4_r3<S: Simd>(
    simd: S,
    cv0: S::U32x4,
    cv1: S::U32x4,
    iv0: S::U32x4,
    m0: S::U32x4,
    m1: S::U32x4,
    m2: S::U32x4,
    m3: S::U32x4,
    r3_init: S::U32x4,
) -> (S::U32x4, S::U32x4) {
    let mut r0 = cv0;
    let mut r1 = cv1;
    let mut r2 = iv0;
    let mut r3 = r3_init;
    run_u32x4_7_rounds!(
        round_u32x4_portable,
        simd,
        &mut r0,
        &mut r1,
        &mut r2,
        &mut r3,
        m0,
        m1,
        m2,
        m3
    );
    (simd.u32x4_xor(r0, r2), simd.u32x4_xor(r1, r3))
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_block_u32x4_vecs<S: Simd>(
    simd: S,
    cv0: S::U32x4,
    cv1: S::U32x4,
    iv0: S::U32x4,
    m0: S::U32x4,
    m1: S::U32x4,
    m2: S::U32x4,
    m3: S::U32x4,
    counter: u64,
    block_len: u32,
    flags: u32,
) -> (S::U32x4, S::U32x4) {
    let r3 = simd.u32x4_load(&[counter as u32, (counter >> 32) as u32, block_len, flags]);
    compress_block_u32x4_r3(simd, cv0, cv1, iv0, m0, m1, m2, m3, r3)
}

/// Compresses one 64-byte block into the 8-word chaining value kept in (cv0, cv1).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_block_u32x4<S: Simd>(
    simd: S,
    cv0: S::U32x4,
    cv1: S::U32x4,
    iv0: S::U32x4,
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> (S::U32x4, S::U32x4) {
    let m0 = simd.u32x4_load_le(&block[0..16]);
    let m1 = simd.u32x4_load_le(&block[16..32]);
    let m2 = simd.u32x4_load_le(&block[32..48]);
    let m3 = simd.u32x4_load_le(&block[48..64]);
    compress_block_u32x4_vecs(
        simd, cv0, cv1, iv0, m0, m1, m2, m3, counter, block_len, flags,
    )
}

#[inline(always)]
fn load_u32x4_msg<S: Simd>(simd: S, block: &[u8; 64]) -> [S::U32x4; 4] {
    let m0 = simd.u32x4_load_le(&block[0..16]);
    let m1 = simd.u32x4_load_le(&block[16..32]);
    let m2 = simd.u32x4_load_le(&block[32..48]);
    let m3 = simd.u32x4_load_le(&block[48..64]);
    [
        simd.u32x4_unzip_lo(m0, m1),
        simd.u32x4_unzip_hi(m0, m1),
        simd.u32x4_shuffle::<0x93>(simd.u32x4_unzip_lo(m2, m3)),
        simd.u32x4_shuffle::<0x93>(simd.u32x4_unzip_hi(m2, m3)),
    ]
}

/// Compresses two independent 64-byte blocks as interleaved 128-bit row-wise NEON streams.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_2_interleaved_u32x4_neon<S: Neon>(
    simd: S,
    cva0: S::U32x4,
    cva1: S::U32x4,
    cvb0: S::U32x4,
    cvb1: S::U32x4,
    iv0: S::U32x4,
    r3_a: S::U32x4,
    r3_b: S::U32x4,
    blk_a: &[u8; 64],
    blk_b: &[u8; 64],
) -> (S::U32x4, S::U32x4, S::U32x4, S::U32x4) {
    let mut ba = load_u32x4_msg(simd, blk_a);
    let mut bb = load_u32x4_msg(simd, blk_b);
    let mut ra0 = simd.u32x4_add(cva0, ba[0]);
    let mut ra1 = cva1;
    let mut ra2 = iv0;
    let mut ra3 = r3_a;
    let mut rb0 = simd.u32x4_add(cvb0, bb[0]);
    let mut rb1 = cvb1;
    let mut rb2 = iv0;
    let mut rb3 = r3_b;
    for r in 0..7 {
        ra0 = simd.u32x4_add(ra0, ra1);
        rb0 = simd.u32x4_add(rb0, rb1);
        ra3 = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(ra3, ra0));
        rb3 = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(rb3, rb0));
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra0 = simd.u32x4_add(ra0, ba[1]);
        rb0 = simd.u32x4_add(rb0, bb[1]);
        ra1 = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(ra1, ra2));
        rb1 = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(rb1, rb2));
        ra0 = simd.u32x4_add(ra0, ra1);
        rb0 = simd.u32x4_add(rb0, rb1);
        ra3 = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(ra3, ra0));
        rb3 = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(rb3, rb0));
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra1 = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(ra1, ra2));
        rb1 = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(rb1, rb2));

        ra0 = simd.u32x4_shuffle::<0x93>(ra0);
        rb0 = simd.u32x4_shuffle::<0x93>(rb0);
        ra3 = simd.u32x4_shuffle::<0x4E>(ra3);
        rb3 = simd.u32x4_shuffle::<0x4E>(rb3);
        ra2 = simd.u32x4_shuffle::<0x39>(ra2);
        rb2 = simd.u32x4_shuffle::<0x39>(rb2);

        ra0 = simd.u32x4_add(simd.u32x4_add(ra0, ba[2]), ra1);
        rb0 = simd.u32x4_add(simd.u32x4_add(rb0, bb[2]), rb1);
        ra3 = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(ra3, ra0));
        rb3 = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(rb3, rb0));
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra0 = simd.u32x4_add(ra0, ba[3]);
        rb0 = simd.u32x4_add(rb0, bb[3]);
        ra1 = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(ra1, ra2));
        rb1 = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(rb1, rb2));
        ra0 = simd.u32x4_add(ra0, ra1);
        rb0 = simd.u32x4_add(rb0, rb1);
        ra3 = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(ra3, ra0));
        rb3 = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(rb3, rb0));
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra1 = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(ra1, ra2));
        rb1 = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(rb1, rb2));

        ra0 = simd.u32x4_shuffle::<0x39>(ra0);
        rb0 = simd.u32x4_shuffle::<0x39>(rb0);
        ra3 = simd.u32x4_shuffle::<0x4E>(ra3);
        rb3 = simd.u32x4_shuffle::<0x4E>(rb3);
        ra2 = simd.u32x4_shuffle::<0x93>(ra2);
        rb2 = simd.u32x4_shuffle::<0x93>(rb2);

        if r < 6 {
            permute_u32x4_msg(simd, &mut ba);
            permute_u32x4_msg(simd, &mut bb);
            ra0 = simd.u32x4_add(ra0, ba[0]);
            rb0 = simd.u32x4_add(rb0, bb[0]);
        }
    }
    (
        simd.u32x4_xor(ra0, ra2),
        simd.u32x4_xor(ra1, ra3),
        simd.u32x4_xor(rb0, rb2),
        simd.u32x4_xor(rb1, rb3),
    )
}

/// Compresses two independent 64-byte blocks as interleaved 128-bit ArmV9 SVE2 XAR streams.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_2_interleaved_u32x4_arm_v9<S: ArmV9>(
    simd: S,
    cva0: S::U32x4,
    cva1: S::U32x4,
    cvb0: S::U32x4,
    cvb1: S::U32x4,
    iv0: S::U32x4,
    r3_a: S::U32x4,
    r3_b: S::U32x4,
    blk_a: &[u8; 64],
    blk_b: &[u8; 64],
) -> (S::U32x4, S::U32x4, S::U32x4, S::U32x4) {
    let mut ba = load_u32x4_msg(simd, blk_a);
    let mut bb = load_u32x4_msg(simd, blk_b);
    let mut ra0 = simd.u32x4_add(cva0, ba[0]);
    let mut ra1 = cva1;
    let mut ra2 = iv0;
    let mut ra3 = r3_a;
    let mut rb0 = simd.u32x4_add(cvb0, bb[0]);
    let mut rb1 = cvb1;
    let mut rb2 = iv0;
    let mut rb3 = r3_b;
    for r in 0..7 {
        ra0 = simd.u32x4_add(ra0, ra1);
        rb0 = simd.u32x4_add(rb0, rb1);
        ra3 = simd.u32x4_xor_rotate_right::<16>(ra3, ra0);
        rb3 = simd.u32x4_xor_rotate_right::<16>(rb3, rb0);
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra0 = simd.u32x4_add(ra0, ba[1]);
        rb0 = simd.u32x4_add(rb0, bb[1]);
        ra1 = simd.u32x4_xor_rotate_right::<12>(ra1, ra2);
        rb1 = simd.u32x4_xor_rotate_right::<12>(rb1, rb2);
        ra0 = simd.u32x4_add(ra0, ra1);
        rb0 = simd.u32x4_add(rb0, rb1);
        ra3 = simd.u32x4_xor_rotate_right::<8>(ra3, ra0);
        rb3 = simd.u32x4_xor_rotate_right::<8>(rb3, rb0);
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra1 = simd.u32x4_xor_rotate_right::<7>(ra1, ra2);
        rb1 = simd.u32x4_xor_rotate_right::<7>(rb1, rb2);

        ra0 = simd.u32x4_shuffle::<0x93>(ra0);
        rb0 = simd.u32x4_shuffle::<0x93>(rb0);
        ra3 = simd.u32x4_shuffle::<0x4E>(ra3);
        rb3 = simd.u32x4_shuffle::<0x4E>(rb3);
        ra2 = simd.u32x4_shuffle::<0x39>(ra2);
        rb2 = simd.u32x4_shuffle::<0x39>(rb2);

        ra0 = simd.u32x4_add(simd.u32x4_add(ra0, ba[2]), ra1);
        rb0 = simd.u32x4_add(simd.u32x4_add(rb0, bb[2]), rb1);
        ra3 = simd.u32x4_xor_rotate_right::<16>(ra3, ra0);
        rb3 = simd.u32x4_xor_rotate_right::<16>(rb3, rb0);
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra0 = simd.u32x4_add(ra0, ba[3]);
        rb0 = simd.u32x4_add(rb0, bb[3]);
        ra1 = simd.u32x4_xor_rotate_right::<12>(ra1, ra2);
        rb1 = simd.u32x4_xor_rotate_right::<12>(rb1, rb2);
        ra0 = simd.u32x4_add(ra0, ra1);
        rb0 = simd.u32x4_add(rb0, rb1);
        ra3 = simd.u32x4_xor_rotate_right::<8>(ra3, ra0);
        rb3 = simd.u32x4_xor_rotate_right::<8>(rb3, rb0);
        ra2 = simd.u32x4_add(ra2, ra3);
        rb2 = simd.u32x4_add(rb2, rb3);
        ra1 = simd.u32x4_xor_rotate_right::<7>(ra1, ra2);
        rb1 = simd.u32x4_xor_rotate_right::<7>(rb1, rb2);

        ra0 = simd.u32x4_shuffle::<0x39>(ra0);
        rb0 = simd.u32x4_shuffle::<0x39>(rb0);
        ra3 = simd.u32x4_shuffle::<0x4E>(ra3);
        rb3 = simd.u32x4_shuffle::<0x4E>(rb3);
        ra2 = simd.u32x4_shuffle::<0x93>(ra2);
        rb2 = simd.u32x4_shuffle::<0x93>(rb2);

        if r < 6 {
            permute_u32x4_msg(simd, &mut ba);
            permute_u32x4_msg(simd, &mut bb);
            ra0 = simd.u32x4_add(ra0, ba[0]);
            rb0 = simd.u32x4_add(rb0, bb[0]);
        }
    }
    (
        simd.u32x4_xor(ra0, ra2),
        simd.u32x4_xor(ra1, ra3),
        simd.u32x4_xor(rb0, rb2),
        simd.u32x4_xor(rb1, rb3),
    )
}

/// Full 64-byte block compression via 128-bit U32x4.
#[inline(always)]
pub(crate) fn compress_xof_u32x4<S: Simd>(
    simd: S,
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
    out: &mut [u8; 64],
) {
    let cv0 = simd.u32x4_load(&cv[0..4]);
    let cv1 = simd.u32x4_load(&cv[4..8]);
    let iv0 = simd.u32x4_load(&IV[0..4]);
    let m0 = simd.u32x4_load_le(&block[0..16]);
    let m1 = simd.u32x4_load_le(&block[16..32]);
    let m2 = simd.u32x4_load_le(&block[32..48]);
    let m3 = simd.u32x4_load_le(&block[48..64]);

    let mut r0 = cv0;
    let mut r1 = cv1;
    let mut r2 = iv0;
    let mut r3 = simd.u32x4_load(&[counter as u32, (counter >> 32) as u32, block_len, flags]);

    run_u32x4_7_rounds!(
        round_u32x4_portable,
        simd,
        &mut r0,
        &mut r1,
        &mut r2,
        &mut r3,
        m0,
        m1,
        m2,
        m3
    );
    simd.u32x4_store_le(simd.u32x4_xor(r0, r2), &mut out[0..16]);
    simd.u32x4_store_le(simd.u32x4_xor(r1, r3), &mut out[16..32]);
    simd.u32x4_store_le(simd.u32x4_xor(r2, cv0), &mut out[32..48]);
    simd.u32x4_store_le(simd.u32x4_xor(r3, cv1), &mut out[48..64]);
}

/// Full 64-byte block compression via Armv9 SVE2 XAR.
#[inline(always)]
pub(crate) fn compress_xof_u32x4_arm_v9<S: ArmV9>(
    simd: S,
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
    out: &mut [u8; 64],
) {
    let cv0 = simd.u32x4_load(&cv[0..4]);
    let cv1 = simd.u32x4_load(&cv[4..8]);
    let iv0 = simd.u32x4_load(&IV[0..4]);
    let m0 = simd.u32x4_load_le(&block[0..16]);
    let m1 = simd.u32x4_load_le(&block[16..32]);
    let m2 = simd.u32x4_load_le(&block[32..48]);
    let m3 = simd.u32x4_load_le(&block[48..64]);

    let mut r0 = cv0;
    let mut r1 = cv1;
    let mut r2 = iv0;
    let mut r3 = simd.u32x4_load(&[counter as u32, (counter >> 32) as u32, block_len, flags]);

    run_u32x4_7_rounds!(
        round_u32x4_arm_v9,
        simd,
        &mut r0,
        &mut r1,
        &mut r2,
        &mut r3,
        m0,
        m1,
        m2,
        m3
    );
    simd.u32x4_store_le(simd.u32x4_xor(r0, r2), &mut out[0..16]);
    simd.u32x4_store_le(simd.u32x4_xor(r1, r3), &mut out[16..32]);
    simd.u32x4_store_le(simd.u32x4_xor(r2, cv0), &mut out[32..48]);
    simd.u32x4_store_le(simd.u32x4_xor(r3, cv1), &mut out[48..64]);
}

/// One-shot single-chunk (input.len() <= 1024) compression.
///
/// Uses zero-copy 128-bit U32x4 row-wise SIMD on x86-64 (avoiding stack copies and 4 KiB
/// store-forwarding aliasing on 32B/64B inputs), and integer GPR scalar compression on AArch64.
pub(crate) struct HashSingleChunkOp<'a> {
    pub key: &'a [u32; 8],
    pub input: &'a [u8],
    pub chunk_counter: u64,
    pub flags: u32,
    pub is_root: bool,
}

#[inline(always)]
fn pad_tail_block(tail: &[u8]) -> [u8; 64] {
    let mut last = [0u8; 64];
    last[..tail.len()].copy_from_slice(tail);
    last
}

#[inline(always)]
pub(crate) fn hash_single_chunk_u32x4<S: Simd>(
    simd: S,
    key: &[u32; 8],
    input: &[u8],
    chunk_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    let mut cv0 = simd.u32x4_load(&key[0..4]);
    let mut cv1 = simd.u32x4_load(&key[4..8]);
    let iv0 = simd.u32x4_load(&IV[0..4]);
    let root_flag = if is_root { ROOT } else { 0 };
    let len = input.len();
    let ctr_lo = chunk_counter as u32;
    let ctr_hi = (chunk_counter >> 32) as u32;

    if len <= 64 {
        let f = flags | CHUNK_START | CHUNK_END | root_flag;
        let (m0, m1, m2, m3, r3) = if len == 64 {
            (
                simd.u32x4_load_le(&input[0..16]),
                simd.u32x4_load_le(&input[16..32]),
                simd.u32x4_load_le(&input[32..48]),
                simd.u32x4_load_le(&input[48..64]),
                simd.u32x4_load(&[ctr_lo, ctr_hi, 64, f]),
            )
        } else if len == 32 {
            let zero = simd.u32x4_load(&[0u32; 4]);
            (
                simd.u32x4_load_le(&input[0..16]),
                simd.u32x4_load_le(&input[16..32]),
                zero,
                zero,
                simd.u32x4_load(&[ctr_lo, ctr_hi, 32, f]),
            )
        } else {
            let last = pad_tail_block(input);
            (
                simd.u32x4_load_le(&last[0..16]),
                simd.u32x4_load_le(&last[16..32]),
                simd.u32x4_load_le(&last[32..48]),
                simd.u32x4_load_le(&last[48..64]),
                simd.u32x4_load(&[ctr_lo, ctr_hi, len as u32, f]),
            )
        };
        let (o0, o1) = compress_block_u32x4_r3(simd, cv0, cv1, iv0, m0, m1, m2, m3, r3);
        let mut out = [0u8; 32];
        simd.u32x4_store_le(o0, &mut out[0..16]);
        simd.u32x4_store_le(o1, &mut out[16..32]);
        return out;
    }

    let (full_blocks, tail) = input.as_chunks::<64>();
    let r3_start = simd.u32x4_load(&[ctr_lo, ctr_hi, 64, flags | CHUNK_START]);
    let r3_mid = simd.u32x4_load(&[ctr_lo, ctr_hi, 64, flags]);
    let last_flags = flags | CHUNK_END | root_flag;

    if tail.is_empty() {
        let last_idx = full_blocks.len() - 1;
        let r3_last = simd.u32x4_load(&[ctr_lo, ctr_hi, 64, last_flags]);
        let mut r3 = r3_start;
        for (i, blk) in full_blocks.iter().enumerate() {
            if i == last_idx {
                r3 = r3_last;
            }
            let m0 = simd.u32x4_load_le(&blk[0..16]);
            let m1 = simd.u32x4_load_le(&blk[16..32]);
            let m2 = simd.u32x4_load_le(&blk[32..48]);
            let m3 = simd.u32x4_load_le(&blk[48..64]);
            (cv0, cv1) = compress_block_u32x4_r3(simd, cv0, cv1, iv0, m0, m1, m2, m3, r3);
            r3 = r3_mid;
        }
    } else {
        let mut r3 = r3_start;
        for blk in full_blocks {
            let m0 = simd.u32x4_load_le(&blk[0..16]);
            let m1 = simd.u32x4_load_le(&blk[16..32]);
            let m2 = simd.u32x4_load_le(&blk[32..48]);
            let m3 = simd.u32x4_load_le(&blk[48..64]);
            (cv0, cv1) = compress_block_u32x4_r3(simd, cv0, cv1, iv0, m0, m1, m2, m3, r3);
            r3 = r3_mid;
        }
        let last = pad_tail_block(tail);
        let r3_last = simd.u32x4_load(&[ctr_lo, ctr_hi, tail.len() as u32, last_flags]);
        (cv0, cv1) = compress_block_u32x4_r3(
            simd,
            cv0,
            cv1,
            iv0,
            simd.u32x4_load_le(&last[0..16]),
            simd.u32x4_load_le(&last[16..32]),
            simd.u32x4_load_le(&last[32..48]),
            simd.u32x4_load_le(&last[48..64]),
            r3_last,
        );
    }
    let mut out = [0u8; 32];
    simd.u32x4_store_le(cv0, &mut out[0..16]);
    simd.u32x4_store_le(cv1, &mut out[16..32]);
    out
}

impl<S: Simd> Operation<S> for HashSingleChunkOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        hash_single_chunk_u32x4(
            simd,
            self.key,
            self.input,
            self.chunk_counter,
            self.flags,
            self.is_root,
        )
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        hash_single_chunk_scalar(
            self.key,
            self.input,
            self.chunk_counter,
            self.flags,
            self.is_root,
        )
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        hash_single_chunk_scalar(
            self.key,
            self.input,
            self.chunk_counter,
            self.flags,
            self.is_root,
        )
    }
}

/// Specialized multi-block aligned single-chunk root hash (2..=16 full 64-byte blocks,
/// key == IV, counter == 0, flags == 0, is_root == true) with zero tail-padding buffers
/// and zero memcpy/memset calls.
pub(crate) struct HashSingleChunkBlocksRootOp<'a> {
    pub blocks: &'a [[u8; 64]],
}

impl<S: Simd> Operation<S> for HashSingleChunkBlocksRootOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let mut cv0 = iv0;
        let mut cv1 = simd.u32x4_load(&IV[4..8]);
        let last = self.blocks.len() - 1;
        // Keep the first six rounds in a compact single-branch rolled loop so the block body
        // stays op-cache-resident instead of unrolling all seven rounds.
        let six = core::hint::black_box(6usize).max(1);
        for (idx, blk) in self.blocks.iter().enumerate() {
            let bf = if idx == 0 { CHUNK_START } else { 0 }
                | if idx == last { CHUNK_END | ROOT } else { 0 };
            let m0 = simd.u32x4_load_le(&blk[0..16]);
            let m1 = simd.u32x4_load_le(&blk[16..32]);
            let m2 = simd.u32x4_load_le(&blk[32..48]);
            let m3 = simd.u32x4_load_le(&blk[48..64]);
            let mut b = [
                simd.u32x4_unzip_lo(m0, m1),
                simd.u32x4_unzip_hi(m0, m1),
                simd.u32x4_shuffle::<0x93>(simd.u32x4_unzip_lo(m2, m3)),
                simd.u32x4_shuffle::<0x93>(simd.u32x4_unzip_hi(m2, m3)),
            ];
            let mut r0 = cv0;
            let mut r1 = cv1;
            let mut r2 = iv0;
            let mut r3 = simd.u32x4_load(&[0, 0, 64, bf]);
            for _ in 0..six {
                round_u32x4_portable(simd, &mut r0, &mut r1, &mut r2, &mut r3, b);
                permute_u32x4_msg(simd, &mut b);
            }
            round_u32x4_portable(simd, &mut r0, &mut r1, &mut r2, &mut r3, b);
            cv0 = simd.u32x4_xor(r0, r2);
            cv1 = simd.u32x4_xor(r1, r3);
        }
        let mut out = [0u8; 32];
        simd.u32x4_store_le(cv0, &mut out[0..16]);
        simd.u32x4_store_le(cv1, &mut out[16..32]);
        out
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        hash_single_chunk_scalar(&IV, self.blocks.as_flattened(), 0, 0, true)
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        hash_single_chunk_scalar(&IV, self.blocks.as_flattened(), 0, 0, true)
    }
}

/// Specialized single-chunk root hash (key == IV, counter == 0, flags == 0, is_root == true)
/// so LLVM constant-folds IV[0..4] + IV[4..8] and eliminates key/counter/flag branches.
pub(crate) struct HashSingleChunkRootOp<'a> {
    pub input: &'a [u8],
}

impl<S: Simd> Operation<S> for HashSingleChunkRootOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        hash_single_chunk_u32x4(simd, &IV, self.input, 0, 0, true)
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        hash_single_chunk_scalar(&IV, self.input, 0, 0, true)
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        hash_single_chunk_scalar(&IV, self.input, 0, 0, true)
    }
}

/// Compresses a single 64-byte block (parent node or <=64-byte root leaf) with counter 0.
pub(crate) struct CompressBlockOp<'a> {
    pub key: &'a [u32; 8],
    pub block: &'a [u8; 64],
    pub block_len: u32,
    pub flags: u32,
}

impl<S: Simd> Operation<S> for CompressBlockOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let cv0 = simd.u32x4_load(&self.key[0..4]);
        let cv1 = simd.u32x4_load(&self.key[4..8]);
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let (o0, o1) = compress_block_u32x4(
            simd,
            cv0,
            cv1,
            iv0,
            self.block,
            0,
            self.block_len,
            self.flags,
        );
        let mut out = [0u8; 32];
        simd.u32x4_store_le(o0, &mut out[0..16]);
        simd.u32x4_store_le(o1, &mut out[16..32]);
        out
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        le_bytes_from_words_32(&compress_cv_scalar(
            self.key,
            self.block,
            0,
            self.block_len,
            self.flags,
        ))
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        le_bytes_from_words_32(&compress_cv_scalar(
            self.key,
            self.block,
            0,
            self.block_len,
            self.flags,
        ))
    }
}

/// Compresses a single 64-byte root block (key == IV, counter == 0, len == 64) with
/// compile-time constant folding and zero length branches.
pub(crate) struct CompressBlock64RootOp<'a> {
    pub block: &'a [u8; 64],
}

impl<S: Simd> Operation<S> for CompressBlock64RootOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let cv0 = simd.u32x4_load(&IV[0..4]);
        let cv1 = simd.u32x4_load(&IV[4..8]);
        let (o0, o1) = compress_block_u32x4(
            simd,
            cv0,
            cv1,
            cv0,
            self.block,
            0,
            64,
            CHUNK_START | CHUNK_END | ROOT,
        );
        let mut out = [0u8; 32];
        simd.u32x4_store_le(o0, &mut out[0..16]);
        simd.u32x4_store_le(o1, &mut out[16..32]);
        out
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        le_bytes_from_words_32(&compress_cv_scalar(
            &IV,
            self.block,
            0,
            64,
            CHUNK_START | CHUNK_END | ROOT,
        ))
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        le_bytes_from_words_32(&compress_cv_scalar(
            &IV,
            self.block,
            0,
            64,
            CHUNK_START | CHUNK_END | ROOT,
        ))
    }
}

/// Compresses two 32-byte slices directly into a standard root hash without copying to a stack block.
pub(crate) struct CompressPairRootOp<'a> {
    pub left: &'a [u8; 32],
    pub right: &'a [u8; 32],
}

impl<S: Simd> Operation<S> for CompressPairRootOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let cv0 = simd.u32x4_load(&IV[0..4]);
        let cv1 = simd.u32x4_load(&IV[4..8]);
        let m0 = simd.u32x4_load_le(&self.left[0..16]);
        let m1 = simd.u32x4_load_le(&self.left[16..32]);
        let m2 = simd.u32x4_load_le(&self.right[0..16]);
        let m3 = simd.u32x4_load_le(&self.right[16..32]);
        let (o0, o1) = compress_block_u32x4_vecs(
            simd,
            cv0,
            cv1,
            cv0,
            m0,
            m1,
            m2,
            m3,
            0,
            64,
            CHUNK_START | CHUNK_END | ROOT,
        );
        let mut out = [0u8; 32];
        simd.u32x4_store_le(o0, &mut out[0..16]);
        simd.u32x4_store_le(o1, &mut out[16..32]);
        out
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        let mut blk = [0u8; 64];
        blk[..32].copy_from_slice(self.left);
        blk[32..64].copy_from_slice(self.right);
        le_bytes_from_words_32(&compress_cv_scalar(
            &IV,
            &blk,
            0,
            64,
            CHUNK_START | CHUNK_END | ROOT,
        ))
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        let mut blk = [0u8; 64];
        blk[..32].copy_from_slice(self.left);
        blk[32..64].copy_from_slice(self.right);
        le_bytes_from_words_32(&compress_cv_scalar(
            &IV,
            &blk,
            0,
            64,
            CHUNK_START | CHUNK_END | ROOT,
        ))
    }
}

/// Compresses a two-block (65..=128 byte) standard unkeyed root message (such as a 72-byte
/// MMR internal node) in one dispatch without loop overhead.
pub(crate) struct CompressRoot2BlocksOp<'a> {
    pub block0: &'a [u8; 64],
    pub block1: &'a [u8; 64],
    pub block1_len: u32,
}

impl<S: Simd> Operation<S> for CompressRoot2BlocksOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let cv0 = simd.u32x4_load(&IV[0..4]);
        let cv1 = simd.u32x4_load(&IV[4..8]);
        let iv0 = cv0;
        let (cv0, cv1) = compress_block_u32x4(simd, cv0, cv1, iv0, self.block0, 0, 64, CHUNK_START);
        let (o0, o1) = compress_block_u32x4(
            simd,
            cv0,
            cv1,
            iv0,
            self.block1,
            0,
            self.block1_len,
            CHUNK_END | ROOT,
        );
        let mut out = [0u8; 32];
        simd.u32x4_store_le(o0, &mut out[0..16]);
        simd.u32x4_store_le(o1, &mut out[16..32]);
        out
    }

    #[inline(always)]
    fn neon(self, _simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        let cv = compress_cv_scalar(&IV, self.block0, 0, 64, CHUNK_START);
        let out = compress_cv_scalar(&cv, self.block1, 0, self.block1_len, CHUNK_END | ROOT);
        le_bytes_from_words_32(&out)
    }

    #[inline(always)]
    fn arm_v9(self, _simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        let cv = compress_cv_scalar(&IV, self.block0, 0, 64, CHUNK_START);
        let out = compress_cv_scalar(&cv, self.block1, 0, self.block1_len, CHUNK_END | ROOT);
        le_bytes_from_words_32(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends;
    use commonware_invariants::minifuzz;

    #[test]
    fn all_profiles_agree_on_single_and_two_block_ops() {
        let block0: [u8; 64] = core::array::from_fn(|i| (i * 13 + 5) as u8);
        let mut block1 = [0u8; 64];
        block1[..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

        for block_len in [36u32, 40, 64] {
            let mut blk = [0u8; 64];
            blk[..block_len as usize].copy_from_slice(&block0[..block_len as usize]);
            struct RunBlock([u8; 64], u32);
            impl<S: Simd> Operation<S> for &RunBlock {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(CompressBlockOp {
                        key: &IV,
                        block: &self.0,
                        block_len: self.1,
                        flags: CHUNK_START | CHUNK_END | ROOT,
                    })
                }
            }
            let got = backends::run!(&RunBlock(blk, block_len));
            assert_eq!(got, *blake3::hash(&blk[..block_len as usize]).as_bytes());
        }

        // CompressBlock64RootOp
        struct RunBlock64([u8; 64]);
        impl<S: Simd> Operation<S> for &RunBlock64 {
            type Output = [u8; 32];
            fn portable(self, simd: S) -> [u8; 32] {
                simd.execute(CompressBlock64RootOp { block: &self.0 })
            }
        }
        assert_eq!(
            backends::run!(&RunBlock64(block0)),
            *blake3::hash(&block0).as_bytes()
        );

        // CompressRoot2BlocksOp
        struct RunTwoBlock([u8; 64], [u8; 64], u32);
        impl<S: Simd> Operation<S> for &RunTwoBlock {
            type Output = [u8; 32];
            fn portable(self, simd: S) -> [u8; 32] {
                simd.execute(CompressRoot2BlocksOp {
                    block0: &self.0,
                    block1: &self.1,
                    block1_len: self.2,
                })
            }
        }
        let mut msg72 = [0u8; 72];
        msg72[..64].copy_from_slice(&block0);
        msg72[64..72].copy_from_slice(&block1[..8]);
        assert_eq!(
            backends::run!(&RunTwoBlock(block0, block1, 8)),
            *blake3::hash(&msg72).as_bytes()
        );

        // CompressPairRootOp
        let left: [u8; 32] = block0[..32].try_into().unwrap();
        let right: [u8; 32] = block0[32..64].try_into().unwrap();
        struct RunPair([u8; 32], [u8; 32]);
        impl<S: Simd> Operation<S> for &RunPair {
            type Output = [u8; 32];
            fn portable(self, simd: S) -> [u8; 32] {
                simd.execute(CompressPairRootOp {
                    left: &self.0,
                    right: &self.1,
                })
            }
        }
        assert_eq!(
            backends::run!(&RunPair(left, right)),
            *blake3::hash(&block0).as_bytes()
        );

        // HashSingleChunkOp & HashSingleChunkRootOp
        let mut buf = [0u8; 1024];
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(29) ^ 0x5a) as u8;
        }
        for len in [0usize, 1, 32, 40, 64, 65, 256, 1024] {
            struct RunChunk<'a>(&'a [u8], u64, bool);
            impl<S: Simd> Operation<S> for &RunChunk<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(HashSingleChunkOp {
                        key: &IV,
                        input: self.0,
                        chunk_counter: self.1,
                        flags: 0,
                        is_root: self.2,
                    })
                }
            }
            assert_eq!(
                backends::run!(&RunChunk(&buf[..len], 0, true)),
                *blake3::hash(&buf[..len]).as_bytes()
            );
            backends::run!(&RunChunk(&buf[..len], (1u64 << 32) + 7, false));

            struct RunRoot<'a>(&'a [u8]);
            impl<S: Simd> Operation<S> for &RunRoot<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(HashSingleChunkRootOp { input: self.0 })
                }
            }
            assert_eq!(
                backends::run!(&RunRoot(&buf[..len])),
                *blake3::hash(&buf[..len]).as_bytes()
            );
        }

        // HashSingleChunkBlocksRootOp
        let blocks: [[u8; 64]; 16] =
            core::array::from_fn(|b| core::array::from_fn(|i| ((b * 64 + i) * 31 + 7) as u8));
        for n_blocks in [2usize, 4, 16] {
            struct RunBlocks<'a>(&'a [[u8; 64]]);
            impl<S: Simd> Operation<S> for &RunBlocks<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(HashSingleChunkBlocksRootOp { blocks: self.0 })
                }
            }
            let got = backends::run!(&RunBlocks(&blocks[..n_blocks]));
            assert_eq!(
                got,
                *blake3::hash(blocks[..n_blocks].as_flattened()).as_bytes()
            );
        }
    }

    #[test]
    fn minifuzz_single_chunk_ops() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(128)
            .test(|u| {
                let len = u.int_in_range(0usize..=1024)?;
                let data = u.bytes(len)?;
                struct RunRoot<'a>(&'a [u8]);
                impl<S: Simd> Operation<S> for &RunRoot<'_> {
                    type Output = [u8; 32];
                    fn portable(self, simd: S) -> [u8; 32] {
                        simd.execute(HashSingleChunkRootOp { input: self.0 })
                    }
                }
                assert_eq!(
                    backends::run!(&RunRoot(data)),
                    *blake3::hash(data).as_bytes()
                );
                if len == 64 {
                    let block: &[u8; 64] = data.try_into().unwrap();
                    struct Run64<'a>(&'a [u8; 64]);
                    impl<S: Simd> Operation<S> for &Run64<'_> {
                        type Output = [u8; 32];
                        fn portable(self, simd: S) -> [u8; 32] {
                            simd.execute(CompressBlock64RootOp { block: self.0 })
                        }
                    }
                    assert_eq!(
                        backends::run!(&Run64(block)),
                        *blake3::hash(data).as_bytes()
                    );
                }
                Ok(())
            });
    }
}
