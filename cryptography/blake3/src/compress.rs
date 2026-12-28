//! Scalar and row-wise SIMD compression for individual BLAKE3 blocks and chunks.

use commonware_simd::{ArmV9, Neon, Operation, Simd};

/// Initial chaining value for unkeyed hashing and context key derivation.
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

/// Marks the first block of a chunk.
pub(crate) const CHUNK_START: u32 = 1 << 0;

/// Marks the last block of a chunk.
pub(crate) const CHUNK_END: u32 = 1 << 1;

/// Identifies a block made from two child chaining values.
pub(crate) const PARENT: u32 = 1 << 2;

/// Marks a compression that produces root output bytes.
pub(crate) const ROOT: u32 = 1 << 3;

/// Selects keyed hashing.
pub(crate) const KEYED_HASH: u32 = 1 << 4;

/// Selects the context string stage of key derivation.
pub(crate) const DERIVE_KEY_CONTEXT: u32 = 1 << 5;

/// Selects the key material stage of key derivation.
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

/// Compresses up to one chunk (1024 bytes) with scalar integer operations.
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

/// Compresses two independent 64-byte blocks as interleaved 128-bit rows.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress_2_interleaved_u32x4<S: Simd>(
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

/// Interleaves two independent 64-byte blocks with Armv9 SVE2 XAR.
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

/// Hashes one chunk of up to 1024 bytes. The x86 path works on rows of four words. Arm uses scalar
/// arithmetic for the serial chain of blocks.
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
}

/// Hashes an unkeyed root chunk of 2 to 16 full blocks. No block needs padding.
pub(crate) struct HashSingleChunkBlocksRootOp<'a> {
    pub blocks: &'a [[u8; 64]],
}

/// Returns `count` (at least 1) through an optimization barrier to keep short round loops rolled.
#[inline(always)]
fn keep_rolled(count: usize) -> usize {
    core::hint::black_box(count).max(1)
}

// Keep the first six rounds in a loop when a single stream remains.
#[inline(always)]
fn full_block<S: Simd>(
    simd: S,
    mut r0: S::U32x4,
    mut r1: S::U32x4,
    mut r2: S::U32x4,
    block: &[u8; 64],
    mut r3: S::U32x4,
    six: usize,
) -> (S::U32x4, S::U32x4) {
    let mut words = load_u32x4_msg(simd, block);
    for _ in 0..six {
        round_u32x4_portable(simd, &mut r0, &mut r1, &mut r2, &mut r3, words);
        permute_u32x4_msg(simd, &mut words);
    }
    round_u32x4_portable(simd, &mut r0, &mut r1, &mut r2, &mut r3, words);
    (simd.u32x4_xor(r0, r2), simd.u32x4_xor(r1, r3))
}

#[inline(always)]
fn parent_block<S: Simd>(
    simd: S,
    left: (S::U32x4, S::U32x4),
    right: (S::U32x4, S::U32x4),
) -> [u8; 64] {
    let mut pair = [0; 64];
    simd.u32x4_store_le(left.0, &mut pair);
    simd.u32x4_store_le(left.1, &mut pair[16..]);
    simd.u32x4_store_le(right.0, &mut pair[32..]);
    simd.u32x4_store_le(right.1, &mut pair[48..]);
    pair
}

/// Hashes a full chunk and a nonempty right child of at most one chunk.
///
/// ```text
/// left    [ paired blocks ][ remaining blocks ] --+
///                                                 +-- parent
/// right   [ paired blocks ] ----------------------+
/// ```
#[inline(always)]
pub(super) fn two_chunks<S: Simd>(
    simd: S,
    key: &[u32; 8],
    input: &[u8],
    base: u64,
    flags: u32,
    root: bool,
) -> [u8; 32] {
    // Reserve the last right block even when it needs no padding.
    let (left, right) = input.split_at(crate::CHUNK_LEN);
    let left = left.as_chunks::<64>().0;
    let end = (right.len() - 1) / 64;
    let (blocks, tail) = right.split_at(64 * end);
    let blocks = blocks.as_chunks::<64>().0;
    let padded = pad_tail_block(tail);

    // Advance both chains until the right child finishes.
    let iv = simd.u32x4_load(&IV);
    let key0 = simd.u32x4_load(key);
    let key1 = simd.u32x4_load(&key[4..]);
    let (mut l0, mut l1, mut r0, mut r1) = (key0, key1, key0, key1);
    let other = base + 1;
    for i in 0..=end {
        let common = flags | if i == 0 { CHUNK_START } else { 0 };
        let left_flags = common | if i + 1 == left.len() { CHUNK_END } else { 0 };
        let (block, len, right_flags) = if i < end {
            (&blocks[i], 64, common)
        } else {
            (&padded, tail.len() as u32, common | CHUNK_END)
        };
        let a = simd.u32x4_load(&[base as u32, (base >> 32) as u32, 64, left_flags]);
        let b = simd.u32x4_load(&[other as u32, (other >> 32) as u32, len, right_flags]);
        (l0, l1, r0, r1) =
            compress_2_interleaved_u32x4(simd, l0, l1, r0, r1, iv, a, b, &left[i], block);
    }

    // Finish the left child when the right one used fewer blocks.
    let six = keep_rolled(6);
    for (i, block) in left.iter().enumerate().skip(end + 1) {
        let fl = flags | if i == left.len() - 1 { CHUNK_END } else { 0 };
        let info = simd.u32x4_load(&[base as u32, (base >> 32) as u32, 64, fl]);
        (l0, l1) = full_block(simd, l0, l1, iv, block, info, six);
    }

    // Merge the two chaining values at parent counter zero.
    let pair = parent_block(simd, (l0, l1), (r0, r1));
    let info = simd.u32x4_load(&[0, 0, 64, flags | PARENT | if root { ROOT } else { 0 }]);
    let (a, b) = full_block(simd, key0, key1, iv, &pair, info, six);
    let mut out = [0; 32];
    simd.u32x4_store_le(a, &mut out);
    simd.u32x4_store_le(b, &mut out[16..]);
    out
}

/// Returns the two children of a three-chunk root. The chunk counters start at zero.
///
/// ```text
///     chunk 0 ---+
///                +-- parent --+
///     chunk 1 ---+            +-- root
///     chunk 2 ----------------+
/// ```
#[inline(always)]
pub(super) fn three_chunks<S: Simd>(simd: S, key: &[u32; 8], input: &[u8], flags: u32) -> [u8; 64] {
    // Only the third chunk can end before its sixteenth block.
    let (both, last) = input.split_at(2 * crate::CHUNK_LEN);
    let blocks = both.as_chunks::<64>().0;
    let end = (last.len() - 1) / 64;
    let (prefix, tail) = last.split_at(64 * end);
    let padded = pad_tail_block(tail);
    let prefix = prefix.as_chunks::<64>().0;

    // Interleave three independent rows until the third child finishes.
    let k0 = simd.u32x4_load(key);
    let k1 = simd.u32x4_load(&key[4..]);
    let iv = simd.u32x4_load(&IV);
    let mut lo = [k0; 3];
    let mut hi = [k1; 3];
    let seven = keep_rolled(7);
    for i in 0..=end {
        let common = flags | if i == 0 { CHUNK_START } else { 0 };
        let left = common | if i == 15 { CHUNK_END } else { 0 };
        let (block, len, right) = if i < end {
            (&prefix[i], 64, common)
        } else {
            (&padded, tail.len() as u32, common | CHUNK_END)
        };
        let mut v = [iv; 3];
        let mut info = [
            simd.u32x4_load(&[0, 0, 64, left]),
            simd.u32x4_load(&[1, 0, 64, left]),
            simd.u32x4_load(&[2, 0, len, right]),
        ];
        let mut words = [
            load_u32x4_msg(simd, &blocks[i]),
            load_u32x4_msg(simd, &blocks[16 + i]),
            load_u32x4_msg(simd, block),
        ];
        for r in 0..seven {
            for j in 0..3 {
                round_u32x4_portable(
                    simd,
                    &mut lo[j],
                    &mut hi[j],
                    &mut v[j],
                    &mut info[j],
                    words[j],
                );
            }
            if r < 6 {
                for word in &mut words {
                    permute_u32x4_msg(simd, word);
                }
            }
        }
        for j in 0..3 {
            lo[j] = simd.u32x4_xor(lo[j], v[j]);
            hi[j] = simd.u32x4_xor(hi[j], info[j]);
        }
    }

    // Finish the two full chunks together.
    for i in end + 1..16 {
        let f = flags | if i == 15 { CHUNK_END } else { 0 };
        let a = simd.u32x4_load(&[0, 0, 64, f]);
        let b = simd.u32x4_load(&[1, 0, 64, f]);
        (lo[0], hi[0], lo[1], hi[1]) = compress_2_interleaved_u32x4(
            simd,
            lo[0],
            hi[0],
            lo[1],
            hi[1],
            iv,
            a,
            b,
            &blocks[i],
            &blocks[i + 16],
        );
    }

    // Only the caller's final merge sets ROOT.
    let pair = parent_block(simd, (lo[0], hi[0]), (lo[1], hi[1]));
    let info = simd.u32x4_load(&[0, 0, 64, flags | PARENT]);
    let left = full_block(simd, k0, k1, iv, &pair, info, keep_rolled(6));
    parent_block(simd, left, (lo[2], hi[2]))
}

impl<S: Simd> Operation<S> for HashSingleChunkBlocksRootOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let mut cv0 = iv0;
        let mut cv1 = simd.u32x4_load(&IV[4..8]);
        let last = self.blocks.len() - 1;

        // Keep the loop body rolled across the first six rounds; the seventh skips message
        // permutation.
        let six = keep_rolled(6);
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
}

/// Hashes a single unkeyed root chunk with the initial chaining value and counter fixed.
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
}

/// Hashes one full 64-byte block as an unkeyed root.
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
}

/// Hashes the concatenation of two 32-byte slices as an unkeyed root.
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
}

/// Hashes an unkeyed root of 65 to 128 bytes in one dispatch.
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_invariants::minifuzz;
    use commonware_simd::check_dispatch;
    use core::array;

    #[test]
    fn all_profiles_agree_on_single_and_two_block_ops() {
        // Use a full block followed by an eight-byte tail for the two-block case.
        let block0: [u8; 64] = array::from_fn(|i| (i * 13 + 5) as u8);
        let mut block1 = [0u8; 64];
        block1[..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

        // For a partial block, the length must exclude the zero padding.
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
            let got = check_dispatch(&RunBlock(blk, block_len));
            assert_eq!(got, *blake3::hash(&blk[..block_len as usize]).as_bytes());
        }

        // A full block needs no padding.
        struct RunBlock64([u8; 64]);
        impl<S: Simd> Operation<S> for &RunBlock64 {
            type Output = [u8; 32];
            fn portable(self, simd: S) -> [u8; 32] {
                simd.execute(CompressBlock64RootOp { block: &self.0 })
            }
        }
        assert_eq!(
            check_dispatch(&RunBlock64(block0)),
            *blake3::hash(&block0).as_bytes()
        );

        // Vary the length of the second block independently of the first.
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
            check_dispatch(&RunTwoBlock(block0, block1, 8)),
            *blake3::hash(&msg72).as_bytes()
        );

        // Two contiguous digests form one root block.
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
            check_dispatch(&RunPair(left, right)),
            *blake3::hash(&block0).as_bytes()
        );

        // The general and unkeyed root paths must agree on a single chunk.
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
                check_dispatch(&RunChunk(&buf[..len], 0, true)),
                *blake3::hash(&buf[..len]).as_bytes()
            );
            check_dispatch(&RunChunk(&buf[..len], (1u64 << 32) + 7, false));

            // Check the dedicated root operation against the same input.
            struct RunRoot<'a>(&'a [u8]);
            impl<S: Simd> Operation<S> for &RunRoot<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(HashSingleChunkRootOp { input: self.0 })
                }
            }
            assert_eq!(
                check_dispatch(&RunRoot(&buf[..len])),
                *blake3::hash(&buf[..len]).as_bytes()
            );
        }

        // Exercise full-block roots up to the chunk limit.
        let blocks: [[u8; 64]; 16] =
            array::from_fn(|b| array::from_fn(|i| ((b * 64 + i) * 31 + 7) as u8));
        for n_blocks in [2usize, 4, 16] {
            struct RunBlocks<'a>(&'a [[u8; 64]]);
            impl<S: Simd> Operation<S> for &RunBlocks<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(HashSingleChunkBlocksRootOp { blocks: self.0 })
                }
            }
            let got = check_dispatch(&RunBlocks(&blocks[..n_blocks]));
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
                // Draw any input that fits in one chunk, including an empty message.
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
                    check_dispatch(&RunRoot(data)),
                    *blake3::hash(data).as_bytes()
                );

                // An exact block also exercises the fixed-length compression path.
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
                        check_dispatch(&Run64(block)),
                        *blake3::hash(data).as_bytes()
                    );
                }
                Ok(())
            });
    }
}
