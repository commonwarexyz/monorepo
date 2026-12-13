//! Multi-lane BLAKE3, SHA-256, and SHA3-256 kernels for WOTS+C built on `commonware-simd`.
//!
//! All kernels are generic over `commonware_simd::Simd`, automatically dispatching
//! to 16-lane AVX-512, 8-lane AVX2, 4-lane SVE2/NEON (or 8/4/2-lane `u64` for SHA3-256), and
//! scalar fallbacks.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
#[cfg(feature = "std")]
use std::vec::Vec;

/// Maximum digest/node byte width `n` across all WOTS+C parameter sets (256-bit = 32 B).
pub(crate) const MAX_N: usize = 32;

/// Maximum `u32` lane count across all `commonware-simd` backends.
const MAX_U32_LANES: usize = 16;

/// Maximum `u64` lane count across all `commonware-simd` backends.
const MAX_U64_LANES: usize = 8;

/// One chain advancement job for cross-chain or cross-signature SIMD batching.
#[derive(Clone, Copy, Debug)]
pub struct ChainJob {
    /// Per-chain 32-byte tweak key `K_chain[i]`.
    pub(crate) key: [u8; 32],
    /// Current chain node value (first `n` bytes active); updated in place.
    pub(crate) val: [u8; MAX_N],
    /// Starting chain position `pos` (advances `pos, pos+1, ..., pos+steps-1`).
    pub(crate) start_pos: u32,
    /// Number of chain steps to execute.
    pub(crate) steps: u32,
}

/// Evaluates whether the `n`-byte digest (encoding `l` digits of width `w`, plus any forced
/// trailing zero bits) satisfies the target sum.
#[inline(always)]
pub(crate) fn digits_sum_matches(digest: &[u8], n: usize, w: usize, target_sum: u32) -> bool {
    let mut sum = 0u32;
    if w == 16 {
        for &b in &digest[..n] {
            sum += u32::from(b & 0x0f) + u32::from(b >> 4);
        }
    } else if w == 512 {
        debug_assert_eq!(n, 16);
        let w0 = u32::from_le_bytes(digest[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(digest[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(digest[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(digest[12..16].try_into().unwrap());
        if (w3 >> 30) != 0 {
            return false;
        }
        sum = (w0 & 0x1ff)
            + ((w0 >> 9) & 0x1ff)
            + ((w0 >> 18) & 0x1ff)
            + (((w0 >> 27) | (w1 << 5)) & 0x1ff)
            + ((w1 >> 4) & 0x1ff)
            + ((w1 >> 13) & 0x1ff)
            + ((w1 >> 22) & 0x1ff)
            + (((w1 >> 31) | (w2 << 1)) & 0x1ff)
            + ((w2 >> 8) & 0x1ff)
            + ((w2 >> 17) & 0x1ff)
            + (((w2 >> 26) | (w3 << 6)) & 0x1ff)
            + ((w3 >> 3) & 0x1ff)
            + ((w3 >> 12) & 0x1ff)
            + ((w3 >> 21) & 0x1ff);
    } else {
        for &b in &digest[..n] {
            sum += u32::from(b);
        }
    }
    sum == target_sum
}

/// Extracts the `l` WOTS+C digits from an `n`-byte digest into `out[..l]`.
///
/// Returns `None` when `w == 512` and the two forced trailing zero bits (bits 126..128) are
/// nonzero.
#[inline]
pub(crate) fn extract_digits(digest: &[u8], n: usize, w: usize, out: &mut [u16]) -> Option<u32> {
    let mut sum = 0u32;
    if w == 16 {
        for (i, &b) in digest[..n].iter().enumerate() {
            let lo = u16::from(b & 0x0f);
            let hi = u16::from(b >> 4);
            out[2 * i] = lo;
            out[2 * i + 1] = hi;
            sum += u32::from(lo) + u32::from(hi);
        }
    } else if w == 512 {
        debug_assert_eq!(n, 16);
        let w0 = u32::from_le_bytes(digest[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(digest[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(digest[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(digest[12..16].try_into().unwrap());
        if (w3 >> 30) != 0 {
            return None;
        }
        let raw = [
            w0 & 0x1ff,
            (w0 >> 9) & 0x1ff,
            (w0 >> 18) & 0x1ff,
            ((w0 >> 27) | (w1 << 5)) & 0x1ff,
            (w1 >> 4) & 0x1ff,
            (w1 >> 13) & 0x1ff,
            (w1 >> 22) & 0x1ff,
            ((w1 >> 31) | (w2 << 1)) & 0x1ff,
            (w2 >> 8) & 0x1ff,
            (w2 >> 17) & 0x1ff,
            ((w2 >> 26) | (w3 << 6)) & 0x1ff,
            (w3 >> 3) & 0x1ff,
            (w3 >> 12) & 0x1ff,
            (w3 >> 21) & 0x1ff,
        ];
        for (i, d) in raw.into_iter().enumerate() {
            out[i] = d as u16;
            sum += d;
        }
    } else {
        for (i, &b) in digest[..n].iter().enumerate() {
            let d = u16::from(b);
            out[i] = d;
            sum += u32::from(d);
        }
    }
    Some(sum)
}

// ============================================================================
// BLAKE3 multi-lane kernels (keyed zero-prefix single-block + hoisted-R0 grind)
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const B3_FLAG_CHUNK_START: u32 = 1;
const B3_FLAG_CHUNK_END: u32 = 2;
const B3_FLAG_ROOT: u32 = 8;
const B3_FLAG_KEYED_HASH: u32 = 16;

const B3_SCHED: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn b3_g_portable<S: Simd>(
    simd: S,
    v: &mut [S::U32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: S::U32,
    my: S::U32,
) {
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), mx);
    v[d] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d], v[a]));
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b], v[c]));
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), my);
    v[d] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d], v[a]));
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b], v[c]));
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn b3_g_arm_v9<S: ArmV9>(
    simd: S,
    v: &mut [S::U32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: S::U32,
    my: S::U32,
) {
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), mx);
    v[d] = simd.u32_xor_rotate_right::<16>(v[d], v[a]);
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_xor_rotate_right::<12>(v[b], v[c]);
    v[a] = simd.u32_add(simd.u32_add(v[a], v[b]), my);
    v[d] = simd.u32_xor_rotate_right::<8>(v[d], v[a]);
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_xor_rotate_right::<7>(v[b], v[c]);
}

#[inline(always)]
fn b3_compress_portable<S: Simd>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 8],
    m: &[S::U32; 16],
    blk_len: u32,
    flags: u32,
) {
    let zero = simd.u32_splat(0);
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        zero,
        zero,
        simd.u32_splat(blk_len),
        simd.u32_splat(flags),
    ];
    for s in &B3_SCHED {
        b3_g_portable(simd, &mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b3_g_portable(simd, &mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b3_g_portable(simd, &mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b3_g_portable(simd, &mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b3_g_portable(simd, &mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b3_g_portable(simd, &mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b3_g_portable(simd, &mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b3_g_portable(simd, &mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn b3_compress_arm_v9<S: ArmV9>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 8],
    m: &[S::U32; 16],
    blk_len: u32,
    flags: u32,
) {
    let zero = simd.u32_splat(0);
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        zero,
        zero,
        simd.u32_splat(blk_len),
        simd.u32_splat(flags),
    ];
    for s in &B3_SCHED {
        b3_g_arm_v9(simd, &mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b3_g_arm_v9(simd, &mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b3_g_arm_v9(simd, &mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b3_g_arm_v9(simd, &mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b3_g_arm_v9(simd, &mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b3_g_arm_v9(simd, &mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b3_g_arm_v9(simd, &mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b3_g_arm_v9(simd, &mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

/// Scalar BLAKE3 keyed zero-prefix chain step:
/// `blake3::keyed_hash(key, [0u8; 60 - n] || val[..n] || pos_le[4])[..n]` (exact 64-byte block).
///
/// Putting the zero prefix at words `0..(15 - n/4)` keeps Round 0 column mixing independent of
/// `val` and `pos` in the multi-lane SIMD path while matching `blake3::keyed_hash` bit-for-bit.
#[cfg(test)]
#[inline]
pub(crate) fn blake3_chain_step_scalar(
    key: &[u8; 32],
    val: &[u8],
    pos: u32,
    n: usize,
    out: &mut [u8],
) {
    let mut block = [0u8; 64];
    let val_off = 60 - n;
    block[val_off..60].copy_from_slice(&val[..n]);
    block[60..64].copy_from_slice(&pos.to_le_bytes());
    let h = blake3::keyed_hash(key, &block);
    out[..n].copy_from_slice(&h.as_bytes()[..n]);
}

/// Scalar BLAKE3 keyed zero-prefix wide-XOF salt hash.
///
/// One 64-byte root XOF compression of `[0u8; 64 - n] || salt[..n - 4] || block_ctr_le`
/// produces 4 disjoint 16-byte candidates when `n == 16` (`block_ctr = ctr >> 2`,
/// `offset = (ctr & 3) * 16`) or 2 disjoint `n`-byte candidates when `n > 16`
/// (`block_ctr = ctr >> 1`, `offset = (ctr & 1) * 32`). The mapping is bijective on `u32`
/// and verification still performs a single BLAKE3 root compression.
#[inline]
pub(crate) fn blake3_salt_hash_scalar(base_key: &[u8; 32], salt: &[u8], n: usize, out: &mut [u8]) {
    let ctr = u32::from_le_bytes(salt[n - 4..n].try_into().unwrap());
    let (block_ctr, offset) = if n == 16 {
        (ctr >> 2, ((ctr & 3) as usize) * 16)
    } else {
        (ctr >> 1, ((ctr & 1) as usize) * 32)
    };
    let mut block = [0u8; 64];
    block[64 - n..60].copy_from_slice(&salt[..n - 4]);
    block[60..64].copy_from_slice(&block_ctr.to_le_bytes());
    let mut xof = [0u8; 64];
    blake3::Hasher::new_keyed(base_key)
        .update(&block)
        .finalize_xof()
        .fill(&mut xof);
    out[..n].copy_from_slice(&xof[offset..offset + n]);
}

/// Precomputes the BLAKE3 Round 0 column-mix state (first 4 G calls) when `m[0..8] == 0`.
///
/// For any 64-byte keyed block with `m[0..8] == 0` (true for every `n <= 32` salt hash and
/// `n <= 28` chain step; for `n = 32` chain steps `m[0..7] == 0` and `m[7] = val[0..4]`),
/// the 4 column quarter-rounds of Round 0 depend ONLY on `key` and the constants.
#[inline(always)]
fn b3_hoisted_r0_columns<S: Simd>(simd: S, key: &[S::U32; 8], iv: &[S::U32; 8]) -> [S::U32; 16] {
    let zero = simd.u32_splat(0);
    let flags = B3_FLAG_KEYED_HASH | B3_FLAG_CHUNK_START | B3_FLAG_CHUNK_END | B3_FLAG_ROOT;
    let mut v = [
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        zero,
        zero,
        simd.u32_splat(64),
        simd.u32_splat(flags),
    ];
    b3_g_portable(simd, &mut v, 0, 4, 8, 12, zero, zero);
    b3_g_portable(simd, &mut v, 1, 5, 9, 13, zero, zero);
    b3_g_portable(simd, &mut v, 2, 6, 10, 14, zero, zero);
    b3_g_portable(simd, &mut v, 3, 7, 11, 15, zero, zero);
    v
}

#[inline(always)]
fn b3_hoisted_r0_columns_arm_v9<S: ArmV9>(
    simd: S,
    key: &[S::U32; 8],
    iv: &[S::U32; 8],
) -> [S::U32; 16] {
    let zero = simd.u32_splat(0);
    let flags = B3_FLAG_KEYED_HASH | B3_FLAG_CHUNK_START | B3_FLAG_CHUNK_END | B3_FLAG_ROOT;
    let mut v = [
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        iv[0],
        iv[1],
        iv[2],
        iv[3],
        zero,
        zero,
        simd.u32_splat(64),
        simd.u32_splat(flags),
    ];
    b3_g_arm_v9(simd, &mut v, 0, 4, 8, 12, zero, zero);
    b3_g_arm_v9(simd, &mut v, 1, 5, 9, 13, zero, zero);
    b3_g_arm_v9(simd, &mut v, 2, 6, 10, 14, zero, zero);
    b3_g_arm_v9(simd, &mut v, 3, 7, 11, 15, zero, zero);
    v
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn b3_g_opt_portable<S: Simd>(
    simd: S,
    v: &mut [S::U32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: Option<S::U32>,
    my: Option<S::U32>,
) {
    let ab = simd.u32_add(v[a], v[b]);
    v[a] = if let Some(x) = mx {
        simd.u32_add(ab, x)
    } else {
        ab
    };
    v[d] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d], v[a]));
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b], v[c]));
    let ab = simd.u32_add(v[a], v[b]);
    v[a] = if let Some(y) = my {
        simd.u32_add(ab, y)
    } else {
        ab
    };
    v[d] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d], v[a]));
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b], v[c]));
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn b3_g_opt_arm_v9<S: ArmV9>(
    simd: S,
    v: &mut [S::U32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: Option<S::U32>,
    my: Option<S::U32>,
) {
    let ab = simd.u32_add(v[a], v[b]);
    v[a] = if let Some(x) = mx {
        simd.u32_add(ab, x)
    } else {
        ab
    };
    v[d] = simd.u32_xor_rotate_right::<16>(v[d], v[a]);
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_xor_rotate_right::<12>(v[b], v[c]);
    let ab = simd.u32_add(v[a], v[b]);
    v[a] = if let Some(y) = my {
        simd.u32_add(ab, y)
    } else {
        ab
    };
    v[d] = simd.u32_xor_rotate_right::<8>(v[d], v[a]);
    v[c] = simd.u32_add(v[c], v[d]);
    v[b] = simd.u32_xor_rotate_right::<7>(v[b], v[c]);
}

/// Unrolls Rounds 0-diag..6 starting from hoisted Round-0 column state, omitting every
/// message addition for zero-prefix words `0..NZ` at compile time.
macro_rules! b3_sparse_rounds {
    ($g:ident, $simd:ident, $v:ident, $m:ident, $nz:expr) => {{
        #[inline(always)]
        const fn pick<T: Copy, const NZ: usize>(m: &[T; 16], idx: usize) -> Option<T> {
            if idx >= NZ { Some(m[idx]) } else { None }
        }
        $g(
            $simd,
            &mut $v,
            0,
            5,
            10,
            15,
            pick::<_, $nz>($m, 8),
            pick::<_, $nz>($m, 9),
        );
        $g(
            $simd,
            &mut $v,
            1,
            6,
            11,
            12,
            pick::<_, $nz>($m, 10),
            pick::<_, $nz>($m, 11),
        );
        $g(
            $simd,
            &mut $v,
            2,
            7,
            8,
            13,
            pick::<_, $nz>($m, 12),
            pick::<_, $nz>($m, 13),
        );
        $g(
            $simd,
            &mut $v,
            3,
            4,
            9,
            14,
            pick::<_, $nz>($m, 14),
            pick::<_, $nz>($m, 15),
        );
        macro_rules! one_round {
            ($r:expr) => {
                $g(
                    $simd,
                    &mut $v,
                    0,
                    4,
                    8,
                    12,
                    pick::<_, $nz>($m, B3_SCHED[$r][0]),
                    pick::<_, $nz>($m, B3_SCHED[$r][1]),
                );
                $g(
                    $simd,
                    &mut $v,
                    1,
                    5,
                    9,
                    13,
                    pick::<_, $nz>($m, B3_SCHED[$r][2]),
                    pick::<_, $nz>($m, B3_SCHED[$r][3]),
                );
                $g(
                    $simd,
                    &mut $v,
                    2,
                    6,
                    10,
                    14,
                    pick::<_, $nz>($m, B3_SCHED[$r][4]),
                    pick::<_, $nz>($m, B3_SCHED[$r][5]),
                );
                $g(
                    $simd,
                    &mut $v,
                    3,
                    7,
                    11,
                    15,
                    pick::<_, $nz>($m, B3_SCHED[$r][6]),
                    pick::<_, $nz>($m, B3_SCHED[$r][7]),
                );
                $g(
                    $simd,
                    &mut $v,
                    0,
                    5,
                    10,
                    15,
                    pick::<_, $nz>($m, B3_SCHED[$r][8]),
                    pick::<_, $nz>($m, B3_SCHED[$r][9]),
                );
                $g(
                    $simd,
                    &mut $v,
                    1,
                    6,
                    11,
                    12,
                    pick::<_, $nz>($m, B3_SCHED[$r][10]),
                    pick::<_, $nz>($m, B3_SCHED[$r][11]),
                );
                $g(
                    $simd,
                    &mut $v,
                    2,
                    7,
                    8,
                    13,
                    pick::<_, $nz>($m, B3_SCHED[$r][12]),
                    pick::<_, $nz>($m, B3_SCHED[$r][13]),
                );
                $g(
                    $simd,
                    &mut $v,
                    3,
                    4,
                    9,
                    14,
                    pick::<_, $nz>($m, B3_SCHED[$r][14]),
                    pick::<_, $nz>($m, B3_SCHED[$r][15]),
                );
            };
        }
        one_round!(1);
        one_round!(2);
        one_round!(3);
        one_round!(4);
        one_round!(5);
        one_round!(6);
    }};
}

#[inline(always)]
fn b3_compress_from_r0_portable<S: Simd, const NZ: usize>(
    simd: S,
    r0_cols: &[S::U32; 16],
    m: &[S::U32; 16],
    out_words: usize,
) -> [S::U32; 8] {
    let mut v = *r0_cols;
    b3_sparse_rounds!(b3_g_opt_portable, simd, v, m, NZ);
    let zero = simd.u32_splat(0);
    let mut cv = [zero; 8];
    for i in 0..out_words {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
    cv
}

#[inline(always)]
fn b3_compress_from_r0_arm_v9<S: ArmV9, const NZ: usize>(
    simd: S,
    r0_cols: &[S::U32; 16],
    m: &[S::U32; 16],
    out_words: usize,
) -> [S::U32; 8] {
    let mut v = *r0_cols;
    b3_sparse_rounds!(b3_g_opt_arm_v9, simd, v, m, NZ);
    let zero = simd.u32_splat(0);
    let mut cv = [zero; 8];
    for i in 0..out_words {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
    cv
}

#[inline(always)]
fn b3_compress_xof64_from_r0_portable<S: Simd, const NZ: usize>(
    simd: S,
    r0_cols: &[S::U32; 16],
    key: &[S::U32; 8],
    m: &[S::U32; 16],
) -> [S::U32; 16] {
    let mut v = *r0_cols;
    b3_sparse_rounds!(b3_g_opt_portable, simd, v, m, NZ);
    let mut out = [v[0]; 16];
    for i in 0..8 {
        out[i] = simd.u32_xor(v[i], v[i + 8]);
        out[i + 8] = simd.u32_xor(v[i + 8], key[i]);
    }
    out
}

#[inline(always)]
fn b3_compress_xof64_from_r0_arm_v9<S: ArmV9, const NZ: usize>(
    simd: S,
    r0_cols: &[S::U32; 16],
    key: &[S::U32; 8],
    m: &[S::U32; 16],
) -> [S::U32; 16] {
    let mut v = *r0_cols;
    b3_sparse_rounds!(b3_g_opt_arm_v9, simd, v, m, NZ);
    let mut out = [v[0]; 16];
    for i in 0..8 {
        out[i] = simd.u32_xor(v[i], v[i + 8]);
        out[i + 8] = simd.u32_xor(v[i + 8], key[i]);
    }
    out
}

/// Computes the per-lane WOTS+C residual `diff` in SIMD registers (`diff == 0` iff the
/// candidate satisfies both the target sum and any forced zero bits; `diff < 65_536`).
#[inline(always)]
fn simd_digit_diff<S: Simd>(simd: S, words: &[S::U32], w: usize, target_v: S::U32) -> S::U32 {
    if w == 512 {
        let m9 = simd.u32_splat(0x1FF);
        let d0 = simd.u32_and(words[0], m9);
        let d1 = simd.u32_and(simd.u32_shr::<9>(words[0]), m9);
        let d2 = simd.u32_and(simd.u32_shr::<18>(words[0]), m9);
        let d3 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<27>(words[0]), simd.u32_shl::<5>(words[1])),
            m9,
        );
        let d4 = simd.u32_and(simd.u32_shr::<4>(words[1]), m9);
        let d5 = simd.u32_and(simd.u32_shr::<13>(words[1]), m9);
        let d6 = simd.u32_and(simd.u32_shr::<22>(words[1]), m9);
        let d7 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<31>(words[1]), simd.u32_shl::<1>(words[2])),
            m9,
        );
        let d8 = simd.u32_and(simd.u32_shr::<8>(words[2]), m9);
        let d9 = simd.u32_and(simd.u32_shr::<17>(words[2]), m9);
        let d10 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<26>(words[2]), simd.u32_shl::<6>(words[3])),
            m9,
        );
        let d11 = simd.u32_and(simd.u32_shr::<3>(words[3]), m9);
        let d12 = simd.u32_and(simd.u32_shr::<12>(words[3]), m9);
        let d13 = simd.u32_and(simd.u32_shr::<21>(words[3]), m9);
        let sum = simd.u32_add(
            simd.u32_add(
                simd.u32_add(simd.u32_add(d0, d1), simd.u32_add(d2, d3)),
                simd.u32_add(simd.u32_add(d4, d5), simd.u32_add(d6, d7)),
            ),
            simd.u32_add(
                simd.u32_add(simd.u32_add(d8, d9), simd.u32_add(d10, d11)),
                simd.u32_add(d12, d13),
            ),
        );
        let top2 = simd.u32_shr::<30>(words[3]);
        return simd.u32_or(simd.u32_xor(sum, target_v), top2);
    }
    let mask_ff = simd.u32_splat(0x00FF_00FF);
    let mask_ffff = simd.u32_splat(0x0000_FFFF);
    let mut s_lo = simd.u32_splat(0);
    let mut s_hi = simd.u32_splat(0);
    if w == 16 {
        let mask_0f = simd.u32_splat(0x0F0F_0F0F);
        for &word in words {
            let b = simd.u32_add(
                simd.u32_and(word, mask_0f),
                simd.u32_and(simd.u32_shr::<4>(word), mask_0f),
            );
            s_lo = simd.u32_add(s_lo, simd.u32_and(b, mask_ff));
            s_hi = simd.u32_add(s_hi, simd.u32_and(simd.u32_shr::<8>(b), mask_ff));
        }
    } else {
        for &word in words {
            s_lo = simd.u32_add(s_lo, simd.u32_and(word, mask_ff));
            s_hi = simd.u32_add(s_hi, simd.u32_and(simd.u32_shr::<8>(word), mask_ff));
        }
    }
    let s = simd.u32_add(s_lo, s_hi);
    let sum = simd.u32_add(simd.u32_and(s, mask_ffff), simd.u32_shr::<16>(s));
    simd.u32_xor(sum, target_v)
}

/// Produces a byte mask that is nonzero iff any lane of `diff` equals zero
/// (every lane is strictly below `65_536`).
#[inline(always)]
fn simd_u16_zero_mask<S: Simd>(simd: S, diff: S::U32, hi_ff: S::U32, zero_u8: S::U8) -> S::U8 {
    let folded = simd.u32_or(simd.u32_or(diff, simd.u32_shr::<8>(diff)), hi_ff);
    simd.u8_eq(simd.u32_as_u8(folded), zero_u8)
}

struct Blake3GrindOp<'a> {
    base_key: &'a [u8; 32],
    salt_prefix: &'a [u8],
    n: usize,
    w: usize,
    target_sum: u32,
}

macro_rules! impl_blake3_grind_body {
    ($self:ident, $simd:ident, $r0_fn:ident, $xof_fn:ident) => {{
        let zero = $simd.u32_splat(0);
        let mut iv = [zero; 8];
        for i in 0..8 {
            iv[i] = $simd.u32_splat(BLAKE3_IV[i]);
        }
        let mut key = [zero; 8];
        for w in 0..8 {
            key[w] = $simd.u32_splat(u32::from_le_bytes(
                $self.base_key[w * 4..w * 4 + 4].try_into().unwrap(),
            ));
        }
        let r0_cols = $r0_fn($simd, &key, &iv);
        let target_v = $simd.u32_splat($self.target_sum);
        let hi_ff = $simd.u32_splat(0xFFFF_FF00);
        let zero_u8 = $simd.u8_splat(0);

        let mut m = [zero; 16];
        let salt_words = $self.n / 4;
        let salt_start_word = 16 - salt_words;
        for w in 0..salt_words - 1 {
            let off = w * 4;
            m[salt_start_word + w] = $simd.u32_splat(u32::from_le_bytes(
                $self.salt_prefix[off..off + 4].try_into().unwrap(),
            ));
        }

        let lanes = S::U32_LANES;
        let mut lane_offsets_arr = [0u32; MAX_U32_LANES];
        for (i, slot) in lane_offsets_arr.iter_mut().enumerate() {
            *slot = i as u32;
        }
        let lane_offsets = $simd.u32_load(&lane_offsets_arr);
        let mut block_ctr_base = 0u32;

        if $self.n == 16 {
            loop {
                m[15] = $simd.u32_add($simd.u32_splat(block_ctr_base), lane_offsets);
                let out = $xof_fn::<S, 12>($simd, &r0_cols, &key, &m);
                let d0 = simd_digit_diff($simd, &out[0..4], $self.w, target_v);
                let d1 = simd_digit_diff($simd, &out[4..8], $self.w, target_v);
                let d2 = simd_digit_diff($simd, &out[8..12], $self.w, target_v);
                let d3 = simd_digit_diff($simd, &out[12..16], $self.w, target_v);
                let any = $simd.u8_or(
                    $simd.u8_or(
                        simd_u16_zero_mask($simd, d0, hi_ff, zero_u8),
                        simd_u16_zero_mask($simd, d1, hi_ff, zero_u8),
                    ),
                    $simd.u8_or(
                        simd_u16_zero_mask($simd, d2, hi_ff, zero_u8),
                        simd_u16_zero_mask($simd, d3, hi_ff, zero_u8),
                    ),
                );
                if $simd.u8_any(any) {
                    let mut diffs = [[0u32; MAX_U32_LANES]; 4];
                    $simd.u32_store(d0, &mut diffs[0]);
                    $simd.u32_store(d1, &mut diffs[1]);
                    $simd.u32_store(d2, &mut diffs[2]);
                    $simd.u32_store(d3, &mut diffs[3]);
                    for lane in 0..lanes {
                        for (j, chunk_diffs) in diffs.iter().enumerate() {
                            if chunk_diffs[lane] == 0 {
                                let mut digest = [0u8; MAX_N];
                                let mut row = [0u32; MAX_U32_LANES];
                                let base_w = j * 4;
                                for w in 0..4 {
                                    $simd.u32_store(out[base_w + w], &mut row);
                                    digest[w * 4..w * 4 + 4]
                                        .copy_from_slice(&row[lane].to_le_bytes());
                                }
                                let ctr = ((block_ctr_base + lane as u32) << 2) | (j as u32);
                                return (ctr, digest);
                            }
                        }
                    }
                }
                block_ctr_base = block_ctr_base.wrapping_add(lanes as u32);
            }
        } else {
            let out_words_n = $self.n / 4;
            loop {
                m[15] = $simd.u32_add($simd.u32_splat(block_ctr_base), lane_offsets);
                let out = $xof_fn::<S, 8>($simd, &r0_cols, &key, &m);
                let d0 = simd_digit_diff($simd, &out[0..out_words_n], $self.w, target_v);
                let d1 = simd_digit_diff($simd, &out[8..8 + out_words_n], $self.w, target_v);
                let any = $simd.u8_or(
                    simd_u16_zero_mask($simd, d0, hi_ff, zero_u8),
                    simd_u16_zero_mask($simd, d1, hi_ff, zero_u8),
                );
                if $simd.u8_any(any) {
                    let mut diffs = [[0u32; MAX_U32_LANES]; 2];
                    $simd.u32_store(d0, &mut diffs[0]);
                    $simd.u32_store(d1, &mut diffs[1]);
                    for lane in 0..lanes {
                        for (j, chunk_diffs) in diffs.iter().enumerate() {
                            if chunk_diffs[lane] == 0 {
                                let mut digest = [0u8; MAX_N];
                                let mut row = [0u32; MAX_U32_LANES];
                                let base_w = j * 8;
                                for w in 0..out_words_n {
                                    $simd.u32_store(out[base_w + w], &mut row);
                                    digest[w * 4..w * 4 + 4]
                                        .copy_from_slice(&row[lane].to_le_bytes());
                                }
                                let ctr = ((block_ctr_base + lane as u32) << 1) | (j as u32);
                                return (ctr, digest);
                            }
                        }
                    }
                }
                block_ctr_base = block_ctr_base.wrapping_add(lanes as u32);
            }
        }
    }};
}

impl<S: Simd> Operation<S> for Blake3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        impl_blake3_grind_body!(
            self,
            simd,
            b3_hoisted_r0_columns,
            b3_compress_xof64_from_r0_portable
        )
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        impl_blake3_grind_body!(
            self,
            simd,
            b3_hoisted_r0_columns_arm_v9,
            b3_compress_xof64_from_r0_arm_v9
        )
    }
}

/// Grinds the 4-byte counter suffix of an `n`-byte salt using hoisted-R0 multi-lane BLAKE3.
///
/// Returns `(counter, matching_digest)`. Deterministic: always returns the smallest `counter`.
pub(crate) fn blake3_grind_salt(
    base_key: &[u8; 32],
    salt_prefix: &[u8],
    n: usize,
    w: usize,
    target_sum: u32,
) -> (u32, [u8; MAX_N]) {
    dispatch(Blake3GrindOp {
        base_key,
        salt_prefix,
        n,
        w,
        target_sum,
    })
}

/// Executes a batch of BLAKE3 chain jobs with hoisted Round-0 columns (`n <= 28`),
/// optionally recording every intermediate step into a compact step-major byte table
/// (`table[(step * total_jobs + job_idx) * n .. +n]`).
struct Blake3ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    /// Optional SoA u32 table of length `w * val_words * total_jobs`:
    /// word `w` of `(step, job)` lives at `tbl[(step * val_words + w) * total_jobs + job]`.
    table: Option<(&'a mut [u32], usize)>,
}

macro_rules! impl_blake3_chains_body {
    ($self:ident, $simd:ident, $r0_fn:ident, $from_r0_fn:ident, $full_fn:ident) => {{
        let zero = $simd.u32_splat(0);
        let mut iv = [zero; 8];
        for i in 0..8 {
            iv[i] = $simd.u32_splat(BLAKE3_IV[i]);
        }
        let flags = B3_FLAG_KEYED_HASH | B3_FLAG_CHUNK_START | B3_FLAG_CHUNK_END | B3_FLAG_ROOT;
        let one = $simd.u32_splat(1);
        let lanes = S::U32_LANES;
        let n = $self.n;
        let val_words = n / 4;
        let val_start = 15 - val_words;
        let can_hoist_r0 = n <= 28;

        let mut base = 0;
        while base < $self.jobs.len() {
            let active = lanes.min($self.jobs.len() - base);
            let mut key_w = [[0u32; MAX_U32_LANES]; 8];
            let mut val_w = [[0u32; MAX_U32_LANES]; 8];
            let mut pos_arr = [0u32; MAX_U32_LANES];
            let mut rem = [0u32; MAX_U32_LANES];
            let mut max_steps = 0u32;
            let mut min_steps = u32::MAX;

            let first_key = $self.jobs[base].key;
            let mut same_key = true;
            for lane in 1..active {
                if $self.jobs[base + lane].key != first_key {
                    same_key = false;
                    break;
                }
            }
            for lane in 0..active {
                let job = &$self.jobs[base + lane];
                if !same_key {
                    for w in 0..8 {
                        key_w[w][lane] =
                            u32::from_le_bytes(job.key[w * 4..w * 4 + 4].try_into().unwrap());
                    }
                }
                for w in 0..val_words {
                    val_w[w][lane] =
                        u32::from_le_bytes(job.val[w * 4..w * 4 + 4].try_into().unwrap());
                }
                pos_arr[lane] = job.start_pos;
                rem[lane] = job.steps;
                if job.steps > max_steps {
                    max_steps = job.steps;
                }
                if job.steps < min_steps {
                    min_steps = job.steps;
                }
            }

            let mut key_v = [zero; 8];
            if same_key {
                for w in 0..8 {
                    key_v[w] = $simd.u32_splat(u32::from_le_bytes(
                        first_key[w * 4..w * 4 + 4].try_into().unwrap(),
                    ));
                }
            } else {
                for w in 0..8 {
                    key_v[w] = $simd.u32_load(&key_w[w]);
                }
            }
            let r0_cols = if can_hoist_r0 {
                $r0_fn($simd, &key_v, &iv)
            } else {
                [zero; 16]
            };
            let mut cur_val = [zero; 8];
            for w in 0..val_words {
                cur_val[w] = $simd.u32_load(&val_w[w]);
            }
            let mut pos_v = $simd.u32_load(&pos_arr);
            if let Some((ref mut tbl, total_jobs)) = $self.table {
                for w in 0..val_words {
                    let row = w * total_jobs + base;
                    if active == lanes {
                        $simd.u32_store(cur_val[w], &mut tbl[row..row + lanes]);
                    } else {
                        tbl[row..row + active].copy_from_slice(&val_w[w][..active]);
                    }
                }
            }

            let mut m = [zero; 16];
            for step in 0..max_steps {
                m[val_start..(val_start + val_words)].copy_from_slice(&cur_val[..val_words]);
                m[15] = pos_v;

                let cv = if n == 16 {
                    $from_r0_fn::<S, 11>($simd, &r0_cols, &m, 4)
                } else if can_hoist_r0 {
                    $from_r0_fn::<S, 9>($simd, &r0_cols, &m, val_words)
                } else {
                    let mut cv = key_v;
                    $full_fn($simd, &mut cv, &iv, &m, 64, flags);
                    cv
                };

                if step < min_steps {
                    cur_val[..val_words].copy_from_slice(&cv[..val_words]);
                } else {
                    let mut mask_arr = [0u32; MAX_U32_LANES];
                    for lane in 0..active {
                        if step < rem[lane] {
                            mask_arr[lane] = u32::MAX;
                        }
                    }
                    let mask = $simd.u32_load(&mask_arr);
                    for w in 0..val_words {
                        cur_val[w] = $simd.u32_select(mask, cv[w], cur_val[w]);
                    }
                }
                pos_v = $simd.u32_add(pos_v, one);

                if let Some((ref mut tbl, total_jobs)) = $self.table {
                    let step_base = (step + 1) as usize * val_words;
                    if active == lanes {
                        for w in 0..val_words {
                            let row = (step_base + w) * total_jobs + base;
                            $simd.u32_store(cur_val[w], &mut tbl[row..row + lanes]);
                        }
                    } else {
                        let mut ow = [0u32; MAX_U32_LANES];
                        for w in 0..val_words {
                            $simd.u32_store(cur_val[w], &mut ow);
                            let row = (step_base + w) * total_jobs + base;
                            tbl[row..row + active].copy_from_slice(&ow[..active]);
                        }
                    }
                }
            }

            for w in 0..val_words {
                $simd.u32_store(cur_val[w], &mut val_w[w]);
            }
            for lane in 0..active {
                let job = &mut $self.jobs[base + lane];
                for w in 0..val_words {
                    job.val[w * 4..w * 4 + 4].copy_from_slice(&val_w[w][lane].to_le_bytes());
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
            base += lanes;
        }
    }};
}

impl<S: Simd> Operation<S> for Blake3ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        impl_blake3_chains_body!(
            self,
            simd,
            b3_hoisted_r0_columns,
            b3_compress_from_r0_portable,
            b3_compress_portable
        )
    }

    #[inline(always)]
    fn arm_v9(mut self, simd: S)
    where
        S: ArmV9,
    {
        impl_blake3_chains_body!(
            self,
            simd,
            b3_hoisted_r0_columns_arm_v9,
            b3_compress_from_r0_arm_v9,
            b3_compress_arm_v9
        )
    }
}

/// Runs BLAKE3 chain jobs in parallel; for non-uniform batches, sorts jobs by step count
/// descending so every SIMD wave groups equal-length chains together for high lane utilization.
pub(crate) fn blake3_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    if jobs.is_empty() {
        return;
    }
    let uniform = jobs.len() <= 1 || jobs.iter().all(|j| j.steps == jobs[0].steps);
    if table.is_some() || uniform {
        dispatch(Blake3ChainsOp { jobs, n, table });
        return;
    }
    if jobs.len() <= 32 {
        let len = jobs.len();
        let mut order = [0usize; 32];
        for (i, slot) in order.iter_mut().enumerate().take(len) {
            *slot = i;
        }
        order[..len].sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
        let mut sorted = [jobs[0]; 32];
        for i in 0..len {
            sorted[i] = jobs[order[i]];
        }
        dispatch(Blake3ChainsOp {
            jobs: &mut sorted[..len],
            n,
            table: None,
        });
        for i in 0..len {
            jobs[order[i]] = sorted[i];
        }
        return;
    }
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
    let mut sorted: Vec<ChainJob> = order.iter().map(|&idx| jobs[idx]).collect();
    dispatch(Blake3ChainsOp {
        jobs: &mut sorted,
        n,
        table: None,
    });
    for (pos, &orig_idx) in order.iter().enumerate() {
        jobs[orig_idx] = sorted[pos];
    }
}

// ============================================================================
// SHA-256 multi-lane kernels
// ============================================================================

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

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

#[inline(always)]
fn sha256_compress_lanes<S: Simd>(simd: S, h_in: &[S::U32; 8], w_in: &[S::U32; 16]) -> [S::U32; 8] {
    let mut w = *w_in;
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *h_in;

    for round in 0..64 {
        let wi = if round < 16 {
            w[round]
        } else {
            let w15 = w[(round + 1) & 15];
            let w2 = w[(round + 14) & 15];
            let s0 = simd.u32_xor(
                simd.u32_xor(
                    simd.u32_rotate_right::<7>(w15),
                    simd.u32_rotate_right::<18>(w15),
                ),
                simd.u32_shr::<3>(w15),
            );
            let s1 = simd.u32_xor(
                simd.u32_xor(
                    simd.u32_rotate_right::<17>(w2),
                    simd.u32_rotate_right::<19>(w2),
                ),
                simd.u32_shr::<10>(w2),
            );
            let nw = simd.u32_add(
                simd.u32_add(w[round & 15], s0),
                simd.u32_add(w[(round + 9) & 15], s1),
            );
            w[round & 15] = nw;
            nw
        };

        let s1 = simd.u32_xor(
            simd.u32_xor(
                simd.u32_rotate_right::<6>(e),
                simd.u32_rotate_right::<11>(e),
            ),
            simd.u32_rotate_right::<25>(e),
        );
        let ch = simd.u32_select(e, f, g);
        let t1 = simd.u32_add(
            simd.u32_add(simd.u32_add(h, s1), ch),
            simd.u32_add(simd.u32_splat(SHA256_K[round]), wi),
        );

        let s0 = simd.u32_xor(
            simd.u32_xor(
                simd.u32_rotate_right::<2>(a),
                simd.u32_rotate_right::<13>(a),
            ),
            simd.u32_rotate_right::<22>(a),
        );
        let maj = simd.u32_or(simd.u32_and(a, b), simd.u32_and(c, simd.u32_or(a, b)));
        let t2 = simd.u32_add(s0, maj);

        h = g;
        g = f;
        f = e;
        e = simd.u32_add(d, t1);
        d = c;
        c = b;
        b = a;
        a = simd.u32_add(t1, t2);
    }

    [
        simd.u32_add(a, h_in[0]),
        simd.u32_add(b, h_in[1]),
        simd.u32_add(c, h_in[2]),
        simd.u32_add(d, h_in[3]),
        simd.u32_add(e, h_in[4]),
        simd.u32_add(f, h_in[5]),
        simd.u32_add(g, h_in[6]),
        simd.u32_add(h, h_in[7]),
    ]
}

/// Scalar SHA-256 chain step: `SHA-256(key[32] || 0^{32} || val[..n] || pos_le[4])[..n]`.
///
/// Padding `key` to a full 64-byte block lets SIMD precompute the first-block midstate once
/// per chain and advance every step with a single 64-byte compression (`n + 4 <= 36 <= 55`).
#[cfg(test)]
#[inline]
pub(crate) fn sha256_chain_step_scalar(
    key: &[u8; 32],
    val: &[u8],
    pos: u32,
    n: usize,
    out: &mut [u8],
) {
    use sha2::{Digest as _, Sha256};
    let mut pad = [0u8; 64];
    pad[..32].copy_from_slice(key);
    let mut h = Sha256::new();
    h.update(pad);
    h.update(&val[..n]);
    h.update(pos.to_le_bytes());
    let d = h.finalize();
    out[..n].copy_from_slice(&d[..n]);
}

/// Scalar SHA-256 salt hash: `SHA-256(base_key[32] || 0^{32} || salt[..n])[..n]`.
#[inline]
pub(crate) fn sha256_salt_hash_scalar(base_key: &[u8; 32], salt: &[u8], n: usize, out: &mut [u8]) {
    use sha2::{Digest as _, Sha256};
    let mut pad = [0u8; 64];
    pad[..32].copy_from_slice(base_key);
    let mut h = Sha256::new();
    h.update(pad);
    h.update(&salt[..n]);
    let d = h.finalize();
    out[..n].copy_from_slice(&d[..n]);
}

struct Sha256GrindOp<'a> {
    base_key: &'a [u8; 32],
    salt_prefix: &'a [u8],
    n: usize,
    w: usize,
    target_sum: u32,
}

impl<S: Simd> Operation<S> for Sha256GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for i in 0..8 {
            iv[i] = simd.u32_splat(SHA256_IV[i]);
        }

        // Block 0: base_key[32] || 0^{32}
        let mut blk0 = [zero; 16];
        for w in 0..8 {
            blk0[w] = simd.u32_splat(u32::from_be_bytes(
                self.base_key[w * 4..w * 4 + 4].try_into().unwrap(),
            ));
        }
        let mid = sha256_compress_lanes(simd, &iv, &blk0);

        // Block 1: salt[..n] || 0x80 || zeros || bitlen
        let salt_words = self.n / 4;
        let mut blk1 = [zero; 16];
        for w in 0..salt_words - 1 {
            blk1[w] = simd.u32_splat(u32::from_be_bytes(
                self.salt_prefix[w * 4..w * 4 + 4].try_into().unwrap(),
            ));
        }
        blk1[salt_words] = simd.u32_splat(0x8000_0000);
        let total_bits = ((64 + self.n) as u64) * 8;
        blk1[14] = simd.u32_splat((total_bits >> 32) as u32);
        blk1[15] = simd.u32_splat(total_bits as u32);

        let lanes = S::U32_LANES;
        let mut ctr_base = 0u32;
        loop {
            // Salt counter is stored as little-endian bytes, loaded as big-endian word in SHA-256.
            let mut ctr_be = [0u32; MAX_U32_LANES];
            for (lane, slot) in ctr_be.iter_mut().enumerate().take(lanes) {
                *slot = (ctr_base + lane as u32).swap_bytes();
            }
            blk1[salt_words - 1] = simd.u32_load(&ctr_be);

            let state = sha256_compress_lanes(simd, &mid, &blk1);
            let mut ow = [[0u32; MAX_U32_LANES]; 8];
            for w in 0..salt_words {
                simd.u32_store(state[w], &mut ow[w]);
            }
            for lane in 0..lanes {
                let mut digest = [0u8; MAX_N];
                for (w, row) in ow.iter().enumerate().take(salt_words) {
                    digest[w * 4..w * 4 + 4].copy_from_slice(&row[lane].to_be_bytes());
                }
                if digits_sum_matches(&digest, self.n, self.w, self.target_sum) {
                    return (ctr_base + lane as u32, digest);
                }
            }
            ctr_base = ctr_base.wrapping_add(lanes as u32);
        }
    }
}

pub(crate) fn sha256_grind_salt(
    base_key: &[u8; 32],
    salt_prefix: &[u8],
    n: usize,
    w: usize,
    target_sum: u32,
) -> (u32, [u8; MAX_N]) {
    dispatch(Sha256GrindOp {
        base_key,
        salt_prefix,
        n,
        w,
        target_sum,
    })
}

struct Sha256ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl<S: Simd> Operation<S> for Sha256ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for i in 0..8 {
            iv[i] = simd.u32_splat(SHA256_IV[i]);
        }
        let lanes = S::U32_LANES;
        let val_words = self.n / 4;
        let total_bits = ((64 + self.n + 4) as u64) * 8;
        let pad_word = simd.u32_splat(0x8000_0000);
        let len_hi = simd.u32_splat((total_bits >> 32) as u32);
        let len_lo = simd.u32_splat(total_bits as u32);

        let mut base = 0;
        while base < self.jobs.len() {
            let active = lanes.min(self.jobs.len() - base);
            let mut key_w = [[0u32; MAX_U32_LANES]; 8];
            let mut val_w = [[0u32; MAX_U32_LANES]; 8];
            let mut pos_cur = [0u32; MAX_U32_LANES];
            let mut rem = [0u32; MAX_U32_LANES];
            let mut max_steps = 0u32;

            for lane in 0..active {
                let job = &self.jobs[base + lane];
                for w in 0..8 {
                    key_w[w][lane] =
                        u32::from_be_bytes(job.key[w * 4..w * 4 + 4].try_into().unwrap());
                }
                for w in 0..val_words {
                    val_w[w][lane] =
                        u32::from_be_bytes(job.val[w * 4..w * 4 + 4].try_into().unwrap());
                }
                pos_cur[lane] = job.start_pos;
                rem[lane] = job.steps;
                if job.steps > max_steps {
                    max_steps = job.steps;
                }
            }

            // Precompute per-lane midstate after absorbing key[32] || 0^{32}.
            let mut blk0 = [zero; 16];
            for w in 0..8 {
                blk0[w] = simd.u32_load(&key_w[w]);
            }
            let mid = sha256_compress_lanes(simd, &iv, &blk0);

            let mut cur_val = [zero; 8];
            for w in 0..val_words {
                cur_val[w] = simd.u32_load(&val_w[w]);
            }

            if let Some((ref mut tbl, total_jobs)) = self.table {
                for (w, vw) in val_w.iter().enumerate().take(val_words) {
                    let row = w * total_jobs + base;
                    for (lane, &word) in vw.iter().enumerate().take(active) {
                        tbl[row + lane] = word.swap_bytes();
                    }
                }
            }

            let mut blk1 = [zero; 16];
            blk1[val_words + 1] = pad_word;
            blk1[14] = len_hi;
            blk1[15] = len_lo;

            for step in 0..max_steps {
                blk1[..val_words].copy_from_slice(&cur_val[..val_words]);
                let mut pos_be = [0u32; MAX_U32_LANES];
                let mut mask_arr = [0u32; MAX_U32_LANES];
                for lane in 0..active {
                    pos_be[lane] = (pos_cur[lane] + step).swap_bytes();
                    if step < rem[lane] {
                        mask_arr[lane] = u32::MAX;
                    }
                }
                blk1[val_words] = simd.u32_load(&pos_be);

                let next = sha256_compress_lanes(simd, &mid, &blk1);
                let mask = simd.u32_load(&mask_arr);
                for w in 0..val_words {
                    cur_val[w] = simd.u32_select(mask, next[w], cur_val[w]);
                }

                if let Some((ref mut tbl, total_jobs)) = self.table {
                    let step_base = (step + 1) as usize * val_words;
                    let mut ow = [0u32; MAX_U32_LANES];
                    for (w, &cvw) in cur_val.iter().enumerate().take(val_words) {
                        simd.u32_store(cvw, &mut ow);
                        let row = (step_base + w) * total_jobs + base;
                        for (lane, &word) in ow.iter().enumerate().take(active) {
                            tbl[row + lane] = word.swap_bytes();
                        }
                    }
                }
            }

            for w in 0..val_words {
                simd.u32_store(cur_val[w], &mut val_w[w]);
            }
            for lane in 0..active {
                let job = &mut self.jobs[base + lane];
                for w in 0..val_words {
                    job.val[w * 4..w * 4 + 4].copy_from_slice(&val_w[w][lane].to_be_bytes());
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
            base += lanes;
        }
    }
}

pub(crate) fn sha256_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    if jobs.is_empty() {
        return;
    }
    if table.is_some() || jobs.len() <= 1 {
        dispatch(Sha256ChainsOp { jobs, n, table });
        return;
    }
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
    let mut sorted: Vec<ChainJob> = order.iter().map(|&idx| jobs[idx]).collect();
    dispatch(Sha256ChainsOp {
        jobs: &mut sorted,
        n,
        table: None,
    });
    for (pos, &orig_idx) in order.iter().enumerate() {
        jobs[orig_idx] = sorted[pos];
    }
}

// ============================================================================
// SHA3-256 multi-lane kernels (Keccak-f[1600], rate = 136 B, pad = 0x06..0x80)
// ============================================================================

const SHA3_RATE: usize = 136;

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

macro_rules! keccak_f1600 {
    ($simd:expr, $a:expr, $xor_rotl:ident, $chi:ident) => {{
        for &rc in &KECCAK_RC {
            let c0 = $simd.u64_xor3($simd.u64_xor3($a[0], $a[5], $a[10]), $a[15], $a[20]);
            let c1 = $simd.u64_xor3($simd.u64_xor3($a[1], $a[6], $a[11]), $a[16], $a[21]);
            let c2 = $simd.u64_xor3($simd.u64_xor3($a[2], $a[7], $a[12]), $a[17], $a[22]);
            let c3 = $simd.u64_xor3($simd.u64_xor3($a[3], $a[8], $a[13]), $a[18], $a[23]);
            let c4 = $simd.u64_xor3($simd.u64_xor3($a[4], $a[9], $a[14]), $a[19], $a[24]);

            let d0 = $simd.u64_xor(c4, $simd.u64_rotate_left::<1>(c1));
            let d1 = $simd.u64_xor(c0, $simd.u64_rotate_left::<1>(c2));
            let d2 = $simd.u64_xor(c1, $simd.u64_rotate_left::<1>(c3));
            let d3 = $simd.u64_xor(c2, $simd.u64_rotate_left::<1>(c4));
            let d4 = $simd.u64_xor(c3, $simd.u64_rotate_left::<1>(c0));

            let mut b = [$a[0]; 25];
            b[0] = $simd.u64_xor($a[0], d0);
            b[10] = $xor_rotl!($simd, $a[1], d1, 1);
            b[20] = $xor_rotl!($simd, $a[2], d2, 62);
            b[5] = $xor_rotl!($simd, $a[3], d3, 28);
            b[15] = $xor_rotl!($simd, $a[4], d4, 27);
            b[16] = $xor_rotl!($simd, $a[5], d0, 36);
            b[1] = $xor_rotl!($simd, $a[6], d1, 44);
            b[11] = $xor_rotl!($simd, $a[7], d2, 6);
            b[21] = $xor_rotl!($simd, $a[8], d3, 55);
            b[6] = $xor_rotl!($simd, $a[9], d4, 20);
            b[7] = $xor_rotl!($simd, $a[10], d0, 3);
            b[17] = $xor_rotl!($simd, $a[11], d1, 10);
            b[2] = $xor_rotl!($simd, $a[12], d2, 43);
            b[12] = $xor_rotl!($simd, $a[13], d3, 25);
            b[22] = $xor_rotl!($simd, $a[14], d4, 39);
            b[23] = $xor_rotl!($simd, $a[15], d0, 41);
            b[8] = $xor_rotl!($simd, $a[16], d1, 45);
            b[18] = $xor_rotl!($simd, $a[17], d2, 15);
            b[3] = $xor_rotl!($simd, $a[18], d3, 21);
            b[13] = $xor_rotl!($simd, $a[19], d4, 8);
            b[14] = $xor_rotl!($simd, $a[20], d0, 18);
            b[24] = $xor_rotl!($simd, $a[21], d1, 2);
            b[9] = $xor_rotl!($simd, $a[22], d2, 61);
            b[19] = $xor_rotl!($simd, $a[23], d3, 56);
            b[4] = $xor_rotl!($simd, $a[24], d4, 14);

            for row in 0..5 {
                let r = row * 5;
                $a[r] = $chi!($simd, b[r], b[r + 1], b[r + 2]);
                $a[r + 1] = $chi!($simd, b[r + 1], b[r + 2], b[r + 3]);
                $a[r + 2] = $chi!($simd, b[r + 2], b[r + 3], b[r + 4]);
                $a[r + 3] = $chi!($simd, b[r + 3], b[r + 4], b[r]);
                $a[r + 4] = $chi!($simd, b[r + 4], b[r], b[r + 1]);
            }
            $a[0] = $simd.u64_xor($a[0], $simd.u64_splat(rc));
        }
    }};
}

macro_rules! k_xor_rotl_portable {
    ($simd:expr, $x:expr, $d:expr, $r:expr) => {
        $simd.u64_rotate_left::<$r>($simd.u64_xor($x, $d))
    };
}
macro_rules! k_xor_rotl_arm_v9 {
    ($simd:expr, $x:expr, $d:expr, $r:expr) => {
        $simd.u64_xor_rotate_right::<{ 64 - $r }>($x, $d)
    };
}
macro_rules! k_chi_portable {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u64_xor($x, $simd.u64_andnot($z, $y))
    };
}
macro_rules! k_chi_x86_v4c {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u64_ternary::<0xD2>($x, $y, $z)
    };
}
macro_rules! k_chi_arm_v9 {
    ($simd:expr, $x:expr, $y:expr, $z:expr) => {
        $simd.u64_bcax($x, $z, $y)
    };
}

/// Scalar SHA3-256 chain step: `SHA3-256(key[32] || val[..n] || pos_le[4])[..n]`.
#[cfg(test)]
#[inline]
pub(crate) fn sha3_chain_step_scalar(
    key: &[u8; 32],
    val: &[u8],
    pos: u32,
    n: usize,
    out: &mut [u8],
) {
    use sha3::{Digest as _, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(key);
    h.update(&val[..n]);
    h.update(pos.to_le_bytes());
    let d = h.finalize();
    out[..n].copy_from_slice(&d[..n]);
}

/// Scalar SHA3-256 salt hash: `SHA3-256(base_key[32] || salt[..n])[..n]`.
#[inline]
pub(crate) fn sha3_salt_hash_scalar(base_key: &[u8; 32], salt: &[u8], n: usize, out: &mut [u8]) {
    use sha3::{Digest as _, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(base_key);
    h.update(&salt[..n]);
    let d = h.finalize();
    out[..n].copy_from_slice(&d[..n]);
}

macro_rules! impl_sha3_grind_body {
    ($self:expr, $simd:expr, $xor_rotl:ident, $chi:ident) => {{
        let zero = $simd.u64_splat(0);
        let lanes = S::U64_LANES;
        let out_words = $self.n / 8;
        let in_len = 32 + $self.n;
        let mut base_block = [0u8; SHA3_RATE];
        base_block[..32].copy_from_slice($self.base_key);
        base_block[32..32 + $self.n - 4].copy_from_slice(&$self.salt_prefix[..$self.n - 4]);
        base_block[in_len] = 0x06;
        base_block[SHA3_RATE - 1] |= 0x80;

        let mut base_words = [zero; 17];
        for w in 0..17 {
            base_words[w] = $simd.u64_splat(u64::from_le_bytes(
                base_block[w * 8..w * 8 + 8].try_into().unwrap(),
            ));
        }
        let ctr_word_idx = (32 + $self.n - 4) / 8;
        let ctr_lo_half = u64::from(u32::from_le_bytes(
            base_block[ctr_word_idx * 8..ctr_word_idx * 8 + 4]
                .try_into()
                .unwrap(),
        ));

        let mut ctr_base = 0u32;
        loop {
            let mut state = [zero; 25];
            state[..17].copy_from_slice(&base_words);
            let mut ctr_w = [0u64; MAX_U64_LANES];
            for (lane, slot) in ctr_w.iter_mut().enumerate().take(lanes) {
                *slot = ctr_lo_half | (u64::from(ctr_base + lane as u32) << 32);
            }
            state[ctr_word_idx] = $simd.u64_load(&ctr_w);

            keccak_f1600!($simd, state, $xor_rotl, $chi);

            let mut ow = [[0u64; MAX_U64_LANES]; 4];
            for w in 0..out_words {
                $simd.u64_store(state[w], &mut ow[w]);
            }
            for lane in 0..lanes {
                let mut digest = [0u8; MAX_N];
                for w in 0..out_words {
                    digest[w * 8..w * 8 + 8].copy_from_slice(&ow[w][lane].to_le_bytes());
                }
                if digits_sum_matches(&digest, $self.n, $self.w, $self.target_sum) {
                    return (ctr_base + lane as u32, digest);
                }
            }
            ctr_base = ctr_base.wrapping_add(lanes as u32);
        }
    }};
}

struct Sha3GrindOp<'a> {
    base_key: &'a [u8; 32],
    salt_prefix: &'a [u8],
    n: usize,
    w: usize,
    target_sum: u32,
}

impl<S: Simd> Operation<S> for Sha3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        impl_sha3_grind_body!(self, simd, k_xor_rotl_portable, k_chi_portable)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        impl_sha3_grind_body!(self, simd, k_xor_rotl_portable, k_chi_x86_v4c)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        impl_sha3_grind_body!(self, simd, k_xor_rotl_arm_v9, k_chi_arm_v9)
    }
}

pub(crate) fn sha3_grind_salt(
    base_key: &[u8; 32],
    salt_prefix: &[u8],
    n: usize,
    w: usize,
    target_sum: u32,
) -> (u32, [u8; MAX_N]) {
    dispatch(Sha3GrindOp {
        base_key,
        salt_prefix,
        n,
        w,
        target_sum,
    })
}

macro_rules! impl_sha3_chains_body {
    ($self:expr, $simd:expr, $xor_rotl:ident, $chi:ident) => {{
        let zero = $simd.u64_splat(0);
        let lanes = S::U64_LANES;
        let val_words = $self.n / 8;
        let pos_word_idx = 4 + val_words;
        let pad_hi_word = $simd.u64_splat(0x8000_0000_0000_0000u64);

        let mut base = 0;
        while base < $self.jobs.len() {
            let active = lanes.min($self.jobs.len() - base);
            let mut key_w = [[0u64; MAX_U64_LANES]; 4];
            let mut val_w = [[0u64; MAX_U64_LANES]; 4];
            let mut pos_cur = [0u32; MAX_U64_LANES];
            let mut rem = [0u32; MAX_U64_LANES];
            let mut max_steps = 0u32;

            for lane in 0..active {
                let job = &$self.jobs[base + lane];
                for w in 0..4 {
                    key_w[w][lane] = u64::from_le_bytes(job.key[w * 8..w * 8 + 8].try_into().unwrap());
                }
                for w in 0..val_words {
                    val_w[w][lane] = u64::from_le_bytes(job.val[w * 8..w * 8 + 8].try_into().unwrap());
                }
                pos_cur[lane] = job.start_pos;
                rem[lane] = job.steps;
                if job.steps > max_steps {
                    max_steps = job.steps;
                }
            }

            let mut key_v = [zero; 4];
            for w in 0..4 {
                key_v[w] = $simd.u64_load(&key_w[w]);
            }
            let mut cur_val = [zero; 4];
            for w in 0..val_words {
                cur_val[w] = $simd.u64_load(&val_w[w]);
            }

            let u32_words = val_words * 2;
            if let Some((ref mut tbl, total_jobs)) = $self.table {
                for w in 0..val_words {
                    let row_lo = (2 * w) * total_jobs + base;
                    let row_hi = (2 * w + 1) * total_jobs + base;
                    for lane in 0..active {
                        tbl[row_lo + lane] = val_w[w][lane] as u32;
                        tbl[row_hi + lane] = (val_w[w][lane] >> 32) as u32;
                    }
                }
            }

            for step in 0..max_steps {
                let mut state = [zero; 25];
                state[..4].copy_from_slice(&key_v);
                state[4..4 + val_words].copy_from_slice(&cur_val[..val_words]);

                // pos_le[4] followed immediately by SHA3 domain byte 0x06 at byte 4 of the u64 word.
                let mut pos_pad = [0u64; MAX_U64_LANES];
                let mut mask_arr = [0u64; MAX_U64_LANES];
                for lane in 0..active {
                    pos_pad[lane] = u64::from(pos_cur[lane] + step) | (0x06u64 << 32);
                    if step < rem[lane] {
                        mask_arr[lane] = u64::MAX;
                    }
                }
                state[pos_word_idx] = $simd.u64_load(&pos_pad);
                state[16] = pad_hi_word;

                keccak_f1600!($simd, state, $xor_rotl, $chi);

                let mask = $simd.u64_load(&mask_arr);
                for w in 0..val_words {
                    cur_val[w] = $simd.u64_select(mask, state[w], cur_val[w]);
                }

                if let Some((ref mut tbl, total_jobs)) = $self.table {
                    let step_base = (step + 1) as usize * u32_words;
                    let mut ow = [0u64; MAX_U64_LANES];
                    for w in 0..val_words {
                        $simd.u64_store(cur_val[w], &mut ow);
                        let row_lo = (step_base + 2 * w) * total_jobs + base;
                        let row_hi = (step_base + 2 * w + 1) * total_jobs + base;
                        for lane in 0..active {
                            tbl[row_lo + lane] = ow[lane] as u32;
                            tbl[row_hi + lane] = (ow[lane] >> 32) as u32;
                        }
                    }
                }
            }

            for w in 0..val_words {
                $simd.u64_store(cur_val[w], &mut val_w[w]);
            }
            for lane in 0..active {
                let job = &mut $self.jobs[base + lane];
                for w in 0..val_words {
                    job.val[w * 8..w * 8 + 8].copy_from_slice(&val_w[w][lane].to_le_bytes());
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
            base += lanes;
        }
    }};
}

struct Sha3ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl<S: Simd> Operation<S> for Sha3ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        impl_sha3_chains_body!(self, simd, k_xor_rotl_portable, k_chi_portable)
    }

    #[inline(always)]
    fn x86_v4c(mut self, simd: S)
    where
        S: X86V4C,
    {
        impl_sha3_chains_body!(self, simd, k_xor_rotl_portable, k_chi_x86_v4c)
    }

    #[inline(always)]
    fn arm_v9(mut self, simd: S)
    where
        S: ArmV9,
    {
        impl_sha3_chains_body!(self, simd, k_xor_rotl_arm_v9, k_chi_arm_v9)
    }
}

pub(crate) fn sha3_run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
    if jobs.is_empty() {
        return;
    }
    if table.is_some() || jobs.len() <= 1 {
        dispatch(Sha3ChainsOp { jobs, n, table });
        return;
    }
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
    let mut sorted: Vec<ChainJob> = order.iter().map(|&idx| jobs[idx]).collect();
    dispatch(Sha3ChainsOp {
        jobs: &mut sorted,
        n,
        table: None,
    });
    for (pos, &orig_idx) in order.iter().enumerate() {
        jobs[orig_idx] = sorted[pos];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends;
    use commonware_invariants::minifuzz;

    fn make_jobs(count: usize, n: usize, same_key: bool) -> Vec<ChainJob> {
        (0..count)
            .map(|i| {
                let mut key = [0u8; 32];
                for (j, b) in key.iter_mut().enumerate() {
                    let k = if same_key { 0 } else { i };
                    *b = ((k * 31 + j * 7 + n) & 0xff) as u8;
                }
                let mut val = [0u8; MAX_N];
                for (j, b) in val.iter_mut().enumerate().take(n) {
                    *b = ((i * 19 + j * 13 + 5) & 0xff) as u8;
                }
                ChainJob {
                    key,
                    val,
                    start_pos: (i % 7) as u32,
                    steps: ((i * 5) % 19) as u32,
                }
            })
            .collect()
    }

    struct RunBlake3Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        with_table: bool,
    }

    impl<S: Simd> Operation<S> for &RunBlake3Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut tbl = if self.with_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * jobs.len()]
            } else {
                Vec::new()
            };
            let total = jobs.len();
            simd.execute(Blake3ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: self.with_table.then_some((&mut tbl[..], total)),
            });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunSha256Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        with_table: bool,
    }

    impl<S: Simd> Operation<S> for &RunSha256Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut tbl = if self.with_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * jobs.len()]
            } else {
                Vec::new()
            };
            let total = jobs.len();
            simd.execute(Sha256ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: self.with_table.then_some((&mut tbl[..], total)),
            });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunSha3Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        with_table: bool,
    }

    impl<S: Simd> Operation<S> for &RunSha3Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut tbl = if self.with_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * jobs.len()]
            } else {
                Vec::new()
            };
            let total = jobs.len();
            simd.execute(Sha3ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: self.with_table.then_some((&mut tbl[..], total)),
            });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunGrind<'a> {
        base_key: &'a [u8; 32],
        salt_prefix: &'a [u8],
        n: usize,
        w: usize,
        target_sum: u32,
        kind: u8,
    }

    impl<S: Simd> Operation<S> for &RunGrind<'_> {
        type Output = (u32, [u8; MAX_N]);

        fn portable(self, simd: S) -> Self::Output {
            match self.kind {
                0 => simd.execute(Blake3GrindOp {
                    base_key: self.base_key,
                    salt_prefix: self.salt_prefix,
                    n: self.n,
                    w: self.w,
                    target_sum: self.target_sum,
                }),
                1 => simd.execute(Sha256GrindOp {
                    base_key: self.base_key,
                    salt_prefix: self.salt_prefix,
                    n: self.n,
                    w: self.w,
                    target_sum: self.target_sum,
                }),
                _ => simd.execute(Sha3GrindOp {
                    base_key: self.base_key,
                    salt_prefix: self.salt_prefix,
                    n: self.n,
                    w: self.w,
                    target_sum: self.target_sum,
                }),
            }
        }
    }

    #[test]
    fn blake3_chains_and_grind_match_scalar_and_all_profiles() {
        let base_key = [0xABu8; 32];
        let salt_prefix = [0xCDu8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            for same_key in [false, true] {
                let init = make_jobs(20, n, same_key);
                let (got_vals, _) = backends::run!(&RunBlake3Chains {
                    jobs: &init,
                    n,
                    with_table: false,
                });
                let mut simd_jobs = init.clone();
                blake3_run_chains(&mut simd_jobs, n, None);
                for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                    let mut cur = orig.val;
                    let mut next = [0u8; MAX_N];
                    for step in 0..orig.steps {
                        blake3_chain_step_scalar(
                            &orig.key,
                            &cur,
                            orig.start_pos + step,
                            n,
                            &mut next,
                        );
                        cur = next;
                    }
                    assert_eq!(&got_api.val[..n], &cur[..n]);
                    assert_eq!(&got_emul[..n], &cur[..n]);
                }
            }

            // Table-recording path with uniform steps across all backends.
            let mut tbl_jobs = make_jobs(16, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            backends::run!(&RunBlake3Chains {
                jobs: &tbl_jobs,
                n,
                with_table: true,
            });

            // Wide-XOF salt grinding across all emulated and native backends.
            let (ctr, digest) = backends::run!(&RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 0,
            });
            let mut full_salt = [0u8; MAX_N];
            full_salt[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
            full_salt[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
            let mut expected = [0u8; MAX_N];
            blake3_salt_hash_scalar(&base_key, &full_salt, n, &mut expected);
            assert_eq!(&digest[..n], &expected[..n]);
            assert!(digits_sum_matches(&digest, n, w, s));
        }
    }

    #[test]
    fn sha256_chains_and_grind_match_scalar_and_all_profiles() {
        let base_key = [0x42u8; 32];
        let salt_prefix = [0x99u8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            let init = make_jobs(20, n, false);
            let (got_vals, _) = backends::run!(&RunSha256Chains {
                jobs: &init,
                n,
                with_table: false,
            });
            let mut simd_jobs = init.clone();
            sha256_run_chains(&mut simd_jobs, n, None);
            for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    sha256_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, n, &mut next);
                    cur = next;
                }
                assert_eq!(&got_api.val[..n], &cur[..n]);
                assert_eq!(&got_emul[..n], &cur[..n]);
            }

            let mut tbl_jobs = make_jobs(16, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            backends::run!(&RunSha256Chains {
                jobs: &tbl_jobs,
                n,
                with_table: true,
            });

            let (ctr, digest) = backends::run!(&RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 1,
            });
            let mut full_salt = [0u8; MAX_N];
            full_salt[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
            full_salt[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
            let mut expected = [0u8; MAX_N];
            sha256_salt_hash_scalar(&base_key, &full_salt, n, &mut expected);
            assert_eq!(&digest[..n], &expected[..n]);
            assert!(digits_sum_matches(&digest, n, w, s));
        }
    }

    #[test]
    fn sha3_chains_and_grind_match_scalar_and_all_profiles() {
        let base_key = [0x77u8; 32];
        let salt_prefix = [0x11u8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            let init = make_jobs(12, n, false);
            let (got_vals, _) = backends::run!(&RunSha3Chains {
                jobs: &init,
                n,
                with_table: false,
            });
            let mut simd_jobs = init.clone();
            sha3_run_chains(&mut simd_jobs, n, None);
            for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    sha3_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, n, &mut next);
                    cur = next;
                }
                assert_eq!(&got_api.val[..n], &cur[..n]);
                assert_eq!(&got_emul[..n], &cur[..n]);
            }

            let mut tbl_jobs = make_jobs(12, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            backends::run!(&RunSha3Chains {
                jobs: &tbl_jobs,
                n,
                with_table: true,
            });

            let (ctr, digest) = backends::run!(&RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 2,
            });
            let mut full_salt = [0u8; MAX_N];
            full_salt[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
            full_salt[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
            let mut expected = [0u8; MAX_N];
            sha3_salt_hash_scalar(&base_key, &full_salt, n, &mut expected);
            assert_eq!(&digest[..n], &expected[..n]);
            assert!(digits_sum_matches(&digest, n, w, s));
        }
    }

    #[test]
    fn minifuzz_wots_c_chains() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(32)
            .test(|u| {
                let n = *u.choose(&[16usize, 24, 32])?;
                let count = u.int_in_range(1usize..=18)?;
                let same_key: bool = u.arbitrary()?;
                let mut shared_key = [0u8; 32];
                u.fill_buffer(&mut shared_key)?;
                let mut jobs = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut key = shared_key;
                    if !same_key {
                        u.fill_buffer(&mut key)?;
                    }
                    let mut val = [0u8; MAX_N];
                    u.fill_buffer(&mut val[..n])?;
                    jobs.push(ChainJob {
                        key,
                        val,
                        start_pos: u.int_in_range(0u32..=12)?,
                        steps: u.int_in_range(0u32..=6)?,
                    });
                }

                let (b3_vals, _) = backends::run!(&RunBlake3Chains {
                    jobs: &jobs,
                    n,
                    with_table: false,
                });
                let (s2_vals, _) = backends::run!(&RunSha256Chains {
                    jobs: &jobs,
                    n,
                    with_table: false,
                });
                let (s3_vals, _) = backends::run!(&RunSha3Chains {
                    jobs: &jobs,
                    n,
                    with_table: false,
                });

                for i in 0..count {
                    let job = &jobs[i];
                    let (mut c3, mut c2, mut ck) = (job.val, job.val, job.val);
                    let mut next = [0u8; MAX_N];
                    for step in 0..job.steps {
                        let pos = job.start_pos + step;
                        blake3_chain_step_scalar(&job.key, &c3, pos, n, &mut next);
                        c3 = next;
                        sha256_chain_step_scalar(&job.key, &c2, pos, n, &mut next);
                        c2 = next;
                        sha3_chain_step_scalar(&job.key, &ck, pos, n, &mut next);
                        ck = next;
                    }
                    assert_eq!(&b3_vals[i][..n], &c3[..n]);
                    assert_eq!(&s2_vals[i][..n], &c2[..n]);
                    assert_eq!(&s3_vals[i][..n], &ck[..n]);
                }
                Ok(())
            });
    }
}
