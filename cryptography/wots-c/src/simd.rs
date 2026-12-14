//! Multi-lane BLAKE3, SHA-256, and SHA3-256 kernels for WOTS+C built on `commonware-simd`.
//!
//! All kernels are generic over `commonware_simd::Simd`, automatically dispatching
//! to 16-lane AVX-512, 8-lane AVX2, 4-lane SVE2/NEON (or 8/4/2-lane `u64` for SHA3-256), and
//! scalar fallbacks. SHA-256 runs on the Armv8 SHA2 instructions on Arm, and few x86 chains
//! go through `sha2`'s SHA-NI compression.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
use core::array;
use sha2::block_api::compress256;
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::Zeroize as _;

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
    let h = commonware_cryptography_blake3::keyed_hash(key, &block);
    out[..n].copy_from_slice(&h.as_bytes()[..n]);
}

/// Scalar BLAKE3 keyed zero-prefix wide-XOF salt hash.
///
/// One 64-byte root XOF compression of `[0u8; 64 - n] || salt[..n - 4] || block_ctr_le`
/// produces 4 disjoint 16-byte candidates when `n == 16` (`block_ctr = ctr >> 2`,
/// `offset = (ctr & 3) * 16`) or 2 disjoint `n`-byte candidates when `n > 16`
/// (`block_ctr = ctr >> 1`, `offset = (ctr & 1) * 32`). The mapping is bijective on `u32`
/// and verification still performs a single BLAKE3 root compression.
#[inline(always)]
const fn b3_g_scalar(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(mx);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(my);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

#[inline(always)]
const fn b3_hoisted_r0_columns_scalar(key: &[u32; 8]) -> [u32; 16] {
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
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        0,
        0,
        64,
        flags,
    ];
    b3_g_scalar(&mut v, 0, 4, 8, 12, 0, 0);
    b3_g_scalar(&mut v, 1, 5, 9, 13, 0, 0);
    b3_g_scalar(&mut v, 2, 6, 10, 14, 0, 0);
    b3_g_scalar(&mut v, 3, 7, 11, 15, 0, 0);
    v
}

#[inline]
pub(crate) fn blake3_salt_hash_scalar(base_key: &[u8; 32], salt: &[u8], n: usize, out: &mut [u8]) {
    let ctr = u32::from_le_bytes(salt[n - 4..n].try_into().unwrap());
    let (block_ctr, offset) = if n == 16 {
        (ctr >> 2, ((ctr & 3) as usize) * 16)
    } else {
        (ctr >> 1, ((ctr & 1) as usize) * 32)
    };
    let mut key = [0u32; 8];
    for w in 0..8 {
        key[w] = u32::from_le_bytes(base_key[w * 4..w * 4 + 4].try_into().unwrap());
    }
    let mut m = [0u32; 16];
    let salt_words = n / 4;
    let start_w = 16 - salt_words;
    for w in 0..salt_words - 1 {
        let off = w * 4;
        m[start_w + w] = u32::from_le_bytes(salt[off..off + 4].try_into().unwrap());
    }
    m[15] = block_ctr;

    let mut v = b3_hoisted_r0_columns_scalar(&key);
    b3_g_scalar(&mut v, 0, 5, 10, 15, m[8], m[9]);
    b3_g_scalar(&mut v, 1, 6, 11, 12, m[10], m[11]);
    b3_g_scalar(&mut v, 2, 7, 8, 13, m[12], m[13]);
    b3_g_scalar(&mut v, 3, 4, 9, 14, m[14], m[15]);
    for s in &B3_SCHED[1..] {
        b3_g_scalar(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b3_g_scalar(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b3_g_scalar(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b3_g_scalar(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b3_g_scalar(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b3_g_scalar(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b3_g_scalar(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b3_g_scalar(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    let mut xof = [0u8; 64];
    for i in 0..8 {
        xof[i * 4..i * 4 + 4].copy_from_slice(&(v[i] ^ v[i + 8]).to_le_bytes());
        xof[(i + 8) * 4..(i + 8) * 4 + 4].copy_from_slice(&(v[i + 8] ^ key[i]).to_le_bytes());
    }
    out[..n].copy_from_slice(&xof[offset..offset + n]);
}

macro_rules! b3_g4_half {
    (
        $simd:expr, $v:expr, $rot:ident,
        $a0:literal, $a1:literal, $a2:literal, $a3:literal,
        $b0:literal, $b1:literal, $b2:literal, $b3:literal,
        $c0:literal, $c1:literal, $c2:literal, $c3:literal,
        $d0:literal, $d1:literal, $d2:literal, $d3:literal,
        $x0:expr, $x1:expr, $x2:expr, $x3:expr,
        $y0:expr, $y1:expr, $y2:expr, $y3:expr
    ) => {{
        $v[$a0] = $simd.u32_add($simd.u32_add($v[$a0], $v[$b0]), $x0);
        $v[$a1] = $simd.u32_add($simd.u32_add($v[$a1], $v[$b1]), $x1);
        $v[$a2] = $simd.u32_add($simd.u32_add($v[$a2], $v[$b2]), $x2);
        $v[$a3] = $simd.u32_add($simd.u32_add($v[$a3], $v[$b3]), $x3);
        $v[$d0] = $rot::<_, 16>($simd, $v[$d0], $v[$a0]);
        $v[$d1] = $rot::<_, 16>($simd, $v[$d1], $v[$a1]);
        $v[$d2] = $rot::<_, 16>($simd, $v[$d2], $v[$a2]);
        $v[$d3] = $rot::<_, 16>($simd, $v[$d3], $v[$a3]);
        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$c2] = $simd.u32_add($v[$c2], $v[$d2]);
        $v[$c3] = $simd.u32_add($v[$c3], $v[$d3]);
        $v[$b0] = $rot::<_, 12>($simd, $v[$b0], $v[$c0]);
        $v[$b1] = $rot::<_, 12>($simd, $v[$b1], $v[$c1]);
        $v[$b2] = $rot::<_, 12>($simd, $v[$b2], $v[$c2]);
        $v[$b3] = $rot::<_, 12>($simd, $v[$b3], $v[$c3]);
        $v[$a0] = $simd.u32_add($simd.u32_add($v[$a0], $v[$b0]), $y0);
        $v[$a1] = $simd.u32_add($simd.u32_add($v[$a1], $v[$b1]), $y1);
        $v[$a2] = $simd.u32_add($simd.u32_add($v[$a2], $v[$b2]), $y2);
        $v[$a3] = $simd.u32_add($simd.u32_add($v[$a3], $v[$b3]), $y3);
        $v[$d0] = $rot::<_, 8>($simd, $v[$d0], $v[$a0]);
        $v[$d1] = $rot::<_, 8>($simd, $v[$d1], $v[$a1]);
        $v[$d2] = $rot::<_, 8>($simd, $v[$d2], $v[$a2]);
        $v[$d3] = $rot::<_, 8>($simd, $v[$d3], $v[$a3]);
        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$c2] = $simd.u32_add($v[$c2], $v[$d2]);
        $v[$c3] = $simd.u32_add($v[$c3], $v[$d3]);
        $v[$b0] = $rot::<_, 7>($simd, $v[$b0], $v[$c0]);
        $v[$b1] = $rot::<_, 7>($simd, $v[$b1], $v[$c1]);
        $v[$b2] = $rot::<_, 7>($simd, $v[$b2], $v[$c2]);
        $v[$b3] = $rot::<_, 7>($simd, $v[$b3], $v[$c3]);
    }};
}

/// 4-column lockstep full BLAKE3 round exposing 4-way vector pipe parallelism.
macro_rules! b3_g4_full {
    ($simd:expr, $v:expr, $m:expr, $s:expr, $rot:ident) => {{
        b3_g4_half!(
            $simd, $v, $rot, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, $m[$s[0]],
            $m[$s[2]], $m[$s[4]], $m[$s[6]], $m[$s[1]], $m[$s[3]], $m[$s[5]], $m[$s[7]]
        );
        b3_g4_half!(
            $simd, $v, $rot, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, $m[$s[8]],
            $m[$s[10]], $m[$s[12]], $m[$s[14]], $m[$s[9]], $m[$s[11]], $m[$s[13]], $m[$s[15]]
        );
    }};
}

#[inline(always)]
fn xor_ror_portable<S: Simd, const N: u32>(simd: S, a: S::U32, b: S::U32) -> S::U32 {
    simd.u32_rotate_right::<N>(simd.u32_xor(a, b))
}

#[inline(always)]
fn xor_ror_arm_v9<S: ArmV9, const N: u32>(simd: S, a: S::U32, b: S::U32) -> S::U32 {
    simd.u32_xor_rotate_right::<N>(a, b)
}

/// Multi-lane SIMD XOF expansion for BLAKE3 chain starts.
///
/// Expands all required 64-byte root XOF blocks in parallel across SIMD lanes for 2-block inputs.
struct Blake3DeriveStartsOp<'a> {
    cv: &'a [u32; 8],
    block: &'a [u32; 16],
    block_len: u32,
    blocks: usize,
    out: &'a mut [u8],
}

macro_rules! impl_blake3_derive_starts_body {
    ($self:ident, $simd:ident, $rot:ident) => {{
        let lanes = S::U32_LANES;
        let zero = $simd.u32_splat(0);
        let flags = B3_FLAG_CHUNK_END | B3_FLAG_ROOT;
        let mut m = [zero; 16];
        for i in 0..16 {
            m[i] = $simd.u32_splat($self.block[i]);
        }
        let iv = [
            $simd.u32_splat(BLAKE3_IV[0]),
            $simd.u32_splat(BLAKE3_IV[1]),
            $simd.u32_splat(BLAKE3_IV[2]),
            $simd.u32_splat(BLAKE3_IV[3]),
        ];
        let mut cv_s = [zero; 8];
        for i in 0..8 {
            cv_s[i] = $simd.u32_splat($self.cv[i]);
        }
        let mut lane_ids = [0u32; MAX_U32_LANES];
        for (i, slot) in lane_ids.iter_mut().enumerate() {
            *slot = i as u32;
        }
        let lane_v = $simd.u32_load(&lane_ids);
        let mut blk = 0usize;
        while blk < $self.blocks {
            let take = lanes.min($self.blocks - blk);
            let mut v = [
                cv_s[0],
                cv_s[1],
                cv_s[2],
                cv_s[3],
                cv_s[4],
                cv_s[5],
                cv_s[6],
                cv_s[7],
                iv[0],
                iv[1],
                iv[2],
                iv[3],
                $simd.u32_add($simd.u32_splat(blk as u32), lane_v),
                zero,
                $simd.u32_splat($self.block_len),
                $simd.u32_splat(flags),
            ];
            for s in &B3_SCHED {
                b3_g4_full!($simd, v, m, s, $rot);
            }
            let mut row = [0u32; MAX_U32_LANES];
            for i in 0..8 {
                $simd.u32_store($simd.u32_xor(v[i], v[i + 8]), &mut row);
                for l in 0..take {
                    let off = (blk + l) * 64 + i * 4;
                    $self.out[off..off + 4].copy_from_slice(&row[l].to_le_bytes());
                }
                $simd.u32_store($simd.u32_xor(v[i + 8], cv_s[i]), &mut row);
                for l in 0..take {
                    let off = (blk + l) * 64 + (i + 8) * 4;
                    $self.out[off..off + 4].copy_from_slice(&row[l].to_le_bytes());
                }
            }
            row.zeroize();
            blk += take;
        }
    }};
}

impl<S: Simd> Operation<S> for Blake3DeriveStartsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        impl_blake3_derive_starts_body!(self, simd, xor_ror_portable);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        impl_blake3_derive_starts_body!(self, simd, xor_ror_arm_v9);
    }
}

/// Expands all `l` initial BLAKE3 chain seeds of width `n` in one SIMD XOF pass.
pub(crate) fn blake3_derive_chain_starts(
    domain: &[u8],
    seed: &[u8; 32],
    label: &[u8; 16],
    counter: u64,
    l: usize,
    n: usize,
    out: &mut [[u8; MAX_N]],
) {
    let total_in = domain.len() + 32 + 16 + 8;
    if total_in > 64 && total_in <= 128 {
        let mut input = [0u8; 128];
        let mut off = 0;
        input[off..off + domain.len()].copy_from_slice(domain);
        off += domain.len();
        input[off..off + 32].copy_from_slice(seed);
        off += 32;
        input[off..off + 16].copy_from_slice(label);
        off += 16;
        input[off..off + 8].copy_from_slice(&counter.to_le_bytes());

        // Compress block 0 (64 bytes) to produce the chaining value for the root XOF block.
        let mut m0 = [0u32; 16];
        for i in 0..16 {
            m0[i] = u32::from_le_bytes(input[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [
            BLAKE3_IV[0],
            BLAKE3_IV[1],
            BLAKE3_IV[2],
            BLAKE3_IV[3],
            BLAKE3_IV[4],
            BLAKE3_IV[5],
            BLAKE3_IV[6],
            BLAKE3_IV[7],
            BLAKE3_IV[0],
            BLAKE3_IV[1],
            BLAKE3_IV[2],
            BLAKE3_IV[3],
            0,
            0,
            64,
            B3_FLAG_CHUNK_START,
        ];
        for s in &B3_SCHED {
            b3_g_scalar(&mut v, 0, 4, 8, 12, m0[s[0]], m0[s[1]]);
            b3_g_scalar(&mut v, 1, 5, 9, 13, m0[s[2]], m0[s[3]]);
            b3_g_scalar(&mut v, 2, 6, 10, 14, m0[s[4]], m0[s[5]]);
            b3_g_scalar(&mut v, 3, 7, 11, 15, m0[s[6]], m0[s[7]]);
            b3_g_scalar(&mut v, 0, 5, 10, 15, m0[s[8]], m0[s[9]]);
            b3_g_scalar(&mut v, 1, 6, 11, 12, m0[s[10]], m0[s[11]]);
            b3_g_scalar(&mut v, 2, 7, 8, 13, m0[s[12]], m0[s[13]]);
            b3_g_scalar(&mut v, 3, 4, 9, 14, m0[s[14]], m0[s[15]]);
        }
        let mut cv = [0u32; 8];
        for i in 0..8 {
            cv[i] = v[i] ^ v[i + 8];
        }

        // Expand block 1 XOF outputs in parallel across SIMD lanes.
        let mut m1 = [0u32; 16];
        for i in 0..16 {
            m1[i] = u32::from_le_bytes(input[64 + i * 4..64 + i * 4 + 4].try_into().unwrap());
        }
        let blocks = (l * n).div_ceil(64);
        let mut buf = [0u8; 32 * MAX_N + 64];
        dispatch(Blake3DeriveStartsOp {
            cv: &cv,
            block: &m1,
            block_len: (total_in - 64) as u32,
            blocks,
            out: &mut buf[..blocks * 64],
        });
        for (i, slot) in out.iter_mut().enumerate().take(l) {
            slot[..n].copy_from_slice(&buf[i * n..(i + 1) * n]);
        }

        input.zeroize();
        m0.zeroize();
        m1.zeroize();
        v.zeroize();
        cv.zeroize();
        buf.zeroize();
        return;
    }

    let mut h = commonware_cryptography_blake3::Hasher::new();
    h.update(domain);
    h.update(seed);
    h.update(label);
    h.update(&counter.to_le_bytes());
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 32 * MAX_N];
    xof.fill(&mut buf[..l * n]);
    h.zeroize();
    xof.zeroize();
    for (i, slot) in out.iter_mut().enumerate().take(l) {
        slot[..n].copy_from_slice(&buf[i * n..(i + 1) * n]);
    }
    buf.zeroize();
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
fn b3_g4_opt_portable<S: Simd>(
    simd: S,
    v: &mut [S::U32; 16],
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    b0: usize,
    b1: usize,
    b2: usize,
    b3: usize,
    c0: usize,
    c1: usize,
    c2: usize,
    c3: usize,
    d0: usize,
    d1: usize,
    d2: usize,
    d3: usize,
    mx0: Option<S::U32>,
    mx1: Option<S::U32>,
    mx2: Option<S::U32>,
    mx3: Option<S::U32>,
    my0: Option<S::U32>,
    my1: Option<S::U32>,
    my2: Option<S::U32>,
    my3: Option<S::U32>,
) {
    #[inline(always)]
    fn add_opt<S: Simd>(simd: S, a: S::U32, b: S::U32, m: Option<S::U32>) -> S::U32 {
        let ab = simd.u32_add(a, b);
        m.map_or(ab, |x| simd.u32_add(ab, x))
    }

    v[a0] = add_opt(simd, v[a0], v[b0], mx0);
    v[a1] = add_opt(simd, v[a1], v[b1], mx1);
    v[a2] = add_opt(simd, v[a2], v[b2], mx2);
    v[a3] = add_opt(simd, v[a3], v[b3], mx3);

    v[d0] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d0], v[a0]));
    v[d1] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d1], v[a1]));
    v[d2] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d2], v[a2]));
    v[d3] = simd.u32_rotate_right::<16>(simd.u32_xor(v[d3], v[a3]));

    v[c0] = simd.u32_add(v[c0], v[d0]);
    v[c1] = simd.u32_add(v[c1], v[d1]);
    v[c2] = simd.u32_add(v[c2], v[d2]);
    v[c3] = simd.u32_add(v[c3], v[d3]);

    v[b0] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b0], v[c0]));
    v[b1] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b1], v[c1]));
    v[b2] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b2], v[c2]));
    v[b3] = simd.u32_rotate_right::<12>(simd.u32_xor(v[b3], v[c3]));

    v[a0] = add_opt(simd, v[a0], v[b0], my0);
    v[a1] = add_opt(simd, v[a1], v[b1], my1);
    v[a2] = add_opt(simd, v[a2], v[b2], my2);
    v[a3] = add_opt(simd, v[a3], v[b3], my3);

    v[d0] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d0], v[a0]));
    v[d1] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d1], v[a1]));
    v[d2] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d2], v[a2]));
    v[d3] = simd.u32_rotate_right::<8>(simd.u32_xor(v[d3], v[a3]));

    v[c0] = simd.u32_add(v[c0], v[d0]);
    v[c1] = simd.u32_add(v[c1], v[d1]);
    v[c2] = simd.u32_add(v[c2], v[d2]);
    v[c3] = simd.u32_add(v[c3], v[d3]);

    v[b0] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b0], v[c0]));
    v[b1] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b1], v[c1]));
    v[b2] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b2], v[c2]));
    v[b3] = simd.u32_rotate_right::<7>(simd.u32_xor(v[b3], v[c3]));
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn b3_g4_opt_arm_v9<S: ArmV9>(
    simd: S,
    v: &mut [S::U32; 16],
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    b0: usize,
    b1: usize,
    b2: usize,
    b3: usize,
    c0: usize,
    c1: usize,
    c2: usize,
    c3: usize,
    d0: usize,
    d1: usize,
    d2: usize,
    d3: usize,
    mx0: Option<S::U32>,
    mx1: Option<S::U32>,
    mx2: Option<S::U32>,
    mx3: Option<S::U32>,
    my0: Option<S::U32>,
    my1: Option<S::U32>,
    my2: Option<S::U32>,
    my3: Option<S::U32>,
) {
    #[inline(always)]
    fn add_opt<S: Simd>(simd: S, a: S::U32, b: S::U32, m: Option<S::U32>) -> S::U32 {
        let ab = simd.u32_add(a, b);
        m.map_or(ab, |x| simd.u32_add(ab, x))
    }

    v[a0] = add_opt(simd, v[a0], v[b0], mx0);
    v[a1] = add_opt(simd, v[a1], v[b1], mx1);
    v[a2] = add_opt(simd, v[a2], v[b2], mx2);
    v[a3] = add_opt(simd, v[a3], v[b3], mx3);

    v[d0] = simd.u32_xor_rotate_right::<16>(v[d0], v[a0]);
    v[d1] = simd.u32_xor_rotate_right::<16>(v[d1], v[a1]);
    v[d2] = simd.u32_xor_rotate_right::<16>(v[d2], v[a2]);
    v[d3] = simd.u32_xor_rotate_right::<16>(v[d3], v[a3]);

    v[c0] = simd.u32_add(v[c0], v[d0]);
    v[c1] = simd.u32_add(v[c1], v[d1]);
    v[c2] = simd.u32_add(v[c2], v[d2]);
    v[c3] = simd.u32_add(v[c3], v[d3]);

    v[b0] = simd.u32_xor_rotate_right::<12>(v[b0], v[c0]);
    v[b1] = simd.u32_xor_rotate_right::<12>(v[b1], v[c1]);
    v[b2] = simd.u32_xor_rotate_right::<12>(v[b2], v[c2]);
    v[b3] = simd.u32_xor_rotate_right::<12>(v[b3], v[c3]);

    v[a0] = add_opt(simd, v[a0], v[b0], my0);
    v[a1] = add_opt(simd, v[a1], v[b1], my1);
    v[a2] = add_opt(simd, v[a2], v[b2], my2);
    v[a3] = add_opt(simd, v[a3], v[b3], my3);

    v[d0] = simd.u32_xor_rotate_right::<8>(v[d0], v[a0]);
    v[d1] = simd.u32_xor_rotate_right::<8>(v[d1], v[a1]);
    v[d2] = simd.u32_xor_rotate_right::<8>(v[d2], v[a2]);
    v[d3] = simd.u32_xor_rotate_right::<8>(v[d3], v[a3]);

    v[c0] = simd.u32_add(v[c0], v[d0]);
    v[c1] = simd.u32_add(v[c1], v[d1]);
    v[c2] = simd.u32_add(v[c2], v[d2]);
    v[c3] = simd.u32_add(v[c3], v[d3]);

    v[b0] = simd.u32_xor_rotate_right::<7>(v[b0], v[c0]);
    v[b1] = simd.u32_xor_rotate_right::<7>(v[b1], v[c1]);
    v[b2] = simd.u32_xor_rotate_right::<7>(v[b2], v[c2]);
    v[b3] = simd.u32_xor_rotate_right::<7>(v[b3], v[c3]);
}

/// Unrolls Rounds 0-diag..6 in 4-column lockstep starting from hoisted Round-0 column state,
/// omitting every message addition for zero-prefix words `0..NZ` at compile time.
macro_rules! b3_sparse_rounds_g4 {
    ($g4:ident, $simd:ident, $v:ident, $m:ident, $nz:expr) => {{
        #[inline(always)]
        const fn pick<T: Copy, const NZ: usize>(m: &[T; 16], idx: usize) -> Option<T> {
            if idx >= NZ { Some(m[idx]) } else { None }
        }
        $g4(
            $simd,
            &mut $v,
            0,
            1,
            2,
            3,
            5,
            6,
            7,
            4,
            10,
            11,
            8,
            9,
            15,
            12,
            13,
            14,
            pick::<_, $nz>($m, 8),
            pick::<_, $nz>($m, 10),
            pick::<_, $nz>($m, 12),
            pick::<_, $nz>($m, 14),
            pick::<_, $nz>($m, 9),
            pick::<_, $nz>($m, 11),
            pick::<_, $nz>($m, 13),
            pick::<_, $nz>($m, 15),
        );
        macro_rules! one_round {
            ($r:expr) => {
                $g4(
                    $simd,
                    &mut $v,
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
                    15,
                    pick::<_, $nz>($m, B3_SCHED[$r][0]),
                    pick::<_, $nz>($m, B3_SCHED[$r][2]),
                    pick::<_, $nz>($m, B3_SCHED[$r][4]),
                    pick::<_, $nz>($m, B3_SCHED[$r][6]),
                    pick::<_, $nz>($m, B3_SCHED[$r][1]),
                    pick::<_, $nz>($m, B3_SCHED[$r][3]),
                    pick::<_, $nz>($m, B3_SCHED[$r][5]),
                    pick::<_, $nz>($m, B3_SCHED[$r][7]),
                );
                $g4(
                    $simd,
                    &mut $v,
                    0,
                    1,
                    2,
                    3,
                    5,
                    6,
                    7,
                    4,
                    10,
                    11,
                    8,
                    9,
                    15,
                    12,
                    13,
                    14,
                    pick::<_, $nz>($m, B3_SCHED[$r][8]),
                    pick::<_, $nz>($m, B3_SCHED[$r][10]),
                    pick::<_, $nz>($m, B3_SCHED[$r][12]),
                    pick::<_, $nz>($m, B3_SCHED[$r][14]),
                    pick::<_, $nz>($m, B3_SCHED[$r][9]),
                    pick::<_, $nz>($m, B3_SCHED[$r][11]),
                    pick::<_, $nz>($m, B3_SCHED[$r][13]),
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
fn splat_r0<S: Simd>(simd: S, r0_s: &[u32; 16]) -> [S::U32; 16] {
    [
        simd.u32_splat(r0_s[0]),
        simd.u32_splat(r0_s[1]),
        simd.u32_splat(r0_s[2]),
        simd.u32_splat(r0_s[3]),
        simd.u32_splat(r0_s[4]),
        simd.u32_splat(r0_s[5]),
        simd.u32_splat(r0_s[6]),
        simd.u32_splat(r0_s[7]),
        simd.u32_splat(r0_s[8]),
        simd.u32_splat(r0_s[9]),
        simd.u32_splat(r0_s[10]),
        simd.u32_splat(r0_s[11]),
        simd.u32_splat(r0_s[12]),
        simd.u32_splat(r0_s[13]),
        simd.u32_splat(r0_s[14]),
        simd.u32_splat(r0_s[15]),
    ]
}

#[inline(always)]
fn b3_compress_from_r0_portable<S: Simd, const NZ: usize>(
    simd: S,
    r0_cols: &[S::U32; 16],
    m: &[S::U32; 16],
    out_words: usize,
) -> [S::U32; 8] {
    let mut v = *r0_cols;
    b3_sparse_rounds_g4!(b3_g4_opt_portable, simd, v, m, NZ);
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
    b3_sparse_rounds_g4!(b3_g4_opt_arm_v9, simd, v, m, NZ);
    let zero = simd.u32_splat(0);
    let mut cv = [zero; 8];
    for i in 0..out_words {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
    cv
}

#[inline(always)]
fn b3_compress_from_r0_scalar_portable<S: Simd, const NZ: usize>(
    simd: S,
    r0_s: &[u32; 16],
    m: &[S::U32; 16],
    out_words: usize,
) -> [S::U32; 8] {
    let mut v = splat_r0(simd, r0_s);
    b3_sparse_rounds_g4!(b3_g4_opt_portable, simd, v, m, NZ);
    let zero = simd.u32_splat(0);
    let mut cv = [zero; 8];
    for i in 0..out_words {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
    cv
}

#[inline(always)]
fn b3_compress_from_r0_scalar_arm_v9<S: ArmV9, const NZ: usize>(
    simd: S,
    r0_s: &[u32; 16],
    m: &[S::U32; 16],
    out_words: usize,
) -> [S::U32; 8] {
    let mut v = splat_r0(simd, r0_s);
    b3_sparse_rounds_g4!(b3_g4_opt_arm_v9, simd, v, m, NZ);
    let zero = simd.u32_splat(0);
    let mut cv = [zero; 8];
    for i in 0..out_words {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
    cv
}

#[inline(always)]
fn b3_compress_xof64_from_r0_scalar_portable<S: Simd, const NZ: usize>(
    simd: S,
    r0_s: &[u32; 16],
    key_s: &[u32; 8],
    m: &[S::U32; 16],
) -> [S::U32; 16] {
    let mut v = splat_r0(simd, r0_s);
    b3_sparse_rounds_g4!(b3_g4_opt_portable, simd, v, m, NZ);
    let mut out = [v[0]; 16];
    for i in 0..8 {
        out[i] = simd.u32_xor(v[i], v[i + 8]);
        out[i + 8] = simd.u32_xor(v[i + 8], simd.u32_splat(key_s[i]));
    }
    out
}

#[inline(always)]
fn b3_compress_xof64_from_r0_scalar_arm_v9<S: ArmV9, const NZ: usize>(
    simd: S,
    r0_s: &[u32; 16],
    key_s: &[u32; 8],
    m: &[S::U32; 16],
) -> [S::U32; 16] {
    let mut v = splat_r0(simd, r0_s);
    b3_sparse_rounds_g4!(b3_g4_opt_arm_v9, simd, v, m, NZ);
    let mut out = [v[0]; 16];
    for i in 0..8 {
        out[i] = simd.u32_xor(v[i], v[i + 8]);
        out[i + 8] = simd.u32_xor(v[i + 8], simd.u32_splat(key_s[i]));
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
    ($self:ident, $simd:ident, $xof_fn:ident) => {{
        let zero = $simd.u32_splat(0);
        let mut key_s = [0u32; 8];
        for w in 0..8 {
            key_s[w] = u32::from_le_bytes($self.base_key[w * 4..w * 4 + 4].try_into().unwrap());
        }
        let r0_s = b3_hoisted_r0_columns_scalar(&key_s);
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
            let zero_prefix = $self.salt_prefix[..12] == [0u8; 12];
            loop {
                m[15] = $simd.u32_add($simd.u32_splat(block_ctr_base), lane_offsets);
                let out = if zero_prefix {
                    $xof_fn::<S, 15>($simd, &r0_s, &key_s, &m)
                } else {
                    $xof_fn::<S, 12>($simd, &r0_s, &key_s, &m)
                };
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
                let out = $xof_fn::<S, 8>($simd, &r0_s, &key_s, &m);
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
        impl_blake3_grind_body!(self, simd, b3_compress_xof64_from_r0_scalar_portable)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        impl_blake3_grind_body!(self, simd, b3_compress_xof64_from_r0_scalar_arm_v9)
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
/// optionally recording every intermediate step into a `u32` SoA table
/// (`table[(step * (n / 4) + word) * total_jobs + job]`).
struct Blake3ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    /// Optional SoA u32 table of length `w * val_words * total_jobs`:
    /// word `w` of `(step, job)` lives at `tbl[(step * val_words + w) * total_jobs + job]`.
    table: Option<(&'a mut [u32], usize)>,
}

#[repr(align(64))]
struct Aligned80([u32; 80]);

/// 32-way interleaved sparse G-step running two 16-lane waves in lockstep on AVX-512.
///
/// Active message words (`idx >= 11`) live in a 640-byte aligned L1 stack buffer so all
/// 32 state vectors (`va[0..16]` and `vb[0..16]`) stay resident in ZMM0..ZMM31.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn b3_g8_sparse11_x86<S: X86V4C>(
    simd: S,
    va: &mut [S::U32; 16],
    vb: &mut [S::U32; 16],
    ma: &[u32; 80],
    mb: &[u32; 80],
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    b0: usize,
    b1: usize,
    b2: usize,
    b3: usize,
    c0: usize,
    c1: usize,
    c2: usize,
    c3: usize,
    d0: usize,
    d1: usize,
    d2: usize,
    d3: usize,
    ix0: usize,
    ix1: usize,
    ix2: usize,
    ix3: usize,
    iy0: usize,
    iy1: usize,
    iy2: usize,
    iy3: usize,
) {
    #[inline(always)]
    fn add_m<S: X86V4C>(simd: S, a: S::U32, b: S::U32, m: &[u32; 80], idx: usize) -> S::U32 {
        let ab = simd.u32_add(a, b);
        if idx >= 11 {
            let off = (idx - 11) * 16;
            simd.u32_add(ab, simd.u32_load(&m[off..off + 16]))
        } else {
            ab
        }
    }

    va[a0] = add_m(simd, va[a0], va[b0], ma, ix0);
    va[a1] = add_m(simd, va[a1], va[b1], ma, ix1);
    va[a2] = add_m(simd, va[a2], va[b2], ma, ix2);
    va[a3] = add_m(simd, va[a3], va[b3], ma, ix3);
    vb[a0] = add_m(simd, vb[a0], vb[b0], mb, ix0);
    vb[a1] = add_m(simd, vb[a1], vb[b1], mb, ix1);
    vb[a2] = add_m(simd, vb[a2], vb[b2], mb, ix2);
    vb[a3] = add_m(simd, vb[a3], vb[b3], mb, ix3);

    va[d0] = simd.u32_rotate_right::<16>(simd.u32_xor(va[d0], va[a0]));
    va[d1] = simd.u32_rotate_right::<16>(simd.u32_xor(va[d1], va[a1]));
    va[d2] = simd.u32_rotate_right::<16>(simd.u32_xor(va[d2], va[a2]));
    va[d3] = simd.u32_rotate_right::<16>(simd.u32_xor(va[d3], va[a3]));
    vb[d0] = simd.u32_rotate_right::<16>(simd.u32_xor(vb[d0], vb[a0]));
    vb[d1] = simd.u32_rotate_right::<16>(simd.u32_xor(vb[d1], vb[a1]));
    vb[d2] = simd.u32_rotate_right::<16>(simd.u32_xor(vb[d2], vb[a2]));
    vb[d3] = simd.u32_rotate_right::<16>(simd.u32_xor(vb[d3], vb[a3]));

    va[c0] = simd.u32_add(va[c0], va[d0]);
    va[c1] = simd.u32_add(va[c1], va[d1]);
    va[c2] = simd.u32_add(va[c2], va[d2]);
    va[c3] = simd.u32_add(va[c3], va[d3]);
    vb[c0] = simd.u32_add(vb[c0], vb[d0]);
    vb[c1] = simd.u32_add(vb[c1], vb[d1]);
    vb[c2] = simd.u32_add(vb[c2], vb[d2]);
    vb[c3] = simd.u32_add(vb[c3], vb[d3]);

    va[b0] = simd.u32_rotate_right::<12>(simd.u32_xor(va[b0], va[c0]));
    va[b1] = simd.u32_rotate_right::<12>(simd.u32_xor(va[b1], va[c1]));
    va[b2] = simd.u32_rotate_right::<12>(simd.u32_xor(va[b2], va[c2]));
    va[b3] = simd.u32_rotate_right::<12>(simd.u32_xor(va[b3], va[c3]));
    vb[b0] = simd.u32_rotate_right::<12>(simd.u32_xor(vb[b0], vb[c0]));
    vb[b1] = simd.u32_rotate_right::<12>(simd.u32_xor(vb[b1], vb[c1]));
    vb[b2] = simd.u32_rotate_right::<12>(simd.u32_xor(vb[b2], vb[c2]));
    vb[b3] = simd.u32_rotate_right::<12>(simd.u32_xor(vb[b3], vb[c3]));

    va[a0] = add_m(simd, va[a0], va[b0], ma, iy0);
    va[a1] = add_m(simd, va[a1], va[b1], ma, iy1);
    va[a2] = add_m(simd, va[a2], va[b2], ma, iy2);
    va[a3] = add_m(simd, va[a3], va[b3], ma, iy3);
    vb[a0] = add_m(simd, vb[a0], vb[b0], mb, iy0);
    vb[a1] = add_m(simd, vb[a1], vb[b1], mb, iy1);
    vb[a2] = add_m(simd, vb[a2], vb[b2], mb, iy2);
    vb[a3] = add_m(simd, vb[a3], vb[b3], mb, iy3);

    va[d0] = simd.u32_rotate_right::<8>(simd.u32_xor(va[d0], va[a0]));
    va[d1] = simd.u32_rotate_right::<8>(simd.u32_xor(va[d1], va[a1]));
    va[d2] = simd.u32_rotate_right::<8>(simd.u32_xor(va[d2], va[a2]));
    va[d3] = simd.u32_rotate_right::<8>(simd.u32_xor(va[d3], va[a3]));
    vb[d0] = simd.u32_rotate_right::<8>(simd.u32_xor(vb[d0], vb[a0]));
    vb[d1] = simd.u32_rotate_right::<8>(simd.u32_xor(vb[d1], vb[a1]));
    vb[d2] = simd.u32_rotate_right::<8>(simd.u32_xor(vb[d2], vb[a2]));
    vb[d3] = simd.u32_rotate_right::<8>(simd.u32_xor(vb[d3], vb[a3]));

    va[c0] = simd.u32_add(va[c0], va[d0]);
    va[c1] = simd.u32_add(va[c1], va[d1]);
    va[c2] = simd.u32_add(va[c2], va[d2]);
    va[c3] = simd.u32_add(va[c3], va[d3]);
    vb[c0] = simd.u32_add(vb[c0], vb[d0]);
    vb[c1] = simd.u32_add(vb[c1], vb[d1]);
    vb[c2] = simd.u32_add(vb[c2], vb[d2]);
    vb[c3] = simd.u32_add(vb[c3], vb[d3]);

    va[b0] = simd.u32_rotate_right::<7>(simd.u32_xor(va[b0], va[c0]));
    va[b1] = simd.u32_rotate_right::<7>(simd.u32_xor(va[b1], va[c1]));
    va[b2] = simd.u32_rotate_right::<7>(simd.u32_xor(va[b2], va[c2]));
    va[b3] = simd.u32_rotate_right::<7>(simd.u32_xor(va[b3], va[c3]));
    vb[b0] = simd.u32_rotate_right::<7>(simd.u32_xor(vb[b0], vb[c0]));
    vb[b1] = simd.u32_rotate_right::<7>(simd.u32_xor(vb[b1], vb[c1]));
    vb[b2] = simd.u32_rotate_right::<7>(simd.u32_xor(vb[b2], vb[c2]));
    vb[b3] = simd.u32_rotate_right::<7>(simd.u32_xor(vb[b3], vb[c3]));
}

#[inline(always)]
fn b3_compress_32way_sparse11_x86<S: X86V4C>(
    simd: S,
    r0_a: &[u32; 16],
    r0_b: &[u32; 16],
    ma: &[u32; 80],
    mb: &[u32; 80],
) -> ([S::U32; 4], [S::U32; 4]) {
    let mut va = splat_r0(simd, r0_a);
    let mut vb = splat_r0(simd, r0_b);
    b3_g8_sparse11_x86(
        simd, &mut va, &mut vb, ma, mb, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, 8,
        10, 12, 14, 9, 11, 13, 15,
    );
    macro_rules! one_r {
        ($r:expr) => {
            b3_g8_sparse11_x86(
                simd,
                &mut va,
                &mut vb,
                ma,
                mb,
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
                15,
                B3_SCHED[$r][0],
                B3_SCHED[$r][2],
                B3_SCHED[$r][4],
                B3_SCHED[$r][6],
                B3_SCHED[$r][1],
                B3_SCHED[$r][3],
                B3_SCHED[$r][5],
                B3_SCHED[$r][7],
            );
            b3_g8_sparse11_x86(
                simd,
                &mut va,
                &mut vb,
                ma,
                mb,
                0,
                1,
                2,
                3,
                5,
                6,
                7,
                4,
                10,
                11,
                8,
                9,
                15,
                12,
                13,
                14,
                B3_SCHED[$r][8],
                B3_SCHED[$r][10],
                B3_SCHED[$r][12],
                B3_SCHED[$r][14],
                B3_SCHED[$r][9],
                B3_SCHED[$r][11],
                B3_SCHED[$r][13],
                B3_SCHED[$r][15],
            );
        };
    }
    one_r!(1);
    one_r!(2);
    one_r!(3);
    one_r!(4);
    one_r!(5);
    one_r!(6);
    (
        [
            simd.u32_xor(va[0], va[8]),
            simd.u32_xor(va[1], va[9]),
            simd.u32_xor(va[2], va[10]),
            simd.u32_xor(va[3], va[11]),
        ],
        [
            simd.u32_xor(vb[0], vb[8]),
            simd.u32_xor(vb[1], vb[9]),
            simd.u32_xor(vb[2], vb[10]),
            simd.u32_xor(vb[3], vb[11]),
        ],
    )
}

macro_rules! impl_blake3_chains_body {
    ($self:ident, $simd:ident, $r0_fn:ident, $from_r0_fn:ident, $from_r0_scalar_fn:ident, $full_fn:ident) => {{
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

            let mut first_key_s = [0u32; 8];
            let mut key_v = [zero; 8];
            if same_key {
                for w in 0..8 {
                    first_key_s[w] =
                        u32::from_le_bytes(first_key[w * 4..w * 4 + 4].try_into().unwrap());
                    key_v[w] = $simd.u32_splat(first_key_s[w]);
                }
            } else {
                for w in 0..8 {
                    key_v[w] = $simd.u32_load(&key_w[w]);
                }
            }
            let r0_s = b3_hoisted_r0_columns_scalar(&first_key_s);
            let r0_cols = if can_hoist_r0 && !same_key {
                $r0_fn($simd, &key_v, &iv)
            } else {
                [zero; 16]
            };
            let mut cur_val = [zero; 8];
            for w in 0..val_words {
                cur_val[w] = $simd.u32_load(&val_w[w]);
            }
            let mut pos_v = $simd.u32_load(&pos_arr);
            let mut rem_v = $simd.u32_load(&rem);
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

                let cv = if n == 16 && same_key {
                    $from_r0_scalar_fn::<S, 11>($simd, &r0_s, &m, 4)
                } else if n == 16 {
                    $from_r0_fn::<S, 11>($simd, &r0_cols, &m, 4)
                } else if can_hoist_r0 && same_key {
                    $from_r0_scalar_fn::<S, 9>($simd, &r0_s, &m, val_words)
                } else if can_hoist_r0 {
                    $from_r0_fn::<S, 9>($simd, &r0_cols, &m, val_words)
                } else {
                    let mut cv = key_v;
                    $full_fn($simd, &mut cv, &iv, &m, 64, flags);
                    cv
                };

                if step < min_steps {
                    cur_val[..val_words].copy_from_slice(&cv[..val_words]);
                    rem_v = $simd.u32_sub(rem_v, one);
                } else {
                    let dec = $simd.u32_min(rem_v, one);
                    let mask = $simd.u32_sub(zero, dec);
                    rem_v = $simd.u32_sub(rem_v, dec);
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
    fn x86_v4c(mut self, simd: S)
    where
        S: X86V4C,
    {
        if self.n != 16 || self.jobs.len() < 32 {
            self.portable(simd);
            return;
        }
        // Recording into a SoA table uses global job offsets across all chunks. Fall back to
        // portable when any 32-job chunk is partial or has mixed keys within a 16-lane half.
        if self.table.is_some() {
            let compatible = self.jobs.len().is_multiple_of(32)
                && self.jobs.as_chunks::<16>().0.iter().all(|chunk| {
                    let k = chunk[0].key;
                    chunk[1..].iter().all(|j| j.key == k)
                });
            if !compatible {
                self.portable(simd);
                return;
            }
        }

        let zero = simd.u32_splat(0);
        let one = simd.u32_splat(1);
        let mut base = 0usize;
        while base + 32 <= self.jobs.len() {
            let key_a = self.jobs[base].key;
            let key_b = self.jobs[base + 16].key;
            let same_a = self.jobs[base + 1..base + 16]
                .iter()
                .all(|j| j.key == key_a);
            let same_b = self.jobs[base + 17..base + 32]
                .iter()
                .all(|j| j.key == key_b);
            if !same_a || !same_b {
                break;
            }

            let mut ka = [0u32; 8];
            let mut kb = [0u32; 8];
            for w in 0..8 {
                ka[w] = u32::from_le_bytes(key_a[w * 4..w * 4 + 4].try_into().unwrap());
                kb[w] = u32::from_le_bytes(key_b[w * 4..w * 4 + 4].try_into().unwrap());
            }
            let r0_a = b3_hoisted_r0_columns_scalar(&ka);
            let r0_b = b3_hoisted_r0_columns_scalar(&kb);

            let mut ma_buf = Aligned80([0u32; 80]);
            let mut mb_buf = Aligned80([0u32; 80]);
            let ma = &mut ma_buf.0;
            let mb = &mut mb_buf.0;
            let mut rem_a = [0u32; 16];
            let mut rem_b = [0u32; 16];
            let mut max_steps = 0u32;
            let mut min_steps = u32::MAX;
            for lane in 0..16 {
                let ja = &self.jobs[base + lane];
                let jb = &self.jobs[base + 16 + lane];
                for w in 0..4 {
                    ma[w * 16 + lane] =
                        u32::from_le_bytes(ja.val[w * 4..w * 4 + 4].try_into().unwrap());
                    mb[w * 16 + lane] =
                        u32::from_le_bytes(jb.val[w * 4..w * 4 + 4].try_into().unwrap());
                }
                ma[64 + lane] = ja.start_pos;
                mb[64 + lane] = jb.start_pos;
                rem_a[lane] = ja.steps;
                rem_b[lane] = jb.steps;
                max_steps = max_steps.max(ja.steps).max(jb.steps);
                min_steps = min_steps.min(ja.steps).min(jb.steps);
            }

            if let Some((ref mut tbl, total_jobs)) = self.table {
                for w in 0..4 {
                    let row_a = w * total_jobs + base;
                    tbl[row_a..row_a + 16].copy_from_slice(&ma[w * 16..w * 16 + 16]);
                    let row_b = w * total_jobs + base + 16;
                    tbl[row_b..row_b + 16].copy_from_slice(&mb[w * 16..w * 16 + 16]);
                }
            }

            let mut rem_va = simd.u32_load(&rem_a);
            let mut rem_vb = simd.u32_load(&rem_b);

            for step in 0..max_steps {
                let (cva, cvb) = b3_compress_32way_sparse11_x86(simd, &r0_a, &r0_b, ma, mb);
                if step < min_steps {
                    for w in 0..4 {
                        simd.u32_store(cva[w], &mut ma[w * 16..w * 16 + 16]);
                        simd.u32_store(cvb[w], &mut mb[w * 16..w * 16 + 16]);
                    }
                    rem_va = simd.u32_sub(rem_va, one);
                    rem_vb = simd.u32_sub(rem_vb, one);
                    if let Some((ref mut tbl, total_jobs)) = self.table {
                        let step_base = (step + 1) as usize * 4;
                        for w in 0..4 {
                            let row_a = (step_base + w) * total_jobs + base;
                            simd.u32_store(cva[w], &mut tbl[row_a..row_a + 16]);
                            let row_b = (step_base + w) * total_jobs + base + 16;
                            simd.u32_store(cvb[w], &mut tbl[row_b..row_b + 16]);
                        }
                    }
                } else {
                    let dec_a = simd.u32_min(rem_va, one);
                    let mask_a = simd.u32_sub(zero, dec_a);
                    rem_va = simd.u32_sub(rem_va, dec_a);
                    let dec_b = simd.u32_min(rem_vb, one);
                    let mask_b = simd.u32_sub(zero, dec_b);
                    rem_vb = simd.u32_sub(rem_vb, dec_b);
                    let step_base = (step + 1) as usize * 4;
                    for w in 0..4 {
                        let cur_a = simd.u32_load(&ma[w * 16..w * 16 + 16]);
                        let cur_b = simd.u32_load(&mb[w * 16..w * 16 + 16]);
                        let next_a = simd.u32_select(mask_a, cva[w], cur_a);
                        let next_b = simd.u32_select(mask_b, cvb[w], cur_b);
                        simd.u32_store(next_a, &mut ma[w * 16..w * 16 + 16]);
                        simd.u32_store(next_b, &mut mb[w * 16..w * 16 + 16]);
                        if let Some((ref mut tbl, total_jobs)) = self.table {
                            let row_a = (step_base + w) * total_jobs + base;
                            simd.u32_store(next_a, &mut tbl[row_a..row_a + 16]);
                            let row_b = (step_base + w) * total_jobs + base + 16;
                            simd.u32_store(next_b, &mut tbl[row_b..row_b + 16]);
                        }
                    }
                }
                let pos_a = simd.u32_add(simd.u32_load(&ma[64..80]), one);
                let pos_b = simd.u32_add(simd.u32_load(&mb[64..80]), one);
                simd.u32_store(pos_a, &mut ma[64..80]);
                simd.u32_store(pos_b, &mut mb[64..80]);
            }

            for lane in 0..16 {
                let ja = &mut self.jobs[base + lane];
                for w in 0..4 {
                    ja.val[w * 4..w * 4 + 4].copy_from_slice(&ma[w * 16 + lane].to_le_bytes());
                }
                ja.start_pos += ja.steps;
                ja.steps = 0;

                let jb = &mut self.jobs[base + 16 + lane];
                for w in 0..4 {
                    jb.val[w * 4..w * 4 + 4].copy_from_slice(&mb[w * 16 + lane].to_le_bytes());
                }
                jb.start_pos += jb.steps;
                jb.steps = 0;
            }
            base += 32;
        }
        if base < self.jobs.len() {
            Blake3ChainsOp {
                jobs: &mut self.jobs[base..],
                n: self.n,
                table: None,
            }
            .portable(simd);
        }
    }

    #[inline(always)]
    fn portable(mut self, simd: S) {
        impl_blake3_chains_body!(
            self,
            simd,
            b3_hoisted_r0_columns,
            b3_compress_from_r0_portable,
            b3_compress_from_r0_scalar_portable,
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
            b3_compress_from_r0_scalar_arm_v9,
            b3_compress_arm_v9
        )
    }
}

/// Runs BLAKE3 chain jobs in parallel. For multi-wave non-uniform batches, sorts jobs by step
/// count descending so every SIMD wave groups equal-length chains together.
pub(crate) fn blake3_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    if jobs.is_empty() {
        return;
    }
    struct LanesOp;
    impl<S: Simd> Operation<S> for LanesOp {
        type Output = usize;
        #[inline(always)]
        fn portable(self, _simd: S) -> usize {
            S::U32_LANES
        }
    }
    let simd_lanes = dispatch(LanesOp);
    let single_wave_32 = simd_lanes == 16 && n == 16 && jobs.len() == 32;
    let uniform =
        jobs.len() <= simd_lanes || single_wave_32 || jobs.iter().all(|j| j.steps == jobs[0].steps);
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

/// Runs two independent 16-chain `n == 16` keys simultaneously in one 32-way interleaved
/// AVX-512 pass, writing each key's chain steps into its own `W * 4 * 16` SoA table.
struct Blake3TwoKeysOp<'a> {
    jobs_a: &'a mut [ChainJob; 16],
    jobs_b: &'a mut [ChainJob; 16],
    tbl_a: &'a mut [u32],
    tbl_b: &'a mut [u32],
}

impl<S: Simd> Operation<S> for Blake3TwoKeysOp<'_> {
    type Output = ();

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let one = simd.u32_splat(1);
        let mut ka = [0u32; 8];
        let mut kb = [0u32; 8];
        for w in 0..8 {
            ka[w] = u32::from_le_bytes(self.jobs_a[0].key[w * 4..w * 4 + 4].try_into().unwrap());
            kb[w] = u32::from_le_bytes(self.jobs_b[0].key[w * 4..w * 4 + 4].try_into().unwrap());
        }
        let r0_a = b3_hoisted_r0_columns_scalar(&ka);
        let r0_b = b3_hoisted_r0_columns_scalar(&kb);
        let steps = self.jobs_a[0].steps;
        let mut ma_buf = Aligned80([0u32; 80]);
        let mut mb_buf = Aligned80([0u32; 80]);
        let ma = &mut ma_buf.0;
        let mb = &mut mb_buf.0;
        for lane in 0..16 {
            for w in 0..4 {
                ma[w * 16 + lane] =
                    u32::from_le_bytes(self.jobs_a[lane].val[w * 4..w * 4 + 4].try_into().unwrap());
                mb[w * 16 + lane] =
                    u32::from_le_bytes(self.jobs_b[lane].val[w * 4..w * 4 + 4].try_into().unwrap());
            }
            ma[64 + lane] = self.jobs_a[lane].start_pos;
            mb[64 + lane] = self.jobs_b[lane].start_pos;
        }
        self.tbl_a[..64].copy_from_slice(&ma[..64]);
        self.tbl_b[..64].copy_from_slice(&mb[..64]);
        for step in 0..steps {
            let (cva, cvb) = b3_compress_32way_sparse11_x86(simd, &r0_a, &r0_b, ma, mb);
            let out_off = (step + 1) as usize * 64;
            for w in 0..4 {
                simd.u32_store(cva[w], &mut ma[w * 16..w * 16 + 16]);
                simd.u32_store(cvb[w], &mut mb[w * 16..w * 16 + 16]);
                simd.u32_store(
                    cva[w],
                    &mut self.tbl_a[out_off + w * 16..out_off + w * 16 + 16],
                );
                simd.u32_store(
                    cvb[w],
                    &mut self.tbl_b[out_off + w * 16..out_off + w * 16 + 16],
                );
            }
            let pos_a = simd.u32_add(simd.u32_load(&ma[64..80]), one);
            let pos_b = simd.u32_add(simd.u32_load(&mb[64..80]), one);
            simd.u32_store(pos_a, &mut ma[64..80]);
            simd.u32_store(pos_b, &mut mb[64..80]);
        }
        for lane in 0..16 {
            for w in 0..4 {
                self.jobs_a[lane].val[w * 4..w * 4 + 4]
                    .copy_from_slice(&ma[w * 16 + lane].to_le_bytes());
                self.jobs_b[lane].val[w * 4..w * 4 + 4]
                    .copy_from_slice(&mb[w * 16 + lane].to_le_bytes());
            }
            self.jobs_a[lane].start_pos += steps;
            self.jobs_a[lane].steps = 0;
            self.jobs_b[lane].start_pos += steps;
            self.jobs_b[lane].steps = 0;
        }
        ma_buf.0.zeroize();
        mb_buf.0.zeroize();
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        Blake3ChainsOp {
            jobs: self.jobs_a,
            n: 16,
            table: Some((self.tbl_a, 16)),
        }
        .portable(simd);
        Blake3ChainsOp {
            jobs: self.jobs_b,
            n: 16,
            table: Some((self.tbl_b, 16)),
        }
        .portable(simd);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        Blake3ChainsOp {
            jobs: self.jobs_a,
            n: 16,
            table: Some((self.tbl_a, 16)),
        }
        .arm_v9(simd);
        Blake3ChainsOp {
            jobs: self.jobs_b,
            n: 16,
            table: Some((self.tbl_b, 16)),
        }
        .arm_v9(simd);
    }
}

pub(crate) fn blake3_run_two_keys_16(
    jobs_a: &mut [ChainJob; 16],
    jobs_b: &mut [ChainJob; 16],
    tbl_a: &mut [u32],
    tbl_b: &mut [u32],
) {
    dispatch(Blake3TwoKeysOp {
        jobs_a,
        jobs_b,
        tbl_a,
        tbl_b,
    });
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

/// SHA-256 state `[A, B, C, D, E, F, G, H]` as the Armv8 SHA2 registers `[A, B, C, D]` and
/// `[E, F, G, H]`.
#[inline(always)]
fn sha256_neon_state<S: Neon>(simd: S, h: &[u32; 8]) -> [S::U32x4; 2] {
    [simd.u32x4_load(&h[..4]), simd.u32x4_load(&h[4..])]
}

/// Compresses big-endian block words `blocks[i]` into `state[i]` for `L` independent
/// streams with the Armv8 SHA2 instructions and returns each resulting `[A, ..., H]`.
///
/// Each stream's rounds form one dependency chain, so the streams are interleaved round
/// group by round group to keep every SHA pipeline busy.
#[inline(always)]
fn sha256_neon_compress<S: Neon, const L: usize>(
    simd: S,
    state: &[[S::U32x4; 2]; L],
    blocks: &[[u32; 16]; L],
) -> [[u32; 8]; L] {
    let mut w: [[S::U32x4; 4]; L] =
        array::from_fn(|s| array::from_fn(|q| simd.u32x4_load(&blocks[s][4 * q..])));
    let mut abcd: [S::U32x4; L] = array::from_fn(|s| state[s][0]);
    let mut efgh: [S::U32x4; L] = array::from_fn(|s| state[s][1]);

    // Group `g` runs rounds 4g..4g+4 with `w[g % 4] = W[4g..4g+4]`, then replaces it
    // with `W[4g+16..4g+20]`.
    for g in 0..16 {
        let k = simd.u32x4_load(&SHA256_K[4 * g..]);
        for s in 0..L {
            let wk = simd.u32x4_add(w[s][g % 4], k);
            if g < 12 {
                w[s][g % 4] = simd.sha256_su1(
                    simd.sha256_su0(w[s][g % 4], w[s][(g + 1) % 4]),
                    w[s][(g + 2) % 4],
                    w[s][(g + 3) % 4],
                );
            }
            let prev = abcd[s];
            abcd[s] = simd.sha256_h(prev, efgh[s], wk);
            efgh[s] = simd.sha256_h2(efgh[s], prev, wk);
        }
    }

    let mut out = [[0u32; 8]; L];
    for s in 0..L {
        simd.u32x4_store(simd.u32x4_add(abcd[s], state[s][0]), &mut out[s][..4]);
        simd.u32x4_store(simd.u32x4_add(efgh[s], state[s][1]), &mut out[s][4..]);
    }
    out
}

/// Chaining value after absorbing the zero-padded key block `key[32] || 0^{32}`.
#[inline(always)]
fn sha256_neon_key_midstate<S: Neon>(simd: S, key: &[u8; 32]) -> [S::U32x4; 2] {
    let mut block = [0u32; 16];
    for (word, bytes) in block.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let iv = sha256_neon_state(simd, &SHA256_IV);
    let mid = sha256_neon_compress(simd, &[iv], &[block])[0];
    sha256_neon_state(simd, &mid)
}

/// Salt grinding on `L` interleaved SHA2 streams. Returns the smallest matching counter,
/// like the multi-lane path.
#[inline(always)]
fn sha256_neon_grind<S: Neon, const L: usize>(
    simd: S,
    op: Sha256GrindOp<'_>,
) -> (u32, [u8; MAX_N]) {
    let mid = [sha256_neon_key_midstate(simd, op.base_key); L];

    // Block 1: salt_prefix || ctr_le || 0x80 || zeros || bitlen
    let salt_words = op.n / 4;
    let mut block = [0u32; 16];
    for (word, bytes) in block[..salt_words - 1]
        .iter_mut()
        .zip(op.salt_prefix.as_chunks::<4>().0)
    {
        *word = u32::from_be_bytes(*bytes);
    }
    block[salt_words] = 0x8000_0000;
    let total_bits = ((64 + op.n) as u64) * 8;
    block[14] = (total_bits >> 32) as u32;
    block[15] = total_bits as u32;
    let mut blocks = [block; L];

    let mut ctr_base = 0u32;
    loop {
        for (s, block) in blocks.iter_mut().enumerate() {
            block[salt_words - 1] = ctr_base.wrapping_add(s as u32).swap_bytes();
        }
        let out = sha256_neon_compress(simd, &mid, &blocks);
        for (s, words) in out.iter().enumerate() {
            let mut digest = [0u8; MAX_N];
            for (bytes, word) in digest[..op.n].as_chunks_mut::<4>().0.iter_mut().zip(words) {
                *bytes = word.to_be_bytes();
            }
            if digits_sum_matches(&digest, op.n, op.w, op.target_sum) {
                return (ctr_base.wrapping_add(s as u32), digest);
            }
        }
        ctr_base = ctr_base.wrapping_add(L as u32);
    }
}

/// Chain advancement on `L` interleaved SHA2 streams. A stream takes the next job as soon
/// as its chain ends, so unequal step counts waste no compressions. Table rows past a job's
/// own `steps` are left untouched.
#[inline(always)]
fn sha256_neon_chains<S: Neon, const L: usize>(simd: S, op: Sha256ChainsOp<'_>) {
    const IDLE: usize = usize::MAX;
    let Sha256ChainsOp {
        jobs,
        n,
        mut table,
    } = op;
    let val_words = n / 4;

    // Block 1: val[..n] || pos_le || 0x80 || zeros || bitlen
    let mut tail = [0u32; 16];
    tail[val_words + 1] = 0x8000_0000;
    let total_bits = ((64 + n + 4) as u64) * 8;
    tail[14] = (total_bits >> 32) as u32;
    tail[15] = total_bits as u32;

    let mut mids = [sha256_neon_state(simd, &SHA256_IV); L];
    let mut blocks = [tail; L];
    let mut slots = [IDLE; L];
    let mut done = [0u32; L];
    let mut cached: Option<([u8; 32], [S::U32x4; 2])> = None;
    let mut next = 0;
    loop {
        // Refill idle streams. Jobs without steps only record their start row.
        let mut busy = false;
        for s in 0..L {
            while slots[s] == IDLE && next < jobs.len() {
                let job = &jobs[next];
                let mut block = tail;
                for (word, bytes) in block[..val_words]
                    .iter_mut()
                    .zip(job.val.as_chunks::<4>().0)
                {
                    *word = u32::from_be_bytes(*bytes);
                }
                if let Some((ref mut tbl, total_jobs)) = table {
                    for (w, &word) in block[..val_words].iter().enumerate() {
                        tbl[w * total_jobs + next] = word.swap_bytes();
                    }
                }
                if job.steps > 0 {
                    mids[s] = match cached {
                        Some((key, mid)) if key == job.key => mid,
                        _ => {
                            let mid = sha256_neon_key_midstate(simd, &job.key);
                            cached = Some((job.key, mid));
                            mid
                        }
                    };
                    blocks[s] = block;
                    slots[s] = next;
                    done[s] = 0;
                }
                next += 1;
            }
            busy |= slots[s] != IDLE;
        }
        if !busy {
            break;
        }

        // Advance every busy stream one step. Idle streams compress stale blocks.
        for s in 0..L {
            if slots[s] != IDLE {
                blocks[s][val_words] = (jobs[slots[s]].start_pos + done[s]).swap_bytes();
            }
        }
        let out = sha256_neon_compress(simd, &mids, &blocks);
        for s in 0..L {
            let j = slots[s];
            if j == IDLE {
                continue;
            }
            blocks[s][..val_words].copy_from_slice(&out[s][..val_words]);
            done[s] += 1;
            if let Some((ref mut tbl, total_jobs)) = table {
                let row = done[s] as usize * val_words;
                for (w, &word) in out[s][..val_words].iter().enumerate() {
                    tbl[(row + w) * total_jobs + j] = word.swap_bytes();
                }
            }
            if done[s] == jobs[j].steps {
                for (bytes, word) in jobs[j].val[..n].as_chunks_mut::<4>().0.iter_mut().zip(&out[s]) {
                    *bytes = word.to_be_bytes();
                }
                slots[s] = IDLE;
            }
        }
    }

    for job in jobs.iter_mut() {
        job.start_pos += job.steps;
        job.steps = 0;
    }
    for block in &mut blocks {
        block.zeroize();
    }
}

/// Advances chains one at a time through `sha2`'s compression function, which uses the SHA
/// extensions when present. Few chains leave most lanes of a wide kernel idle, and SHA-NI
/// cannot run inside the AVX-512 kernels without a large state-transition penalty.
fn sha256_serial_chains(op: Sha256ChainsOp<'_>) {
    let Sha256ChainsOp {
        jobs,
        n,
        mut table,
    } = op;
    let val_words = n / 4;

    // Block 1: val[..n] || pos_le || 0x80 || zeros || bitlen
    let mut block = [0u8; 64];
    block[n + 4] = 0x80;
    block[56..].copy_from_slice(&(((64 + n + 4) as u64) * 8).to_be_bytes());

    let mut key_block = [0u8; 64];
    let mut mid = SHA256_IV;
    let mut cached = None;
    for (j, job) in jobs.iter_mut().enumerate() {
        block[..n].copy_from_slice(&job.val[..n]);
        if let Some((ref mut tbl, total_jobs)) = table {
            for (w, bytes) in block[..n].as_chunks::<4>().0.iter().enumerate() {
                tbl[w * total_jobs + j] = u32::from_le_bytes(*bytes);
            }
        }
        if job.steps == 0 {
            continue;
        }
        if cached != Some(job.key) {
            key_block[..32].copy_from_slice(&job.key);
            mid = SHA256_IV;
            compress256(&mut mid, &[key_block]);
            cached = Some(job.key);
        }
        for step in 0..job.steps {
            block[n..n + 4].copy_from_slice(&(job.start_pos + step).to_le_bytes());
            let mut state = mid;
            compress256(&mut state, &[block]);
            for (bytes, word) in block[..n].as_chunks_mut::<4>().0.iter_mut().zip(&state) {
                *bytes = word.to_be_bytes();
            }
            if let Some((ref mut tbl, total_jobs)) = table {
                let row = (step + 1) as usize * val_words;
                for (w, bytes) in block[..n].as_chunks::<4>().0.iter().enumerate() {
                    tbl[(row + w) * total_jobs + j] = u32::from_le_bytes(*bytes);
                }
            }
        }
        job.val[..n].copy_from_slice(&block[..n]);
        job.start_pos += job.steps;
        job.steps = 0;
    }
    block.zeroize();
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
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        sha256_neon_grind::<S, 4>(simd, self)
    }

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
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        sha256_neon_chains::<S, 4>(simd, self);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // A 16-lane compression costs about 5.5 serial SHA-NI compressions, and each group
        // of lanes runs as long as its longest chain.
        let serial: u64 = self.jobs.iter().map(|job| u64::from(job.steps)).sum();
        let wide: u64 = self
            .jobs
            .chunks(S::U32_LANES)
            .map(|group| group.iter().map(|job| u64::from(job.steps)).max().unwrap_or(0))
            .sum();
        if serial * 2 < wide * 11 {
            sha256_serial_chains(self);
        } else {
            self.portable(simd);
        }
    }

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
    if table.is_some() || jobs.len() <= 1 || jobs.iter().all(|j| j.steps == jobs[0].steps) {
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
    for job in &mut sorted {
        job.val.zeroize();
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
    if table.is_some() || jobs.len() <= 1 || jobs.iter().all(|j| j.steps == jobs[0].steps) {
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
    for job in &mut sorted {
        job.val.zeroize();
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

            // Wide-XOF salt grinding across all emulated and native backends (both nonzero and zero prefix).
            for prefix in [&salt_prefix, &[0u8; MAX_N]] {
                let (ctr, digest) = backends::run!(&RunGrind {
                    base_key: &base_key,
                    salt_prefix: prefix,
                    n,
                    w,
                    target_sum: s,
                    kind: 0,
                });
                let mut full_salt = [0u8; MAX_N];
                full_salt[..n - 4].copy_from_slice(&prefix[..n - 4]);
                full_salt[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
                let mut expected = [0u8; MAX_N];
                blake3_salt_hash_scalar(&base_key, &full_salt, n, &mut expected);
                assert_eq!(&digest[..n], &expected[..n]);
                assert!(digits_sum_matches(&digest, n, w, s));
            }
        }

        // 32-way interleaved x86_v4c path: exact 32-job (with and without table) and 35-job tail.
        for count in [32usize, 35usize] {
            let init = make_jobs(count, 16, true);
            let (got_vals, _) = backends::run!(&RunBlake3Chains {
                jobs: &init,
                n: 16,
                with_table: false,
            });
            let mut simd_jobs = init.clone();
            blake3_run_chains(&mut simd_jobs, 16, None);
            for ((orig, got_api), got_emul) in init.iter().zip(&simd_jobs).zip(&got_vals) {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    blake3_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, 16, &mut next);
                    cur = next;
                }
                assert_eq!(&got_api.val[..16], &cur[..16]);
                assert_eq!(&got_emul[..16], &cur[..16]);
            }
        }
        let mut tbl32 = make_jobs(32, 16, true);
        for j in &mut tbl32 {
            j.start_pos = 0;
            j.steps = 5;
        }
        backends::run!(&RunBlake3Chains {
            jobs: &tbl32,
            n: 16,
            with_table: true,
        });

        // Non-uniform steps with table recording: every step <= job.steps must match the chain,
        // and any step > job.steps written by a wider lane must keep the frozen final value (never
        // an unmasked post-completion hash).
        struct RunMixedTable<'a>(&'a [ChainJob]);
        impl<S: Simd> Operation<S> for &RunMixedTable<'_> {
            type Output = Vec<[u8; MAX_N]>;
            fn portable(self, simd: S) -> Self::Output {
                let mut jobs = self.0.to_vec();
                let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
                let total = jobs.len();
                let mut tbl = vec![0u32; (max_steps + 1) * 4 * total];
                simd.execute(Blake3ChainsOp {
                    jobs: &mut jobs,
                    n: 16,
                    table: Some((&mut tbl[..], total)),
                });
                for (idx, orig) in self.0.iter().enumerate() {
                    let mut cur = orig.val;
                    let mut next = [0u8; MAX_N];
                    for step in 0..=max_steps {
                        let mut got = [0u8; 16];
                        for w in 0..4 {
                            let word = tbl[(step * 4 + w) * total + idx];
                            got[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
                        }
                        if step <= orig.steps as usize {
                            assert_eq!(got, &cur[..16]);
                            if step < orig.steps as usize {
                                blake3_chain_step_scalar(
                                    &orig.key,
                                    &cur,
                                    orig.start_pos + step as u32,
                                    16,
                                    &mut next,
                                );
                                cur = next;
                            }
                        } else {
                            assert!(got == [0u8; 16] || got == cur[..16]);
                        }
                    }
                }
                jobs.into_iter().map(|j| j.val).collect()
            }
        }
        let mut tbl32_mixed = make_jobs(32, 16, true);
        for (i, j) in tbl32_mixed.iter_mut().enumerate() {
            j.start_pos = 0;
            j.steps = (i % 6) as u32;
        }
        backends::run!(&RunMixedTable(&tbl32_mixed));

        // Dual-key 32-way interleaved path matches scalar reference and produces identical tables.
        struct RunTwoKeys<'a> {
            ja: &'a [ChainJob; 16],
            jb: &'a [ChainJob; 16],
        }
        impl<S: Simd> Operation<S> for &RunTwoKeys<'_> {
            type Output = (Vec<[u8; MAX_N]>, Vec<[u8; MAX_N]>, Vec<u32>, Vec<u32>);
            fn portable(self, simd: S) -> Self::Output {
                let mut ja = *self.ja;
                let mut jb = *self.jb;
                let w = (ja[0].steps + 1) as usize;
                let mut tbl_a = vec![0u32; w * 4 * 16];
                let mut tbl_b = vec![0u32; w * 4 * 16];
                simd.execute(Blake3TwoKeysOp {
                    jobs_a: &mut ja,
                    jobs_b: &mut jb,
                    tbl_a: &mut tbl_a,
                    tbl_b: &mut tbl_b,
                });
                (
                    ja.iter().map(|j| j.val).collect(),
                    jb.iter().map(|j| j.val).collect(),
                    tbl_a,
                    tbl_b,
                )
            }
        }
        let mut ja_vec = make_jobs(16, 16, true);
        let mut jb_vec = make_jobs(16, 16, true);
        for (i, j) in ja_vec.iter_mut().enumerate() {
            j.key = [0x11u8; 32];
            j.start_pos = (i as u32) << 16;
            j.steps = 7;
        }
        for (i, j) in jb_vec.iter_mut().enumerate() {
            j.key = [0x22u8; 32];
            j.start_pos = (i as u32) << 16;
            j.steps = 7;
        }
        let ja: [ChainJob; 16] = ja_vec.try_into().unwrap();
        let jb: [ChainJob; 16] = jb_vec.try_into().unwrap();
        let (out_a, out_b, _, _) = backends::run!(&RunTwoKeys { ja: &ja, jb: &jb });
        for i in 0..16 {
            for (orig, got) in [(&ja[i], &out_a[i]), (&jb[i], &out_b[i])] {
                let mut cur = orig.val;
                let mut next = [0u8; MAX_N];
                for step in 0..orig.steps {
                    blake3_chain_step_scalar(&orig.key, &cur, orig.start_pos + step, 16, &mut next);
                    cur = next;
                }
                assert_eq!(&got[..16], &cur[..16]);
            }
        }

        // Multi-lane SIMD XOF chain-start derivation matches blake3::Hasher across all backends
        // and parameter profiles.
        struct RunDeriveStarts<'a> {
            cv: &'a [u32; 8],
            block: &'a [u32; 16],
            block_len: u32,
            blocks: usize,
        }
        impl<S: Simd> Operation<S> for &RunDeriveStarts<'_> {
            type Output = Vec<u8>;
            fn portable(self, simd: S) -> Self::Output {
                let mut out = vec![0u8; self.blocks * 64];
                simd.execute(Blake3DeriveStartsOp {
                    cv: self.cv,
                    block: self.block,
                    block_len: self.block_len,
                    blocks: self.blocks,
                    out: &mut out,
                });
                out
            }
        }
        let domain = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CHAIN";
        let seed = [0x5Au8; 32];
        let label = [0xA5u8; 16];
        let mut derive_in = [0u8; 128];
        let mut off = 0;
        derive_in[off..off + domain.len()].copy_from_slice(domain);
        off += domain.len();
        derive_in[off..off + 32].copy_from_slice(&seed);
        off += 32;
        derive_in[off..off + 16].copy_from_slice(&label);
        off += 16;
        derive_in[off..off + 8].copy_from_slice(&42u64.to_le_bytes());
        let total_in = off + 8;
        let mut m0 = [0u32; 16];
        let mut m1 = [0u32; 16];
        for i in 0..16 {
            m0[i] = u32::from_le_bytes(derive_in[i * 4..i * 4 + 4].try_into().unwrap());
            m1[i] = u32::from_le_bytes(derive_in[64 + i * 4..64 + i * 4 + 4].try_into().unwrap());
        }
        let mut v0 = [
            BLAKE3_IV[0],
            BLAKE3_IV[1],
            BLAKE3_IV[2],
            BLAKE3_IV[3],
            BLAKE3_IV[4],
            BLAKE3_IV[5],
            BLAKE3_IV[6],
            BLAKE3_IV[7],
            BLAKE3_IV[0],
            BLAKE3_IV[1],
            BLAKE3_IV[2],
            BLAKE3_IV[3],
            0,
            0,
            64,
            B3_FLAG_CHUNK_START,
        ];
        for s in &B3_SCHED {
            b3_g_scalar(&mut v0, 0, 4, 8, 12, m0[s[0]], m0[s[1]]);
            b3_g_scalar(&mut v0, 1, 5, 9, 13, m0[s[2]], m0[s[3]]);
            b3_g_scalar(&mut v0, 2, 6, 10, 14, m0[s[4]], m0[s[5]]);
            b3_g_scalar(&mut v0, 3, 7, 11, 15, m0[s[6]], m0[s[7]]);
            b3_g_scalar(&mut v0, 0, 5, 10, 15, m0[s[8]], m0[s[9]]);
            b3_g_scalar(&mut v0, 1, 6, 11, 12, m0[s[10]], m0[s[11]]);
            b3_g_scalar(&mut v0, 2, 7, 8, 13, m0[s[12]], m0[s[13]]);
            b3_g_scalar(&mut v0, 3, 4, 9, 14, m0[s[14]], m0[s[15]]);
        }
        let mut cv = [0u32; 8];
        for i in 0..8 {
            cv[i] = v0[i] ^ v0[i + 8];
        }
        let xof_emul = backends::run!(&RunDeriveStarts {
            cv: &cv,
            block: &m1,
            block_len: (total_in - 64) as u32,
            blocks: (32 * MAX_N).div_ceil(64),
        });
        for (l, n) in [(14, 16), (16, 16), (32, 16), (24, 24), (32, 32)] {
            let mut got = [[0u8; MAX_N]; 32];
            blake3_derive_chain_starts(domain, &seed, &label, 42, l, n, &mut got[..l]);
            let mut h = commonware_cryptography_blake3::Hasher::new();
            h.update(domain);
            h.update(&seed);
            h.update(&label);
            h.update(&42u64.to_le_bytes());
            let mut expected = [0u8; 32 * MAX_N];
            h.finalize_xof().fill(&mut expected[..l * n]);
            assert_eq!(&xof_emul[..l * n], &expected[..l * n]);
            for i in 0..l {
                assert_eq!(&got[i][..n], &expected[i * n..(i + 1) * n]);
            }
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

            // Few chains take the serial path on x86.
            backends::run!(&RunSha256Chains {
                jobs: &tbl_jobs[..3],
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
