//! WOTS+C chain evaluation and salt search with `commonware-simd`.
//!
//! BLAKE3 and SHA-256 process 32-bit words. SHA-256 can also interleave independent streams with
//! SHA-NI on x86v4c or SHA2 instructions on Arm. SHA3-256 uses 64-bit Keccak lanes. On Armv9 an
//! extra state runs in integer registers alongside the two vector lanes.

use crate::scheme::MAX_L;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography::hash::{LaneKernel, find_counter, run_chains};
use commonware_cryptography_keccak as keccak;
use commonware_cryptography_sha256 as sha256;
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
use core::array;
#[cfg(test)]
use sha3::{Digest as _, Sha3_256};
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::Zeroize as _;

/// Largest node in bytes across the supported profiles.
pub(crate) const MAX_N: usize = 32;

/// Maximum `u32` lane count across all `commonware-simd` backends.
const MAX_U32_LANES: usize = 16;

/// Maximum `u64` lane count across all `commonware-simd` backends.
const MAX_U64_LANES: usize = 8;

/// One chain advancement job for cross-chain or cross-signature SIMD batching.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChainJob {
    /// Public tweak shared by all chains of one one-time key.
    pub(crate) key: [u8; 32],
    /// The first `n` bytes hold the node that this job advances in place.
    pub(crate) val: [u8; MAX_N],
    /// Packed chain index and starting position. Each step increments the position by one.
    pub(crate) start_pos: u32,
    /// Number of chain steps to execute.
    pub(crate) steps: u32,
}

/// Writes the digits from low to high and returns their sum. W512 rejects a digest if either of its
/// two high bits is set.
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

/// BLAKE3 initialization words in compression order.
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

/// Marks the first block in a BLAKE3 chunk.
const B3_FLAG_CHUNK_START: u32 = 1;

/// Marks the final block in a BLAKE3 chunk.
const B3_FLAG_CHUNK_END: u32 = 2;

/// Requests root output bytes from the compression function.
const B3_FLAG_ROOT: u32 = 8;

/// Uses the key as the initial chaining value.
const B3_FLAG_KEYED_HASH: u32 = 16;

/// Message word indices for the seven compression rounds.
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

/// Computes the first `n` bytes of a keyed BLAKE3 hash over one full block.
///
/// ```text
///   zero prefix  |  node  |  position (LE)
///   60 - n bytes |  n B   |  4 B
/// ```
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

/// Mixes two message words into one BLAKE3 column or diagonal.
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

/// Recomputes a salt candidate with one keyed BLAKE3 root compression. The low counter bits select
/// a slice of the 64-byte output. The remaining bits encode the block counter.
///
/// ```text
///   n       block counter   candidate offset in bytes
///   16      ctr >> 2        (ctr & 3) * 16
///   24, 32  ctr >> 1        (ctr & 1) * 32
/// ```
#[inline]
pub(crate) fn blake3_salt_hash_scalar(base_key: &[u8; 32], salt: &[u8], n: usize, out: &mut [u8]) {
    let ctr = u32::from_le_bytes(salt[n - 4..n].try_into().unwrap());
    let (block_ctr, offset) = if n == 16 {
        (ctr >> 2, ((ctr & 3) as usize) * 16)
    } else {
        (ctr >> 1, ((ctr & 1) as usize) * 32)
    };

    // Right-align the salt in a zero-filled block and replace its final word with the block
    // counter.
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

    // The first eight words are zero, so the precomputed state starts at the diagonals of round
    // zero.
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

    // The selected slice may lie in either half of the root output.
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

/// Interleaves four independent G functions in each half of the round.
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

/// Expands consecutive root output blocks for a two-block chain seed input.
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

        // Each lane expands a consecutive output block from the same final input block.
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

/// Divides the BLAKE3 output stream into `l` chain starts of `n` bytes each.
pub(crate) fn blake3_derive_chain_starts(
    domain: &[u8],
    seed: &[u8; 32],
    label: &[u8; 16],
    counter: u64,
    l: usize,
    n: usize,
    out: &mut [[u8; MAX_N]],
) {
    // Two input blocks share the same first chaining value across all output lanes.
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

    // Other input lengths use the streaming hasher with the same field order.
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

/// Precomputes the first four G functions when the first eight message words are zero. This holds
/// for every salt block and for chain nodes up to 28 bytes. A 32-byte node starts in word 7 and
/// needs the full first round.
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

/// Starts with the diagonals of round zero and finishes all seven rounds. Message indices below
/// `NZ` have a known zero value, so the corresponding additions can be omitted.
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

/// Returns zero in a lane exactly when its digit sum matches and all required high bits are zero.
/// The largest supported digit sum is `32 * 255`, so the result fits in 16 bits.
#[inline(always)]
fn simd_digit_diff<S: Simd>(simd: S, words: &[S::U32], w: usize, target_v: S::U32) -> S::U32 {
    if w == 512 {
        // Fourteen nine-bit digits occupy the low 126 bits. Include both spare bits in the
        // rejection test.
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

/// Folds both bytes of each 16-bit difference into one byte. Only a zero difference leaves a zero
/// byte after the other three bytes are set to `0xff`.
#[inline(always)]
fn simd_u16_zero_mask<S: Simd>(simd: S, diff: S::U32, hi_ff: S::U32, zero_u8: S::U8) -> S::U8 {
    let folded = simd.u32_or(simd.u32_or(diff, simd.u32_shr::<8>(diff)), hi_ff);
    simd.u8_eq(simd.u32_as_u8(folded), zero_u8)
}

/// Fixed inputs to the salt search. The final four salt bytes hold the winning counter.
pub struct Grind<'a> {
    pub(crate) base_key: &'a [u8; 32],
    pub(crate) salt_prefix: &'a [u8],
    pub(crate) n: usize,
    pub(crate) w: usize,
    pub(crate) target_sum: u32,
}

impl Grind<'_> {
    /// Each lane holds one or more equal slots of little-endian digest words.
    /// Compare the digit sums in parallel and extract bytes only on a match.
    #[inline(always)]
    fn search<S: Simd, const SLOTS: usize, const WORDS: usize>(
        &self,
        simd: S,
        width: usize,
        mut hash: impl FnMut(u32, usize) -> [S::U32; WORDS],
    ) -> (u32, [u8; MAX_N]) {
        let words = self.n / 4;
        let target = simd.u32_splat(self.target_sum);
        let hi_ff = simd.u32_splat(0xFFFF_FF00);
        let zero = simd.u8_splat(0);
        let stride = WORDS / SLOTS;

        // A batch with no matching lane needs no scalar inspection.
        find_counter(
            0..=u32::MAX,
            width,
            #[inline(always)]
            |first, count| {
                let out = hash(first, count);
                let mut any = zero;
                let diffs: [S::U32; SLOTS] = array::from_fn(
                    #[inline(always)]
                    |slot| {
                        let start = slot * stride;
                        let diff =
                            simd_digit_diff(simd, &out[start..start + words], self.w, target);
                        any = simd.u8_or(any, simd_u16_zero_mask(simd, diff, hi_ff, zero));
                        diff
                    },
                );
                if !simd.u8_any(any) {
                    return None;
                }
                let mut rows = [[0; MAX_U32_LANES]; SLOTS];
                for (row, diff) in rows.iter_mut().zip(diffs) {
                    simd.u32_store(diff, row);
                }
                Some((rows, out))
            },
            #[inline(always)]
            |(diffs, out), offset| {
                let lane = offset / SLOTS;
                let slot = offset % SLOTS;
                if diffs[slot][lane] != 0 {
                    return None;
                }
                let mut digest = [0; MAX_N];
                let mut row = [0; MAX_U32_LANES];
                for (dst, &word) in digest[..self.n]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&out[slot * stride..])
                {
                    simd.u32_store(word, &mut row);
                    *dst = row[lane].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }

    /// BLAKE3 splits a 64-byte output into four 16-byte or two 32-byte slots.
    ///
    /// ```text
    ///                lane 0       lane 1
    ///     n = 16     0 1 2 3      4 5 6 7
    ///     n = 24/32  0 1          2 3
    /// ```
    #[inline(always)]
    fn blake3<S: Simd, const SLOTS: usize>(
        &self,
        simd: S,
        compress: impl Fn(&[u32; 16], &[u32; 8], &[S::U32; 16]) -> [S::U32; 16],
    ) -> (u32, [u8; MAX_N]) {
        // The key and leading zeros fix the column half of round zero.
        let key = self.base_key.as_chunks::<4>().0;
        let key = array::from_fn(|i| u32::from_le_bytes(key[i]));
        let r0 = b3_hoisted_r0_columns_scalar(&key);
        let words = self.n / 4;
        let mut block = [simd.u32_splat(0); 16];
        for (word, bytes) in block[16 - words..15]
            .iter_mut()
            .zip(self.salt_prefix.as_chunks::<4>().0)
        {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }

        // One block counter identifies all slots in a lane.
        let offsets = simd.u32_load(&array::from_fn::<_, MAX_U32_LANES, _>(|i| i as u32));
        self.search::<S, SLOTS, 16>(
            simd,
            S::U32_LANES * SLOTS,
            #[inline(always)]
            |first, _| {
                block[15] = simd.u32_add(simd.u32_splat(first / SLOTS as u32), offsets);
                compress(&r0, &key, &block)
            },
        )
    }

    /// The salt, SHA-256 padding and bit length follow a full block holding the base key.
    #[inline(always)]
    fn sha256_block(&self) -> [u32; 16] {
        let mut block = [0; 16];
        let words = self.n / 4;
        for (word, bytes) in block[..words - 1]
            .iter_mut()
            .zip(self.salt_prefix.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        block[words] = 0x8000_0000;
        block[15] = ((64 + self.n) * 8) as u32;
        block
    }
}

pub(crate) struct Blake3GrindOp<'a>(pub(crate) Grind<'a>);

// With a zero salt prefix, only the last word can be nonzero.
macro_rules! blake3_grind {
    ($op:expr, $simd:expr, $compress:ident) => {{
        let op = $op;
        if op.n != 16 {
            op.blake3::<S, 2>(
                $simd,
                #[inline(always)]
                |r, k, m| $compress::<S, 8>($simd, r, k, m),
            )
        } else if op.salt_prefix[..12] == [0; 12] {
            op.blake3::<S, 4>(
                $simd,
                #[inline(always)]
                |r, k, m| $compress::<S, 15>($simd, r, k, m),
            )
        } else {
            op.blake3::<S, 4>(
                $simd,
                #[inline(always)]
                |r, k, m| $compress::<S, 12>($simd, r, k, m),
            )
        }
    }};
}

impl<S: Simd> Operation<S> for Blake3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        blake3_grind!(self.0, simd, b3_compress_xof64_from_r0_scalar_portable)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        blake3_grind!(self.0, simd, b3_compress_xof64_from_r0_scalar_arm_v9)
    }
}

/// Advances BLAKE3 chains, optionally retaining intermediate nodes for signing.
struct Blake3ChainsOp<'a> {
    /// Each job advances one node under its own tweak and position.
    jobs: &'a mut [ChainJob],
    /// Active bytes per node.
    n: usize,
    /// Optional table and its row stride in jobs. A row holds one word at one chain position.
    table: Option<(&'a mut [u32], usize)>,
}

#[repr(align(64))]
struct Aligned80([u32; 80]);

/// Interleaves two groups of 16 chains. Only words 11 through 15 can be nonzero. Two aligned
/// message buffers reduce register pressure from the 32 state vectors.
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
            // Pack one chain per lane and track the range of step counts in the batch.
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

            // Chains sharing a key can also share its initial state.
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

            // Position zero in the table holds the starting nodes.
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

            // All lanes advance through the shortest chain. Mask completed lanes for the remaining
            // steps.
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

            // Return only the active nodes from the final group.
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

        // The table uses global job offsets. A partial group or two different tweaks in one half
        // requires the general kernel for the entire table.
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

        // Each pair of 16-lane groups needs a shared tweak within each half.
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

            // The shorter chains must retain their last live node as the longer ones finish.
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

        // The general kernel handles partial groups and groups with mixed tweaks.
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

/// Group similar chain lengths while keeping table columns in input order.
fn grouped_chains(
    jobs: &mut [ChainJob],
    table: Option<(&mut [u32], usize)>,
    run: impl FnOnce(&mut [ChainJob], Option<(&mut [u32], usize)>),
) {
    if jobs.is_empty() {
        return;
    }
    if table.is_some() || jobs.iter().all(|j| j.steps == jobs[0].steps) {
        run(jobs, table);
        return;
    }

    // Keep a single signature on the stack, including its permutation.
    let mut indices;
    let mut heap_order;
    let order: &mut [usize] = if jobs.len() <= MAX_L {
        indices = array::from_fn::<_, MAX_L, _>(|i| i);
        &mut indices[..jobs.len()]
    } else {
        heap_order = (0..jobs.len()).collect::<Vec<_>>();
        &mut heap_order
    };
    order.sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));

    // Gather only the active jobs, preserving each chain's original position.
    let mut local;
    let mut heap_jobs;
    let sorted: &mut [ChainJob] = if jobs.len() <= MAX_L {
        local = [ChainJob::default(); MAX_L];
        for (dst, &index) in local.iter_mut().zip(order.iter()) {
            *dst = jobs[index];
        }
        &mut local[..jobs.len()]
    } else {
        heap_jobs = order.iter().map(|&index| jobs[index]).collect::<Vec<_>>();
        &mut heap_jobs
    };
    run(sorted, None);

    // The barrier keeps the clear observable without a volatile store per byte.
    for (src, &index) in sorted.iter_mut().zip(order.iter()) {
        jobs[index] = *src;
        src.val.fill(0);
    }
    zeroize::optimization_barrier(sorted);
}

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

    // Sorting cannot reduce the longest chain in a single group.
    let simd_lanes = dispatch(LanesOp);
    let single_wave_32 = simd_lanes == 16 && n == 16 && jobs.len() == 32;
    if jobs.len() <= simd_lanes || single_wave_32 {
        dispatch(Blake3ChainsOp { jobs, n, table });
        return;
    }
    grouped_chains(jobs, table, |jobs, table| {
        dispatch(Blake3ChainsOp { jobs, n, table })
    });
}

/// Fills two independent tables for 16 chains of 16-byte nodes per key. AVX-512 can advance both
/// groups together.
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

/// Computes `SHA-256(key || 32 zero bytes || node || pos_le)[..n]`. The key fills its own block, so
/// its chaining value can be reused. The node and position take at most 36 bytes and fit with the
/// padding in one more block.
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

/// Returns the first `n` bytes of `SHA-256(base_key || 32 zero bytes || salt)`.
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

// Each SHA instruction stream holds two state registers and four message registers.
type Sha256State<S> = [<S as Simd>::U32x4; 2];
type Sha256Block<S> = [<S as Simd>::U32x4; 4];

/// Absorb the zero-padded key block once per distinct key.
#[inline(always)]
fn sha256_key_midstate<S: Simd>(
    simd: S,
    key: &[u8; 32],
    compress: impl Fn(&[Sha256State<S>; 1], [Sha256Block<S>; 1]) -> [Sha256State<S>; 1],
) -> Sha256State<S> {
    let iv = [
        simd.u32x4_load(&sha256::IV),
        simd.u32x4_load(&sha256::IV[4..]),
    ];
    let zero = simd.u32x4_load(&[0; 4]);
    let block = [
        simd.u32x4_load_be(key),
        simd.u32x4_load_be(&key[16..]),
        zero,
        zero,
    ];
    compress(&[iv], [block])[0]
}

/// SHA-256 instruction streams share a key midstate when adjacent jobs use the same tweak.
struct Sha256Streams<'a, S: Simd, const L: usize, K, C> {
    simd: S,
    op: Sha256ChainsOp<'a>,
    key_midstate: K,
    compress: C,
    cached: Option<([u8; 32], Sha256State<S>)>,
    mids: [Sha256State<S>; L],
    blocks: [[u32; 16]; L],
}

impl<S: Simd, const L: usize, K, C> Sha256Streams<'_, S, L, K, C> {
    /// Table rows hold one word of the same step across all jobs.
    #[inline(always)]
    fn record(&mut self, lane: usize, job: usize, step: u32) {
        if let Some((ref mut table, total)) = self.op.table {
            let words = self.op.n / 4;
            for (i, &word) in self.blocks[lane][..words].iter().enumerate() {
                table[(step as usize * words + i) * total + job] = word.swap_bytes();
            }
        }
    }
}

impl<S: Simd, const L: usize, K, C> LaneKernel for Sha256Streams<'_, S, L, K, C>
where
    K: Fn(&[u8; 32]) -> Sha256State<S>,
    C: Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        L
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) -> u32 {
        // Record the start row even for a zero-step job.
        let words = self.op.n / 4;
        let input = &self.op.jobs[job];
        for (word, bytes) in self.blocks[lane][..words]
            .iter_mut()
            .zip(input.val.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        let steps = input.steps;
        self.record(lane, job, 0);
        if steps == 0 {
            return 0;
        }

        // The position is a little-endian suffix of the current node.
        let input = &self.op.jobs[job];
        self.blocks[lane][words] = input.start_pos.swap_bytes();
        self.mids[lane] = match self.cached {
            Some((key, mid)) if key == input.key => mid,
            _ => {
                let mid = (self.key_midstate)(&input.key);
                self.cached = Some((input.key, mid));
                mid
            }
        };
        steps
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let input =
            array::from_fn(|s| array::from_fn(|q| simd.u32x4_load(&self.blocks[s][4 * q..])));
        let out = (self.compress)(&self.mids, input);

        // Retain the position and padding after the truncated digest.
        for (block, [abcd, efgh]) in self.blocks.iter_mut().zip(out) {
            simd.u32x4_store(abcd, block);
            if self.op.n > 16 {
                let mut tail = [0; 4];
                simd.u32x4_store(efgh, &mut tail);
                block[4..self.op.n / 4].copy_from_slice(&tail[..self.op.n / 4 - 4]);
            }
        }
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize, job: usize) {
        let pos = &mut self.blocks[lane][self.op.n / 4];
        let next = pos.swap_bytes() + 1;
        *pos = next.swap_bytes();
        self.record(lane, job, next - self.op.jobs[job].start_pos);
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        self.record(lane, job, self.op.jobs[job].steps);
        let output = &mut self.op.jobs[job];
        for (bytes, word) in output.val[..self.op.n]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.blocks[lane])
        {
            *bytes = word.to_be_bytes();
        }
        output.start_pos += output.steps;
        output.steps = 0;
    }
}

#[inline(always)]
fn sha256_interleaved_chains<S: Simd, const L: usize>(
    simd: S,
    op: Sha256ChainsOp<'_>,
    key_midstate: impl Fn(&[u8; 32]) -> Sha256State<S>,
    compress: impl Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
) {
    // All streams share the padding after the node and position.
    let count = op.jobs.len();
    let mut tail = [0; 16];
    tail[op.n / 4 + 1] = 0x8000_0000;
    tail[15] = ((64 + op.n + 4) * 8) as u32;
    let mut kernel = Sha256Streams {
        simd,
        op,
        key_midstate,
        compress,
        cached: None,
        mids: [[simd.u32x4_load(&[0; 4]); 2]; L],
        blocks: [tail; L],
    };

    // Process jobs in order and clear the buffered nodes.
    run_chains(&mut kernel, 0..count);
    for block in &mut kernel.blocks {
        block.zeroize();
    }
}

pub(crate) struct Sha256GrindOp<'a>(pub(crate) Grind<'a>);

impl<S: Simd> Operation<S> for Sha256GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        // Interleave four streams with the same initial chaining value.
        let op = self.0;
        let mid = sha256_key_midstate(
            simd,
            op.base_key,
            #[inline(always)]
            |mid, blocks| sha256::compress_neon(simd, mid, blocks),
        );
        let mut blocks = [op.sha256_block(); 4];

        // The four counter bytes are little-endian inside a big-endian SHA-256 word.
        op.search::<S, 1, 8>(
            simd,
            blocks.len(),
            #[inline(always)]
            |first, count| {
                for (lane, block) in blocks[..count].iter_mut().enumerate() {
                    block[op.n / 4 - 1] = (first + lane as u32).swap_bytes();
                }
                let input =
                    array::from_fn(|s| array::from_fn(|q| simd.u32x4_load(&blocks[s][4 * q..])));
                let states = sha256::compress_neon(simd, &[mid; 4], input);

                // Transpose each half of the state into one candidate per lane.
                //
                //     SHA states          Digit input
                //     A0 B0 C0 D0         A0 A1 A2 A3
                //     A1 B1 C1 D1    ->   B0 B1 B2 B3
                //     A2 B2 C2 D2         C0 C1 C2 C3
                //     A3 B3 C3 D3         D0 D1 D2 D3
                let mut out = [simd.u32_splat(0); 8];
                for half in 0..2 {
                    let [a, b, c, d] = states.map(|state| state[half]);
                    let ab = [simd.u32x4_zip_lo(a, b), simd.u32x4_zip_hi(a, b)];
                    let cd = [simd.u32x4_zip_lo(c, d), simd.u32x4_zip_hi(c, d)];
                    for i in 0..2 {
                        let pair = [
                            simd.u32x4_zip64_lo(ab[i], cd[i]),
                            simd.u32x4_zip64_hi(ab[i], cd[i]),
                        ];
                        for (j, word) in pair.into_iter().enumerate() {
                            let mut bytes = [0; 16];
                            simd.u32x4_store_be(word, &mut bytes);
                            out[4 * half + 2 * i + j] = simd.u32_load_le(&bytes);
                        }
                    }
                }
                out
            },
        )
    }

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many(simd, state, block),
        )
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many_x86_v4c(simd, state, block),
        )
    }
}

impl Sha256GrindOp<'_> {
    #[inline(always)]
    fn run_words<S: Simd>(
        self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) -> (u32, [u8; MAX_N]) {
        // Absorb the common key block before varying the salt.
        let op = self.0;
        let iv = sha256::IV.map(|w| simd.u32_splat(w));
        let mut key = [simd.u32_splat(0); 16];
        for (word, bytes) in key.iter_mut().zip(op.base_key.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_be_bytes(*bytes));
        }
        let mid = compress(&iv, key);
        let mut block = op.sha256_block().map(|w| simd.u32_splat(w));

        // Load a consecutive counter in each active lane.
        op.search::<S, 1, 8>(
            simd,
            S::U32_LANES,
            #[inline(always)]
            |first, count| {
                let mut counters = [0; MAX_U32_LANES];
                for (lane, slot) in counters[..count].iter_mut().enumerate() {
                    *slot = (first + lane as u32).swap_bytes();
                }
                block[op.n / 4 - 1] = simd.u32_load(&counters);

                // Reverse the bytes in each SHA-256 word for the little-endian digit layout.
                let mut state = compress(&mid, block);
                for word in &mut state {
                    *word = simd.u32_select(
                        simd.u32_splat(0xff00_ff00),
                        simd.u32_rotate_right::<8>(*word),
                        simd.u32_rotate_right::<24>(*word),
                    );
                }
                state
            },
        )
    }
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
        sha256_interleaved_chains::<S, 4>(
            simd,
            self,
            #[inline(always)]
            |key| {
                sha256_key_midstate(
                    simd,
                    key,
                    #[inline(always)]
                    |mid, blocks| sha256::compress_neon(simd, mid, blocks),
                )
            },
            #[inline(always)]
            |mids, blocks| sha256::compress_neon(simd, mids, blocks),
        );
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // Each wide group runs as long as its longest chain. Use interleaved
        // SHA-NI when fewer than 5.5 lanes are active on average.
        let steps: u64 = self.jobs.iter().map(|job| u64::from(job.steps)).sum();
        let wide_steps: u64 = self
            .jobs
            .chunks(S::U32_LANES)
            .map(|group| {
                group
                    .iter()
                    .map(|job| u64::from(job.steps))
                    .max()
                    .unwrap_or(0)
            })
            .sum();
        if steps * 2 < wide_steps * 11 {
            sha256_interleaved_chains::<S, 2>(
                simd,
                self,
                #[inline(always)]
                |key| {
                    sha256_key_midstate(
                        simd,
                        key,
                        #[inline(always)]
                        |mid, blocks| sha256::compress_sha_ni(simd, mid, blocks),
                    )
                },
                #[inline(always)]
                |mids, blocks| sha256::compress_sha_ni(simd, mids, blocks),
            );
        } else {
            self.run_words(
                simd,
                #[inline(always)]
                |state, block| sha256::compress_many_x86_v4c(simd, state, block),
            );
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run_words(
            simd,
            #[inline(always)]
            |state, block| sha256::compress_many(simd, state, block),
        );
    }
}

impl Sha256ChainsOp<'_> {
    #[inline(always)]
    fn run_words<S: Simd>(
        mut self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) {
        let zero = simd.u32_splat(0);
        let iv = sha256::IV.map(|w| simd.u32_splat(w));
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
            let mid = compress(&iv, blk0);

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

            // Mask the update for every lane that has reached its final position.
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

                let next = compress(&mid, blk1);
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
    grouped_chains(jobs, table, |jobs, table| {
        dispatch(Sha256ChainsOp { jobs, n, table })
    });
}

/// Bytes absorbed per SHA3-256 permutation, including any padding.
const SHA3_RATE: usize = 136;

/// Returns the first `n` bytes of `SHA3-256(key || node || pos_le)`.
#[cfg(test)]
#[inline]
pub(crate) fn sha3_chain_step_scalar(
    key: &[u8; 32],
    val: &[u8],
    pos: u32,
    n: usize,
    out: &mut [u8],
) {
    let mut h = Sha3_256::new();
    h.update(key);
    h.update(&val[..n]);
    h.update(pos.to_le_bytes());
    let d = h.finalize();
    out[..n].copy_from_slice(&d[..n]);
}

/// Returns the first `n` bytes of `SHA3-256(base_key || salt)`.
#[inline]
pub(crate) fn sha3_salt_hash_scalar(base_key: &[u8; 32], salt: &[u8], n: usize, out: &mut [u8]) {
    let d = keccak::sha3_256(&[base_key, &salt[..n]]);
    out[..n].copy_from_slice(&d[..n]);
}

/// SHA3-256 absorbs each chain step or salt candidate in a single block.
/// On Armv9 one additional lane runs in integer registers.
type Sha3Words = [u64; MAX_U64_LANES];

struct Sha3Block([Sha3Words; SHA3_RATE / 8]);

impl Sha3Block {
    #[inline(always)]
    fn vectors<S: Simd>(&self, simd: S) -> [S::U64; keccak::WORDS] {
        let mut state = [simd.u64_splat(0); keccak::WORDS];
        for (word, row) in state.iter_mut().zip(&self.0) {
            *word = simd.u64_load(row);
        }
        state
    }

    #[inline(always)]
    fn digest<S: Simd>(simd: S, state: &[S::U64; keccak::WORDS]) -> [Sha3Words; 4] {
        let mut out = [[0; MAX_U64_LANES]; 4];
        for (word, digest) in state.iter().zip(&mut out) {
            simd.u64_store(*word, digest);
        }
        out
    }
}

impl<S: Simd> Operation<S> for &Sha3Block {
    type Output = [Sha3Words; 4];

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        let mut state = self.vectors(simd);
        keccak::permute_many(simd, &mut state);
        Sha3Block::digest(simd, &state)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        // The third lane follows the two vector lanes in each row.
        let mut state = self.vectors(simd);
        let mut extra = [0; keccak::WORDS];
        for (word, row) in extra.iter_mut().zip(&self.0) {
            *word = row[S::U64_LANES];
        }
        keccak::permute_hybrid(simd, &mut state, &mut extra);

        // Preserve lane order so grinding chooses the smallest matching counter.
        let mut digest = Sha3Block::digest(simd, &state);
        for (row, word) in digest.iter_mut().zip(extra) {
            row[S::U64_LANES] = word;
        }
        digest
    }
}

struct Sha3Width;

impl<S: Simd> Operation<S> for Sha3Width {
    type Output = usize;

    #[inline(always)]
    fn portable(self, _: S) -> usize {
        S::U64_LANES
    }

    #[inline(always)]
    fn arm_v9(self, _: S) -> usize
    where
        S: ArmV9,
    {
        S::U64_LANES + 1
    }
}

pub(crate) struct Sha3GrindOp<'a>(pub(crate) Grind<'a>);

impl<S: Simd> Operation<S> for Sha3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        // The counter occupies the top half of the last salt word.
        let op = self.0;
        let lanes = simd.execute(Sha3Width);
        let in_len = 32 + op.n;
        let mut base = [0u8; SHA3_RATE];
        base[..32].copy_from_slice(op.base_key);
        base[32..in_len - 4].copy_from_slice(&op.salt_prefix[..op.n - 4]);
        base[in_len] = 0x06;
        base[SHA3_RATE - 1] = 0x80;
        let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
        for (row, bytes) in block.0.iter_mut().zip(base.as_chunks::<8>().0) {
            row.fill(u64::from_le_bytes(*bytes));
        }
        let ctr_word = in_len / 8 - 1;
        let low = block.0[ctr_word][0];

        // A final partial batch can occur with three Armv9 streams.
        op.search::<S, 1, 8>(
            simd,
            lanes,
            #[inline(always)]
            |first, count| {
                for (lane, slot) in block.0[ctr_word][..count].iter_mut().enumerate() {
                    *slot = low | (u64::from(first + lane as u32) << 32);
                }
                let digest = simd.execute(&block);

                // Split each Keccak word into consecutive low and high digit words.
                let mut out = [simd.u32_splat(0); 8];
                for (pair, row) in out.as_chunks_mut::<2>().0.iter_mut().zip(digest) {
                    let mut lo = [0; MAX_U32_LANES];
                    let mut hi = [0; MAX_U32_LANES];
                    for (lane, word) in row.into_iter().enumerate() {
                        lo[lane] = word as u32;
                        hi[lane] = (word >> 32) as u32;
                    }
                    pair[0] = simd.u32_load(&lo);
                    pair[1] = simd.u32_load(&hi);
                }
                out
            },
        )
    }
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
        let lanes = simd.execute(Sha3Width);
        let words = self.n / 8;
        let pos = 4 + words;
        for (group, jobs) in self.jobs.chunks_mut(lanes).enumerate() {
            // All steps share the key and the last padding bit.
            let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
            for (lane, job) in jobs.iter().enumerate() {
                for (row, bytes) in block.0.iter_mut().zip(job.key.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                for (row, bytes) in block.0[4..pos].iter_mut().zip(job.val.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                block.0[16][lane] = 1 << 63;
            }

            // Record the initial node and every successor, freezing completed chains.
            let steps = jobs.iter().map(|job| job.steps).max().unwrap_or(0);
            for step in 0..=steps {
                if let Some((ref mut table, total)) = self.table {
                    for (i, row) in block.0[4..pos].iter().enumerate() {
                        let offset = 2 * (step as usize * words + i) * total + group * lanes;
                        for (lane, &word) in row[..jobs.len()].iter().enumerate() {
                            table[offset + lane] = word as u32;
                            table[offset + total + lane] = (word >> 32) as u32;
                        }
                    }
                }
                if step == steps {
                    break;
                }
                for (lane, job) in jobs.iter().enumerate() {
                    block.0[pos][lane] = u64::from(job.start_pos + step) | (0x06 << 32);
                }
                let digest = simd.execute(&block);
                for (lane, job) in jobs.iter().enumerate() {
                    if step < job.steps {
                        for (row, word) in block.0[4..pos].iter_mut().zip(&digest) {
                            row[lane] = word[lane];
                        }
                    }
                }
            }

            // Return the last live node of each chain in the original byte order.
            for (lane, job) in jobs.iter_mut().enumerate() {
                for (row, bytes) in block.0[4..pos].iter().zip(job.val.as_chunks_mut::<8>().0) {
                    *bytes = row[lane].to_le_bytes();
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
            block.0.as_flattened_mut().zeroize();
        }
    }
}

pub(crate) fn sha3_run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
    grouped_chains(jobs, table, |jobs, table| {
        dispatch(Sha3ChainsOp { jobs, n, table })
    });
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

    impl RunGrind<'_> {
        fn check_first_match(&self) {
            let (counter, digest) = backends::run!(self);
            let hash = match self.kind {
                0 => blake3_salt_hash_scalar,
                1 => sha256_salt_hash_scalar,
                _ => sha3_salt_hash_scalar,
            };

            // Check every earlier counter independently of the batch and slot layout.
            let mut salt = [0; MAX_N];
            salt[..self.n - 4].copy_from_slice(&self.salt_prefix[..self.n - 4]);
            let mut expected = [0; MAX_N];
            for i in 0..=counter {
                salt[self.n - 4..self.n].copy_from_slice(&i.to_le_bytes());
                hash(self.base_key, &salt, self.n, &mut expected);
                assert_eq!(
                    extract_digits(&expected, self.n, self.w, &mut [0; MAX_L])
                        == Some(self.target_sum),
                    i == counter,
                );
            }
            assert_eq!(digest, expected);
        }
    }

    impl<S: Simd> Operation<S> for &RunGrind<'_> {
        type Output = (u32, [u8; MAX_N]);

        fn portable(self, simd: S) -> Self::Output {
            let grind = Grind {
                base_key: self.base_key,
                salt_prefix: self.salt_prefix,
                n: self.n,
                w: self.w,
                target_sum: self.target_sum,
            };
            match self.kind {
                0 => simd.execute(Blake3GrindOp(grind)),
                1 => simd.execute(Sha256GrindOp(grind)),
                _ => simd.execute(Sha3GrindOp(grind)),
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

            // Equal step counts fill every table row on all profiles.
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

            // Check both the derived salt prefix and the all-zero prefix used by chained
            // signatures.
            for prefix in [&salt_prefix, &[0u8; MAX_N]] {
                RunGrind {
                    base_key: &base_key,
                    salt_prefix: prefix,
                    n,
                    w,
                    target_sum: s,
                    kind: 0,
                }
                .check_first_match();
            }
        }

        // Exercise one full pair of 16-lane groups and a second batch with three trailing jobs.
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

        // Check each recorded step against the scalar chain. Any rows written beyond the last step
        // must repeat the final node.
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

        // Compare both tables and both sets of tips with the scalar chains.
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

        // Compare batched chain starts with the output stream of a single BLAKE3 hasher.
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

            // Short batches exercise SHA-NI on x86, including an idle final stream.
            for len in 1..=5 {
                backends::run!(&RunSha256Chains {
                    jobs: &init[..len],
                    n,
                    with_table: false,
                });
            }
            backends::run!(&RunSha256Chains {
                jobs: &tbl_jobs[..3],
                n,
                with_table: true,
            });

            RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 1,
            }
            .check_first_match();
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

            RunGrind {
                base_key: &base_key,
                salt_prefix: &salt_prefix,
                n,
                w,
                target_sum: s,
                kind: 2,
            }
            .check_first_match();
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
