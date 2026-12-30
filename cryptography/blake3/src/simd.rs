//! BLAKE3 kernels for subtrees, independent messages, hash chains and extendable output.
//!
//! AVX-512 groups up to 32 inputs in two sets of 16 lanes. Armv9 interleaves four-lane SVE2
//! operations with scalar compression. The portable kernels use the active SIMD width.

use crate::compress::{
    CHUNK_END, CHUNK_START, HashSingleChunkOp, IV, PARENT, ROOT, compress_2_interleaved_u32x4,
    compress_2_interleaved_u32x4_arm_v9, compress_block_u32x4, compress_cv_scalar,
    compress_xof_u32x4, compress_xof_u32x4_arm_v9, hash_single_chunk_scalar,
    hash_single_chunk_u32x4, le_bytes_from_words_32, round_scalar_idx, unroll_rounds,
    words_from_le_bytes_32, words_from_le_bytes_64,
};
use commonware_simd::{
    ArmV9, Neon, Operation, Simd, X86V4C, dispatch,
    transpose::{store_transpose_16x8, transpose_16x16},
};
use core::num::NonZeroUsize;

/// Maximum number of 32-bit lanes in one vector.
pub(super) const MAX_LANES: usize = 16;

/// One pending left child per level for up to 2^54 chunks of 1024 bytes.
const MAX_STACK_DEPTH: usize = 54;

#[repr(C, align(64))]
struct Aligned64<T>(T);

#[repr(C, align(32))]
struct Aligned32<T>(T);

#[repr(C, align(16))]
struct Aligned16<T>(T);

/// Forces the enclosing frame to align its stack to 64 bytes for AVX-512 spills.
#[inline(always)]
const fn align_stack_64() {
    let mut anchor = Aligned64(0u8);
    let _ = core::hint::black_box(&mut anchor);
}

/// Forces the enclosing frame to align its stack to 32 bytes for AVX2 spills.
#[inline(always)]
const fn align_stack_32() {
    let mut anchor = Aligned32(0u8);
    let _ = core::hint::black_box(&mut anchor);
}

/// Prevents LLVM from hoisting loop-invariant constants (IV, keys, counters, flags, lengths)
/// into SIMD registers across compression rounds.
#[inline(always)]
const fn no_hoist<T>(value: T) -> T {
    core::hint::black_box(value)
}

/// Pins a stack buffer in memory so LLVM folds loads into vector additions instead of
/// promoting the array into registers.
#[inline(always)]
const fn keep_in_mem<T: ?Sized>(buf: &T) -> &T {
    core::hint::black_box(buf)
}

/// Marks `buf` opaque between iterations so LLVM reloads words inside the round body instead
/// of hoisting them out.
#[inline(always)]
const fn barrier_mem<T: ?Sized>(buf: &mut T) {
    let _ = core::hint::black_box(buf);
}

/// Returns a range of `count` iterations whose trip count is opaque to LLVM.
///
/// With `count == 1`, holding live vectors across the loop header keeps LLVM folding message
/// loads into additions when all 32 ZMM registers are in use.
#[inline(always)]
const fn opaque_range(count: usize) -> core::ops::Range<usize> {
    0..core::hint::black_box(count)
}

// Spell out the vector loads to keep them in the selected target-feature scope. A closure in
// `array::from_fn` can introduce a call across that boundary.
#[inline(always)]
fn splat_cv8<S: Simd>(simd: S, w: &[u32; 8]) -> [S::U32; 8] {
    [
        simd.u32_splat(w[0]),
        simd.u32_splat(w[1]),
        simd.u32_splat(w[2]),
        simd.u32_splat(w[3]),
        simd.u32_splat(w[4]),
        simd.u32_splat(w[5]),
        simd.u32_splat(w[6]),
        simd.u32_splat(w[7]),
    ]
}

#[inline(always)]
fn splat_cv8_u32x4<S: Simd>(simd: S, w: &[u32; 8]) -> [S::U32x4; 8] {
    [
        simd.u32x4_load(&[w[0]; 4]),
        simd.u32x4_load(&[w[1]; 4]),
        simd.u32x4_load(&[w[2]; 4]),
        simd.u32x4_load(&[w[3]; 4]),
        simd.u32x4_load(&[w[4]; 4]),
        simd.u32x4_load(&[w[5]; 4]),
        simd.u32x4_load(&[w[6]; 4]),
        simd.u32x4_load(&[w[7]; 4]),
    ]
}

#[inline(always)]
fn splat_m16<S: Simd>(simd: S, w: &[u32; 16]) -> [S::U32; 16] {
    [
        simd.u32_splat(w[0]),
        simd.u32_splat(w[1]),
        simd.u32_splat(w[2]),
        simd.u32_splat(w[3]),
        simd.u32_splat(w[4]),
        simd.u32_splat(w[5]),
        simd.u32_splat(w[6]),
        simd.u32_splat(w[7]),
        simd.u32_splat(w[8]),
        simd.u32_splat(w[9]),
        simd.u32_splat(w[10]),
        simd.u32_splat(w[11]),
        simd.u32_splat(w[12]),
        simd.u32_splat(w[13]),
        simd.u32_splat(w[14]),
        simd.u32_splat(w[15]),
    ]
}

#[inline(always)]
fn splat_m16_u32x4<S: Simd>(simd: S, w: &[u32; 16]) -> [S::U32x4; 16] {
    [
        simd.u32x4_load(&[w[0]; 4]),
        simd.u32x4_load(&[w[1]; 4]),
        simd.u32x4_load(&[w[2]; 4]),
        simd.u32x4_load(&[w[3]; 4]),
        simd.u32x4_load(&[w[4]; 4]),
        simd.u32x4_load(&[w[5]; 4]),
        simd.u32x4_load(&[w[6]; 4]),
        simd.u32x4_load(&[w[7]; 4]),
        simd.u32x4_load(&[w[8]; 4]),
        simd.u32x4_load(&[w[9]; 4]),
        simd.u32x4_load(&[w[10]; 4]),
        simd.u32x4_load(&[w[11]; 4]),
        simd.u32x4_load(&[w[12]; 4]),
        simd.u32x4_load(&[w[13]; 4]),
        simd.u32x4_load(&[w[14]; 4]),
        simd.u32x4_load(&[w[15]; 4]),
    ]
}

#[inline(always)]
fn load_word_buf16<S: Simd>(simd: S, buf: &[[u32; MAX_LANES]; 16], lanes: usize) -> [S::U32; 16] {
    [
        simd.u32_load(&buf[0][..lanes]),
        simd.u32_load(&buf[1][..lanes]),
        simd.u32_load(&buf[2][..lanes]),
        simd.u32_load(&buf[3][..lanes]),
        simd.u32_load(&buf[4][..lanes]),
        simd.u32_load(&buf[5][..lanes]),
        simd.u32_load(&buf[6][..lanes]),
        simd.u32_load(&buf[7][..lanes]),
        simd.u32_load(&buf[8][..lanes]),
        simd.u32_load(&buf[9][..lanes]),
        simd.u32_load(&buf[10][..lanes]),
        simd.u32_load(&buf[11][..lanes]),
        simd.u32_load(&buf[12][..lanes]),
        simd.u32_load(&buf[13][..lanes]),
        simd.u32_load(&buf[14][..lanes]),
        simd.u32_load(&buf[15][..lanes]),
    ]
}

#[inline(always)]
fn load_8_packed32<S: X86V4C>(simd: S, raw: &[u8]) -> [S::U32; 8] {
    [
        simd.u32_load_le(&raw[0..64]),
        simd.u32_load_le(&raw[64..128]),
        simd.u32_load_le(&raw[128..192]),
        simd.u32_load_le(&raw[192..256]),
        simd.u32_load_le(&raw[256..320]),
        simd.u32_load_le(&raw[320..384]),
        simd.u32_load_le(&raw[384..448]),
        simd.u32_load_le(&raw[448..512]),
    ]
}

#[inline(always)]
fn load_16_slices_64<S: X86V4C>(simd: S, inputs: &[&[u8]], boff: usize) -> [S::U32; 16] {
    [
        simd.u32_load_le(&inputs[0][boff..boff + 64]),
        simd.u32_load_le(&inputs[1][boff..boff + 64]),
        simd.u32_load_le(&inputs[2][boff..boff + 64]),
        simd.u32_load_le(&inputs[3][boff..boff + 64]),
        simd.u32_load_le(&inputs[4][boff..boff + 64]),
        simd.u32_load_le(&inputs[5][boff..boff + 64]),
        simd.u32_load_le(&inputs[6][boff..boff + 64]),
        simd.u32_load_le(&inputs[7][boff..boff + 64]),
        simd.u32_load_le(&inputs[8][boff..boff + 64]),
        simd.u32_load_le(&inputs[9][boff..boff + 64]),
        simd.u32_load_le(&inputs[10][boff..boff + 64]),
        simd.u32_load_le(&inputs[11][boff..boff + 64]),
        simd.u32_load_le(&inputs[12][boff..boff + 64]),
        simd.u32_load_le(&inputs[13][boff..boff + 64]),
        simd.u32_load_le(&inputs[14][boff..boff + 64]),
        simd.u32_load_le(&inputs[15][boff..boff + 64]),
    ]
}

/// Stages 16 rows of 32 to 64 bytes before transposing them into `m_ab[BASE..BASE + 256]`. Each
/// input must cover the requested range. The caller supplies zeros after `blen` in each row of
/// `buf`.
#[inline(always)]
fn stage_transpose_16_32_to_64<S: X86V4C, const BASE: usize>(
    simd: S,
    inp: &[&[u8]; 16],
    boff: usize,
    blen: usize,
    buf: &mut [[u8; 64]; 16],
    m_ab: &mut [u32; 512],
) {
    let off = blen - 32;
    for i in 0..16 {
        if let Some(src) = inp[i].get(boff..boff + blen)
            && let (Some(h), Some(t)) = (
                src.first_chunk::<32>(),
                src.get(off..).and_then(|s| s.first_chunk::<32>()),
            )
        {
            buf[i][..32].copy_from_slice(h);
            if let Some(dt) = buf[i]
                .get_mut(off..)
                .and_then(|d| d.first_chunk_mut::<32>())
            {
                *dt = *t;
            }
        }
    }
    let ga0 = stage12_group4(
        simd,
        simd.u32_load_le(&buf[0]),
        simd.u32_load_le(&buf[1]),
        simd.u32_load_le(&buf[2]),
        simd.u32_load_le(&buf[3]),
    );
    let ga1 = stage12_group4(
        simd,
        simd.u32_load_le(&buf[4]),
        simd.u32_load_le(&buf[5]),
        simd.u32_load_le(&buf[6]),
        simd.u32_load_le(&buf[7]),
    );
    let ga2 = stage12_group4(
        simd,
        simd.u32_load_le(&buf[8]),
        simd.u32_load_le(&buf[9]),
        simd.u32_load_le(&buf[10]),
        simd.u32_load_le(&buf[11]),
    );
    let ga3 = stage12_group4(
        simd,
        simd.u32_load_le(&buf[12]),
        simd.u32_load_le(&buf[13]),
        simd.u32_load_le(&buf[14]),
        simd.u32_load_le(&buf[15]),
    );
    finish4_store_512::<_, 0, BASE>(simd, ga0[0], ga1[0], ga2[0], ga3[0], m_ab);
    finish4_store_512::<_, 1, BASE>(simd, ga0[1], ga1[1], ga2[1], ga3[1], m_ab);
    finish4_store_512::<_, 2, BASE>(simd, ga0[2], ga1[2], ga2[2], ga3[2], m_ab);
    finish4_store_512::<_, 3, BASE>(simd, ga0[3], ga1[3], ga2[3], ga3[3], m_ab);
}

/// Masked loads zero the unused bytes of each single-block message.
#[inline(always)]
fn transpose_block_16<S: X86V4C, const BASE: usize>(
    simd: S,
    inp: &[&[u8]; 16],
    blen: usize,
    m_ab: &mut [u32; 512],
) {
    macro_rules! load {
        ($i:literal) => {
            simd.u8_as_u32(simd.u8_load_partial(&inp[$i][..blen]))
        };
    }
    let ga0 = stage12_group4(simd, load!(0), load!(1), load!(2), load!(3));
    let ga1 = stage12_group4(simd, load!(4), load!(5), load!(6), load!(7));
    let ga2 = stage12_group4(simd, load!(8), load!(9), load!(10), load!(11));
    let ga3 = stage12_group4(simd, load!(12), load!(13), load!(14), load!(15));
    finish4_store_512::<_, 0, BASE>(simd, ga0[0], ga1[0], ga2[0], ga3[0], m_ab);
    finish4_store_512::<_, 1, BASE>(simd, ga0[1], ga1[1], ga2[1], ga3[1], m_ab);
    finish4_store_512::<_, 2, BASE>(simd, ga0[2], ga1[2], ga2[2], ga3[2], m_ab);
    finish4_store_512::<_, 3, BASE>(simd, ga0[3], ga1[3], ga2[3], ga3[3], m_ab);
}

/// Packs up to eight bytes from each of 32 inputs into two transposed words per input. Each input
/// must cover the requested range.
#[inline(always)]
fn load_transpose_32_lo2_into(inp: &[&[u8]; 32], boff: usize, blen: usize, m_ab: &mut [u32; 64]) {
    if blen == 8 {
        for i in 0..16 {
            if let Some(c) = inp[i].get(boff..).and_then(|s| s.first_chunk::<8>()) {
                let v = u64::from_le_bytes(*c);
                m_ab[i] = v as u32;
                m_ab[16 + i] = (v >> 32) as u32;
            }
            if let Some(c) = inp[16 + i].get(boff..).and_then(|s| s.first_chunk::<8>()) {
                let v = u64::from_le_bytes(*c);
                m_ab[32 + i] = v as u32;
                m_ab[48 + i] = (v >> 32) as u32;
            }
        }
    } else {
        for i in 0..16 {
            if let Some(s) = inp[i].get(boff..boff + blen) {
                let mut b = [0u8; 8];
                b[..blen].copy_from_slice(s);
                let v = u64::from_le_bytes(b);
                m_ab[i] = v as u32;
                m_ab[16 + i] = (v >> 32) as u32;
            }
            if let Some(s) = inp[16 + i].get(boff..boff + blen) {
                let mut b = [0u8; 8];
                b[..blen].copy_from_slice(s);
                let v = u64::from_le_bytes(b);
                m_ab[32 + i] = v as u32;
                m_ab[48 + i] = (v >> 32) as u32;
            }
        }
    }
}

/// Transposes up to 32 bytes per input into the first eight words of each block. Each half uses 16
/// staging rows. Every input must cover the requested range.
#[inline(always)]
fn load_transpose_32_lo8_into<S: X86V4C>(
    simd: S,
    inp: &[&[u8]; 32],
    boff: usize,
    blen: usize,
    m_ab: &mut [u32; 256],
) {
    macro_rules! stage_half {
        ($slice_base:literal, $dst_base:literal) => {{
            let mut buf = Aligned64([[0u8; 64]; 16]);
            if blen >= 16 {
                let off = blen - 16;
                for i in 0..16 {
                    if let Some(src) = inp[$slice_base + i].get(boff..boff + blen)
                        && let (Some(h), Some(t)) = (
                            src.first_chunk::<16>(),
                            src.get(off..).and_then(|s| s.first_chunk::<16>()),
                        )
                    {
                        buf.0[i][..16].copy_from_slice(h);
                        if let Some(dt) = buf.0[i]
                            .get_mut(off..)
                            .and_then(|d| d.first_chunk_mut::<16>())
                        {
                            *dt = *t;
                        }
                    }
                }
            } else if blen >= 8 {
                let off = blen - 8;
                for i in 0..16 {
                    if let Some(src) = inp[$slice_base + i].get(boff..boff + blen)
                        && let (Some(h), Some(t)) = (
                            src.first_chunk::<8>(),
                            src.get(off..).and_then(|s| s.first_chunk::<8>()),
                        )
                    {
                        buf.0[i][..8].copy_from_slice(h);
                        if let Some(dt) = buf.0[i]
                            .get_mut(off..)
                            .and_then(|d| d.first_chunk_mut::<8>())
                        {
                            *dt = *t;
                        }
                    }
                }
            } else {
                for i in 0..16 {
                    if let Some(src) = inp[$slice_base + i].get(boff..boff + blen) {
                        buf.0[i][..blen].copy_from_slice(src);
                    }
                }
            }
            let g0 = stage12_group4(
                simd,
                simd.u32_load_le(&buf.0[0]),
                simd.u32_load_le(&buf.0[1]),
                simd.u32_load_le(&buf.0[2]),
                simd.u32_load_le(&buf.0[3]),
            );
            let g1 = stage12_group4(
                simd,
                simd.u32_load_le(&buf.0[4]),
                simd.u32_load_le(&buf.0[5]),
                simd.u32_load_le(&buf.0[6]),
                simd.u32_load_le(&buf.0[7]),
            );
            let g2 = stage12_group4(
                simd,
                simd.u32_load_le(&buf.0[8]),
                simd.u32_load_le(&buf.0[9]),
                simd.u32_load_le(&buf.0[10]),
                simd.u32_load_le(&buf.0[11]),
            );
            let g3 = stage12_group4(
                simd,
                simd.u32_load_le(&buf.0[12]),
                simd.u32_load_le(&buf.0[13]),
                simd.u32_load_le(&buf.0[14]),
                simd.u32_load_le(&buf.0[15]),
            );
            finish4_store_lo8_256::<_, 0, $dst_base>(simd, g0[0], g1[0], g2[0], g3[0], m_ab);
            finish4_store_lo8_256::<_, 1, $dst_base>(simd, g0[1], g1[1], g2[1], g3[1], m_ab);
            finish4_store_lo8_256::<_, 2, $dst_base>(simd, g0[2], g1[2], g2[2], g3[2], m_ab);
            finish4_store_lo8_256::<_, 3, $dst_base>(simd, g0[3], g1[3], g2[3], g3[3], m_ab);
        }};
    }
    stage_half!(0, 0);
    stage_half!(16, 128);
}

#[inline(always)]
pub(crate) fn xor_rotate<S: Simd, const N: u32>(simd: S, a: S::U32, b: S::U32) -> S::U32 {
    simd.u32_rotate_right::<N>(simd.u32_xor(a, b))
}

/// Interleave four independent columns so an addition can overlap a rotation in another column.
macro_rules! g4_vec {
    ($rotate:ident; $simd:expr, $v:expr,
     $a0:literal, $a1:literal, $a2:literal, $a3:literal,
     $b0:literal, $b1:literal, $b2:literal, $b3:literal,
     $c0:literal, $c1:literal, $c2:literal, $c3:literal,
     $d0:literal, $d1:literal, $d2:literal, $d3:literal,
     $mx0:expr, $mx1:expr, $mx2:expr, $mx3:expr,
     $my0:expr, $my1:expr, $my2:expr, $my3:expr) => {
        $v[$a0] = $simd.u32_add($simd.u32_add($v[$a0], $v[$b0]), $mx0);
        $v[$a1] = $simd.u32_add($simd.u32_add($v[$a1], $v[$b1]), $mx1);
        $v[$a2] = $simd.u32_add($simd.u32_add($v[$a2], $v[$b2]), $mx2);
        $v[$a3] = $simd.u32_add($simd.u32_add($v[$a3], $v[$b3]), $mx3);

        $v[$d0] = $rotate::<_, 16>($simd, $v[$d0], $v[$a0]);
        $v[$d1] = $rotate::<_, 16>($simd, $v[$d1], $v[$a1]);
        $v[$d2] = $rotate::<_, 16>($simd, $v[$d2], $v[$a2]);
        $v[$d3] = $rotate::<_, 16>($simd, $v[$d3], $v[$a3]);

        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$c2] = $simd.u32_add($v[$c2], $v[$d2]);
        $v[$c3] = $simd.u32_add($v[$c3], $v[$d3]);

        $v[$b0] = $rotate::<_, 12>($simd, $v[$b0], $v[$c0]);
        $v[$b1] = $rotate::<_, 12>($simd, $v[$b1], $v[$c1]);
        $v[$b2] = $rotate::<_, 12>($simd, $v[$b2], $v[$c2]);
        $v[$b3] = $rotate::<_, 12>($simd, $v[$b3], $v[$c3]);

        $v[$a0] = $simd.u32_add($simd.u32_add($v[$a0], $v[$b0]), $my0);
        $v[$a1] = $simd.u32_add($simd.u32_add($v[$a1], $v[$b1]), $my1);
        $v[$a2] = $simd.u32_add($simd.u32_add($v[$a2], $v[$b2]), $my2);
        $v[$a3] = $simd.u32_add($simd.u32_add($v[$a3], $v[$b3]), $my3);

        $v[$d0] = $rotate::<_, 8>($simd, $v[$d0], $v[$a0]);
        $v[$d1] = $rotate::<_, 8>($simd, $v[$d1], $v[$a1]);
        $v[$d2] = $rotate::<_, 8>($simd, $v[$d2], $v[$a2]);
        $v[$d3] = $rotate::<_, 8>($simd, $v[$d3], $v[$a3]);

        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$c2] = $simd.u32_add($v[$c2], $v[$d2]);
        $v[$c3] = $simd.u32_add($v[$c3], $v[$d3]);

        $v[$b0] = $rotate::<_, 7>($simd, $v[$b0], $v[$c0]);
        $v[$b1] = $rotate::<_, 7>($simd, $v[$b1], $v[$c1]);
        $v[$b2] = $rotate::<_, 7>($simd, $v[$b2], $v[$c2]);
        $v[$b3] = $rotate::<_, 7>($simd, $v[$b3], $v[$c3]);
    };
}
pub(crate) use g4_vec;

macro_rules! round_vec_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g4_vec!(
            xor_rotate; $simd, $v, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, $m[$s0], $m[$s2],
            $m[$s4], $m[$s6], $m[$s1], $m[$s3], $m[$s5], $m[$s7]
        );
        g4_vec!(
            xor_rotate; $simd, $v, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, $m[$s8], $m[$s10],
            $m[$s12], $m[$s14], $m[$s9], $m[$s11], $m[$s13], $m[$s15]
        );
    };
}

/// Unrolls seven rounds with fixed message indices for all lanes.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec<S: Simd>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 4],
    m: &[S::U32; 16],
    t_lo: S::U32,
    t_hi: S::U32,
    blk_len: S::U32,
    flags: S::U32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_vec_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

macro_rules! round_vec_mem_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g4_vec!(
            xor_rotate; $simd,
            $v,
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
            $simd.u32_load(&$m[$s0 * 16..$s0 * 16 + 16]),
            $simd.u32_load(&$m[$s2 * 16..$s2 * 16 + 16]),
            $simd.u32_load(&$m[$s4 * 16..$s4 * 16 + 16]),
            $simd.u32_load(&$m[$s6 * 16..$s6 * 16 + 16]),
            $simd.u32_load(&$m[$s1 * 16..$s1 * 16 + 16]),
            $simd.u32_load(&$m[$s3 * 16..$s3 * 16 + 16]),
            $simd.u32_load(&$m[$s5 * 16..$s5 * 16 + 16]),
            $simd.u32_load(&$m[$s7 * 16..$s7 * 16 + 16])
        );
        g4_vec!(
            xor_rotate; $simd,
            $v,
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
            $simd.u32_load(&$m[$s8 * 16..$s8 * 16 + 16]),
            $simd.u32_load(&$m[$s10 * 16..$s10 * 16 + 16]),
            $simd.u32_load(&$m[$s12 * 16..$s12 * 16 + 16]),
            $simd.u32_load(&$m[$s14 * 16..$s14 * 16 + 16]),
            $simd.u32_load(&$m[$s9 * 16..$s9 * 16 + 16]),
            $simd.u32_load(&$m[$s11 * 16..$s11 * 16 + 16]),
            $simd.u32_load(&$m[$s13 * 16..$s13 * 16 + 16]),
            $simd.u32_load(&$m[$s15 * 16..$s15 * 16 + 16])
        );
    };
}

/// Reads message vectors from a packed 1 KiB buffer as needed to limit register pressure.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_mem<S: X86V4C>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 4],
    m: &[u32; 256],
    t_lo: S::U32,
    t_hi: S::U32,
    blk_len: S::U32,
    flags: S::U32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_vec_mem_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

/// Two-column G step reading message words from memory.
macro_rules! g2_vec_mem8 {
    ($simd:expr, $v:expr, $m:expr,
     $a0:literal, $a1:literal, $b0:literal, $b1:literal,
     $c0:literal, $c1:literal, $d0:literal, $d1:literal,
     $sx0:literal, $sx1:literal, $sy0:literal, $sy1:literal) => {
        $v[$a0] = $simd.u32_add($v[$a0], $simd.u32_load(&$m[$sx0 * 8..$sx0 * 8 + 8]));
        $v[$a1] = $simd.u32_add($v[$a1], $simd.u32_load(&$m[$sx1 * 8..$sx1 * 8 + 8]));
        $v[$a0] = $simd.u32_add($v[$a0], $v[$b0]);
        $v[$a1] = $simd.u32_add($v[$a1], $v[$b1]);
        $v[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d0], $v[$a0]));
        $v[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d1], $v[$a1]));
        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$a0] = $simd.u32_add($v[$a0], $simd.u32_load(&$m[$sy0 * 8..$sy0 * 8 + 8]));
        $v[$a1] = $simd.u32_add($v[$a1], $simd.u32_load(&$m[$sy1 * 8..$sy1 * 8 + 8]));
        $v[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b0], $v[$c0]));
        $v[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b1], $v[$c1]));
        $v[$a0] = $simd.u32_add($v[$a0], $v[$b0]);
        $v[$a1] = $simd.u32_add($v[$a1], $v[$b1]);
        $v[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d0], $v[$a0]));
        $v[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d1], $v[$a1]));
        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b0], $v[$c0]));
        $v[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b1], $v[$c1]));
    };
}

macro_rules! round_vec_mem8_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {{
        g2_vec_mem8!($simd, $v, $m, 0, 1, 4, 5, 8, 9, 12, 13, $s0, $s2, $s1, $s3);
        g2_vec_mem8!(
            $simd, $v, $m, 2, 3, 6, 7, 10, 11, 14, 15, $s4, $s6, $s5, $s7
        );
        g2_vec_mem8!(
            $simd, $v, $m, 0, 1, 5, 6, 10, 11, 15, 12, $s8, $s10, $s9, $s11
        );
        g2_vec_mem8!(
            $simd, $v, $m, 2, 3, 7, 4, 8, 9, 13, 14, $s12, $s14, $s13, $s15
        );
    }};
}

#[inline(always)]
fn run_rounds_mem8_rolled<S: Simd>(simd: S, v: &mut [S::U32; 16], m: &[u32; 128]) {
    crate::compress::unroll_rounds!(round_vec_mem8_m, simd, v ; m);
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_mem_8<S: Simd>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 4],
    m: &[u32; 128],
    t_lo: S::U32,
    t_hi: S::U32,
    blk_len: S::U32,
    flags: S::U32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_vec_mem8_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn add_mem8_lo8<S: Simd, const IDX: usize>(simd: S, acc: S::U32, m: &[u32; 72]) -> S::U32 {
    if IDX < 8 {
        let off = (IDX & 7) * 8;
        simd.u32_add(acc, simd.u32_load(&m[off..off + 8]))
    } else {
        acc
    }
}

macro_rules! g2_vec_mem8_32b {
    ($simd:expr, $v:expr, $m:expr,
     $a0:literal, $a1:literal, $b0:literal, $b1:literal,
     $c0:literal, $c1:literal, $d0:literal, $d1:literal,
     $sx0:literal, $sx1:literal, $sy0:literal, $sy1:literal) => {
        $v[$a0] = $simd.u32_add(add_mem8_lo8::<_, $sx0>($simd, $v[$a0], $m), $v[$b0]);
        $v[$a1] = $simd.u32_add(add_mem8_lo8::<_, $sx1>($simd, $v[$a1], $m), $v[$b1]);
        $v[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d0], $v[$a0]));
        $v[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d1], $v[$a1]));
        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b0], $v[$c0]));
        $v[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b1], $v[$c1]));
        $v[$a0] = $simd.u32_add(add_mem8_lo8::<_, $sy0>($simd, $v[$a0], $m), $v[$b0]);
        $v[$a1] = $simd.u32_add(add_mem8_lo8::<_, $sy1>($simd, $v[$a1], $m), $v[$b1]);
        $v[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d0], $v[$a0]));
        $v[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d1], $v[$a1]));
        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b0], $v[$c0]));
        $v[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b1], $v[$c1]));
    };
}

macro_rules! round_vec_mem8_32b_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {{
        g2_vec_mem8_32b!($simd, $v, $m, 0, 1, 4, 5, 8, 9, 12, 13, $s0, $s2, $s1, $s3);
        g2_vec_mem8_32b!(
            $simd, $v, $m, 2, 3, 6, 7, 10, 11, 14, 15, $s4, $s6, $s5, $s7
        );
        g2_vec_mem8_32b!(
            $simd, $v, $m, 0, 1, 5, 6, 10, 11, 15, 12, $s8, $s10, $s9, $s11
        );
        g2_vec_mem8_32b!(
            $simd, $v, $m, 2, 3, 7, 4, 8, 9, 13, 14, $s12, $s14, $s13, $s15
        );
    }};
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_mem_8_32b<S: Simd>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 4],
    m: &[u32; 72],
    t_lo: S::U32,
    t_hi: S::U32,
    blk_len: S::U32,
    flags: S::U32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_vec_mem8_32b_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn g1_u32x4_mem<S: Simd, const SX: usize, const SY: usize>(
    simd: S,
    v: &mut [S::U32x4; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    m: &[u32; 64],
) {
    v[a] = simd.u32x4_add(
        simd.u32x4_add(v[a], simd.u32x4_load(&m[SX * 4..SX * 4 + 4])),
        v[b],
    );
    v[d] = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(v[d], v[a]));
    v[c] = simd.u32x4_add(v[c], v[d]);
    v[b] = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(v[b], v[c]));
    v[a] = simd.u32x4_add(
        simd.u32x4_add(v[a], simd.u32x4_load(&m[SY * 4..SY * 4 + 4])),
        v[b],
    );
    v[d] = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(v[d], v[a]));
    v[c] = simd.u32x4_add(v[c], v[d]);
    v[b] = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(v[b], v[c]));
}

macro_rules! round_u32x4_mem_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {{
        g1_u32x4_mem::<_, $s0, $s1>($simd, $v, 0, 4, 8, 12, $m);
        g1_u32x4_mem::<_, $s2, $s3>($simd, $v, 1, 5, 9, 13, $m);
        g1_u32x4_mem::<_, $s4, $s5>($simd, $v, 2, 6, 10, 14, $m);
        g1_u32x4_mem::<_, $s6, $s7>($simd, $v, 3, 7, 11, 15, $m);
        g1_u32x4_mem::<_, $s8, $s9>($simd, $v, 0, 5, 10, 15, $m);
        g1_u32x4_mem::<_, $s10, $s11>($simd, $v, 1, 6, 11, 12, $m);
        g1_u32x4_mem::<_, $s12, $s13>($simd, $v, 2, 7, 8, 13, $m);
        g1_u32x4_mem::<_, $s14, $s15>($simd, $v, 3, 4, 9, 14, $m);
    }};
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_4x_u32x4_mem<S: Simd>(
    simd: S,
    cv: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m: &[u32; 64],
    t_lo: S::U32x4,
    t_hi: S::U32x4,
    blk_len: S::U32x4,
    flags: S::U32x4,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_u32x4_mem_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32x4_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn store_quarter_4x4<S: Simd, const B_OFF: usize, const W_BASE: usize>(
    simd: S,
    blocks: [&[u8; 64]; 4],
    dst: &mut [u32; 64],
) {
    let s = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[1][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[2][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[3][B_OFF..B_OFF + 16]),
        ],
    );
    simd.u32x4_store(s[0], &mut dst[W_BASE * 4..W_BASE * 4 + 4]);
    simd.u32x4_store(s[1], &mut dst[(W_BASE + 1) * 4..(W_BASE + 1) * 4 + 4]);
    simd.u32x4_store(s[2], &mut dst[(W_BASE + 2) * 4..(W_BASE + 2) * 4 + 4]);
    simd.u32x4_store(s[3], &mut dst[(W_BASE + 3) * 4..(W_BASE + 3) * 4 + 4]);
}

#[inline(always)]
fn load_transpose_4x16_into<S: Simd>(simd: S, blocks: [&[u8; 64]; 4], dst: &mut [u32; 64]) {
    store_quarter_4x4::<_, 0, 0>(simd, blocks, dst);
    store_quarter_4x4::<_, 16, 4>(simd, blocks, dst);
    store_quarter_4x4::<_, 32, 8>(simd, blocks, dst);
    store_quarter_4x4::<_, 48, 12>(simd, blocks, dst);
}

#[inline(always)]
fn store_quarter_8x4<S: Simd, const B_OFF: usize, const W_BASE: usize>(
    simd: S,
    blocks: [&[u8; 64]; 8],
    dst: &mut [u32; 128],
) {
    let lo = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[1][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[2][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[3][B_OFF..B_OFF + 16]),
        ],
    );
    simd.u32x4_store(lo[0], &mut dst[W_BASE * 8..W_BASE * 8 + 4]);
    simd.u32x4_store(lo[1], &mut dst[(W_BASE + 1) * 8..(W_BASE + 1) * 8 + 4]);
    simd.u32x4_store(lo[2], &mut dst[(W_BASE + 2) * 8..(W_BASE + 2) * 8 + 4]);
    simd.u32x4_store(lo[3], &mut dst[(W_BASE + 3) * 8..(W_BASE + 3) * 8 + 4]);
    let hi = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[4][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[5][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[6][B_OFF..B_OFF + 16]),
            simd.u32x4_load_le(&blocks[7][B_OFF..B_OFF + 16]),
        ],
    );
    simd.u32x4_store(hi[0], &mut dst[W_BASE * 8 + 4..W_BASE * 8 + 8]);
    simd.u32x4_store(hi[1], &mut dst[(W_BASE + 1) * 8 + 4..(W_BASE + 1) * 8 + 8]);
    simd.u32x4_store(hi[2], &mut dst[(W_BASE + 2) * 8 + 4..(W_BASE + 2) * 8 + 8]);
    simd.u32x4_store(hi[3], &mut dst[(W_BASE + 3) * 8 + 4..(W_BASE + 3) * 8 + 8]);
}

#[inline(always)]
fn load_transpose_8x16_into<S: Simd>(simd: S, blocks: [&[u8; 64]; 8], dst: &mut [u32; 128]) {
    store_quarter_8x4::<_, 0, 0>(simd, blocks, dst);
    store_quarter_8x4::<_, 16, 4>(simd, blocks, dst);
    store_quarter_8x4::<_, 32, 8>(simd, blocks, dst);
    store_quarter_8x4::<_, 48, 12>(simd, blocks, dst);
}

#[inline(always)]
fn load_transpose_8x8_32b_into<S: Simd>(simd: S, blocks: [&[u8; 32]; 8], dst: &mut [u32; 72]) {
    let lo0 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][0..16]),
            simd.u32x4_load_le(&blocks[1][0..16]),
            simd.u32x4_load_le(&blocks[2][0..16]),
            simd.u32x4_load_le(&blocks[3][0..16]),
        ],
    );
    simd.u32x4_store(lo0[0], &mut dst[0..4]);
    simd.u32x4_store(lo0[1], &mut dst[8..12]);
    simd.u32x4_store(lo0[2], &mut dst[16..20]);
    simd.u32x4_store(lo0[3], &mut dst[24..28]);
    let hi0 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[4][0..16]),
            simd.u32x4_load_le(&blocks[5][0..16]),
            simd.u32x4_load_le(&blocks[6][0..16]),
            simd.u32x4_load_le(&blocks[7][0..16]),
        ],
    );
    simd.u32x4_store(hi0[0], &mut dst[4..8]);
    simd.u32x4_store(hi0[1], &mut dst[12..16]);
    simd.u32x4_store(hi0[2], &mut dst[20..24]);
    simd.u32x4_store(hi0[3], &mut dst[28..32]);
    let lo1 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][16..32]),
            simd.u32x4_load_le(&blocks[1][16..32]),
            simd.u32x4_load_le(&blocks[2][16..32]),
            simd.u32x4_load_le(&blocks[3][16..32]),
        ],
    );
    simd.u32x4_store(lo1[0], &mut dst[32..36]);
    simd.u32x4_store(lo1[1], &mut dst[40..44]);
    simd.u32x4_store(lo1[2], &mut dst[48..52]);
    simd.u32x4_store(lo1[3], &mut dst[56..60]);
    let hi1 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[4][16..32]),
            simd.u32x4_load_le(&blocks[5][16..32]),
            simd.u32x4_load_le(&blocks[6][16..32]),
            simd.u32x4_load_le(&blocks[7][16..32]),
        ],
    );
    simd.u32x4_store(hi1[0], &mut dst[36..40]);
    simd.u32x4_store(hi1[1], &mut dst[44..48]);
    simd.u32x4_store(hi1[2], &mut dst[52..56]);
    simd.u32x4_store(hi1[3], &mut dst[60..64]);
}

#[inline(always)]
fn store_transpose_8x8_portable<S: Simd>(simd: S, cv: &[S::U32; 8], out: &mut [[u8; 32]]) {
    let mut tmp = Aligned32([0u32; 64]);
    for w in 0..8 {
        simd.u32_store(cv[w], &mut tmp.0[w * 8..w * 8 + 8]);
    }
    let lo = [
        simd.u32x4_load(&tmp.0[0..4]),
        simd.u32x4_load(&tmp.0[8..12]),
        simd.u32x4_load(&tmp.0[16..20]),
        simd.u32x4_load(&tmp.0[24..28]),
        simd.u32x4_load(&tmp.0[32..36]),
        simd.u32x4_load(&tmp.0[40..44]),
        simd.u32x4_load(&tmp.0[48..52]),
        simd.u32x4_load(&tmp.0[56..60]),
    ];
    store_transpose_4x8(simd, &lo, &mut out[0..4]);
    let hi = [
        simd.u32x4_load(&tmp.0[4..8]),
        simd.u32x4_load(&tmp.0[12..16]),
        simd.u32x4_load(&tmp.0[20..24]),
        simd.u32x4_load(&tmp.0[28..32]),
        simd.u32x4_load(&tmp.0[36..40]),
        simd.u32x4_load(&tmp.0[44..48]),
        simd.u32x4_load(&tmp.0[52..56]),
        simd.u32x4_load(&tmp.0[60..64]),
    ];
    store_transpose_4x8(simd, &hi, &mut out[4..8]);
}

#[repr(u32)]
#[derive(Clone, Copy)]
enum Off16 {
    W0 = 0,
    W1 = 16,
    W2 = 32,
    W3 = 48,
    W4 = 64,
    W5 = 80,
    W6 = 96,
    W7 = 112,
    W8 = 128,
    W9 = 144,
    W10 = 160,
    W11 = 176,
    W12 = 192,
    W13 = 208,
    W14 = 224,
    W15 = 240,
}

#[repr(u32)]
#[derive(Clone, Copy)]
enum Off4 {
    W0 = 0,
    W1 = 4,
    W2 = 8,
    W3 = 12,
    W4 = 16,
    W5 = 20,
    W6 = 24,
    W7 = 28,
    W8 = 32,
    W9 = 36,
    W10 = 40,
    W11 = 44,
    W12 = 48,
    W13 = 52,
    W14 = 56,
    W15 = 60,
}

#[repr(u32)]
#[derive(Clone, Copy)]
enum Off4Lo8 {
    W0 = 0,
    W1 = 4,
    W2 = 8,
    W3 = 12,
    W4 = 16,
    W5 = 20,
    W6 = 24,
    W7 = 28,
    Z = 32,
}

/// Message offsets in `u32` words for 16 lanes. Each vector starts at a multiple of 16 from 0 to
/// 240.
const MSG_SCHEDULE_OFF16: [[Off16; 16]; 7] = {
    use Off16::*;
    [
        [
            W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
        ],
        [
            W2, W6, W3, W10, W7, W0, W4, W13, W1, W11, W12, W5, W9, W14, W15, W8,
        ],
        [
            W3, W4, W10, W12, W13, W2, W7, W14, W6, W5, W9, W0, W11, W15, W8, W1,
        ],
        [
            W10, W7, W12, W9, W14, W3, W13, W15, W4, W0, W11, W2, W5, W8, W1, W6,
        ],
        [
            W12, W13, W9, W11, W15, W10, W14, W8, W7, W2, W5, W3, W0, W1, W6, W4,
        ],
        [
            W9, W14, W11, W5, W8, W12, W15, W1, W13, W3, W0, W10, W2, W6, W4, W7,
        ],
        [
            W11, W15, W5, W0, W1, W9, W8, W6, W14, W10, W2, W12, W3, W4, W7, W13,
        ],
    ]
};

/// Message offsets in `u32` words for four lanes. Each vector starts at a multiple of four from 0
/// to 60.
const MSG_SCHEDULE_OFF4: [[Off4; 16]; 7] = {
    use Off4::*;
    [
        [
            W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
        ],
        [
            W2, W6, W3, W10, W7, W0, W4, W13, W1, W11, W12, W5, W9, W14, W15, W8,
        ],
        [
            W3, W4, W10, W12, W13, W2, W7, W14, W6, W5, W9, W0, W11, W15, W8, W1,
        ],
        [
            W10, W7, W12, W9, W14, W3, W13, W15, W4, W0, W11, W2, W5, W8, W1, W6,
        ],
        [
            W12, W13, W9, W11, W15, W10, W14, W8, W7, W2, W5, W3, W0, W1, W6, W4,
        ],
        [
            W9, W14, W11, W5, W8, W12, W15, W1, W13, W3, W0, W10, W2, W6, W4, W7,
        ],
        [
            W11, W15, W5, W0, W1, W9, W8, W6, W14, W10, W2, W12, W3, W4, W7, W13,
        ],
    ]
};

/// For 32-byte blocks, all references to words 8 through 15 select the same zero vector.
const MSG_SCHEDULE_OFF4_LO8: [[Off4Lo8; 16]; 7] = {
    use Off4Lo8::*;
    [
        [W0, W1, W2, W3, W4, W5, W6, W7, Z, Z, Z, Z, Z, Z, Z, Z],
        [W2, W6, W3, Z, W7, W0, W4, Z, W1, Z, Z, W5, Z, Z, Z, Z],
        [W3, W4, Z, Z, Z, W2, W7, Z, W6, W5, Z, W0, Z, Z, Z, W1],
        [Z, W7, Z, Z, Z, W3, Z, Z, W4, W0, Z, W2, W5, Z, W1, W6],
        [Z, Z, Z, Z, Z, Z, Z, Z, W7, W2, W5, W3, W0, W1, W6, W4],
        [Z, Z, Z, W5, Z, Z, Z, W1, Z, W3, W0, Z, W2, W6, W4, W7],
        [Z, Z, W5, W0, W1, Z, Z, W6, Z, Z, W2, Z, W3, W4, W7, Z],
    ]
};

/// Add the two state words before loading the message word in each half of G. This shortens the
/// lifetime of the message vector across rounds.
macro_rules! g8_vec_2x_mem_rolled {
    ($simd:expr, $va:expr, $vb:expr, $m_ab:expr, $b_off:literal,
     $a0:literal, $a1:literal, $a2:literal, $a3:literal,
     $b0:literal, $b1:literal, $b2:literal, $b3:literal,
     $c0:literal, $c1:literal, $c2:literal, $c3:literal,
     $d0:literal, $d1:literal, $d2:literal, $d3:literal,
     $ox0:expr, $ox1:expr, $ox2:expr, $ox3:expr,
     $oy0:expr, $oy1:expr, $oy2:expr, $oy3:expr) => {{
        $va[$a0] = $simd.u32_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32_add($vb[$a3], $vb[$b3]);

        let ox0 = $ox0 as usize;
        let ox1 = $ox1 as usize;
        let ox2 = $ox2 as usize;
        let ox3 = $ox3 as usize;
        $va[$a0] = $simd.u32_add($va[$a0], $simd.u32_load(&$m_ab[ox0..ox0 + 16]));
        $va[$a1] = $simd.u32_add($va[$a1], $simd.u32_load(&$m_ab[ox1..ox1 + 16]));
        $va[$a2] = $simd.u32_add($va[$a2], $simd.u32_load(&$m_ab[ox2..ox2 + 16]));
        $va[$a3] = $simd.u32_add($va[$a3], $simd.u32_load(&$m_ab[ox3..ox3 + 16]));
        $vb[$a0] = $simd.u32_add(
            $vb[$a0],
            $simd.u32_load(&$m_ab[$b_off + ox0..$b_off + ox0 + 16]),
        );
        $vb[$a1] = $simd.u32_add(
            $vb[$a1],
            $simd.u32_load(&$m_ab[$b_off + ox1..$b_off + ox1 + 16]),
        );
        $vb[$a2] = $simd.u32_add(
            $vb[$a2],
            $simd.u32_load(&$m_ab[$b_off + ox2..$b_off + ox2 + 16]),
        );
        $vb[$a3] = $simd.u32_add(
            $vb[$a3],
            $simd.u32_load(&$m_ab[$b_off + ox3..$b_off + ox3 + 16]),
        );

        $va[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d0], $va[$a0]));
        $va[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d1], $va[$a1]));
        $va[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d2], $va[$a2]));
        $va[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d3], $va[$a3]));
        $vb[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d0], $vb[$a0]));
        $vb[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d1], $vb[$a1]));
        $vb[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d2], $vb[$a2]));
        $vb[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d3], $vb[$a3]));

        $va[$c0] = $simd.u32_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b0], $va[$c0]));
        $va[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b1], $va[$c1]));
        $va[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b2], $va[$c2]));
        $va[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b3], $va[$c3]));
        $vb[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b0], $vb[$c0]));
        $vb[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b1], $vb[$c1]));
        $vb[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b2], $vb[$c2]));
        $vb[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b3], $vb[$c3]));

        $va[$a0] = $simd.u32_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32_add($vb[$a3], $vb[$b3]);

        let oy0 = $oy0 as usize;
        let oy1 = $oy1 as usize;
        let oy2 = $oy2 as usize;
        let oy3 = $oy3 as usize;
        $va[$a0] = $simd.u32_add($va[$a0], $simd.u32_load(&$m_ab[oy0..oy0 + 16]));
        $va[$a1] = $simd.u32_add($va[$a1], $simd.u32_load(&$m_ab[oy1..oy1 + 16]));
        $va[$a2] = $simd.u32_add($va[$a2], $simd.u32_load(&$m_ab[oy2..oy2 + 16]));
        $va[$a3] = $simd.u32_add($va[$a3], $simd.u32_load(&$m_ab[oy3..oy3 + 16]));
        $vb[$a0] = $simd.u32_add(
            $vb[$a0],
            $simd.u32_load(&$m_ab[$b_off + oy0..$b_off + oy0 + 16]),
        );
        $vb[$a1] = $simd.u32_add(
            $vb[$a1],
            $simd.u32_load(&$m_ab[$b_off + oy1..$b_off + oy1 + 16]),
        );
        $vb[$a2] = $simd.u32_add(
            $vb[$a2],
            $simd.u32_load(&$m_ab[$b_off + oy2..$b_off + oy2 + 16]),
        );
        $vb[$a3] = $simd.u32_add(
            $vb[$a3],
            $simd.u32_load(&$m_ab[$b_off + oy3..$b_off + oy3 + 16]),
        );

        $va[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d0], $va[$a0]));
        $va[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d1], $va[$a1]));
        $va[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d2], $va[$a2]));
        $va[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d3], $va[$a3]));
        $vb[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d0], $vb[$a0]));
        $vb[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d1], $vb[$a1]));
        $vb[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d2], $vb[$a2]));
        $vb[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d3], $vb[$a3]));

        $va[$c0] = $simd.u32_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b0], $va[$c0]));
        $va[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b1], $va[$c1]));
        $va[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b2], $va[$c2]));
        $va[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b3], $va[$c3]));
        $vb[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b0], $vb[$c0]));
        $vb[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b1], $vb[$c1]));
        $vb[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b2], $vb[$c2]));
        $vb[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b3], $vb[$c3]));
    }};
}

macro_rules! round_vec_2x_mem {
    ($simd:expr, $va:expr, $vb:expr ; $m_ab:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {{
        g8_vec_2x_mem_rolled!(
            $simd,
            $va,
            $vb,
            $m_ab,
            256,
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
            $s0 * 16,
            $s2 * 16,
            $s4 * 16,
            $s6 * 16,
            $s1 * 16,
            $s3 * 16,
            $s5 * 16,
            $s7 * 16
        );
        g8_vec_2x_mem_rolled!(
            $simd,
            $va,
            $vb,
            $m_ab,
            256,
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
            $s8 * 16,
            $s10 * 16,
            $s12 * 16,
            $s14 * 16,
            $s9 * 16,
            $s11 * 16,
            $s13 * 16,
            $s15 * 16
        );
    }};
}

/// Single-column 16-way BLAKE3 quarter-round reading message words from m_ab[base + off..].
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn g1_vec_mem_compact<S: X86V4C>(
    s: S,
    v: &mut [S::U32; 16],
    m_ab: &[u32; 512],
    base: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    ox: usize,
    oy: usize,
) {
    v[a] = s.u32_add(v[a], v[b]);
    v[a] = s.u32_add(v[a], s.u32_load(&m_ab[base + ox..base + ox + 16]));
    v[d] = s.u32_rotate_right::<16>(s.u32_xor(v[d], v[a]));
    v[a] = s.u32_add(v[a], s.u32_load(&m_ab[base + oy..base + oy + 16]));
    v[c] = s.u32_add(v[c], v[d]);
    v[b] = s.u32_rotate_right::<12>(s.u32_xor(v[b], v[c]));
    v[a] = s.u32_add(v[a], v[b]);
    v[d] = s.u32_rotate_right::<8>(s.u32_xor(v[d], v[a]));
    v[c] = s.u32_add(v[c], v[d]);
    v[b] = s.u32_rotate_right::<7>(s.u32_xor(v[b], v[c]));
}

/// Shares one round body across seven rounds to keep the 32-parent reduction compact.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_2x_rolled_compact<S: X86V4C>(
    simd: S,
    cv_a: &mut [S::U32; 8],
    cv_b: &mut [S::U32; 8],
    m_ab: &[u32; 512],
    blk_len: u32,
    flags: u32,
) {
    let iv_p: &[u32; 8] = no_hoist(&IV);
    let iv0 = simd.u32_splat(iv_p[0]);
    let iv1 = simd.u32_splat(iv_p[1]);
    let iv2 = simd.u32_splat(iv_p[2]);
    let iv3 = simd.u32_splat(iv_p[3]);
    let zero = simd.u32_splat(0);
    let vlen = simd.u32_splat(no_hoist(blk_len));
    let vfl = simd.u32_splat(flags);
    let mut va = [
        cv_a[0], cv_a[1], cv_a[2], cv_a[3], cv_a[4], cv_a[5], cv_a[6], cv_a[7], iv0, iv1, iv2, iv3,
        zero, zero, vlen, vfl,
    ];
    let mut vb = [
        cv_b[0], cv_b[1], cv_b[2], cv_b[3], cv_b[4], cv_b[5], cv_b[6], cv_b[7], iv0, iv1, iv2, iv3,
        zero, zero, vlen, vfl,
    ];
    for row in no_hoist(&MSG_SCHEDULE_OFF16[..]) {
        let _ = keep_in_mem(m_ab);
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            0,
            4,
            8,
            12,
            row[0] as usize,
            row[1] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            1,
            5,
            9,
            13,
            row[2] as usize,
            row[3] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            2,
            6,
            10,
            14,
            row[4] as usize,
            row[5] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            3,
            7,
            11,
            15,
            row[6] as usize,
            row[7] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            0,
            4,
            8,
            12,
            row[0] as usize,
            row[1] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            1,
            5,
            9,
            13,
            row[2] as usize,
            row[3] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            2,
            6,
            10,
            14,
            row[4] as usize,
            row[5] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            3,
            7,
            11,
            15,
            row[6] as usize,
            row[7] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            0,
            5,
            10,
            15,
            row[8] as usize,
            row[9] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            1,
            6,
            11,
            12,
            row[10] as usize,
            row[11] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            2,
            7,
            8,
            13,
            row[12] as usize,
            row[13] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            3,
            4,
            9,
            14,
            row[14] as usize,
            row[15] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            0,
            5,
            10,
            15,
            row[8] as usize,
            row[9] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            1,
            6,
            11,
            12,
            row[10] as usize,
            row[11] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            2,
            7,
            8,
            13,
            row[12] as usize,
            row[13] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            3,
            4,
            9,
            14,
            row[14] as usize,
            row[15] as usize,
        );
    }
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
}

/// Compresses 32 blocks with independent chunk counters. The loop shares one round body across the
/// seven rounds.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_2x_rolled_ctr<S: X86V4C>(
    simd: S,
    cv_a: &mut [S::U32; 8],
    cv_b: &mut [S::U32; 8],
    m_ab: &[u32; 512],
    t_lo_a: &[u32; 16],
    t_hi_a: &[u32; 16],
    t_lo_b: &[u32; 16],
    t_hi_b: &[u32; 16],
    blk_len: u32,
    flags: u32,
) {
    let iv_p: &[u32; 8] = no_hoist(&IV);
    let iv0 = simd.u32_splat(iv_p[0]);
    let iv1 = simd.u32_splat(iv_p[1]);
    let iv2 = simd.u32_splat(iv_p[2]);
    let iv3 = simd.u32_splat(iv_p[3]);
    let t_lo_a_ref: &[u32; 16] = no_hoist(t_lo_a);
    let t_hi_a_ref: &[u32; 16] = no_hoist(t_hi_a);
    let t_lo_b_ref: &[u32; 16] = no_hoist(t_lo_b);
    let t_hi_b_ref: &[u32; 16] = no_hoist(t_hi_b);
    let vlen = simd.u32_splat(no_hoist(blk_len));
    let vfl = simd.u32_splat(flags);
    let mut va = [
        cv_a[0],
        cv_a[1],
        cv_a[2],
        cv_a[3],
        cv_a[4],
        cv_a[5],
        cv_a[6],
        cv_a[7],
        iv0,
        iv1,
        iv2,
        iv3,
        simd.u32_load(t_lo_a_ref),
        simd.u32_load(t_hi_a_ref),
        vlen,
        vfl,
    ];
    let mut vb = [
        cv_b[0],
        cv_b[1],
        cv_b[2],
        cv_b[3],
        cv_b[4],
        cv_b[5],
        cv_b[6],
        cv_b[7],
        iv0,
        iv1,
        iv2,
        iv3,
        simd.u32_load(t_lo_b_ref),
        simd.u32_load(t_hi_b_ref),
        vlen,
        vfl,
    ];
    for row in no_hoist(&MSG_SCHEDULE_OFF16[..]) {
        let _ = keep_in_mem(m_ab);
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            0,
            4,
            8,
            12,
            row[0] as usize,
            row[1] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            1,
            5,
            9,
            13,
            row[2] as usize,
            row[3] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            2,
            6,
            10,
            14,
            row[4] as usize,
            row[5] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            3,
            7,
            11,
            15,
            row[6] as usize,
            row[7] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            0,
            4,
            8,
            12,
            row[0] as usize,
            row[1] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            1,
            5,
            9,
            13,
            row[2] as usize,
            row[3] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            2,
            6,
            10,
            14,
            row[4] as usize,
            row[5] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            3,
            7,
            11,
            15,
            row[6] as usize,
            row[7] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            0,
            5,
            10,
            15,
            row[8] as usize,
            row[9] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            1,
            6,
            11,
            12,
            row[10] as usize,
            row[11] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            2,
            7,
            8,
            13,
            row[12] as usize,
            row[13] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut va,
            m_ab,
            0,
            3,
            4,
            9,
            14,
            row[14] as usize,
            row[15] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            0,
            5,
            10,
            15,
            row[8] as usize,
            row[9] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            1,
            6,
            11,
            12,
            row[10] as usize,
            row[11] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            2,
            7,
            8,
            13,
            row[12] as usize,
            row[13] as usize,
        );
        g1_vec_mem_compact(
            simd,
            &mut vb,
            m_ab,
            256,
            3,
            4,
            9,
            14,
            row[14] as usize,
            row[15] as usize,
        );
    }
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
}

/// Compresses two groups of 16 chunks with a fixed schedule for all seven rounds.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_2x_rolled<S: X86V4C>(
    simd: S,
    cv_a: &mut [S::U32; 8],
    cv_b: &mut [S::U32; 8],
    m_ab: &[u32; 512],
    t_lo_a: &[u32; 16],
    t_hi_a: &[u32; 16],
    t_lo_b: &[u32; 16],
    t_hi_b: &[u32; 16],
    blk_len: u32,
    flags: u32,
) {
    let iv0 = simd.u32_splat(IV[0]);
    let iv1 = simd.u32_splat(IV[1]);
    let iv2 = simd.u32_splat(IV[2]);
    let iv3 = simd.u32_splat(IV[3]);
    let vlen = simd.u32_splat(blk_len);
    let vfl = simd.u32_splat(flags);
    let mut va = [
        cv_a[0],
        cv_a[1],
        cv_a[2],
        cv_a[3],
        cv_a[4],
        cv_a[5],
        cv_a[6],
        cv_a[7],
        iv0,
        iv1,
        iv2,
        iv3,
        simd.u32_load(t_lo_a),
        simd.u32_load(t_hi_a),
        vlen,
        vfl,
    ];
    let mut vb = [
        cv_b[0],
        cv_b[1],
        cv_b[2],
        cv_b[3],
        cv_b[4],
        cv_b[5],
        cv_b[6],
        cv_b[7],
        iv0,
        iv1,
        iv2,
        iv3,
        simd.u32_load(t_lo_b),
        simd.u32_load(t_hi_b),
        vlen,
        vfl,
    ];

    // The single iteration keeps the state live across the loop boundary. This encourages the
    // compiler to fold message loads into additions under register pressure.
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem, simd, va, vb ; m_ab);
    }
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
}

/// Interleaves two sets of 16 lanes with fixed offsets into the message buffer.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_2x<S: X86V4C>(
    simd: S,
    cv_a: &mut [S::U32; 8],
    cv_b: &mut [S::U32; 8],
    m_ab: &[u32; 512],
    t_lo_a: S::U32,
    t_hi_a: S::U32,
    t_lo_b: S::U32,
    t_hi_b: S::U32,
    blk_len: u32,
    flags: u32,
) {
    let iv0 = simd.u32_splat(IV[0]);
    let iv1 = simd.u32_splat(IV[1]);
    let iv2 = simd.u32_splat(IV[2]);
    let iv3 = simd.u32_splat(IV[3]);
    let vlen = simd.u32_splat(blk_len);
    let vfl = simd.u32_splat(flags);
    let mut va = [
        cv_a[0], cv_a[1], cv_a[2], cv_a[3], cv_a[4], cv_a[5], cv_a[6], cv_a[7], iv0, iv1, iv2, iv3,
        t_lo_a, t_hi_a, vlen, vfl,
    ];
    let mut vb = [
        cv_b[0], cv_b[1], cv_b[2], cv_b[3], cv_b[4], cv_b[5], cv_b[6], cv_b[7], iv0, iv1, iv2, iv3,
        t_lo_b, t_hi_b, vlen, vfl,
    ];
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem, simd, va, vb ; m_ab);
    }
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
}

/// Produces 32 output blocks in two groups. Duplicating the root message in a 2 KiB buffer lets
/// each group load its own copy as needed.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_2x_xof<S: X86V4C>(
    simd: S,
    cv_words: &[u32; 8],
    iv: &[S::U32; 4],
    m_ab: &[u32; 512],
    t_lo_a: S::U32,
    t_hi_a: S::U32,
    t_lo_b: S::U32,
    t_hi_b: S::U32,
    blk_len: S::U32,
    flags: S::U32,
) -> ([S::U32; 16], [S::U32; 16]) {
    let cva = splat_cv8(simd, cv_words);
    let mut va = [
        cva[0], cva[1], cva[2], cva[3], cva[4], cva[5], cva[6], cva[7], iv[0], iv[1], iv[2], iv[3],
        t_lo_a, t_hi_a, blk_len, flags,
    ];
    let mut vb = [
        cva[0], cva[1], cva[2], cva[3], cva[4], cva[5], cva[6], cva[7], iv[0], iv[1], iv[2], iv[3],
        t_lo_b, t_hi_b, blk_len, flags,
    ];
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem, simd, va, vb ; m_ab);
    }
    let cv_out = no_hoist(cv_words);
    let mut out_a = [va[0]; 16];
    let mut out_b = [vb[0]; 16];
    for i in 0..8 {
        let c = simd.u32_splat(cv_out[i]);
        out_a[i] = simd.u32_xor(va[i], va[i + 8]);
        out_a[i + 8] = simd.u32_xor(va[i + 8], c);
        out_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
        out_b[i + 8] = simd.u32_xor(vb[i + 8], c);
    }
    (out_a, out_b)
}

#[inline(always)]
fn add_mem_lo2<S: X86V4C, const IDX: usize, const BASE: usize>(
    simd: S,
    acc: S::U32,
    m: &[u32; 64],
) -> S::U32 {
    if IDX < 2 {
        let off = BASE + (IDX & 1) * 16;
        simd.u32_add(acc, simd.u32_load(&m[off..off + 16]))
    } else {
        acc
    }
}

macro_rules! g8_vec_2x_mem_8b {
    ($simd:expr, $va:expr, $vb:expr, $m:expr,
     $a0:literal, $a1:literal, $a2:literal, $a3:literal,
     $b0:literal, $b1:literal, $b2:literal, $b3:literal,
     $c0:literal, $c1:literal, $c2:literal, $c3:literal,
     $d0:literal, $d1:literal, $d2:literal, $d3:literal,
     $sx0:literal, $sx1:literal, $sx2:literal, $sx3:literal,
     $sy0:literal, $sy1:literal, $sy2:literal, $sy3:literal) => {{
        $va[$a0] = $simd.u32_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32_add($vb[$a3], $vb[$b3]);

        $va[$a0] = add_mem_lo2::<_, $sx0, 0>($simd, $va[$a0], $m);
        $va[$a1] = add_mem_lo2::<_, $sx1, 0>($simd, $va[$a1], $m);
        $va[$a2] = add_mem_lo2::<_, $sx2, 0>($simd, $va[$a2], $m);
        $va[$a3] = add_mem_lo2::<_, $sx3, 0>($simd, $va[$a3], $m);
        $vb[$a0] = add_mem_lo2::<_, $sx0, 32>($simd, $vb[$a0], $m);
        $vb[$a1] = add_mem_lo2::<_, $sx1, 32>($simd, $vb[$a1], $m);
        $vb[$a2] = add_mem_lo2::<_, $sx2, 32>($simd, $vb[$a2], $m);
        $vb[$a3] = add_mem_lo2::<_, $sx3, 32>($simd, $vb[$a3], $m);

        $va[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d0], $va[$a0]));
        $va[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d1], $va[$a1]));
        $va[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d2], $va[$a2]));
        $va[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d3], $va[$a3]));
        $vb[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d0], $vb[$a0]));
        $vb[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d1], $vb[$a1]));
        $vb[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d2], $vb[$a2]));
        $vb[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d3], $vb[$a3]));

        $va[$c0] = $simd.u32_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b0], $va[$c0]));
        $va[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b1], $va[$c1]));
        $va[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b2], $va[$c2]));
        $va[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b3], $va[$c3]));
        $vb[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b0], $vb[$c0]));
        $vb[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b1], $vb[$c1]));
        $vb[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b2], $vb[$c2]));
        $vb[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b3], $vb[$c3]));

        $va[$a0] = $simd.u32_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32_add($vb[$a3], $vb[$b3]);

        $va[$a0] = add_mem_lo2::<_, $sy0, 0>($simd, $va[$a0], $m);
        $va[$a1] = add_mem_lo2::<_, $sy1, 0>($simd, $va[$a1], $m);
        $va[$a2] = add_mem_lo2::<_, $sy2, 0>($simd, $va[$a2], $m);
        $va[$a3] = add_mem_lo2::<_, $sy3, 0>($simd, $va[$a3], $m);
        $vb[$a0] = add_mem_lo2::<_, $sy0, 32>($simd, $vb[$a0], $m);
        $vb[$a1] = add_mem_lo2::<_, $sy1, 32>($simd, $vb[$a1], $m);
        $vb[$a2] = add_mem_lo2::<_, $sy2, 32>($simd, $vb[$a2], $m);
        $vb[$a3] = add_mem_lo2::<_, $sy3, 32>($simd, $vb[$a3], $m);

        $va[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d0], $va[$a0]));
        $va[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d1], $va[$a1]));
        $va[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d2], $va[$a2]));
        $va[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d3], $va[$a3]));
        $vb[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d0], $vb[$a0]));
        $vb[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d1], $vb[$a1]));
        $vb[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d2], $vb[$a2]));
        $vb[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d3], $vb[$a3]));

        $va[$c0] = $simd.u32_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b0], $va[$c0]));
        $va[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b1], $va[$c1]));
        $va[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b2], $va[$c2]));
        $va[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b3], $va[$c3]));
        $vb[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b0], $vb[$c0]));
        $vb[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b1], $vb[$c1]));
        $vb[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b2], $vb[$c2]));
        $vb[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b3], $vb[$c3]));
    }};
}

macro_rules! round_vec_2x_mem_8b {
    ($simd:expr, $va:expr, $vb:expr ; $m_ab:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {{
        g8_vec_2x_mem_8b!(
            $simd, $va, $vb, $m_ab, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, $s0, $s2,
            $s4, $s6, $s1, $s3, $s5, $s7
        );
        g8_vec_2x_mem_8b!(
            $simd, $va, $vb, $m_ab, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, $s8,
            $s10, $s12, $s14, $s9, $s11, $s13, $s15
        );
    }};
}

/// Compresses 32 tails of up to eight bytes. Only the first two words can be nonzero.
#[inline(always)]
fn compress_vec_2x_8b_general<S: X86V4C>(
    simd: S,
    cv_a: &mut [S::U32; 8],
    cv_b: &mut [S::U32; 8],
    m_ab: &[u32; 64],
    blk_len: u32,
    flags: u32,
) {
    let iv0 = simd.u32_splat(IV[0]);
    let iv1 = simd.u32_splat(IV[1]);
    let iv2 = simd.u32_splat(IV[2]);
    let iv3 = simd.u32_splat(IV[3]);
    let zero = simd.u32_splat(0);
    let vlen = simd.u32_splat(blk_len);
    let vfl = simd.u32_splat(flags);
    let mut va = [
        cv_a[0], cv_a[1], cv_a[2], cv_a[3], cv_a[4], cv_a[5], cv_a[6], cv_a[7], iv0, iv1, iv2, iv3,
        zero, zero, vlen, vfl,
    ];
    let mut vb = [
        cv_b[0], cv_b[1], cv_b[2], cv_b[3], cv_b[4], cv_b[5], cv_b[6], cv_b[7], iv0, iv1, iv2, iv3,
        zero, zero, vlen, vfl,
    ];
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem_8b, simd, va, vb ; m_ab);
    }
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
}

#[inline(always)]
fn add_mem_lo8<S: X86V4C, const IDX: usize, const BASE: usize>(
    simd: S,
    acc: S::U32,
    m: &[u32; 256],
) -> S::U32 {
    if IDX < 8 {
        let off = BASE + (IDX & 7) * 16;
        simd.u32_add(acc, simd.u32_load(&m[off..off + 16]))
    } else {
        acc
    }
}

macro_rules! g8_vec_2x_mem_32b {
    ($simd:expr, $va:expr, $vb:expr, $m:expr,
     $a0:literal, $a1:literal, $a2:literal, $a3:literal,
     $b0:literal, $b1:literal, $b2:literal, $b3:literal,
     $c0:literal, $c1:literal, $c2:literal, $c3:literal,
     $d0:literal, $d1:literal, $d2:literal, $d3:literal,
     $sx0:literal, $sx1:literal, $sx2:literal, $sx3:literal,
     $sy0:literal, $sy1:literal, $sy2:literal, $sy3:literal) => {{
        $va[$a0] = $simd.u32_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32_add($vb[$a3], $vb[$b3]);

        $va[$a0] = add_mem_lo8::<_, $sx0, 0>($simd, $va[$a0], $m);
        $va[$a1] = add_mem_lo8::<_, $sx1, 0>($simd, $va[$a1], $m);
        $va[$a2] = add_mem_lo8::<_, $sx2, 0>($simd, $va[$a2], $m);
        $va[$a3] = add_mem_lo8::<_, $sx3, 0>($simd, $va[$a3], $m);
        $vb[$a0] = add_mem_lo8::<_, $sx0, 128>($simd, $vb[$a0], $m);
        $vb[$a1] = add_mem_lo8::<_, $sx1, 128>($simd, $vb[$a1], $m);
        $vb[$a2] = add_mem_lo8::<_, $sx2, 128>($simd, $vb[$a2], $m);
        $vb[$a3] = add_mem_lo8::<_, $sx3, 128>($simd, $vb[$a3], $m);

        $va[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d0], $va[$a0]));
        $va[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d1], $va[$a1]));
        $va[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d2], $va[$a2]));
        $va[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($va[$d3], $va[$a3]));
        $vb[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d0], $vb[$a0]));
        $vb[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d1], $vb[$a1]));
        $vb[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d2], $vb[$a2]));
        $vb[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($vb[$d3], $vb[$a3]));

        $va[$c0] = $simd.u32_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b0], $va[$c0]));
        $va[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b1], $va[$c1]));
        $va[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b2], $va[$c2]));
        $va[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($va[$b3], $va[$c3]));
        $vb[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b0], $vb[$c0]));
        $vb[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b1], $vb[$c1]));
        $vb[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b2], $vb[$c2]));
        $vb[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($vb[$b3], $vb[$c3]));

        $va[$a0] = $simd.u32_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32_add($vb[$a3], $vb[$b3]);

        $va[$a0] = add_mem_lo8::<_, $sy0, 0>($simd, $va[$a0], $m);
        $va[$a1] = add_mem_lo8::<_, $sy1, 0>($simd, $va[$a1], $m);
        $va[$a2] = add_mem_lo8::<_, $sy2, 0>($simd, $va[$a2], $m);
        $va[$a3] = add_mem_lo8::<_, $sy3, 0>($simd, $va[$a3], $m);
        $vb[$a0] = add_mem_lo8::<_, $sy0, 128>($simd, $vb[$a0], $m);
        $vb[$a1] = add_mem_lo8::<_, $sy1, 128>($simd, $vb[$a1], $m);
        $vb[$a2] = add_mem_lo8::<_, $sy2, 128>($simd, $vb[$a2], $m);
        $vb[$a3] = add_mem_lo8::<_, $sy3, 128>($simd, $vb[$a3], $m);

        $va[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d0], $va[$a0]));
        $va[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d1], $va[$a1]));
        $va[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d2], $va[$a2]));
        $va[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($va[$d3], $va[$a3]));
        $vb[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d0], $vb[$a0]));
        $vb[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d1], $vb[$a1]));
        $vb[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d2], $vb[$a2]));
        $vb[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($vb[$d3], $vb[$a3]));

        $va[$c0] = $simd.u32_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b0], $va[$c0]));
        $va[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b1], $va[$c1]));
        $va[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b2], $va[$c2]));
        $va[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($va[$b3], $va[$c3]));
        $vb[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b0], $vb[$c0]));
        $vb[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b1], $vb[$c1]));
        $vb[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b2], $vb[$c2]));
        $vb[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($vb[$b3], $vb[$c3]));
    }};
}

macro_rules! round_vec_2x_mem_32b {
    ($simd:expr, $va:expr, $vb:expr ; $m_ab:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {{
        g8_vec_2x_mem_32b!(
            $simd, $va, $vb, $m_ab, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, $s0, $s2,
            $s4, $s6, $s1, $s3, $s5, $s7
        );
        g8_vec_2x_mem_32b!(
            $simd, $va, $vb, $m_ab, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, $s8,
            $s10, $s12, $s14, $s9, $s11, $s13, $s15
        );
    }};
}

/// Hashes 32 independent 32-byte root messages from a packed 1 KiB buffer.
#[inline(always)]
fn compress_vec_2x_32b_root_len<S: X86V4C>(
    simd: S,
    m_ab: &[u32; 256],
    blk_len: u32,
) -> ([S::U32; 8], [S::U32; 8]) {
    let mut va = [
        simd.u32_splat(IV[0]),
        simd.u32_splat(IV[1]),
        simd.u32_splat(IV[2]),
        simd.u32_splat(IV[3]),
        simd.u32_splat(IV[4]),
        simd.u32_splat(IV[5]),
        simd.u32_splat(IV[6]),
        simd.u32_splat(IV[7]),
        simd.u32_splat(IV[0]),
        simd.u32_splat(IV[1]),
        simd.u32_splat(IV[2]),
        simd.u32_splat(IV[3]),
        simd.u32_splat(0),
        simd.u32_splat(0),
        simd.u32_splat(blk_len),
        simd.u32_splat(CHUNK_START | CHUNK_END | ROOT),
    ];
    let mut vb = va;
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem_32b, simd, va, vb ; m_ab);
    }
    let mut cv_a = [va[0]; 8];
    let mut cv_b = [vb[0]; 8];
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
    (cv_a, cv_b)
}

#[inline(always)]
fn compress_vec_2x_32b<S: X86V4C>(simd: S, m_ab: &[u32; 256]) -> ([S::U32; 8], [S::U32; 8]) {
    compress_vec_2x_32b_root_len(simd, m_ab, 32)
}

/// Compresses 32 blocks of up to 32 bytes each. Words 8 through 15 are zero.
#[inline(always)]
fn compress_vec_2x_32b_general<S: X86V4C>(
    simd: S,
    cv_a: &mut [S::U32; 8],
    cv_b: &mut [S::U32; 8],
    m_ab: &[u32; 256],
    blk_len: u32,
    flags: u32,
) {
    let iv0 = simd.u32_splat(IV[0]);
    let iv1 = simd.u32_splat(IV[1]);
    let iv2 = simd.u32_splat(IV[2]);
    let iv3 = simd.u32_splat(IV[3]);
    let zero = simd.u32_splat(0);
    let vlen = simd.u32_splat(blk_len);
    let vfl = simd.u32_splat(flags);
    let mut va = [
        cv_a[0], cv_a[1], cv_a[2], cv_a[3], cv_a[4], cv_a[5], cv_a[6], cv_a[7], iv0, iv1, iv2, iv3,
        zero, zero, vlen, vfl,
    ];
    let mut vb = [
        cv_b[0], cv_b[1], cv_b[2], cv_b[3], cv_b[4], cv_b[5], cv_b[6], cv_b[7], iv0, iv1, iv2, iv3,
        zero, zero, vlen, vfl,
    ];
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem_32b, simd, va, vb ; m_ab);
    }
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
}

/// Hashes 32 independent 64-byte root messages from a packed 2 KiB buffer.
#[inline(always)]
fn compress_vec_2x_64b_root_len<S: X86V4C>(
    simd: S,
    m_ab: &[u32; 512],
    blk_len: u32,
) -> ([S::U32; 8], [S::U32; 8]) {
    let mut va = [
        simd.u32_splat(IV[0]),
        simd.u32_splat(IV[1]),
        simd.u32_splat(IV[2]),
        simd.u32_splat(IV[3]),
        simd.u32_splat(IV[4]),
        simd.u32_splat(IV[5]),
        simd.u32_splat(IV[6]),
        simd.u32_splat(IV[7]),
        simd.u32_splat(IV[0]),
        simd.u32_splat(IV[1]),
        simd.u32_splat(IV[2]),
        simd.u32_splat(IV[3]),
        simd.u32_splat(0),
        simd.u32_splat(0),
        simd.u32_splat(blk_len),
        simd.u32_splat(CHUNK_START | CHUNK_END | ROOT),
    ];
    let mut vb = va;
    for _ in opaque_range(1) {
        unroll_rounds!(round_vec_2x_mem, simd, va, vb ; m_ab);
    }
    let mut cv_a = [va[0]; 8];
    let mut cv_b = [vb[0]; 8];
    for i in 0..8 {
        cv_a[i] = simd.u32_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32_xor(vb[i], vb[i + 8]);
    }
    (cv_a, cv_b)
}

#[inline(always)]
fn compress_vec_2x_64b_root<S: X86V4C>(simd: S, m_ab: &[u32; 512]) -> ([S::U32; 8], [S::U32; 8]) {
    compress_vec_2x_64b_root_len(simd, m_ab, 64)
}

/// Skip additions of words 8 through 15. The input occupies at most 32 bytes.
#[inline(always)]
fn add_vec_lo8<S: Simd, const IDX: usize>(simd: S, acc: S::U32, m: &[S::U32; 8]) -> S::U32 {
    if IDX < 8 {
        simd.u32_add(acc, m[IDX & 7])
    } else {
        acc
    }
}

macro_rules! g4_vec_32b {
    ($simd:expr, $v:expr,
     $a0:literal, $a1:literal, $a2:literal, $a3:literal,
     $b0:literal, $b1:literal, $b2:literal, $b3:literal,
     $c0:literal, $c1:literal, $c2:literal, $c3:literal,
     $d0:literal, $d1:literal, $d2:literal, $d3:literal,
     $m:expr,
     $sx0:literal, $sx1:literal, $sx2:literal, $sx3:literal,
     $sy0:literal, $sy1:literal, $sy2:literal, $sy3:literal) => {
        $v[$a0] = $simd.u32_add(add_vec_lo8::<_, $sx0>($simd, $v[$a0], $m), $v[$b0]);
        $v[$a1] = $simd.u32_add(add_vec_lo8::<_, $sx1>($simd, $v[$a1], $m), $v[$b1]);
        $v[$a2] = $simd.u32_add(add_vec_lo8::<_, $sx2>($simd, $v[$a2], $m), $v[$b2]);
        $v[$a3] = $simd.u32_add(add_vec_lo8::<_, $sx3>($simd, $v[$a3], $m), $v[$b3]);

        $v[$d0] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d0], $v[$a0]));
        $v[$d1] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d1], $v[$a1]));
        $v[$d2] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d2], $v[$a2]));
        $v[$d3] = $simd.u32_rotate_right::<16>($simd.u32_xor($v[$d3], $v[$a3]));

        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$c2] = $simd.u32_add($v[$c2], $v[$d2]);
        $v[$c3] = $simd.u32_add($v[$c3], $v[$d3]);

        $v[$b0] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b0], $v[$c0]));
        $v[$b1] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b1], $v[$c1]));
        $v[$b2] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b2], $v[$c2]));
        $v[$b3] = $simd.u32_rotate_right::<12>($simd.u32_xor($v[$b3], $v[$c3]));

        $v[$a0] = $simd.u32_add(add_vec_lo8::<_, $sy0>($simd, $v[$a0], $m), $v[$b0]);
        $v[$a1] = $simd.u32_add(add_vec_lo8::<_, $sy1>($simd, $v[$a1], $m), $v[$b1]);
        $v[$a2] = $simd.u32_add(add_vec_lo8::<_, $sy2>($simd, $v[$a2], $m), $v[$b2]);
        $v[$a3] = $simd.u32_add(add_vec_lo8::<_, $sy3>($simd, $v[$a3], $m), $v[$b3]);

        $v[$d0] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d0], $v[$a0]));
        $v[$d1] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d1], $v[$a1]));
        $v[$d2] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d2], $v[$a2]));
        $v[$d3] = $simd.u32_rotate_right::<8>($simd.u32_xor($v[$d3], $v[$a3]));

        $v[$c0] = $simd.u32_add($v[$c0], $v[$d0]);
        $v[$c1] = $simd.u32_add($v[$c1], $v[$d1]);
        $v[$c2] = $simd.u32_add($v[$c2], $v[$d2]);
        $v[$c3] = $simd.u32_add($v[$c3], $v[$d3]);

        $v[$b0] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b0], $v[$c0]));
        $v[$b1] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b1], $v[$c1]));
        $v[$b2] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b2], $v[$c2]));
        $v[$b3] = $simd.u32_rotate_right::<7>($simd.u32_xor($v[$b3], $v[$c3]));
    };
}

macro_rules! round_vec_32b_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g4_vec_32b!(
            $simd, $v, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, $m, $s0, $s2, $s4,
            $s6, $s1, $s3, $s5, $s7
        );
        g4_vec_32b!(
            $simd, $v, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, $m, $s8, $s10, $s12,
            $s14, $s9, $s11, $s13, $s15
        );
    };
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_vec_32b<S: Simd>(
    simd: S,
    cv: &mut [S::U32; 8],
    iv: &[S::U32; 4],
    m: &[S::U32; 8],
    t_lo: S::U32,
    t_hi: S::U32,
    blk_len: S::U32,
    flags: S::U32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_vec_32b_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn g_arm_v9<S: ArmV9>(
    simd: S,
    v: &mut [S::U32x4; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: S::U32x4,
    my: S::U32x4,
) {
    v[a] = simd.u32x4_add(simd.u32x4_add(v[a], v[b]), mx);
    v[d] = simd.u32x4_xor_rotate_right::<16>(v[d], v[a]);
    v[c] = simd.u32x4_add(v[c], v[d]);
    v[b] = simd.u32x4_xor_rotate_right::<12>(v[b], v[c]);
    v[a] = simd.u32x4_add(simd.u32x4_add(v[a], v[b]), my);
    v[d] = simd.u32x4_xor_rotate_right::<8>(v[d], v[a]);
    v[c] = simd.u32x4_add(v[c], v[d]);
    v[b] = simd.u32x4_xor_rotate_right::<7>(v[b], v[c]);
}

macro_rules! round_arm_v9_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g_arm_v9($simd, $v, 0, 4, 8, 12, $m[$s0], $m[$s1]);
        g_arm_v9($simd, $v, 1, 5, 9, 13, $m[$s2], $m[$s3]);
        g_arm_v9($simd, $v, 2, 6, 10, 14, $m[$s4], $m[$s5]);
        g_arm_v9($simd, $v, 3, 7, 11, 15, $m[$s6], $m[$s7]);
        g_arm_v9($simd, $v, 0, 5, 10, 15, $m[$s8], $m[$s9]);
        g_arm_v9($simd, $v, 1, 6, 11, 12, $m[$s10], $m[$s11]);
        g_arm_v9($simd, $v, 2, 7, 8, 13, $m[$s12], $m[$s13]);
        g_arm_v9($simd, $v, 3, 4, 9, 14, $m[$s14], $m[$s15]);
    };
}

/// Interleaves four SVE2 lanes with a fifth chunk in scalar registers. Independent rounds can use
/// the vector and integer units concurrently.
macro_rules! round_arm_v9_hybrid1_m {
    ($simd:expr, $v:expr, $sv:expr, $sm:expr ; $m:expr,
     $s0:expr, $s1:expr, $s2:expr, $s3:expr,
     $s4:expr, $s5:expr, $s6:expr, $s7:expr,
     $s8:expr, $s9:expr, $s10:expr, $s11:expr,
     $s12:expr, $s13:expr, $s14:expr, $s15:expr) => {
        g_arm_v9($simd, $v, 0, 4, 8, 12, $m[$s0], $m[$s1]);
        g_arm_v9($simd, $v, 1, 5, 9, 13, $m[$s2], $m[$s3]);
        g_arm_v9($simd, $v, 2, 6, 10, 14, $m[$s4], $m[$s5]);
        g_arm_v9($simd, $v, 3, 7, 11, 15, $m[$s6], $m[$s7]);
        round_scalar_idx(
            $sv, $sm, $s0, $s1, $s2, $s3, $s4, $s5, $s6, $s7, $s8, $s9, $s10, $s11, $s12, $s13,
            $s14, $s15,
        );
        g_arm_v9($simd, $v, 0, 5, 10, 15, $m[$s8], $m[$s9]);
        g_arm_v9($simd, $v, 1, 6, 11, 12, $m[$s10], $m[$s11]);
        g_arm_v9($simd, $v, 2, 7, 8, 13, $m[$s12], $m[$s13]);
        g_arm_v9($simd, $v, 3, 4, 9, 14, $m[$s14], $m[$s15]);
    };
}

#[inline(always)]
fn add_u32x4_lo8<S: Simd, const IDX: usize>(simd: S, acc: S::U32x4, m: &[S::U32x4; 8]) -> S::U32x4 {
    if IDX < 8 {
        simd.u32x4_add(acc, m[IDX & 7])
    } else {
        acc
    }
}

macro_rules! g_arm_v9_32b {
    ($simd:expr, $v:expr, $a:literal, $b:literal, $c:literal, $d:literal, $m:expr, $sx:literal, $sy:literal) => {
        $v[$a] = add_u32x4_lo8::<_, $sx>($simd, $simd.u32x4_add($v[$a], $v[$b]), $m);
        $v[$d] = $simd.u32x4_xor_rotate_right::<16>($v[$d], $v[$a]);
        $v[$c] = $simd.u32x4_add($v[$c], $v[$d]);
        $v[$b] = $simd.u32x4_xor_rotate_right::<12>($v[$b], $v[$c]);
        $v[$a] = add_u32x4_lo8::<_, $sy>($simd, $simd.u32x4_add($v[$a], $v[$b]), $m);
        $v[$d] = $simd.u32x4_xor_rotate_right::<8>($v[$d], $v[$a]);
        $v[$c] = $simd.u32x4_add($v[$c], $v[$d]);
        $v[$b] = $simd.u32x4_xor_rotate_right::<7>($v[$b], $v[$c]);
    };
}

macro_rules! round_arm_v9_32b_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g_arm_v9_32b!($simd, $v, 0, 4, 8, 12, $m, $s0, $s1);
        g_arm_v9_32b!($simd, $v, 1, 5, 9, 13, $m, $s2, $s3);
        g_arm_v9_32b!($simd, $v, 2, 6, 10, 14, $m, $s4, $s5);
        g_arm_v9_32b!($simd, $v, 3, 7, 11, 15, $m, $s6, $s7);
        g_arm_v9_32b!($simd, $v, 0, 5, 10, 15, $m, $s8, $s9);
        g_arm_v9_32b!($simd, $v, 1, 6, 11, 12, $m, $s10, $s11);
        g_arm_v9_32b!($simd, $v, 2, 7, 8, 13, $m, $s12, $s13);
        g_arm_v9_32b!($simd, $v, 3, 4, 9, 14, $m, $s14, $s15);
    };
}

macro_rules! round_arm_v9_hybrid1_32b_m {
    ($simd:expr, $v:expr, $sv:expr, $sm16:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g_arm_v9_32b!($simd, $v, 0, 4, 8, 12, $m, $s0, $s1);
        g_arm_v9_32b!($simd, $v, 1, 5, 9, 13, $m, $s2, $s3);
        g_arm_v9_32b!($simd, $v, 2, 6, 10, 14, $m, $s4, $s5);
        g_arm_v9_32b!($simd, $v, 3, 7, 11, 15, $m, $s6, $s7);
        round_scalar_idx(
            $sv, $sm16, $s0, $s1, $s2, $s3, $s4, $s5, $s6, $s7, $s8, $s9, $s10, $s11, $s12, $s13,
            $s14, $s15,
        );
        g_arm_v9_32b!($simd, $v, 0, 5, 10, 15, $m, $s8, $s9);
        g_arm_v9_32b!($simd, $v, 1, 6, 11, 12, $m, $s10, $s11);
        g_arm_v9_32b!($simd, $v, 2, 7, 8, 13, $m, $s12, $s13);
        g_arm_v9_32b!($simd, $v, 3, 4, 9, 14, $m, $s14, $s15);
    };
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_4x_arm_v9<S: ArmV9>(
    simd: S,
    cv: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m: &[S::U32x4; 16],
    t_lo: S::U32x4,
    t_hi: S::U32x4,
    blk_len: S::U32x4,
    flags: S::U32x4,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_arm_v9_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32x4_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_4x_arm_v9_32b<S: ArmV9>(
    simd: S,
    cv: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m: &[S::U32x4; 8],
    t_lo: S::U32x4,
    t_hi: S::U32x4,
    blk_len: S::U32x4,
    flags: S::U32x4,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_arm_v9_32b_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32x4_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
const fn g_scalar_dyn(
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

macro_rules! g8_arm_v9_dyn {
    ($simd:expr, $va:expr, $vb:expr, $m_ab:expr, $b_off:literal,
     $a0:literal, $a1:literal, $a2:literal, $a3:literal,
     $b0:literal, $b1:literal, $b2:literal, $b3:literal,
     $c0:literal, $c1:literal, $c2:literal, $c3:literal,
     $d0:literal, $d1:literal, $d2:literal, $d3:literal,
     $ox0:expr, $ox1:expr, $ox2:expr, $ox3:expr,
     $oy0:expr, $oy1:expr, $oy2:expr, $oy3:expr) => {{
        let ox0 = $ox0 as usize;
        let ox1 = $ox1 as usize;
        let ox2 = $ox2 as usize;
        let ox3 = $ox3 as usize;
        $va[$a0] = $simd.u32x4_add($va[$a0], $simd.u32x4_load(&$m_ab[ox0..ox0 + 4]));
        $va[$a1] = $simd.u32x4_add($va[$a1], $simd.u32x4_load(&$m_ab[ox1..ox1 + 4]));
        $va[$a2] = $simd.u32x4_add($va[$a2], $simd.u32x4_load(&$m_ab[ox2..ox2 + 4]));
        $va[$a3] = $simd.u32x4_add($va[$a3], $simd.u32x4_load(&$m_ab[ox3..ox3 + 4]));
        $vb[$a0] = $simd.u32x4_add(
            $vb[$a0],
            $simd.u32x4_load(&$m_ab[$b_off + ox0..$b_off + 4 + ox0]),
        );
        $vb[$a1] = $simd.u32x4_add(
            $vb[$a1],
            $simd.u32x4_load(&$m_ab[$b_off + ox1..$b_off + 4 + ox1]),
        );
        $vb[$a2] = $simd.u32x4_add(
            $vb[$a2],
            $simd.u32x4_load(&$m_ab[$b_off + ox2..$b_off + 4 + ox2]),
        );
        $vb[$a3] = $simd.u32x4_add(
            $vb[$a3],
            $simd.u32x4_load(&$m_ab[$b_off + ox3..$b_off + 4 + ox3]),
        );

        $va[$a0] = $simd.u32x4_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32x4_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32x4_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32x4_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32x4_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32x4_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32x4_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32x4_add($vb[$a3], $vb[$b3]);

        $va[$d0] = $simd.u32x4_xor_rotate_right::<16>($va[$d0], $va[$a0]);
        $va[$d1] = $simd.u32x4_xor_rotate_right::<16>($va[$d1], $va[$a1]);
        $va[$d2] = $simd.u32x4_xor_rotate_right::<16>($va[$d2], $va[$a2]);
        $va[$d3] = $simd.u32x4_xor_rotate_right::<16>($va[$d3], $va[$a3]);
        $vb[$d0] = $simd.u32x4_xor_rotate_right::<16>($vb[$d0], $vb[$a0]);
        $vb[$d1] = $simd.u32x4_xor_rotate_right::<16>($vb[$d1], $vb[$a1]);
        $vb[$d2] = $simd.u32x4_xor_rotate_right::<16>($vb[$d2], $vb[$a2]);
        $vb[$d3] = $simd.u32x4_xor_rotate_right::<16>($vb[$d3], $vb[$a3]);

        $va[$c0] = $simd.u32x4_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32x4_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32x4_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32x4_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32x4_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32x4_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32x4_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32x4_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32x4_xor_rotate_right::<12>($va[$b0], $va[$c0]);
        $va[$b1] = $simd.u32x4_xor_rotate_right::<12>($va[$b1], $va[$c1]);
        $va[$b2] = $simd.u32x4_xor_rotate_right::<12>($va[$b2], $va[$c2]);
        $va[$b3] = $simd.u32x4_xor_rotate_right::<12>($va[$b3], $va[$c3]);
        $vb[$b0] = $simd.u32x4_xor_rotate_right::<12>($vb[$b0], $vb[$c0]);
        $vb[$b1] = $simd.u32x4_xor_rotate_right::<12>($vb[$b1], $vb[$c1]);
        $vb[$b2] = $simd.u32x4_xor_rotate_right::<12>($vb[$b2], $vb[$c2]);
        $vb[$b3] = $simd.u32x4_xor_rotate_right::<12>($vb[$b3], $vb[$c3]);

        let oy0 = $oy0 as usize;
        let oy1 = $oy1 as usize;
        let oy2 = $oy2 as usize;
        let oy3 = $oy3 as usize;
        $va[$a0] = $simd.u32x4_add($va[$a0], $simd.u32x4_load(&$m_ab[oy0..oy0 + 4]));
        $va[$a1] = $simd.u32x4_add($va[$a1], $simd.u32x4_load(&$m_ab[oy1..oy1 + 4]));
        $va[$a2] = $simd.u32x4_add($va[$a2], $simd.u32x4_load(&$m_ab[oy2..oy2 + 4]));
        $va[$a3] = $simd.u32x4_add($va[$a3], $simd.u32x4_load(&$m_ab[oy3..oy3 + 4]));
        $vb[$a0] = $simd.u32x4_add(
            $vb[$a0],
            $simd.u32x4_load(&$m_ab[$b_off + oy0..$b_off + 4 + oy0]),
        );
        $vb[$a1] = $simd.u32x4_add(
            $vb[$a1],
            $simd.u32x4_load(&$m_ab[$b_off + oy1..$b_off + 4 + oy1]),
        );
        $vb[$a2] = $simd.u32x4_add(
            $vb[$a2],
            $simd.u32x4_load(&$m_ab[$b_off + oy2..$b_off + 4 + oy2]),
        );
        $vb[$a3] = $simd.u32x4_add(
            $vb[$a3],
            $simd.u32x4_load(&$m_ab[$b_off + oy3..$b_off + 4 + oy3]),
        );

        $va[$a0] = $simd.u32x4_add($va[$a0], $va[$b0]);
        $va[$a1] = $simd.u32x4_add($va[$a1], $va[$b1]);
        $va[$a2] = $simd.u32x4_add($va[$a2], $va[$b2]);
        $va[$a3] = $simd.u32x4_add($va[$a3], $va[$b3]);
        $vb[$a0] = $simd.u32x4_add($vb[$a0], $vb[$b0]);
        $vb[$a1] = $simd.u32x4_add($vb[$a1], $vb[$b1]);
        $vb[$a2] = $simd.u32x4_add($vb[$a2], $vb[$b2]);
        $vb[$a3] = $simd.u32x4_add($vb[$a3], $vb[$b3]);

        $va[$d0] = $simd.u32x4_xor_rotate_right::<8>($va[$d0], $va[$a0]);
        $va[$d1] = $simd.u32x4_xor_rotate_right::<8>($va[$d1], $va[$a1]);
        $va[$d2] = $simd.u32x4_xor_rotate_right::<8>($va[$d2], $va[$a2]);
        $va[$d3] = $simd.u32x4_xor_rotate_right::<8>($va[$d3], $va[$a3]);
        $vb[$d0] = $simd.u32x4_xor_rotate_right::<8>($vb[$d0], $vb[$a0]);
        $vb[$d1] = $simd.u32x4_xor_rotate_right::<8>($vb[$d1], $vb[$a1]);
        $vb[$d2] = $simd.u32x4_xor_rotate_right::<8>($vb[$d2], $vb[$a2]);
        $vb[$d3] = $simd.u32x4_xor_rotate_right::<8>($vb[$d3], $vb[$a3]);

        $va[$c0] = $simd.u32x4_add($va[$c0], $va[$d0]);
        $va[$c1] = $simd.u32x4_add($va[$c1], $va[$d1]);
        $va[$c2] = $simd.u32x4_add($va[$c2], $va[$d2]);
        $va[$c3] = $simd.u32x4_add($va[$c3], $va[$d3]);
        $vb[$c0] = $simd.u32x4_add($vb[$c0], $vb[$d0]);
        $vb[$c1] = $simd.u32x4_add($vb[$c1], $vb[$d1]);
        $vb[$c2] = $simd.u32x4_add($vb[$c2], $vb[$d2]);
        $vb[$c3] = $simd.u32x4_add($vb[$c3], $vb[$d3]);

        $va[$b0] = $simd.u32x4_xor_rotate_right::<7>($va[$b0], $va[$c0]);
        $va[$b1] = $simd.u32x4_xor_rotate_right::<7>($va[$b1], $va[$c1]);
        $va[$b2] = $simd.u32x4_xor_rotate_right::<7>($va[$b2], $va[$c2]);
        $va[$b3] = $simd.u32x4_xor_rotate_right::<7>($va[$b3], $va[$c3]);
        $vb[$b0] = $simd.u32x4_xor_rotate_right::<7>($vb[$b0], $vb[$c0]);
        $vb[$b1] = $simd.u32x4_xor_rotate_right::<7>($vb[$b1], $vb[$c1]);
        $vb[$b2] = $simd.u32x4_xor_rotate_right::<7>($vb[$b2], $vb[$c2]);
        $vb[$b3] = $simd.u32x4_xor_rotate_right::<7>($vb[$b3], $vb[$c3]);
    }};
}

/// Compresses nine 32-byte messages. Two groups of four share a schedule with one scalar message.
/// Each group ends with a zero vector for the upper eight words.
///
/// ```text
/// word offset   0       32     36      68     72
///               |   A   | zero |   B   | zero |
/// scalar        sm[0..8] followed by sm[8] = 0
/// ```
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_9x_hybrid_arm_v9_32b<S: ArmV9>(
    simd: S,
    cv_a: &mut [S::U32x4; 8],
    cv_b: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m_ab: &[u32; 72],
    zero: S::U32x4,
    blk_len: S::U32x4,
    flags: S::U32x4,
    scv: &mut [u32; 8],
    sm: &[u32; 9],
    s_flags: u32,
) {
    let mut va = [
        cv_a[0], cv_a[1], cv_a[2], cv_a[3], cv_a[4], cv_a[5], cv_a[6], cv_a[7], iv[0], iv[1],
        iv[2], iv[3], zero, zero, blk_len, flags,
    ];
    let mut vb = [
        cv_b[0], cv_b[1], cv_b[2], cv_b[3], cv_b[4], cv_b[5], cv_b[6], cv_b[7], iv[0], iv[1],
        iv[2], iv[3], zero, zero, blk_len, flags,
    ];
    let mut sv = [
        scv[0], scv[1], scv[2], scv[3], scv[4], scv[5], scv[6], scv[7], IV[0], IV[1], IV[2], IV[3],
        0, 0, 32, s_flags,
    ];
    for row in no_hoist(&MSG_SCHEDULE_OFF4_LO8[..]) {
        g8_arm_v9_dyn!(
            simd, va, vb, m_ab, 36, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, row[0],
            row[2], row[4], row[6], row[1], row[3], row[5], row[7]
        );
        g_scalar_dyn(
            &mut sv,
            0,
            4,
            8,
            12,
            sm[(row[0] as usize) >> 2],
            sm[(row[1] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            1,
            5,
            9,
            13,
            sm[(row[2] as usize) >> 2],
            sm[(row[3] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            2,
            6,
            10,
            14,
            sm[(row[4] as usize) >> 2],
            sm[(row[5] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            3,
            7,
            11,
            15,
            sm[(row[6] as usize) >> 2],
            sm[(row[7] as usize) >> 2],
        );

        g8_arm_v9_dyn!(
            simd, va, vb, m_ab, 36, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, row[8],
            row[10], row[12], row[14], row[9], row[11], row[13], row[15]
        );
        g_scalar_dyn(
            &mut sv,
            0,
            5,
            10,
            15,
            sm[(row[8] as usize) >> 2],
            sm[(row[9] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            1,
            6,
            11,
            12,
            sm[(row[10] as usize) >> 2],
            sm[(row[11] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            2,
            7,
            8,
            13,
            sm[(row[12] as usize) >> 2],
            sm[(row[13] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            3,
            4,
            9,
            14,
            sm[(row[14] as usize) >> 2],
            sm[(row[15] as usize) >> 2],
        );
    }
    for i in 0..8 {
        cv_a[i] = simd.u32x4_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32x4_xor(vb[i], vb[i + 8]);
        scv[i] = sv[i] ^ sv[i + 8];
    }
}

/// Compresses nine 64-byte blocks. Two groups of four occupy `0..64` and `64..128` in the word
/// buffer. A scalar lane handles the ninth block.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_9x_hybrid_arm_v9<S: ArmV9>(
    simd: S,
    cv_a: &mut [S::U32x4; 8],
    cv_b: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m_ab: &[u32; 128],
    zero: S::U32x4,
    blk_len: S::U32x4,
    flags: S::U32x4,
    scv: &mut [u32; 8],
    sm: &[u32; 16],
    s_len: u32,
    s_flags: u32,
) {
    let mut va = [
        cv_a[0], cv_a[1], cv_a[2], cv_a[3], cv_a[4], cv_a[5], cv_a[6], cv_a[7], iv[0], iv[1],
        iv[2], iv[3], zero, zero, blk_len, flags,
    ];
    let mut vb = [
        cv_b[0], cv_b[1], cv_b[2], cv_b[3], cv_b[4], cv_b[5], cv_b[6], cv_b[7], iv[0], iv[1],
        iv[2], iv[3], zero, zero, blk_len, flags,
    ];
    let mut sv = [
        scv[0], scv[1], scv[2], scv[3], scv[4], scv[5], scv[6], scv[7], IV[0], IV[1], IV[2], IV[3],
        0, 0, s_len, s_flags,
    ];
    for row in no_hoist(&MSG_SCHEDULE_OFF4[..]) {
        g8_arm_v9_dyn!(
            simd, va, vb, m_ab, 64, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, row[0],
            row[2], row[4], row[6], row[1], row[3], row[5], row[7]
        );
        g_scalar_dyn(
            &mut sv,
            0,
            4,
            8,
            12,
            sm[(row[0] as usize) >> 2],
            sm[(row[1] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            1,
            5,
            9,
            13,
            sm[(row[2] as usize) >> 2],
            sm[(row[3] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            2,
            6,
            10,
            14,
            sm[(row[4] as usize) >> 2],
            sm[(row[5] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            3,
            7,
            11,
            15,
            sm[(row[6] as usize) >> 2],
            sm[(row[7] as usize) >> 2],
        );

        g8_arm_v9_dyn!(
            simd, va, vb, m_ab, 64, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14, row[8],
            row[10], row[12], row[14], row[9], row[11], row[13], row[15]
        );
        g_scalar_dyn(
            &mut sv,
            0,
            5,
            10,
            15,
            sm[(row[8] as usize) >> 2],
            sm[(row[9] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            1,
            6,
            11,
            12,
            sm[(row[10] as usize) >> 2],
            sm[(row[11] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            2,
            7,
            8,
            13,
            sm[(row[12] as usize) >> 2],
            sm[(row[13] as usize) >> 2],
        );
        g_scalar_dyn(
            &mut sv,
            3,
            4,
            9,
            14,
            sm[(row[14] as usize) >> 2],
            sm[(row[15] as usize) >> 2],
        );
    }
    for i in 0..8 {
        cv_a[i] = simd.u32x4_xor(va[i], va[i + 8]);
        cv_b[i] = simd.u32x4_xor(vb[i], vb[i + 8]);
        scv[i] = sv[i] ^ sv[i + 8];
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_5x_hybrid_arm_v9_32b<S: ArmV9>(
    simd: S,
    cv: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m: &[S::U32x4; 8],
    t_lo: S::U32x4,
    t_hi: S::U32x4,
    blk_len: S::U32x4,
    vflags: S::U32x4,
    scv: &mut [u32; 8],
    sm: &[u32; 8],
    s_len: u32,
    s_flags: u32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, vflags,
    ];
    let mut sv = [
        scv[0], scv[1], scv[2], scv[3], scv[4], scv[5], scv[6], scv[7], IV[0], IV[1], IV[2], IV[3],
        0, 0, s_len, s_flags,
    ];
    let sm16 = [
        sm[0], sm[1], sm[2], sm[3], sm[4], sm[5], sm[6], sm[7], 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    crate::compress::unroll_rounds!(round_arm_v9_hybrid1_32b_m, simd, &mut v, &mut sv, &sm16 ; m);
    for i in 0..8 {
        cv[i] = simd.u32x4_xor(v[i], v[i + 8]);
        scv[i] = sv[i] ^ sv[i + 8];
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_5x_hybrid_arm_v9<S: ArmV9, const COMPACT: bool>(
    simd: S,
    cv: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m: &[S::U32x4; 16],
    t_lo: S::U32x4,
    t_hi: S::U32x4,
    blk_len: S::U32x4,
    vflags: S::U32x4,
    scv: &mut [u32; 8],
    sm: &[u32; 16],
    sc: u64,
    s_len: u32,
    s_flags: u32,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, vflags,
    ];
    let mut sv = [
        scv[0],
        scv[1],
        scv[2],
        scv[3],
        scv[4],
        scv[5],
        scv[6],
        scv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        sc as u32,
        (sc >> 32) as u32,
        s_len,
        s_flags,
    ];

    // A parent or a full-block message needs one compression. Keep its tail
    // small alongside the nine-lane loop. Chunk loops reuse the unrolled rounds.
    if COMPACT {
        for row in no_hoist(&MSG_SCHEDULE_OFF4[..]) {
            let word = |i: usize| (row[i] as usize) >> 2;
            round_arm_v9_hybrid1_m!(
                simd, &mut v, &mut sv, sm ; m,
                word(0), word(1), word(2), word(3), word(4), word(5), word(6), word(7),
                word(8), word(9), word(10), word(11), word(12), word(13), word(14), word(15)
            );
        }
    } else {
        crate::compress::unroll_rounds!(round_arm_v9_hybrid1_m, simd, &mut v, &mut sv, sm ; m);
    }

    // Fold both states back into their chaining values.
    for i in 0..8 {
        cv[i] = simd.u32x4_xor(v[i], v[i + 8]);
        scv[i] = sv[i] ^ sv[i + 8];
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn g_u32x4<S: Simd>(
    simd: S,
    v: &mut [S::U32x4; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: S::U32x4,
    my: S::U32x4,
) {
    v[a] = simd.u32x4_add(simd.u32x4_add(v[a], mx), v[b]);
    v[d] = simd.u32x4_rotate_right::<16>(simd.u32x4_xor(v[d], v[a]));
    v[c] = simd.u32x4_add(v[c], v[d]);
    v[b] = simd.u32x4_rotate_right::<12>(simd.u32x4_xor(v[b], v[c]));
    v[a] = simd.u32x4_add(simd.u32x4_add(v[a], my), v[b]);
    v[d] = simd.u32x4_rotate_right::<8>(simd.u32x4_xor(v[d], v[a]));
    v[c] = simd.u32x4_add(v[c], v[d]);
    v[b] = simd.u32x4_rotate_right::<7>(simd.u32x4_xor(v[b], v[c]));
}

macro_rules! round_u32x4_m {
    ($simd:expr, $v:expr ; $m:expr,
     $s0:literal, $s1:literal, $s2:literal, $s3:literal,
     $s4:literal, $s5:literal, $s6:literal, $s7:literal,
     $s8:literal, $s9:literal, $s10:literal, $s11:literal,
     $s12:literal, $s13:literal, $s14:literal, $s15:literal) => {
        g_u32x4($simd, $v, 0, 4, 8, 12, $m[$s0], $m[$s1]);
        g_u32x4($simd, $v, 1, 5, 9, 13, $m[$s2], $m[$s3]);
        g_u32x4($simd, $v, 2, 6, 10, 14, $m[$s4], $m[$s5]);
        g_u32x4($simd, $v, 3, 7, 11, 15, $m[$s6], $m[$s7]);
        g_u32x4($simd, $v, 0, 5, 10, 15, $m[$s8], $m[$s9]);
        g_u32x4($simd, $v, 1, 6, 11, 12, $m[$s10], $m[$s11]);
        g_u32x4($simd, $v, 2, 7, 8, 13, $m[$s12], $m[$s13]);
        g_u32x4($simd, $v, 3, 4, 9, 14, $m[$s14], $m[$s15]);
    };
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_4x_u32x4<S: Simd>(
    simd: S,
    cv: &mut [S::U32x4; 8],
    iv: &[S::U32x4; 4],
    m: &[S::U32x4; 16],
    t_lo: S::U32x4,
    t_hi: S::U32x4,
    blk_len: S::U32x4,
    flags: S::U32x4,
) {
    let mut v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], t_lo,
        t_hi, blk_len, flags,
    ];
    crate::compress::unroll_rounds!(round_u32x4_m, simd, &mut v ; m);
    for i in 0..8 {
        cv[i] = simd.u32x4_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn transpose_4x4<S: Simd>(simd: S, r: [S::U32x4; 4]) -> [S::U32x4; 4] {
    let t0 = simd.u32x4_zip_lo(r[0], r[1]);
    let t1 = simd.u32x4_zip_hi(r[0], r[1]);
    let t2 = simd.u32x4_zip_lo(r[2], r[3]);
    let t3 = simd.u32x4_zip_hi(r[2], r[3]);
    [
        simd.u32x4_zip64_lo(t0, t2),
        simd.u32x4_zip64_hi(t0, t2),
        simd.u32x4_zip64_lo(t1, t3),
        simd.u32x4_zip64_hi(t1, t3),
    ]
}

#[inline(always)]
fn load_transpose_4x16<S: Simd>(simd: S, blocks: [&[u8; 64]; 4]) -> [S::U32x4; 16] {
    let s0 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][0..16]),
            simd.u32x4_load_le(&blocks[1][0..16]),
            simd.u32x4_load_le(&blocks[2][0..16]),
            simd.u32x4_load_le(&blocks[3][0..16]),
        ],
    );
    let s1 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][16..32]),
            simd.u32x4_load_le(&blocks[1][16..32]),
            simd.u32x4_load_le(&blocks[2][16..32]),
            simd.u32x4_load_le(&blocks[3][16..32]),
        ],
    );
    let s2 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][32..48]),
            simd.u32x4_load_le(&blocks[1][32..48]),
            simd.u32x4_load_le(&blocks[2][32..48]),
            simd.u32x4_load_le(&blocks[3][32..48]),
        ],
    );
    let s3 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][48..64]),
            simd.u32x4_load_le(&blocks[1][48..64]),
            simd.u32x4_load_le(&blocks[2][48..64]),
            simd.u32x4_load_le(&blocks[3][48..64]),
        ],
    );
    [
        s0[0], s0[1], s0[2], s0[3], s1[0], s1[1], s1[2], s1[3], s2[0], s2[1], s2[2], s2[3], s3[0],
        s3[1], s3[2], s3[3],
    ]
}

/// Transposes four 32-byte messages. The upper eight words of each block are zero.
#[inline(always)]
fn load_transpose_4x8<S: Simd>(simd: S, blocks: [&[u8; 32]; 4]) -> [S::U32x4; 8] {
    let s0 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][0..16]),
            simd.u32x4_load_le(&blocks[1][0..16]),
            simd.u32x4_load_le(&blocks[2][0..16]),
            simd.u32x4_load_le(&blocks[3][0..16]),
        ],
    );
    let s1 = transpose_4x4(
        simd,
        [
            simd.u32x4_load_le(&blocks[0][16..32]),
            simd.u32x4_load_le(&blocks[1][16..32]),
            simd.u32x4_load_le(&blocks[2][16..32]),
            simd.u32x4_load_le(&blocks[3][16..32]),
        ],
    );
    [s0[0], s0[1], s0[2], s0[3], s1[0], s1[1], s1[2], s1[3]]
}

#[inline(always)]
fn store_transpose_4x8<S: Simd>(simd: S, cv: &[S::U32x4; 8], out: &mut [[u8; 32]]) {
    let lo = transpose_4x4(simd, [cv[0], cv[1], cv[2], cv[3]]);
    let hi = transpose_4x4(simd, [cv[4], cv[5], cv[6], cv[7]]);
    for i in 0..4 {
        simd.u32x4_store_le(lo[i], &mut out[i][0..16]);
        simd.u32x4_store_le(hi[i], &mut out[i][16..32]);
    }
}

/// Transposes 16 messages of 32 bytes. Packing two messages per vector avoids loading 32 bytes of
/// padding for each message.
#[inline(always)]
fn transpose_16x8_packed32<S: X86V4C>(simd: S, p: [S::U32; 8]) -> [S::U32; 8] {
    // Separate the low and high halves of each message before transposing within 128-bit lanes.
    //
    //     p[0]  [m0.lo m0.hi m1.lo m1.hi]       lo = words 0..4
    //     p[1]  [m2.lo m2.hi m3.lo m3.hi]       hi = words 4..8
    //     q0    [m0.lo m1.lo m2.lo m3.lo]       q1..q3 cover m4..m15
    //     h0    [m0.hi m1.hi m2.hi m3.hi]       h1..h3 cover m4..m15
    let q0 = simd.u32_shuffle_groups::<0x88>(p[0], p[1]);
    let q1 = simd.u32_shuffle_groups::<0x88>(p[2], p[3]);
    let q2 = simd.u32_shuffle_groups::<0x88>(p[4], p[5]);
    let q3 = simd.u32_shuffle_groups::<0x88>(p[6], p[7]);

    let h0 = simd.u32_shuffle_groups::<0xDD>(p[0], p[1]);
    let h1 = simd.u32_shuffle_groups::<0xDD>(p[2], p[3]);
    let h2 = simd.u32_shuffle_groups::<0xDD>(p[4], p[5]);
    let h3 = simd.u32_shuffle_groups::<0xDD>(p[6], p[7]);

    // Keep the transposed lane order through compression. The store applies the same permutation to
    // restore message order.
    //
    //     0 4 8 12 | 1 5 9 13 | 2 6 10 14 | 3 7 11 15
    #[inline(always)]
    fn transpose_4x4_inlane<S: X86V4C>(simd: S, r: [S::U32; 4]) -> [S::U32; 4] {
        let t0 = simd.u32_unpacklo32(r[0], r[1]);
        let t1 = simd.u32_unpackhi32(r[0], r[1]);
        let t2 = simd.u32_unpacklo32(r[2], r[3]);
        let t3 = simd.u32_unpackhi32(r[2], r[3]);
        [
            simd.u32_unpacklo64(t0, t2),
            simd.u32_unpackhi64(t0, t2),
            simd.u32_unpacklo64(t1, t3),
            simd.u32_unpackhi64(t1, t3),
        ]
    }

    let lo = transpose_4x4_inlane(simd, [q0, q1, q2, q3]);
    let hi = transpose_4x4_inlane(simd, [h0, h1, h2, h3]);
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]]
}

/// Inverts `transpose_16x8_packed32` and stores all 16 digests in message order.
#[inline(always)]
fn store_transpose_16x8_permuted<S: X86V4C>(simd: S, cv: &[S::U32; 8], out: &mut [u8]) {
    let t0 = simd.u32_unpacklo32(cv[0], cv[1]);
    let t1 = simd.u32_unpackhi32(cv[0], cv[1]);
    let t2 = simd.u32_unpacklo32(cv[2], cv[3]);
    let t3 = simd.u32_unpackhi32(cv[2], cv[3]);
    let t4 = simd.u32_unpacklo32(cv[4], cv[5]);
    let t5 = simd.u32_unpackhi32(cv[4], cv[5]);
    let t6 = simd.u32_unpacklo32(cv[6], cv[7]);
    let t7 = simd.u32_unpackhi32(cv[6], cv[7]);

    let d0 = [
        simd.u32_unpacklo64(t0, t2),
        simd.u32_unpackhi64(t0, t2),
        simd.u32_unpacklo64(t1, t3),
        simd.u32_unpackhi64(t1, t3),
    ];
    let d1 = [
        simd.u32_unpacklo64(t4, t6),
        simd.u32_unpackhi64(t4, t6),
        simd.u32_unpacklo64(t5, t7),
        simd.u32_unpackhi64(t5, t7),
    ];

    for g in 0..4 {
        store_four_digests(simd, d0[g], d1[g], &mut out[g * 128..(g + 1) * 128]);
    }
}

// Join the low and high halves of four digests in message order.
//
//     low   A0 B0 C0 D0     high   A1 B1 C1 D1
//     out   A0 A1 B0 B1            C0 C1 D0 D1
#[inline(always)]
fn store_four_digests<S: X86V4C>(simd: S, low: S::U32, high: S::U32, out: &mut [u8]) {
    let ab = simd.u32_shuffle_groups::<0x44>(low, high);
    let cd = simd.u32_shuffle_groups::<0xEE>(low, high);
    simd.u32_store_le(simd.u32_shuffle_groups::<0xD8>(ab, ab), &mut out[..64]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0xD8>(cd, cd), &mut out[64..128]);
}

/// Packs adjacent chaining values into parent blocks using 128-bit lane shuffles.
/// [pack_32_interleaved_cvs_to_16_pairs] preserves this order at intermediate
/// levels and [exec_reduce_16_packed_to_cv] consumes it at the last level.
///
/// ```text
/// cv_a = chunks 0..16                     cv_b = chunks 16..32
/// parent i = [chunk 2i | chunk 2i+1]     (8 words per child)
/// lane order = 0 1 8 9 | 2 3 10 11 | 4 5 12 13 | 6 7 14 15
/// ```
#[inline(always)]
fn pack_32_cvs_to_16_pairs<S: X86V4C>(
    simd: S,
    cv_a: &[S::U32; 8],
    cv_b: &[S::U32; 8],
) -> [S::U32; 16] {
    [
        simd.u32_shuffle2_128::<0x88>(cv_a[0], cv_b[0]),
        simd.u32_shuffle2_128::<0x88>(cv_a[1], cv_b[1]),
        simd.u32_shuffle2_128::<0x88>(cv_a[2], cv_b[2]),
        simd.u32_shuffle2_128::<0x88>(cv_a[3], cv_b[3]),
        simd.u32_shuffle2_128::<0x88>(cv_a[4], cv_b[4]),
        simd.u32_shuffle2_128::<0x88>(cv_a[5], cv_b[5]),
        simd.u32_shuffle2_128::<0x88>(cv_a[6], cv_b[6]),
        simd.u32_shuffle2_128::<0x88>(cv_a[7], cv_b[7]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[0], cv_b[0]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[1], cv_b[1]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[2], cv_b[2]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[3], cv_b[3]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[4], cv_b[4]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[5], cv_b[5]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[6], cv_b[6]),
        simd.u32_shuffle2_128::<0xDD>(cv_a[7], cv_b[7]),
    ]
}

/// Packs 32 interleaved chaining values into 16 parent blocks. The lane indices preserve the same
/// order for the next level.
#[inline(always)]
fn pack_32_interleaved_cvs_to_16_pairs<S: X86V4C>(
    simd: S,
    cv_a: &[S::U32; 8],
    cv_b: &[S::U32; 8],
) -> [S::U32; 16] {
    /// Lane indices of left children in the two interleaved inputs.
    const LEFT_IDX: [u32; 16] = [0, 4, 16, 20, 8, 12, 24, 28, 2, 6, 18, 22, 10, 14, 26, 30];

    /// Lane indices of the matching right children.
    const RIGHT_IDX: [u32; 16] = [1, 5, 17, 21, 9, 13, 25, 29, 3, 7, 19, 23, 11, 15, 27, 31];

    let left_idx = simd.u32_load(&LEFT_IDX);
    let right_idx = simd.u32_load(&RIGHT_IDX);
    [
        simd.u32_permute2(cv_a[0], cv_b[0], left_idx),
        simd.u32_permute2(cv_a[1], cv_b[1], left_idx),
        simd.u32_permute2(cv_a[2], cv_b[2], left_idx),
        simd.u32_permute2(cv_a[3], cv_b[3], left_idx),
        simd.u32_permute2(cv_a[4], cv_b[4], left_idx),
        simd.u32_permute2(cv_a[5], cv_b[5], left_idx),
        simd.u32_permute2(cv_a[6], cv_b[6], left_idx),
        simd.u32_permute2(cv_a[7], cv_b[7], left_idx),
        simd.u32_permute2(cv_a[0], cv_b[0], right_idx),
        simd.u32_permute2(cv_a[1], cv_b[1], right_idx),
        simd.u32_permute2(cv_a[2], cv_b[2], right_idx),
        simd.u32_permute2(cv_a[3], cv_b[3], right_idx),
        simd.u32_permute2(cv_a[4], cv_b[4], right_idx),
        simd.u32_permute2(cv_a[5], cv_b[5], right_idx),
        simd.u32_permute2(cv_a[6], cv_b[6], right_idx),
        simd.u32_permute2(cv_a[7], cv_b[7], right_idx),
    ]
}

#[inline(always)]
fn stage12_group4<S: X86V4C>(
    simd: S,
    r0: S::U32,
    r1: S::U32,
    r2: S::U32,
    r3: S::U32,
) -> [S::U32; 4] {
    let a0 = simd.u32_unpacklo32(r0, r1);
    let a1 = simd.u32_unpackhi32(r0, r1);
    let a2 = simd.u32_unpacklo32(r2, r3);
    let a3 = simd.u32_unpackhi32(r2, r3);
    [
        simd.u32_unpacklo64(a0, a2),
        simd.u32_unpackhi64(a0, a2),
        simd.u32_unpacklo64(a1, a3),
        simd.u32_unpackhi64(a1, a3),
    ]
}

#[inline(always)]
fn finish4_store_512<S: X86V4C, const COL: usize, const BASE: usize>(
    simd: S,
    g0: S::U32,
    g1: S::U32,
    g2: S::U32,
    g3: S::U32,
    dst: &mut [u32; 512],
) {
    let u0 = simd.u32_shuffle_groups::<0x44>(g0, g1);
    let u1 = simd.u32_shuffle_groups::<0xEE>(g0, g1);
    let u2 = simd.u32_shuffle_groups::<0x44>(g2, g3);
    let u3 = simd.u32_shuffle_groups::<0xEE>(g2, g3);
    simd.u32_store(
        simd.u32_shuffle_groups::<0x88>(u0, u2),
        &mut dst[BASE + COL * 16..BASE + (COL + 1) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0xDD>(u0, u2),
        &mut dst[BASE + (COL + 4) * 16..BASE + (COL + 5) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0x88>(u1, u3),
        &mut dst[BASE + (COL + 8) * 16..BASE + (COL + 9) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0xDD>(u1, u3),
        &mut dst[BASE + (COL + 12) * 16..BASE + (COL + 13) * 16],
    );
}

/// Stores only words COL and COL + 4 for messages with length <= 32 (words 8..15 are zero).
#[inline(always)]
fn finish4_store_lo8_256<S: X86V4C, const COL: usize, const BASE: usize>(
    simd: S,
    g0: S::U32,
    g1: S::U32,
    g2: S::U32,
    g3: S::U32,
    dst: &mut [u32; 256],
) {
    let u0 = simd.u32_shuffle_groups::<0x44>(g0, g1);
    let u2 = simd.u32_shuffle_groups::<0x44>(g2, g3);
    simd.u32_store(
        simd.u32_shuffle_groups::<0x88>(u0, u2),
        &mut dst[BASE + COL * 16..BASE + (COL + 1) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0xDD>(u0, u2),
        &mut dst[BASE + (COL + 4) * 16..BASE + (COL + 5) * 16],
    );
}

#[inline(always)]
fn finish4_store_256<S: X86V4C, const COL: usize>(
    simd: S,
    g0: S::U32,
    g1: S::U32,
    g2: S::U32,
    g3: S::U32,
    dst: &mut [u32; 256],
) {
    let u0 = simd.u32_shuffle_groups::<0x44>(g0, g1);
    let u1 = simd.u32_shuffle_groups::<0xEE>(g0, g1);
    let u2 = simd.u32_shuffle_groups::<0x44>(g2, g3);
    let u3 = simd.u32_shuffle_groups::<0xEE>(g2, g3);
    simd.u32_store(
        simd.u32_shuffle_groups::<0x88>(u0, u2),
        &mut dst[COL * 16..(COL + 1) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0xDD>(u0, u2),
        &mut dst[(COL + 4) * 16..(COL + 5) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0x88>(u1, u3),
        &mut dst[(COL + 8) * 16..(COL + 9) * 16],
    );
    simd.u32_store(
        simd.u32_shuffle_groups::<0xDD>(u1, u3),
        &mut dst[(COL + 12) * 16..(COL + 13) * 16],
    );
}

#[inline(always)]
fn transpose_16x16_pairs_into<S: X86V4C>(simd: S, pairs: &[[u8; 64]; 16], dst: &mut [u32; 256]) {
    let g0 = stage12_group4(
        simd,
        simd.u32_load_le(&pairs[0]),
        simd.u32_load_le(&pairs[1]),
        simd.u32_load_le(&pairs[2]),
        simd.u32_load_le(&pairs[3]),
    );
    let g1 = stage12_group4(
        simd,
        simd.u32_load_le(&pairs[4]),
        simd.u32_load_le(&pairs[5]),
        simd.u32_load_le(&pairs[6]),
        simd.u32_load_le(&pairs[7]),
    );
    let g2 = stage12_group4(
        simd,
        simd.u32_load_le(&pairs[8]),
        simd.u32_load_le(&pairs[9]),
        simd.u32_load_le(&pairs[10]),
        simd.u32_load_le(&pairs[11]),
    );
    let g3 = stage12_group4(
        simd,
        simd.u32_load_le(&pairs[12]),
        simd.u32_load_le(&pairs[13]),
        simd.u32_load_le(&pairs[14]),
        simd.u32_load_le(&pairs[15]),
    );
    finish4_store_256::<_, 0>(simd, g0[0], g1[0], g2[0], g3[0], dst);
    finish4_store_256::<_, 1>(simd, g0[1], g1[1], g2[1], g3[1], dst);
    finish4_store_256::<_, 2>(simd, g0[2], g1[2], g2[2], g3[2], dst);
    finish4_store_256::<_, 3>(simd, g0[3], g1[3], g2[3], g3[3], dst);
}

/// Transposes block `b` from 16 consecutive chunks into a 1 KiB buffer. With `PF` set, also
/// prefetches upcoming blocks.
#[inline(always)]
fn load_transpose_16x16_flat_into<S: X86V4C, const PF: bool, const BASE: usize>(
    simd: S,
    flat: &[u8; 16384],
    b: usize,
    pf: &[u8; 16384],
    pf_b: usize,
    dst: &mut [u32; 512],
) {
    let boff = (b & 15) * 64;
    let pf_boff = (pf_b & 15) * 64;
    macro_rules! load_g4 {
        ($i0:literal, $i1:literal, $i2:literal, $i3:literal) => {{
            let r0 = simd.u32_load_le(&flat[$i0 * 1024 + boff..$i0 * 1024 + boff + 64]);
            if PF {
                simd.prefetch_read(&pf[$i0 * 1024 + pf_boff..$i0 * 1024 + pf_boff + 64]);
            }
            let r1 = simd.u32_load_le(&flat[$i1 * 1024 + boff..$i1 * 1024 + boff + 64]);
            if PF {
                simd.prefetch_read(&pf[$i1 * 1024 + pf_boff..$i1 * 1024 + pf_boff + 64]);
            }
            let a0 = simd.u32_unpacklo32(r0, r1);
            let a1 = simd.u32_unpackhi32(r0, r1);
            let r2 = simd.u32_load_le(&flat[$i2 * 1024 + boff..$i2 * 1024 + boff + 64]);
            if PF {
                simd.prefetch_read(&pf[$i2 * 1024 + pf_boff..$i2 * 1024 + pf_boff + 64]);
            }
            let r3 = simd.u32_load_le(&flat[$i3 * 1024 + boff..$i3 * 1024 + boff + 64]);
            if PF {
                simd.prefetch_read(&pf[$i3 * 1024 + pf_boff..$i3 * 1024 + pf_boff + 64]);
            }
            let a2 = simd.u32_unpacklo32(r2, r3);
            let a3 = simd.u32_unpackhi32(r2, r3);
            [
                simd.u32_unpacklo64(a0, a2),
                simd.u32_unpackhi64(a0, a2),
                simd.u32_unpacklo64(a1, a3),
                simd.u32_unpackhi64(a1, a3),
            ]
        }};
    }
    let g0 = load_g4!(0, 1, 2, 3);
    let g1 = load_g4!(4, 5, 6, 7);
    let g2 = load_g4!(8, 9, 10, 11);
    let g3 = load_g4!(12, 13, 14, 15);
    finish4_store_512::<_, 0, BASE>(simd, g0[0], g1[0], g2[0], g3[0], dst);
    finish4_store_512::<_, 1, BASE>(simd, g0[1], g1[1], g2[1], g3[1], dst);
    finish4_store_512::<_, 2, BASE>(simd, g0[2], g1[2], g2[2], g3[2], dst);
    finish4_store_512::<_, 3, BASE>(simd, g0[3], g1[3], g2[3], g3[3], dst);
}

#[inline(always)]
fn hash_16_chunks_x86_v4c<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    c_slice: &[[u8; 1024]],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let mut cv = splat_cv8(simd, key);
    let mut t_lo = Aligned64([0u32; 16]);
    let mut t_hi = Aligned64([0u32; 16]);
    for i in 0..16 {
        let c = base_counter + i as u64;
        t_lo.0[i] = c as u32;
        t_hi.0[i] = (c >> 32) as u32;
    }
    for b in 0..16 {
        let boff = b * 64;
        let m = transpose_16x16(
            simd,
            [
                simd.u32_load_le(&c_slice[0][boff..boff + 64]),
                simd.u32_load_le(&c_slice[1][boff..boff + 64]),
                simd.u32_load_le(&c_slice[2][boff..boff + 64]),
                simd.u32_load_le(&c_slice[3][boff..boff + 64]),
                simd.u32_load_le(&c_slice[4][boff..boff + 64]),
                simd.u32_load_le(&c_slice[5][boff..boff + 64]),
                simd.u32_load_le(&c_slice[6][boff..boff + 64]),
                simd.u32_load_le(&c_slice[7][boff..boff + 64]),
                simd.u32_load_le(&c_slice[8][boff..boff + 64]),
                simd.u32_load_le(&c_slice[9][boff..boff + 64]),
                simd.u32_load_le(&c_slice[10][boff..boff + 64]),
                simd.u32_load_le(&c_slice[11][boff..boff + 64]),
                simd.u32_load_le(&c_slice[12][boff..boff + 64]),
                simd.u32_load_le(&c_slice[13][boff..boff + 64]),
                simd.u32_load_le(&c_slice[14][boff..boff + 64]),
                simd.u32_load_le(&c_slice[15][boff..boff + 64]),
            ],
        );
        let bf = flags | if b == 0 { CHUNK_START } else { 0 } | if b == 15 { CHUNK_END } else { 0 };
        let iv_ref: &[u32; 8] = no_hoist(&IV);
        let iv = [
            simd.u32_splat(iv_ref[0]),
            simd.u32_splat(iv_ref[1]),
            simd.u32_splat(iv_ref[2]),
            simd.u32_splat(iv_ref[3]),
        ];
        let t_lo_ref: &[u32; 16] = no_hoist(&t_lo.0);
        let t_hi_ref: &[u32; 16] = no_hoist(&t_hi.0);
        compress_vec(
            simd,
            &mut cv,
            &iv,
            &m,
            simd.u32_load(t_lo_ref),
            simd.u32_load(t_hi_ref),
            simd.u32_splat(no_hoist(64u32)),
            simd.u32_splat(bf),
        );
    }
    store_transpose_16x8(simd, &cv, out_cvs.as_flattened_mut());
}

/// Hashes groups of 32 chunks into packed parent blocks. A separate frame keeps
/// the transpose and counter buffers out of the tree walker's stack frame.
#[inline(never)]
fn exec_hash_n32_chunks_to_packed<S: X86V4C, const PF: bool>(
    simd: S,
    key: &[u32; 8],
    blocks32: &[[[u8; 1024]; 32]],
    base_counter: u64,
    flags: u32,
    out_packed: &mut [[u32; 256]],
    next_chunks: Option<&[[u8; 1024]; 32]>,
) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            align_stack_64();
            let mut m_ab = Aligned64([0u32; 512]);
            let mut t_lo_a = Aligned64([0u32; 16]);
            let mut t_hi_a = Aligned64([0u32; 16]);
            let mut t_lo_b = Aligned64([0u32; 16]);
            let mut t_hi_b = Aligned64([0u32; 16]);

            // Prefetch across group boundaries only when the next group is available.
            let n_blocks = blocks32.len();
            for (g, blk) in blocks32.iter().enumerate() {
                let groups = blk.as_chunks::<16>().0;
                let fa: &[u8; 16384] = groups[0].as_flattened().try_into().unwrap();
                let fb: &[u8; 16384] = groups[1].as_flattened().try_into().unwrap();
                let (nfa, nfb): (&[u8; 16384], &[u8; 16384]) = if PF && g + 1 < n_blocks {
                    let ng = blocks32[g + 1].as_chunks::<16>().0;
                    (
                        ng[0].as_flattened().try_into().unwrap(),
                        ng[1].as_flattened().try_into().unwrap(),
                    )
                } else if PF {
                    next_chunks.map_or((fa, fb), |nxt| {
                        let ng = nxt.as_chunks::<16>().0;
                        (
                            ng[0].as_flattened().try_into().unwrap(),
                            ng[1].as_flattened().try_into().unwrap(),
                        )
                    })
                } else {
                    (fa, fb)
                };

                // Each half hashes 16 consecutive chunks with independent 64-bit counters.
                let base_c = base_counter + (g * 32) as u64;
                for i in 0..16 {
                    let ctr_a = base_c + i as u64;
                    t_lo_a.0[i] = ctr_a as u32;
                    t_hi_a.0[i] = (ctr_a >> 32) as u32;
                    let ctr_b = base_c + (16 + i) as u64;
                    t_lo_b.0[i] = ctr_b as u32;
                    t_hi_b.0[i] = (ctr_b >> 32) as u32;
                }

                // Advance all 32 chunks one block at a time.
                let mut cv_a = splat_cv8(simd, no_hoist(key));
                let mut cv_b = cv_a;
                for b in 0..16 {
                    let (pfa, pfb, pf_b) = if PF && b + 4 < 16 {
                        (fa, fb, b + 4)
                    } else if PF {
                        (nfa, nfb, b - 12)
                    } else {
                        (fa, fb, 0)
                    };
                    load_transpose_16x16_flat_into::<_, PF, 0>(simd, fa, b, pfa, pf_b, &mut m_ab.0);
                    load_transpose_16x16_flat_into::<_, PF, 256>(
                        simd,
                        fb,
                        b,
                        pfb,
                        pf_b,
                        &mut m_ab.0,
                    );
                    let cf = flags
                        | if b == 0 { CHUNK_START } else { 0 }
                        | if b == 15 { CHUNK_END } else { 0 };
                    if PF {
                        compress_vec_2x_rolled_ctr(
                            simd, &mut cv_a, &mut cv_b, &m_ab.0, &t_lo_a.0, &t_hi_a.0, &t_lo_b.0,
                            &t_hi_b.0, 64u32, cf,
                        );
                    } else {
                        compress_vec_2x_rolled(
                            simd, &mut cv_a, &mut cv_b, &m_ab.0, &t_lo_a.0, &t_hi_a.0, &t_lo_b.0,
                            &t_hi_b.0, 64u32, cf,
                        );
                    }
                }

                // Keep the chaining values transposed for the next tree level.
                let pairs = pack_32_cvs_to_16_pairs(simd, &cv_a, &cv_b);
                let dst = &mut out_packed[g];
                for w in 0..16 {
                    simd.u32_store(pairs[w], &mut dst[w * 16..(w + 1) * 16]);
                }
            }
        },
    );
}

/// Reduces 16 packed parent blocks to one chaining value, applying `final_flags`
/// only to the last parent.
#[inline(never)]
fn exec_reduce_16_packed_to_cv<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    packed: &[u32; 256],
    parent_flags: u32,
    final_flags: u32,
) -> [u8; 32] {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            // Compress the first 16 parents in their packed lane order.
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let zero = simd.u32_splat(0);
            let mut cv = splat_cv8(simd, key);
            compress_vec_mem(
                simd,
                &mut cv,
                &iv,
                packed,
                zero,
                zero,
                simd.u32_splat(64),
                simd.u32_splat(parent_flags),
            );

            // Transpose the interleaved parents into rows of four pairs in registers.
            let t0 = simd.u32_unpacklo32(cv[0], cv[1]);
            let t1 = simd.u32_unpackhi32(cv[0], cv[1]);
            let t2 = simd.u32_unpacklo32(cv[2], cv[3]);
            let t3 = simd.u32_unpackhi32(cv[2], cv[3]);
            let t4 = simd.u32_unpacklo32(cv[4], cv[5]);
            let t5 = simd.u32_unpackhi32(cv[4], cv[5]);
            let t6 = simd.u32_unpacklo32(cv[6], cv[7]);
            let t7 = simd.u32_unpackhi32(cv[6], cv[7]);
            let d0 = [
                simd.u32_unpacklo64(t0, t2),
                simd.u32_unpackhi64(t0, t2),
                simd.u32_unpacklo64(t1, t3),
                simd.u32_unpackhi64(t1, t3),
            ];
            let d1 = [
                simd.u32_unpacklo64(t4, t6),
                simd.u32_unpackhi64(t4, t6),
                simd.u32_unpacklo64(t5, t7),
                simd.u32_unpackhi64(t5, t7),
            ];

            // Finish the subtree with row-wise compression.
            let key_row: &[u32; 8] = no_hoist(key);
            let iv_row: &[u32; 8] = no_hoist(&IV);
            let k0_arr: [u32; 4] = key_row[0..4].try_into().unwrap();
            let k1_arr: [u32; 4] = key_row[4..8].try_into().unwrap();
            let iv_arr: [u32; 4] = iv_row[0..4].try_into().unwrap();
            let key0_z = broadcast_quad_zmm(simd, &k0_arr);
            let key1_z = broadcast_quad_zmm(simd, &k1_arr);
            let iv0_z = broadcast_quad_zmm(simd, &iv_arr);
            let ba = pack_msg_rowwise_zmm(simd, d0[0], d1[0], d0[1], d1[1]);
            let bb = pack_msg_rowwise_zmm(simd, d0[2], d1[2], d0[3], d1[3]);
            let r3_p = broadcast_quad_zmm(simd, &[0, 0, 64, parent_flags]);
            let (p8_a0, p8_a1, p8_b0, p8_b1) = compress_8_rowwise_zmm(
                simd, key0_z, key1_z, key0_z, key1_z, iv0_z, r3_p, r3_p, ba, bb,
            );
            reduce_8_cvs_rowwise_zmm(
                simd,
                key,
                key0_z,
                key1_z,
                iv0_z,
                p8_a0,
                p8_a1,
                p8_b0,
                p8_b1,
                parent_flags,
                final_flags,
            )
        },
    )
}

/// Reduces 2, 4, or 8 groups of 16 parent blocks in place. Each level overwrites
/// the first half of the input and leaves the final group in `packed[0]`.
#[inline(never)]
fn exec_reduce_packed_inplace<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    packed: &mut [[u32; 256]],
    flags: u32,
) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            align_stack_64();

            // Each write lands in a group that has already been read.
            // packed[2*i], packed[2*i + 1] -> packed[i]
            let mut cur_len = packed.len();
            while cur_len >= 2 {
                let half = cur_len / 2;
                for i in 0..half {
                    let mut cv_a = splat_cv8(simd, no_hoist(key));
                    let mut cv_b = cv_a;
                    {
                        let m_ab: &[u32; 512] =
                            packed[2 * i..2 * i + 2].as_flattened().try_into().unwrap();
                        compress_vec_2x_rolled_compact(
                            simd, &mut cv_a, &mut cv_b, m_ab, 64u32, flags,
                        );
                    }
                    let next_pairs = pack_32_interleaved_cvs_to_16_pairs(simd, &cv_a, &cv_b);
                    let dst = &mut packed[i];
                    for w in 0..16 {
                        simd.u32_store(next_pairs[w], &mut dst[w * 16..(w + 1) * 16]);
                    }
                }
                cur_len = half;
            }
        },
    );
}

/// Runs [Compress32ParentsOp] in a separate frame. Borrowing both halves avoids joining them in a
/// temporary buffer.
#[inline(never)]
fn exec_compress_32_parents<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    pairs_a: &[[u8; 64]; 16],
    pairs_b: &[[u8; 64]; 16],
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    simd.execute(Compress32ParentsOp {
        key,
        pairs_a,
        pairs_b,
        flags,
        out_cvs,
    });
}

struct Compress32ParentsOp<'a> {
    key: &'a [u32; 8],
    pairs_a: &'a [[u8; 64]; 16],
    pairs_b: &'a [[u8; 64]; 16],
    flags: u32,
    out_cvs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for Compress32ParentsOp<'_> {
    type Output = ();

    fn portable(self, simd: S) {
        compress_parents_in_portable(
            simd,
            self.key,
            self.pairs_a,
            self.flags,
            &mut self.out_cvs[..16],
        );
        compress_parents_in_portable(
            simd,
            self.key,
            self.pairs_b,
            self.flags,
            &mut self.out_cvs[16..32],
        );
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let (out_a, out_b) = self.out_cvs[..32].split_at_mut(16);
        let out_a = out_a.as_flattened_mut();
        let out_b = out_b.as_flattened_mut();
        let mut m_ab = Aligned64([0u32; 512]);
        let (ma_dst, mb_dst) = m_ab.0.split_at_mut(256);
        transpose_16x16_pairs_into(simd, self.pairs_a, ma_dst.try_into().unwrap());
        transpose_16x16_pairs_into(simd, self.pairs_b, mb_dst.try_into().unwrap());
        let zero = Aligned64([0u32; 16]);
        let key_ref: &[u32; 8] = no_hoist(self.key);
        let mut cv_a = splat_cv8(simd, key_ref);
        let mut cv_b = cv_a;
        compress_vec_2x_rolled(
            simd, &mut cv_a, &mut cv_b, &m_ab.0, &zero.0, &zero.0, &zero.0, &zero.0, 64u32,
            self.flags,
        );
        store_transpose_16x8(simd, &cv_a, out_a);
        store_transpose_16x8(simd, &cv_b, out_b);
    }
}

#[inline(always)]
fn compress_16_blocks_x86_v4c<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    blocks: &[impl AsRef<[u8]>],
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let mut cv = splat_cv8(simd, key);
    let m = transpose_16x16(
        simd,
        [
            simd.u32_load_le(blocks[0].as_ref()),
            simd.u32_load_le(blocks[1].as_ref()),
            simd.u32_load_le(blocks[2].as_ref()),
            simd.u32_load_le(blocks[3].as_ref()),
            simd.u32_load_le(blocks[4].as_ref()),
            simd.u32_load_le(blocks[5].as_ref()),
            simd.u32_load_le(blocks[6].as_ref()),
            simd.u32_load_le(blocks[7].as_ref()),
            simd.u32_load_le(blocks[8].as_ref()),
            simd.u32_load_le(blocks[9].as_ref()),
            simd.u32_load_le(blocks[10].as_ref()),
            simd.u32_load_le(blocks[11].as_ref()),
            simd.u32_load_le(blocks[12].as_ref()),
            simd.u32_load_le(blocks[13].as_ref()),
            simd.u32_load_le(blocks[14].as_ref()),
            simd.u32_load_le(blocks[15].as_ref()),
        ],
    );
    let iv = [
        simd.u32_splat(IV[0]),
        simd.u32_splat(IV[1]),
        simd.u32_splat(IV[2]),
        simd.u32_splat(IV[3]),
    ];
    let zero = simd.u32_splat(0u32);
    compress_vec(
        simd,
        &mut cv,
        &iv,
        &m,
        zero,
        zero,
        simd.u32_splat(64u32),
        simd.u32_splat(flags),
    );
    store_transpose_16x8(simd, &cv, out_cvs[0..16].as_flattened_mut());
}

#[inline(always)]
fn compress_parents_in_x86_v4c<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    pairs: &[[u8; 64]],
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let count = pairs.len();
    let mut idx = 0usize;

    // Process 32 parents at a time in a separate stack frame.
    while idx + 32 <= count {
        let pa: &[[u8; 64]; 16] = (&pairs[idx..idx + 16]).try_into().unwrap();
        let pb: &[[u8; 64]; 16] = (&pairs[idx + 16..idx + 32]).try_into().unwrap();
        exec_compress_32_parents(simd, key, pa, pb, flags, &mut out_cvs[idx..idx + 32]);
        idx += 32;
    }

    while idx + 16 <= count {
        compress_16_blocks_x86_v4c(
            simd,
            key,
            &pairs[idx..idx + MAX_LANES],
            flags,
            &mut out_cvs[idx..idx + 16],
        );
        idx += 16;
    }

    compress_partial_rows(simd, key, &pairs[idx..], 64, flags, &mut out_cvs[idx..]);
}

/// Compresses up to fifteen one-block inputs or up to eight independent single-chunk messages.
#[inline(always)]
fn compress_partial_rows<S: X86V4C, M: AsRef<[u8]>>(
    simd: S,
    key: &[u32; 8],
    inputs: &[M],
    len: usize,
    flags: u32,
    outputs: &mut [[u8; 32]],
) {
    // Masked loads zero the rest of a short message. Fill unused lanes from the first input.
    #[inline(always)]
    fn rows<S: X86V4C, M: AsRef<[u8]>>(
        simd: S,
        src: &[M],
        start: usize,
        end: usize,
    ) -> [S::U32; 4] {
        macro_rules! load {
            ($i:literal) => {{
                let input = src.get($i).unwrap_or(&src[0]).as_ref();
                simd.u8_as_u32(simd.u8_load_partial(&input[start..end]))
            }};
        }
        blocks_to_rows(simd, [load!(0), load!(1), load!(2), load!(3)])
    }

    let lo = simd.u32_broadcast_u32x4(simd.u32x4_load(key));
    let hi = simd.u32_broadcast_u32x4(simd.u32x4_load(&key[4..]));
    let iv = simd.u32_broadcast_u32x4(simd.u32x4_load(&IV));
    let info = broadcast_quad_zmm(simd, &[0, 0, len as u32, flags]);

    // Store only the live rows in the final group.
    #[inline(always)]
    fn store<S: X86V4C>(simd: S, a: S::U32, b: S::U32, dst: &mut [[u8; 32]]) {
        if dst.len() == 4 {
            store_four_digests(simd, a, b, dst.as_flattened_mut());
        } else {
            let mut all = [[0; 32]; 4];
            store_four_digests(simd, a, b, all.as_flattened_mut());
            dst.copy_from_slice(&all[..dst.len()]);
        }
    }

    // Longer messages chain one block at a time within each row.
    if len > crate::BLOCK_LEN {
        let seven = no_hoist(7);
        let (mut a, mut b) = (lo, hi);
        let (mut c, mut d) = (lo, hi);
        for off in (0..len).step_by(crate::BLOCK_LEN) {
            let end = (off + crate::BLOCK_LEN).min(len);
            let flags = if off == 0 { CHUNK_START } else { 0 }
                | if end == len { CHUNK_END | ROOT } else { 0 };
            let info = broadcast_quad_zmm(simd, &[0, 0, (end - off) as u32, flags]);
            let m = rows(simd, inputs, off, end);
            if inputs.len() > 4 {
                let n = rows(simd, &inputs[4..], off, end);
                (a, b, c, d) = compress_8_rowwise_zmm(simd, a, b, c, d, iv, info, info, m, n);
            } else {
                (a, b) = compress_4_rowwise_zmm(simd, a, b, iv, info, m, seven);
            }
        }
        if inputs.len() > 4 {
            store(simd, c, d, &mut outputs[4..]);
        }
        store(simd, a, b, &mut outputs[..inputs.len().min(4)]);
        return;
    }

    // Interleave the second group with the first even if its final row is partial.
    for (src, dst) in inputs.chunks(8).zip(outputs.chunks_mut(8)) {
        let a = rows(simd, src, 0, len);
        let (x, y) = if src.len() > 4 {
            let b = rows(simd, &src[4..], 0, len);
            let (a0, a1, b0, b1) =
                compress_8_rowwise_zmm(simd, lo, hi, lo, hi, iv, info, info, a, b);
            store(simd, b0, b1, &mut dst[4..]);
            (a0, a1)
        } else {
            compress_4_rowwise_zmm(simd, lo, hi, iv, info, a, no_hoist(7))
        };
        store(simd, x, y, &mut dst[..src.len().min(4)]);
    }
}

#[inline(always)]
fn hash_chunks_in_arm_v9<S: ArmV9>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let n_chunks = chunks.len();
    let iv = [
        simd.u32x4_load(&[IV[0]; 4]),
        simd.u32x4_load(&[IV[1]; 4]),
        simd.u32x4_load(&[IV[2]; 4]),
        simd.u32x4_load(&[IV[3]; 4]),
    ];
    let blk_len = simd.u32x4_load(&[64u32; 4]);
    let mut idx = 0usize;

    // Interleave four SVE2 lanes with one scalar chunk. Leave groups of 8 or 12 for the four-lane
    // loop so they need no scalar tail.
    while n_chunks - idx >= 5 && !matches!(n_chunks - idx, 8 | 12) {
        let mut cv = splat_cv8_u32x4(simd, key);
        let mut scv = *key;
        let mut t_lo = [0u32; 4];
        let mut t_hi = [0u32; 4];
        for i in 0..4 {
            let c = base_counter + (idx + i) as u64;
            t_lo[i] = c as u32;
            t_hi[i] = (c >> 32) as u32;
        }
        let sc = base_counter + (idx + 4) as u64;
        let v_t_lo = simd.u32x4_load(&t_lo);
        let v_t_hi = simd.u32x4_load(&t_hi);

        let c0 = chunks[idx].as_chunks::<64>().0;
        let c1 = chunks[idx + 1].as_chunks::<64>().0;
        let c2 = chunks[idx + 2].as_chunks::<64>().0;
        let c3 = chunks[idx + 3].as_chunks::<64>().0;
        let c4 = chunks[idx + 4].as_chunks::<64>().0;
        for b in 0..16 {
            let m = load_transpose_4x16(simd, [&c0[b], &c1[b], &c2[b], &c3[b]]);
            let sm = words_from_le_bytes_64(&c4[b]);
            let bf =
                flags | if b == 0 { CHUNK_START } else { 0 } | if b == 15 { CHUNK_END } else { 0 };
            compress_5x_hybrid_arm_v9::<_, false>(
                simd,
                &mut cv,
                &iv,
                &m,
                v_t_lo,
                v_t_hi,
                blk_len,
                simd.u32x4_load(&[bf; 4]),
                &mut scv,
                &sm,
                sc,
                64,
                bf,
            );
        }
        store_transpose_4x8(simd, &cv, &mut out_cvs[idx..idx + 4]);
        out_cvs[idx + 4] = le_bytes_from_words_32(&scv);
        idx += 5;
    }

    // Finish complete four-lane groups with SVE2 XAR.
    while idx + 4 <= n_chunks {
        let mut cv = splat_cv8_u32x4(simd, key);
        let mut t_lo = [0u32; 4];
        let mut t_hi = [0u32; 4];
        for i in 0..4 {
            let c = base_counter + (idx + i) as u64;
            t_lo[i] = c as u32;
            t_hi[i] = (c >> 32) as u32;
        }
        let v_t_lo = simd.u32x4_load(&t_lo);
        let v_t_hi = simd.u32x4_load(&t_hi);
        let c0 = chunks[idx].as_chunks::<64>().0;
        let c1 = chunks[idx + 1].as_chunks::<64>().0;
        let c2 = chunks[idx + 2].as_chunks::<64>().0;
        let c3 = chunks[idx + 3].as_chunks::<64>().0;
        for b in 0..16 {
            let m = load_transpose_4x16(simd, [&c0[b], &c1[b], &c2[b], &c3[b]]);
            let bf =
                flags | if b == 0 { CHUNK_START } else { 0 } | if b == 15 { CHUNK_END } else { 0 };
            compress_4x_arm_v9(
                simd,
                &mut cv,
                &iv,
                &m,
                v_t_lo,
                v_t_hi,
                blk_len,
                simd.u32x4_load(&[bf; 4]),
            );
        }
        store_transpose_4x8(simd, &cv, &mut out_cvs[idx..idx + 4]);
        idx += 4;
    }

    // Hash the remaining one to three chunks individually.
    while idx < n_chunks {
        out_cvs[idx] =
            hash_single_chunk_scalar(key, &chunks[idx], base_counter + idx as u64, flags, false);
        idx += 1;
    }
}

#[inline(always)]
fn compress_parents_in_arm_v9<S: ArmV9>(
    simd: S,
    key: &[u32; 8],
    pairs: &[[u8; 64]],
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let count = pairs.len();
    let mut idx = 0usize;

    // Interleave two four-lane groups with one scalar block.
    while idx + 9 <= count {
        let mut m_ab = Aligned16([0u32; 128]);
        let m_a = load_transpose_4x16(
            simd,
            [
                &pairs[idx],
                &pairs[idx + 1],
                &pairs[idx + 2],
                &pairs[idx + 3],
            ],
        );
        for w in 0..16 {
            simd.u32x4_store(m_a[w], &mut m_ab.0[w * 4..(w + 1) * 4]);
        }
        let m_b = load_transpose_4x16(
            simd,
            [
                &pairs[idx + 4],
                &pairs[idx + 5],
                &pairs[idx + 6],
                &pairs[idx + 7],
            ],
        );
        for w in 0..16 {
            simd.u32x4_store(m_b[w], &mut m_ab.0[64 + w * 4..68 + w * 4]);
        }
        let mut scv = *key;
        let sm = words_from_le_bytes_64(&pairs[idx + 8]);
        let key_ref = no_hoist(key);
        let mut cv_a = splat_cv8_u32x4(simd, key_ref);
        let mut cv_b = splat_cv8_u32x4(simd, key_ref);
        let iv_ref = no_hoist(&IV);
        let iv = [
            simd.u32x4_load(&[iv_ref[0]; 4]),
            simd.u32x4_load(&[iv_ref[1]; 4]),
            simd.u32x4_load(&[iv_ref[2]; 4]),
            simd.u32x4_load(&[iv_ref[3]; 4]),
        ];
        let m_ab_mem = keep_in_mem(&m_ab.0);
        compress_9x_hybrid_arm_v9(
            simd,
            &mut cv_a,
            &mut cv_b,
            &iv,
            m_ab_mem,
            simd.u32x4_load(&[no_hoist(0u32); 4]),
            simd.u32x4_load(&[no_hoist(64u32); 4]),
            simd.u32x4_load(&[no_hoist(flags); 4]),
            &mut scv,
            keep_in_mem(&sm),
            64,
            flags,
        );
        store_transpose_4x8(simd, &cv_a, &mut out_cvs[idx..idx + 4]);
        store_transpose_4x8(simd, &cv_b, &mut out_cvs[idx + 4..idx + 8]);
        out_cvs[idx + 8] = le_bytes_from_words_32(&scv);
        idx += 9;
    }

    let iv = [
        simd.u32x4_load(&[IV[0]; 4]),
        simd.u32x4_load(&[IV[1]; 4]),
        simd.u32x4_load(&[IV[2]; 4]),
        simd.u32x4_load(&[IV[3]; 4]),
    ];
    let zero = simd.u32x4_load(&[0u32; 4]);
    let blk_len = simd.u32x4_load(&[64u32; 4]);
    let vflags = simd.u32x4_load(&[flags; 4]);

    while count - idx >= 5 && !matches!(count - idx, 8 | 12) {
        let mut cv = splat_cv8_u32x4(simd, key);
        let mut scv = *key;
        let m = load_transpose_4x16(
            simd,
            [
                &pairs[idx],
                &pairs[idx + 1],
                &pairs[idx + 2],
                &pairs[idx + 3],
            ],
        );
        let sm = words_from_le_bytes_64(&pairs[idx + 4]);
        compress_5x_hybrid_arm_v9::<_, true>(
            simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags, &mut scv, &sm, 0, 64, flags,
        );
        store_transpose_4x8(simd, &cv, &mut out_cvs[idx..idx + 4]);
        out_cvs[idx + 4] = le_bytes_from_words_32(&scv);
        idx += 5;
    }

    while idx + 4 <= count {
        let mut cv = splat_cv8_u32x4(simd, key);
        let m = load_transpose_4x16(
            simd,
            [
                &pairs[idx],
                &pairs[idx + 1],
                &pairs[idx + 2],
                &pairs[idx + 3],
            ],
        );
        compress_4x_arm_v9(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
        store_transpose_4x8(simd, &cv, &mut out_cvs[idx..idx + 4]);
        idx += 4;
    }

    // Two or three parents can share a final vector. Only the live lanes reach the caller.
    match &pairs[idx..] {
        [a, b, rest @ ..] => {
            let mut cv = splat_cv8_u32x4(simd, key);
            let m = load_transpose_4x16(simd, [a, b, rest.first().unwrap_or(a), a]);
            compress_4x_arm_v9(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
            let mut tail = [[0; 32]; 4];
            store_transpose_4x8(simd, &cv, &mut tail);
            out_cvs[idx..count].copy_from_slice(&tail[..count - idx]);
        }
        [pair] => {
            out_cvs[idx] = le_bytes_from_words_32(&compress_cv_scalar(key, pair, 0, 64, flags));
        }
        [] => {}
    }
}

#[inline(always)]
fn hash_chunks_in_columns<S: Simd>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let n_chunks = chunks.len();
    let iv = [
        simd.u32x4_load(&[IV[0]; 4]),
        simd.u32x4_load(&[IV[1]; 4]),
        simd.u32x4_load(&[IV[2]; 4]),
        simd.u32x4_load(&[IV[3]; 4]),
    ];
    let blk_len = simd.u32x4_load(&[64u32; 4]);
    let mut idx = 0usize;

    while idx + 4 <= n_chunks {
        let mut cv = splat_cv8_u32x4(simd, key);
        let mut t_lo = [0u32; 4];
        let mut t_hi = [0u32; 4];
        for i in 0..4 {
            let c = base_counter + (idx + i) as u64;
            t_lo[i] = c as u32;
            t_hi[i] = (c >> 32) as u32;
        }
        let v_t_lo = simd.u32x4_load(&t_lo);
        let v_t_hi = simd.u32x4_load(&t_hi);
        let c0 = chunks[idx].as_chunks::<64>().0;
        let c1 = chunks[idx + 1].as_chunks::<64>().0;
        let c2 = chunks[idx + 2].as_chunks::<64>().0;
        let c3 = chunks[idx + 3].as_chunks::<64>().0;
        for b in 0..16 {
            let m = load_transpose_4x16(simd, [&c0[b], &c1[b], &c2[b], &c3[b]]);
            let bf =
                flags | if b == 0 { CHUNK_START } else { 0 } | if b == 15 { CHUNK_END } else { 0 };
            compress_4x_u32x4(
                simd,
                &mut cv,
                &iv,
                &m,
                v_t_lo,
                v_t_hi,
                blk_len,
                simd.u32x4_load(&[bf; 4]),
            );
        }
        store_transpose_4x8(simd, &cv, &mut out_cvs[idx..idx + 4]);
        idx += 4;
    }

    while idx < n_chunks {
        out_cvs[idx] =
            hash_single_chunk_scalar(key, &chunks[idx], base_counter + idx as u64, flags, false);
        idx += 1;
    }
}

#[inline(always)]
fn hash_4_chunks_u32x4<S: Simd>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]; 4],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let mut t_lo_arr = Aligned16([0u32; 4]);
    let mut t_hi_arr = Aligned16([0u32; 4]);
    for l in 0..4 {
        let c = base_counter + l as u64;
        t_lo_arr.0[l] = c as u32;
        t_hi_arr.0[l] = (c >> 32) as u32;
    }
    let mut cv = splat_cv8_u32x4(simd, no_hoist(key));
    let mut m_buf = Aligned16([0u32; 64]);
    let c0 = chunks[0].as_chunks::<64>().0;
    let c1 = chunks[1].as_chunks::<64>().0;
    let c2 = chunks[2].as_chunks::<64>().0;
    let c3 = chunks[3].as_chunks::<64>().0;
    let n_blocks = no_hoist(16usize);
    let mut bf_start = flags | CHUNK_START;
    for b in 0..n_blocks {
        if b + 2 < 16 {
            simd.prefetch_read(&c0[b + 2]);
            simd.prefetch_read(&c1[b + 2]);
            simd.prefetch_read(&c2[b + 2]);
            simd.prefetch_read(&c3[b + 2]);
        }
        load_transpose_4x16_into(simd, [&c0[b], &c1[b], &c2[b], &c3[b]], &mut m_buf.0);
        let bf = bf_start | if b == 15 { CHUNK_END } else { 0 };
        bf_start = flags;
        let iv_ref = no_hoist(&IV);
        let iv = [
            simd.u32x4_load(&[iv_ref[0]; 4]),
            simd.u32x4_load(&[iv_ref[1]; 4]),
            simd.u32x4_load(&[iv_ref[2]; 4]),
            simd.u32x4_load(&[iv_ref[3]; 4]),
        ];
        compress_4x_u32x4_mem(
            simd,
            &mut cv,
            &iv,
            keep_in_mem(&m_buf.0),
            simd.u32x4_load(no_hoist(&t_lo_arr.0)),
            simd.u32x4_load(no_hoist(&t_hi_arr.0)),
            simd.u32x4_load(&[no_hoist(64u32); 4]),
            simd.u32x4_load(&[bf; 4]),
        );
    }
    store_transpose_4x8(simd, &cv, out_cvs);
}

#[inline(always)]
fn hash_8_chunks_portable8<S: Simd>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]; 8],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let mut t_lo_arr = Aligned32([0u32; 8]);
    let mut t_hi_arr = Aligned32([0u32; 8]);
    for l in 0..8 {
        let c = base_counter + l as u64;
        t_lo_arr.0[l] = c as u32;
        t_hi_arr.0[l] = (c >> 32) as u32;
    }
    let mut cv = splat_cv8(simd, no_hoist(key));
    let mut m_buf = Aligned32([0u32; 128]);
    let c0 = chunks[0].as_chunks::<64>().0;
    let c1 = chunks[1].as_chunks::<64>().0;
    let c2 = chunks[2].as_chunks::<64>().0;
    let c3 = chunks[3].as_chunks::<64>().0;
    let c4 = chunks[4].as_chunks::<64>().0;
    let c5 = chunks[5].as_chunks::<64>().0;
    let c6 = chunks[6].as_chunks::<64>().0;
    let c7 = chunks[7].as_chunks::<64>().0;
    let n_blocks = no_hoist(16usize);
    let mut bf_start = flags | CHUNK_START;
    for b in 0..n_blocks {
        if b + 2 < 16 {
            simd.prefetch_read(&c0[b + 2]);
            simd.prefetch_read(&c4[b + 2]);
            simd.prefetch_read(&c1[b + 2]);
            simd.prefetch_read(&c5[b + 2]);
            simd.prefetch_read(&c2[b + 2]);
            simd.prefetch_read(&c6[b + 2]);
            simd.prefetch_read(&c3[b + 2]);
            simd.prefetch_read(&c7[b + 2]);
        }
        load_transpose_8x16_into(
            simd,
            [
                &c0[b], &c1[b], &c2[b], &c3[b], &c4[b], &c5[b], &c6[b], &c7[b],
            ],
            &mut m_buf.0,
        );
        let bf = bf_start | if b == 15 { CHUNK_END } else { 0 };
        bf_start = flags;
        let iv_ref = no_hoist(&IV);
        let iv = [
            simd.u32_splat(iv_ref[0]),
            simd.u32_splat(iv_ref[1]),
            simd.u32_splat(iv_ref[2]),
            simd.u32_splat(iv_ref[3]),
        ];
        compress_vec_mem_8(
            simd,
            &mut cv,
            &iv,
            keep_in_mem(&m_buf.0),
            simd.u32_load(no_hoist(&t_lo_arr.0)),
            simd.u32_load(no_hoist(&t_hi_arr.0)),
            simd.u32_splat(no_hoist(64u32)),
            simd.u32_splat(bf),
        );
    }
    store_transpose_8x8_portable(simd, &cv, out_cvs);
}

#[inline(always)]
fn hash_chunks_in_portable<S: Simd>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]],
    base_counter: u64,
    flags: u32,
    out_cvs: &mut [[u8; 32]],
) {
    let n_chunks = chunks.len();
    let lanes = S::U32_LANES;
    let mut idx = 0usize;

    if lanes == 8 {
        while idx + 8 <= n_chunks {
            let group: &[[u8; 1024]; 8] = chunks[idx..idx + 8].try_into().unwrap();
            hash_8_chunks_portable8(
                simd,
                key,
                group,
                base_counter + idx as u64,
                flags,
                &mut out_cvs[idx..idx + 8],
            );
            idx += 8;
        }
        while idx + 4 <= n_chunks {
            let group: &[[u8; 1024]; 4] = chunks[idx..idx + 4].try_into().unwrap();
            hash_4_chunks_u32x4(
                simd,
                key,
                group,
                base_counter + idx as u64,
                flags,
                &mut out_cvs[idx..idx + 4],
            );
            idx += 4;
        }
    } else if lanes > 1 && n_chunks >= lanes {
        let iv = [
            simd.u32_splat(IV[0]),
            simd.u32_splat(IV[1]),
            simd.u32_splat(IV[2]),
            simd.u32_splat(IV[3]),
        ];
        let blk_len = simd.u32_splat(64);
        let mut word_buf = [[0u32; MAX_LANES]; 16];
        let mut t_lo_arr = [0u32; MAX_LANES];
        let mut t_hi_arr = [0u32; MAX_LANES];
        let mut cv_out = [[0u32; MAX_LANES]; 8];

        while idx + lanes <= n_chunks {
            let mut cv = splat_cv8(simd, key);
            for l in 0..lanes {
                let c = base_counter + (idx + l) as u64;
                t_lo_arr[l] = c as u32;
                t_hi_arr[l] = (c >> 32) as u32;
            }
            let t_lo = simd.u32_load(&t_lo_arr[..lanes]);
            let t_hi = simd.u32_load(&t_hi_arr[..lanes]);
            for b in 0..16 {
                let boff = b * 64;
                for l in 0..lanes {
                    let blk = &chunks[idx + l][boff..boff + 64];
                    for w in 0..16 {
                        word_buf[w][l] =
                            u32::from_le_bytes(blk[4 * w..4 * w + 4].try_into().unwrap());
                    }
                }
                let m = load_word_buf16(simd, &word_buf, lanes);
                let bf = flags
                    | if b == 0 { CHUNK_START } else { 0 }
                    | if b == 15 { CHUNK_END } else { 0 };
                compress_vec(
                    simd,
                    &mut cv,
                    &iv,
                    &m,
                    t_lo,
                    t_hi,
                    blk_len,
                    simd.u32_splat(bf),
                );
            }
            for w in 0..8 {
                simd.u32_store(cv[w], &mut cv_out[w][..lanes]);
            }
            for l in 0..lanes {
                for w in 0..8 {
                    out_cvs[idx + l][4 * w..4 * w + 4].copy_from_slice(&cv_out[w][l].to_le_bytes());
                }
            }
            idx += lanes;
        }
    }

    while idx < n_chunks {
        out_cvs[idx] = hash_single_chunk_u32x4(
            simd,
            key,
            &chunks[idx],
            base_counter + idx as u64,
            flags,
            false,
        );
        idx += 1;
    }
}

/// Hashes a contiguous message or subtree. The selected backend handles both the chunks and their
/// parent nodes.
pub(crate) fn hash_slice_single_dispatch(
    key: &[u32; 8],
    input: &[u8],
    base_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    if input.len() <= 1024 {
        return dispatch(HashSingleChunkOp {
            key,
            input,
            chunk_counter: base_counter,
            flags,
            is_root,
        });
    }
    match input.len() {
        1025..=4095 => dispatch(ShortTree {
            tree: HashSliceOp {
                key,
                input,
                base_counter,
                flags,
                is_root,
            },
            isolated: is_root,
        }),
        4096 => dispatch(Hash4ChunksOp {
            key,
            chunks: input.as_chunks::<1024>().0.try_into().unwrap(),
            base_counter,
            flags,
            is_root,
        }),
        8192 => dispatch(Hash8ChunksOp {
            key,
            input,
            base_counter,
            flags,
            is_root,
        }),
        16_384 => dispatch(Hash16ChunksOp {
            key,
            input,
            base_counter,
            flags,
            is_root,
        }),
        _ => dispatch(HashSliceOp {
            key,
            input,
            base_counter,
            flags,
            is_root,
        }),
    }
}

struct Hash4ChunksOp<'a> {
    key: &'a [u32; 8],
    chunks: &'a [[u8; 1024]; 4],
    base_counter: u64,
    flags: u32,
    is_root: bool,
}

#[inline(always)]
fn reduce_four_columns<S: Simd>(
    simd: S,
    key: &[u32; 8],
    flags: u32,
    is_root: bool,
    cvs: &[[u8; 32]; 4],
) -> [u8; 32] {
    // Only the last merge can produce a root.
    let parent_flags = flags | PARENT;
    let final_flags = if is_root {
        parent_flags | ROOT
    } else {
        parent_flags
    };
    let iv0 = simd.u32x4_load(&IV[0..4]);
    let key0 = simd.u32x4_load(&key[0..4]);
    let key1 = simd.u32x4_load(&key[4..8]);

    // Merge adjacent children before joining the two halves.
    let pairs = cvs.as_flattened().as_chunks::<64>().0;
    let mut root_pair = [0u8; 64];
    let (p0a, p0b) = compress_block_u32x4(simd, key0, key1, iv0, &pairs[0], 0, 64, parent_flags);
    simd.u32x4_store_le(p0a, &mut root_pair[0..16]);
    simd.u32x4_store_le(p0b, &mut root_pair[16..32]);
    let (p1a, p1b) = compress_block_u32x4(simd, key0, key1, iv0, &pairs[1], 0, 64, parent_flags);
    simd.u32x4_store_le(p1a, &mut root_pair[32..48]);
    simd.u32x4_store_le(p1b, &mut root_pair[48..64]);
    compress_parent_one_u32x4(simd, key0, key1, iv0, &root_pair, final_flags)
}

impl<S: Simd> Operation<S> for Hash4ChunksOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let mut cvs = [[0u8; 32]; 4];
        hash_4_chunks_u32x4(
            simd,
            self.key,
            self.chunks,
            self.base_counter,
            self.flags,
            &mut cvs,
        );
        reduce_four_columns(simd, self.key, self.flags, self.is_root, &cvs)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [u8; 32]
    where
        S: X86V4C,
    {
        hash_4_chunks_tree_x86_v4c(
            simd,
            self.key,
            self.chunks,
            self.base_counter,
            self.flags,
            self.is_root,
        )
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        HashSliceOp {
            key: self.key,
            input: self.chunks.as_flattened(),
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .neon(simd)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        HashSliceOp {
            key: self.key,
            input: self.chunks.as_flattened(),
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .arm_v9(simd)
    }
}

struct Hash8ChunksOp<'a> {
    key: &'a [u32; 8],
    input: &'a [u8],
    base_counter: u64,
    flags: u32,
    is_root: bool,
}

impl<S: Simd> Operation<S> for Hash8ChunksOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        if S::U32_LANES == 8 {
            let chunks: &[[u8; 1024]; 8] = self.input.as_chunks::<1024>().0.try_into().unwrap();
            let mut cvs = [[0u8; 32]; 8];
            hash_8_chunks_portable8(
                simd,
                self.key,
                chunks,
                self.base_counter,
                self.flags,
                &mut cvs,
            );
            let parent_flags = self.flags | PARENT;
            let final_flags = if self.is_root {
                parent_flags | ROOT
            } else {
                parent_flags
            };
            let mut p4 = [[0u8; 32]; 4];
            let pairs4 = cvs.as_flattened().as_chunks::<64>().0;
            compress_parents_in_portable(simd, self.key, pairs4, parent_flags, &mut p4);
            let iv0 = simd.u32x4_load(&IV[0..4]);
            let key0 = simd.u32x4_load(&self.key[0..4]);
            let key1 = simd.u32x4_load(&self.key[4..8]);
            let pairs2 = p4.as_flattened().as_chunks::<64>().0;
            let mut root_pair = [0u8; 64];
            let (p0a, p0b) =
                compress_block_u32x4(simd, key0, key1, iv0, &pairs2[0], 0, 64, parent_flags);
            simd.u32x4_store_le(p0a, &mut root_pair[0..16]);
            simd.u32x4_store_le(p0b, &mut root_pair[16..32]);
            let (p1a, p1b) =
                compress_block_u32x4(simd, key0, key1, iv0, &pairs2[1], 0, 64, parent_flags);
            simd.u32x4_store_le(p1a, &mut root_pair[32..48]);
            simd.u32x4_store_le(p1b, &mut root_pair[48..64]);
            return compress_parent_one_u32x4(simd, key0, key1, iv0, &root_pair, final_flags);
        }
        HashSliceOp {
            key: self.key,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .portable(simd)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [u8; 32]
    where
        S: X86V4C,
    {
        hash_8_chunks_tree_x86_v4c(
            simd,
            self.key,
            self.input,
            self.base_counter,
            self.flags,
            self.is_root,
        )
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        HashSliceOp {
            key: self.key,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .neon(simd)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        HashSliceOp {
            key: self.key,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .arm_v9(simd)
    }
}

struct Hash16ChunksOp<'a> {
    key: &'a [u32; 8],
    input: &'a [u8],
    base_counter: u64,
    flags: u32,
    is_root: bool,
}

impl<S: Simd> Operation<S> for Hash16ChunksOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        if S::U32_LANES == 8 {
            let chunks = self.input.as_chunks::<1024>().0;
            let mut cvs = [[0u8; 32]; 16];
            hash_8_chunks_portable8(
                simd,
                self.key,
                chunks[0..8].try_into().unwrap(),
                self.base_counter,
                self.flags,
                &mut cvs[0..8],
            );
            hash_8_chunks_portable8(
                simd,
                self.key,
                chunks[8..16].try_into().unwrap(),
                self.base_counter + 8,
                self.flags,
                &mut cvs[8..16],
            );
            let parent_flags = self.flags | PARENT;
            let final_flags = if self.is_root {
                parent_flags | ROOT
            } else {
                parent_flags
            };
            let mut p8 = [[0u8; 32]; 8];
            compress_parents_in_portable(
                simd,
                self.key,
                cvs.as_flattened().as_chunks::<64>().0,
                parent_flags,
                &mut p8,
            );
            let mut p4 = [[0u8; 32]; 4];
            compress_parents_in_portable(
                simd,
                self.key,
                p8.as_flattened().as_chunks::<64>().0,
                parent_flags,
                &mut p4,
            );
            let iv0 = simd.u32x4_load(&IV[0..4]);
            let key0 = simd.u32x4_load(&self.key[0..4]);
            let key1 = simd.u32x4_load(&self.key[4..8]);
            let pairs2 = p4.as_flattened().as_chunks::<64>().0;
            let mut root_pair = [0u8; 64];
            let (p0a, p0b) =
                compress_block_u32x4(simd, key0, key1, iv0, &pairs2[0], 0, 64, parent_flags);
            simd.u32x4_store_le(p0a, &mut root_pair[0..16]);
            simd.u32x4_store_le(p0b, &mut root_pair[16..32]);
            let (p1a, p1b) =
                compress_block_u32x4(simd, key0, key1, iv0, &pairs2[1], 0, 64, parent_flags);
            simd.u32x4_store_le(p1a, &mut root_pair[32..48]);
            simd.u32x4_store_le(p1b, &mut root_pair[48..64]);
            return compress_parent_one_u32x4(simd, key0, key1, iv0, &root_pair, final_flags);
        }
        HashSliceOp {
            key: self.key,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .portable(simd)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [u8; 32]
    where
        S: X86V4C,
    {
        let full_chunks = self.input.as_chunks::<1024>().0;
        let parent_flags = self.flags | PARENT;
        let final_flags = if self.is_root {
            parent_flags | ROOT
        } else {
            parent_flags
        };
        let mut cvs = [[0u8; 32]; 16];
        hash_16_chunks_x86_v4c(
            simd,
            self.key,
            full_chunks,
            self.base_counter,
            self.flags,
            &mut cvs,
        );
        reduce_16_cvs_rowwise_zmm(simd, self.key, &cvs, parent_flags, final_flags)
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        HashSliceOp {
            key: self.key,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .neon(simd)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        HashSliceOp {
            key: self.key,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
        }
        .arm_v9(simd)
    }
}

struct HashSliceOp<'a> {
    key: &'a [u32; 8],
    input: &'a [u8],
    base_counter: u64,
    flags: u32,
    is_root: bool,
}

#[inline(always)]
fn compress_parent_one_u32x4<S: Simd>(
    simd: S,
    key0: S::U32x4,
    key1: S::U32x4,
    iv0: S::U32x4,
    blk: &[u8; 64],
    flags: u32,
) -> [u8; 32] {
    let (o0, o1) = compress_block_u32x4(simd, key0, key1, iv0, blk, 0, 64, flags);
    let mut out = [0u8; 32];
    simd.u32x4_store_le(o0, &mut out[0..16]);
    simd.u32x4_store_le(o1, &mut out[16..32]);
    out
}

#[inline(always)]
fn compress_parents_in_portable<S: Simd>(
    simd: S,
    key: &[u32; 8],
    pairs: &[[u8; 64]],
    flags: u32,
    out: &mut [[u8; 32]],
) {
    let count = pairs.len();
    let lanes = S::U32_LANES;
    let mut idx = 0usize;

    if lanes == 8 && count >= 8 {
        let mut m_buf = Aligned32([0u32; 128]);
        let in_groups = pairs.as_chunks::<8>().0;
        let out_groups = out.as_chunks_mut::<8>().0;
        for (inp, dst) in in_groups.iter().zip(out_groups.iter_mut()) {
            load_transpose_8x16_into(
                simd,
                [
                    &inp[0], &inp[1], &inp[2], &inp[3], &inp[4], &inp[5], &inp[6], &inp[7],
                ],
                &mut m_buf.0,
            );
            let mut cv = splat_cv8(simd, no_hoist(key));
            let iv_ref = no_hoist(&IV);
            let iv = [
                simd.u32_splat(iv_ref[0]),
                simd.u32_splat(iv_ref[1]),
                simd.u32_splat(iv_ref[2]),
                simd.u32_splat(iv_ref[3]),
            ];
            let zero = simd.u32_splat(no_hoist(0u32));
            compress_vec_mem_8(
                simd,
                &mut cv,
                &iv,
                keep_in_mem(&m_buf.0),
                zero,
                zero,
                simd.u32_splat(no_hoist(64u32)),
                simd.u32_splat(no_hoist(flags)),
            );
            store_transpose_8x8_portable(simd, &cv, dst);
        }
        idx = in_groups.len() * 8;
    }

    if lanes > 1 && idx + 4 <= count {
        let mut m_buf = Aligned16([0u32; 64]);
        let in_groups = pairs[idx..].as_chunks::<4>().0;
        let out_groups = out[idx..].as_chunks_mut::<4>().0;
        for (inp, dst) in in_groups.iter().zip(out_groups.iter_mut()) {
            load_transpose_4x16_into(simd, [&inp[0], &inp[1], &inp[2], &inp[3]], &mut m_buf.0);
            let mut cv = splat_cv8_u32x4(simd, no_hoist(key));
            let iv_ref = no_hoist(&IV);
            let iv = [
                simd.u32x4_load(&[iv_ref[0]; 4]),
                simd.u32x4_load(&[iv_ref[1]; 4]),
                simd.u32x4_load(&[iv_ref[2]; 4]),
                simd.u32x4_load(&[iv_ref[3]; 4]),
            ];
            let zero = simd.u32x4_load(&[no_hoist(0u32); 4]);
            compress_4x_u32x4_mem(
                simd,
                &mut cv,
                &iv,
                keep_in_mem(&m_buf.0),
                zero,
                zero,
                simd.u32x4_load(&[no_hoist(64u32); 4]),
                simd.u32x4_load(&[no_hoist(flags); 4]),
            );
            store_transpose_4x8(simd, &cv, dst);
        }
        idx += in_groups.len() * 4;
    }

    if idx < count {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let key0 = simd.u32x4_load(&key[0..4]);
        let key1 = simd.u32x4_load(&key[4..8]);
        while idx < count {
            out[idx] = compress_parent_one_u32x4(simd, key0, key1, iv0, &pairs[idx], flags);
            idx += 1;
        }
    }
}

#[inline(always)]
fn compress_parents_scalar(key: &[u32; 8], pairs: &[[u8; 64]], flags: u32, out: &mut [[u8; 32]]) {
    for (p, o) in pairs.iter().zip(out.iter_mut()) {
        *o = le_bytes_from_words_32(&compress_cv_scalar(key, p, 0, 64, flags));
    }
}

/// Expand the tree walk inside the selected target-feature scope so each stage can use the same
/// SIMD operations.
macro_rules! walk_tree_in_profile {
    (
        batch_chunks: $batch_chunks:expr,
        batch_log2: $batch_log2:expr,
        input: $input:expr,
        base_counter: $base_counter:expr,
        flags: $flags:expr,
        is_root: $is_root:expr,
        hash_chunks: |$hc_all:ident, $hc_len:ident, $hc_base:ident, $hc_out:ident| $hc_body:expr,
        hash_single: |$hs_chunk:ident, $hs_ctr:ident| $hs_body:expr,
        compress_parents: |$cp_pairs:ident, $cp_fl:ident, $cp_out:ident| $cp_body:expr,
        compress_parent_one: |$po_blk:ident, $po_fl:ident| $po_body:expr $(,)?
    ) => {{
        /// Maximum number of chunks to reduce before merging with the stack.
        const BATCH: usize = $batch_chunks;

        let (all_full_chunks, tail) = $input.as_chunks::<1024>();
        let n_full = all_full_chunks.len();

        let mut batch_cvs = [[0u8; 32]; BATCH];
        let mut parent_cvs = [[0u8; 32]; BATCH / 2];
        let mut cv_stack = [[0u8; 32]; MAX_STACK_DEPTH];
        let mut cv_stack_len = 0usize;

        // Take the largest aligned subtree that fits the remaining full chunks and the batch limit.
        let mut done_chunks = 0usize;
        while done_chunks < n_full {
            let rem = n_full - done_chunks;
            let max_batch = rem.min(BATCH);
            let pow2 = 1usize << max_batch.ilog2();
            let aligned = if done_chunks == 0 {
                pow2
            } else {
                pow2.min(1usize << (done_chunks.trailing_zeros().min($batch_log2)))
            };

            let is_entire_root =
                $is_root && done_chunks == 0 && aligned == n_full && tail.is_empty();
            let subtree_cv = if aligned == 1 {
                let $hs_chunk: &[u8] = &all_full_chunks[done_chunks];
                let $hs_ctr = $base_counter + done_chunks as u64;
                $hs_body
            } else {
                {
                    let $hc_all = &all_full_chunks[done_chunks..];
                    let $hc_len = aligned;
                    let $hc_base = $base_counter + done_chunks as u64;
                    let $hc_out = &mut batch_cvs[..aligned];
                    $hc_body;
                }
                let stop_len = if is_entire_root { 2 } else { 1 };
                let mut len = aligned;
                let mut in_parent = false;
                while len > stop_len {
                    let half = len / 2;
                    let (src_slice, dst_slice): (&[[u8; 32]], &mut [[u8; 32]]) = if !in_parent {
                        (&batch_cvs[..len], &mut parent_cvs[..half])
                    } else {
                        (&parent_cvs[..len], &mut batch_cvs[..half])
                    };
                    let $cp_pairs = src_slice.as_flattened().as_chunks::<64>().0;
                    let $cp_fl = $flags | PARENT;
                    let $cp_out = dst_slice;
                    $cp_body;
                    in_parent = !in_parent;
                    len = half;
                }
                if is_entire_root {
                    let top2 = if !in_parent {
                        &batch_cvs[..2]
                    } else {
                        &parent_cvs[..2]
                    };
                    let $po_blk = &top2.as_flattened().as_chunks::<64>().0[0];
                    let $po_fl = $flags | PARENT | ROOT;
                    return $po_body;
                }
                if !in_parent {
                    batch_cvs[0]
                } else {
                    parent_cvs[0]
                }
            };

            // Merge once per trailing zero in the number of completed subtrees at this height.
            done_chunks += aligned;
            let mut new_cv = subtree_cv;
            let is_last_overall = done_chunks == n_full && tail.is_empty();
            let mut total_at_height = done_chunks >> aligned.trailing_zeros();
            while total_at_height & 1 == 0 {
                cv_stack_len -= 1;
                let mut blk = [0u8; 64];
                blk[0..32].copy_from_slice(&cv_stack[cv_stack_len]);
                blk[32..64].copy_from_slice(&new_cv);
                let merge_flags = if is_last_overall && $is_root && cv_stack_len == 0 {
                    $flags | PARENT | ROOT
                } else {
                    $flags | PARENT
                };
                new_cv = {
                    let $po_blk = &blk;
                    let $po_fl = merge_flags;
                    $po_body
                };
                total_at_height >>= 1;
            }
            cv_stack[cv_stack_len] = new_cv;
            cv_stack_len += 1;
        }

        // A partial chunk is the rightmost leaf.
        if !tail.is_empty() {
            let tail_cv = {
                let $hs_chunk: &[u8] = tail;
                let $hs_ctr = $base_counter + n_full as u64;
                $hs_body
            };
            cv_stack[cv_stack_len] = tail_cv;
            cv_stack_len += 1;
        }

        // Fold the remaining left children into the rightmost subtree. Only the last merge can set
        // ROOT.
        let mut right = cv_stack[cv_stack_len - 1];
        cv_stack_len -= 1;
        while cv_stack_len > 0 {
            cv_stack_len -= 1;
            let mut blk = [0u8; 64];
            blk[0..32].copy_from_slice(&cv_stack[cv_stack_len]);
            blk[32..64].copy_from_slice(&right);
            let merge_flags = if $is_root && cv_stack_len == 0 {
                $flags | PARENT | ROOT
            } else {
                $flags | PARENT
            };
            right = {
                let $po_blk = &blk;
                let $po_fl = merge_flags;
                $po_body
            };
        }
        right
    }};
}

#[inline(always)]
fn round_rowwise_zmm_pre_b0<S: X86V4C>(
    simd: S,
    r0: &mut S::U32,
    r1: &mut S::U32,
    r2: &mut S::U32,
    r3: &mut S::U32,
    b: [S::U32; 4],
) {
    // The first message word is already in `r0`. Adding it early lets the addition overlap the
    // previous rotation of `r1`.
    *r0 = simd.u32_add(*r0, *r1);
    *r3 = simd.u32_rotate_right::<16>(simd.u32_xor(*r3, *r0));
    *r2 = simd.u32_add(*r2, *r3);
    *r1 = simd.u32_rotate_right::<12>(simd.u32_xor(*r1, *r2));
    *r0 = simd.u32_add(simd.u32_add(*r0, b[1]), *r1);
    *r3 = simd.u32_rotate_right::<8>(simd.u32_xor(*r3, *r0));
    *r2 = simd.u32_add(*r2, *r3);
    *r1 = simd.u32_rotate_right::<7>(simd.u32_xor(*r1, *r2));

    *r0 = simd.u32_shuffle128::<0x93>(*r0);
    *r3 = simd.u32_shuffle128::<0x4E>(*r3);
    *r2 = simd.u32_shuffle128::<0x39>(*r2);

    *r0 = simd.u32_add(simd.u32_add(*r0, b[2]), *r1);
    *r3 = simd.u32_rotate_right::<16>(simd.u32_xor(*r3, *r0));
    *r2 = simd.u32_add(*r2, *r3);
    *r1 = simd.u32_rotate_right::<12>(simd.u32_xor(*r1, *r2));
    *r0 = simd.u32_add(simd.u32_add(*r0, b[3]), *r1);
    *r3 = simd.u32_rotate_right::<8>(simd.u32_xor(*r3, *r0));
    *r2 = simd.u32_add(*r2, *r3);
    *r1 = simd.u32_rotate_right::<7>(simd.u32_xor(*r1, *r2));

    *r0 = simd.u32_shuffle128::<0x39>(*r0);
    *r3 = simd.u32_shuffle128::<0x4E>(*r3);
    *r2 = simd.u32_shuffle128::<0x93>(*r2);
}

#[inline(always)]
fn permute_rowwise_zmm<S: X86V4C>(simd: S, b: &mut [S::U32; 4]) {
    let t0 = simd.u32_shuffle2_128::<0xD6>(b[0], b[1]);
    let t1 = simd.u32_shuffle128::<0x0F>(b[0]);
    let nb0 = simd.u32_shuffle128::<0x39>(t0);
    let t2 = simd.u32_shuffle2_128::<0xFA>(b[2], b[3]);
    let nb1 = simd.u32_blend128::<0b1010>(t1, t2);
    let t3 = simd.u32_unpacklo64(b[3], b[1]);
    let t4 = simd.u32_blend128::<0b1000>(t3, b[2]);
    let nb2 = simd.u32_shuffle128::<0x78>(t4);
    let t5 = simd.u32_unpackhi32(b[1], b[3]);
    let t6 = simd.u32_unpacklo32(b[2], t5);
    let nb3 = simd.u32_shuffle128::<0x1E>(t6);
    b[0] = nb0;
    b[1] = nb1;
    b[2] = nb2;
    b[3] = nb3;
}

/// Packs four blocks by row. Each 128-bit lane of a vector holds the same four word positions from
/// a different block.
#[inline(always)]
fn load_4_blocks_rowwise_zmm<S: X86V4C>(
    simd: S,
    b0: &[u8],
    b1: &[u8],
    b2: &[u8],
    b3: &[u8],
) -> [S::U32; 4] {
    let x0 = simd.u32_load_le(b0);
    let x1 = simd.u32_load_le(b1);
    let x2 = simd.u32_load_le(b2);
    let x3 = simd.u32_load_le(b3);
    blocks_to_rows(simd, [x0, x1, x2, x3])
}

#[inline(always)]
fn blocks_to_rows<S: X86V4C>(simd: S, [x0, x1, x2, x3]: [S::U32; 4]) -> [S::U32; 4] {
    let t0 = simd.u32_shuffle_groups::<0x44>(x0, x1);
    let t1 = simd.u32_shuffle_groups::<0xEE>(x0, x1);
    let t2 = simd.u32_shuffle_groups::<0x44>(x2, x3);
    let t3 = simd.u32_shuffle_groups::<0xEE>(x2, x3);
    let m0 = simd.u32_shuffle_groups::<0x88>(t0, t2);
    let m1 = simd.u32_shuffle_groups::<0xDD>(t0, t2);
    let m2 = simd.u32_shuffle_groups::<0x88>(t1, t3);
    let m3 = simd.u32_shuffle_groups::<0xDD>(t1, t3);
    [
        simd.u32_shuffle2_128::<0x88>(m0, m1),
        simd.u32_shuffle2_128::<0xDD>(m0, m1),
        simd.u32_shuffle128::<0x93>(simd.u32_shuffle2_128::<0x88>(m2, m3)),
        simd.u32_shuffle128::<0x93>(simd.u32_shuffle2_128::<0xDD>(m2, m3)),
    ]
}

/// Compresses four blocks in parallel, one per 128-bit lane. The row layout avoids a word
/// transpose.
#[inline(always)]
fn compress_4_rowwise_zmm<S: X86V4C>(
    simd: S,
    cv0: S::U32,
    cv1: S::U32,
    iv0: S::U32,
    r3_init: S::U32,
    mut b: [S::U32; 4],
    seven: usize,
) -> (S::U32, S::U32) {
    // Add `b[0]` early so it can overlap the rotation of `r1`. All seven rounds share the loop
    // body.
    let mut r0 = simd.u32_add(cv0, b[0]);
    let mut r1 = cv1;
    let mut r2 = iv0;
    let mut r3 = r3_init;
    let mut rem = seven;
    loop {
        round_rowwise_zmm_pre_b0(simd, &mut r0, &mut r1, &mut r2, &mut r3, b);
        rem -= 1;
        if rem == 0 {
            break;
        }
        permute_rowwise_zmm(simd, &mut b);
        r0 = simd.u32_add(r0, b[0]);
    }
    (simd.u32_xor(r0, r2), simd.u32_xor(r1, r3))
}

/// Interleaves two groups of four blocks, each laid out in 128-bit rows.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn compress_8_rowwise_zmm<S: X86V4C>(
    simd: S,
    cv_a0: S::U32,
    cv_a1: S::U32,
    cv_b0: S::U32,
    cv_b1: S::U32,
    iv0: S::U32,
    r3_a: S::U32,
    r3_b: S::U32,
    mut ba: [S::U32; 4],
    mut bb: [S::U32; 4],
) -> (S::U32, S::U32, S::U32, S::U32) {
    let mut ra0 = simd.u32_add(cv_a0, ba[0]);
    let mut ra1 = cv_a1;
    let mut ra2 = iv0;
    let mut ra3 = r3_a;
    let mut rb0 = simd.u32_add(cv_b0, bb[0]);
    let mut rb1 = cv_b1;
    let mut rb2 = iv0;
    let mut rb3 = r3_b;
    for r in 0..7 {
        // Interleave stream A and stream B at each half-round to hide vprord latency.
        ra0 = simd.u32_add(ra0, ra1);
        rb0 = simd.u32_add(rb0, rb1);
        ra3 = simd.u32_rotate_right::<16>(simd.u32_xor(ra3, ra0));
        rb3 = simd.u32_rotate_right::<16>(simd.u32_xor(rb3, rb0));
        ra2 = simd.u32_add(ra2, ra3);
        rb2 = simd.u32_add(rb2, rb3);
        ra0 = simd.u32_add(ra0, ba[1]);
        rb0 = simd.u32_add(rb0, bb[1]);
        ra1 = simd.u32_rotate_right::<12>(simd.u32_xor(ra1, ra2));
        rb1 = simd.u32_rotate_right::<12>(simd.u32_xor(rb1, rb2));
        ra0 = simd.u32_add(ra0, ra1);
        rb0 = simd.u32_add(rb0, rb1);
        ra3 = simd.u32_rotate_right::<8>(simd.u32_xor(ra3, ra0));
        rb3 = simd.u32_rotate_right::<8>(simd.u32_xor(rb3, rb0));
        ra2 = simd.u32_add(ra2, ra3);
        rb2 = simd.u32_add(rb2, rb3);
        ra1 = simd.u32_rotate_right::<7>(simd.u32_xor(ra1, ra2));
        rb1 = simd.u32_rotate_right::<7>(simd.u32_xor(rb1, rb2));

        ra0 = simd.u32_shuffle128::<0x93>(ra0);
        rb0 = simd.u32_shuffle128::<0x93>(rb0);
        ra3 = simd.u32_shuffle128::<0x4E>(ra3);
        rb3 = simd.u32_shuffle128::<0x4E>(rb3);
        ra2 = simd.u32_shuffle128::<0x39>(ra2);
        rb2 = simd.u32_shuffle128::<0x39>(rb2);

        ra0 = simd.u32_add(simd.u32_add(ra0, ba[2]), ra1);
        rb0 = simd.u32_add(simd.u32_add(rb0, bb[2]), rb1);
        ra3 = simd.u32_rotate_right::<16>(simd.u32_xor(ra3, ra0));
        rb3 = simd.u32_rotate_right::<16>(simd.u32_xor(rb3, rb0));
        ra2 = simd.u32_add(ra2, ra3);
        rb2 = simd.u32_add(rb2, rb3);
        ra0 = simd.u32_add(ra0, ba[3]);
        rb0 = simd.u32_add(rb0, bb[3]);
        ra1 = simd.u32_rotate_right::<12>(simd.u32_xor(ra1, ra2));
        rb1 = simd.u32_rotate_right::<12>(simd.u32_xor(rb1, rb2));
        ra0 = simd.u32_add(ra0, ra1);
        rb0 = simd.u32_add(rb0, rb1);
        ra3 = simd.u32_rotate_right::<8>(simd.u32_xor(ra3, ra0));
        rb3 = simd.u32_rotate_right::<8>(simd.u32_xor(rb3, rb0));
        ra2 = simd.u32_add(ra2, ra3);
        rb2 = simd.u32_add(rb2, rb3);
        ra1 = simd.u32_rotate_right::<7>(simd.u32_xor(ra1, ra2));
        rb1 = simd.u32_rotate_right::<7>(simd.u32_xor(rb1, rb2));

        ra0 = simd.u32_shuffle128::<0x39>(ra0);
        rb0 = simd.u32_shuffle128::<0x39>(rb0);
        ra3 = simd.u32_shuffle128::<0x4E>(ra3);
        rb3 = simd.u32_shuffle128::<0x4E>(rb3);
        ra2 = simd.u32_shuffle128::<0x93>(ra2);
        rb2 = simd.u32_shuffle128::<0x93>(rb2);

        if r < 6 {
            permute_rowwise_zmm(simd, &mut ba);
            permute_rowwise_zmm(simd, &mut bb);
            ra0 = simd.u32_add(ra0, ba[0]);
            rb0 = simd.u32_add(rb0, bb[0]);
        }
    }
    (
        simd.u32_xor(ra0, ra2),
        simd.u32_xor(ra1, ra3),
        simd.u32_xor(rb0, rb2),
        simd.u32_xor(rb1, rb3),
    )
}

#[inline(always)]
fn broadcast_quad_zmm<S: X86V4C>(simd: S, q: &[u32; 4]) -> S::U32 {
    simd.u32_broadcast_u32x4(simd.u32x4_load(q))
}

#[inline(always)]
fn pack_msg_rowwise_zmm<S: X86V4C>(
    simd: S,
    m0: S::U32,
    m1: S::U32,
    m2: S::U32,
    m3: S::U32,
) -> [S::U32; 4] {
    [
        simd.u32_shuffle2_128::<0x88>(m0, m1),
        simd.u32_shuffle2_128::<0xDD>(m0, m1),
        simd.u32_shuffle128::<0x93>(simd.u32_shuffle2_128::<0x88>(m2, m3)),
        simd.u32_shuffle128::<0x93>(simd.u32_shuffle2_128::<0xDD>(m2, m3)),
    ]
}

/// Reduces four chaining values with two parallel parent compressions and one final block.
///
/// ```text
///   c0  c1  c2  c3
///    \  /    \  /
///     p0      p1
///       \    /
///        root
/// ```
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn reduce_4_cvs_rowwise_zmm<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    key0_z: S::U32,
    key1_z: S::U32,
    iv0_z: S::U32,
    cv0: S::U32,
    cv1: S::U32,
    parent_flags: u32,
    final_flags: u32,
    seven: usize,
) -> [u8; 32] {
    // Pack the two sibling pairs into lanes 0 and 1.
    let m0 = simd.u32_shuffle_groups::<0x08>(cv0, cv0);
    let m1 = simd.u32_shuffle_groups::<0x08>(cv1, cv1);
    let m2 = simd.u32_shuffle_groups::<0x0D>(cv0, cv0);
    let m3 = simd.u32_shuffle_groups::<0x0D>(cv1, cv1);
    let r3_p = broadcast_quad_zmm(simd, &[0, 0, 64, parent_flags]);
    let (p0, p1) = compress_4_rowwise_zmm(
        simd,
        key0_z,
        key1_z,
        iv0_z,
        r3_p,
        pack_msg_rowwise_zmm(simd, m0, m1, m2, m3),
        seven,
    );

    // Store the two parent values as one 64-byte block for row-wise compression.
    let lo = simd.u32_shuffle_groups::<0x00>(p0, p1);
    let hi = simd.u32_shuffle_groups::<0x55>(p0, p1);
    let pair = simd.u32_shuffle_groups::<0x88>(lo, hi);
    let mut root_blk = Aligned64([0u8; 64]);
    simd.u32_store_le(pair, &mut root_blk.0);
    let (o0, o1) = compress_block_u32x4(
        simd,
        simd.u32x4_load(&key[0..4]),
        simd.u32x4_load(&key[4..8]),
        simd.u32x4_load(&IV[0..4]),
        &root_blk.0,
        0,
        64,
        final_flags,
    );
    let mut out = [0u8; 32];
    simd.u32x4_store_le(o0, &mut out[0..16]);
    simd.u32x4_store_le(o1, &mut out[16..32]);
    out
}

/// Reduces two groups of four chaining values to one parent.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn reduce_8_cvs_rowwise_zmm<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    key0_z: S::U32,
    key1_z: S::U32,
    iv0_z: S::U32,
    cv_a0: S::U32,
    cv_a1: S::U32,
    cv_b0: S::U32,
    cv_b1: S::U32,
    parent_flags: u32,
    final_flags: u32,
) -> [u8; 32] {
    let m0 = simd.u32_shuffle_groups::<0x88>(cv_a0, cv_b0);
    let m1 = simd.u32_shuffle_groups::<0x88>(cv_a1, cv_b1);
    let m2 = simd.u32_shuffle_groups::<0xDD>(cv_a0, cv_b0);
    let m3 = simd.u32_shuffle_groups::<0xDD>(cv_a1, cv_b1);
    let seven = no_hoist(7usize);
    let r3_p = broadcast_quad_zmm(simd, &[0, 0, 64, parent_flags]);
    let (p4_0, p4_1) = compress_4_rowwise_zmm(
        simd,
        key0_z,
        key1_z,
        iv0_z,
        r3_p,
        pack_msg_rowwise_zmm(simd, m0, m1, m2, m3),
        seven,
    );
    reduce_4_cvs_rowwise_zmm(
        simd,
        key,
        key0_z,
        key1_z,
        iv0_z,
        p4_0,
        p4_1,
        parent_flags,
        final_flags,
        seven,
    )
}

/// Reduces 16 contiguous chaining values in four levels of row-wise compression.
#[inline(always)]
fn reduce_16_cvs_rowwise_zmm<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    cvs: &[[u8; 32]; 16],
    parent_flags: u32,
    final_flags: u32,
) -> [u8; 32] {
    let k0_arr: [u32; 4] = key[0..4].try_into().unwrap();
    let k1_arr: [u32; 4] = key[4..8].try_into().unwrap();
    let iv_arr: [u32; 4] = IV[0..4].try_into().unwrap();
    let key0_z = broadcast_quad_zmm(simd, &k0_arr);
    let key1_z = broadcast_quad_zmm(simd, &k1_arr);
    let iv0_z = broadcast_quad_zmm(simd, &iv_arr);
    let pairs = cvs.as_flattened().as_chunks::<64>().0;
    let ba = load_4_blocks_rowwise_zmm(simd, &pairs[0], &pairs[1], &pairs[2], &pairs[3]);
    let bb = load_4_blocks_rowwise_zmm(simd, &pairs[4], &pairs[5], &pairs[6], &pairs[7]);
    let r3_p = broadcast_quad_zmm(simd, &[0, 0, 64, parent_flags]);
    let (p8_a0, p8_a1, p8_b0, p8_b1) = compress_8_rowwise_zmm(
        simd, key0_z, key1_z, key0_z, key1_z, iv0_z, r3_p, r3_p, ba, bb,
    );
    reduce_8_cvs_rowwise_zmm(
        simd,
        key,
        key0_z,
        key1_z,
        iv0_z,
        p8_a0,
        p8_a1,
        p8_b0,
        p8_b1,
        parent_flags,
        final_flags,
    )
}

/// Largest subtree for [hash_pow2_to_cv_x86_v4c]. A tree of 64 tiles with 256 chunks per tile needs
/// at most six pending left children.
const MAX_REC_CHUNKS_X86_V4C: usize = 16_384;

/// Base-two logarithm of the largest subtree size in chunks. Caps the alignment shift.
const MAX_REC_LOG2_X86_V4C: u32 = 14;

/// Reduces a power-of-two subtree of 32 to 16,384 chunks. Groups of 32 stay in packed parent order
/// until the final reduction.
fn hash_pow2_to_cv_x86_v4c<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]],
    base_counter: u64,
    flags: u32,
    final_flags: u32,
) -> [u8; 32] {
    let n = chunks.len();
    debug_assert!((32..=MAX_REC_CHUNKS_X86_V4C).contains(&n) && n.is_power_of_two());
    align_stack_32();
    let parent_flags = flags | PARENT;
    let blocks32 = chunks.as_chunks::<32>().0;

    if n == 32 {
        let mut packed = Aligned64([[0u32; 256]; 1]);
        exec_hash_n32_chunks_to_packed::<_, false>(
            simd,
            key,
            blocks32,
            base_counter,
            flags,
            &mut packed.0,
            None,
        );
        return exec_reduce_16_packed_to_cv(simd, key, &packed.0[0], parent_flags, final_flags);
    } else if n == 64 {
        let mut packed = Aligned64([[0u32; 256]; 2]);
        exec_hash_n32_chunks_to_packed::<_, false>(
            simd,
            key,
            blocks32,
            base_counter,
            flags,
            &mut packed.0,
            None,
        );
        exec_reduce_packed_inplace(simd, key, &mut packed.0, parent_flags);
        return exec_reduce_16_packed_to_cv(simd, key, &packed.0[0], parent_flags, final_flags);
    } else if n == 128 {
        let mut packed = Aligned64([[0u32; 256]; 4]);
        exec_hash_n32_chunks_to_packed::<_, true>(
            simd,
            key,
            blocks32,
            base_counter,
            flags,
            &mut packed.0,
            None,
        );
        exec_reduce_packed_inplace(simd, key, &mut packed.0, parent_flags);
        return exec_reduce_16_packed_to_cv(simd, key, &packed.0[0], parent_flags, final_flags);
    } else if n == 256 {
        let mut packed = Aligned64([[0u32; 256]; 8]);
        exec_hash_n32_chunks_to_packed::<_, true>(
            simd,
            key,
            blocks32,
            base_counter,
            flags,
            &mut packed.0,
            None,
        );
        exec_reduce_packed_inplace(simd, key, &mut packed.0, parent_flags);
        return exec_reduce_16_packed_to_cv(simd, key, &packed.0[0], parent_flags, final_flags);
    }

    // Reduce each 256-chunk tile to 16 packed pairs. A carry in the tile count joins two equal
    // subtrees using the first two slots of `packed`.
    //
    //     3 tiles     stack [0..2, 2..3]
    //     4 tiles     2..3 + 3..4 -> 2..4
    //                 0..2 + 2..4 -> 0..4
    let num_tiles = blocks32.len() / 8;
    let mut packed = Aligned64([[0u32; 256]; 8]);
    let mut left_stack = Aligned64([[0u32; 256]; 6]);
    let mut stack_len = 0usize;

    for tile in 0..num_tiles {
        let b_start = tile * 8;
        let next_chunks: Option<&[[u8; 1024]; 32]> = if b_start + 8 < blocks32.len() {
            Some(&blocks32[b_start + 8])
        } else {
            None
        };
        exec_hash_n32_chunks_to_packed::<_, true>(
            simd,
            key,
            &blocks32[b_start..b_start + 8],
            base_counter + (b_start * 32) as u64,
            flags,
            &mut packed.0,
            next_chunks,
        );
        exec_reduce_packed_inplace(simd, key, &mut packed.0, parent_flags);
        let mut total = tile + 1;
        if total & 1 == 1 {
            left_stack.0[stack_len] = packed.0[0];
            stack_len += 1;
            continue;
        }
        packed.0[1] = packed.0[0];
        while total & 1 == 0 {
            stack_len -= 1;
            total >>= 1;
            packed.0[0] = left_stack.0[stack_len];
            exec_reduce_packed_inplace(simd, key, &mut packed.0[..2], parent_flags);
            if total & 1 == 1 {
                if tile + 1 == num_tiles {
                    return exec_reduce_16_packed_to_cv(
                        simd,
                        key,
                        &packed.0[0],
                        parent_flags,
                        final_flags,
                    );
                }
                left_stack.0[stack_len] = packed.0[0];
                stack_len += 1;
                break;
            }
            packed.0[1] = packed.0[0];
        }
    }
    unreachable!("the final tile must complete a power-of-two subtree of at least two tiles")
}

/// Returns the two child chaining values when the profile can hash the group together.
pub(super) struct ShortChildren<'a> {
    pub key: &'a [u32; 8],
    pub input: &'a [u8],
    pub base: u64,
    pub flags: u32,
}

impl<S: Simd> Operation<S> for ShortChildren<'_> {
    type Output = Option<[[u8; 32]; 2]>;

    #[inline(always)]
    fn portable(self, _: S) -> Self::Output {
        None
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        let pair = short_children(simd, self.key, self.input, self.base, self.flags);
        Some(*pair.as_chunks::<32>().0.first_chunk().unwrap())
    }

    #[inline(always)]
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        self.arm(simd, 32, compress_4x_u32x4)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        self.arm(simd, 22, compress_4x_arm_v9)
    }
}

impl ShortChildren<'_> {
    /// The last lane can finish before the other chunks. Save its chaining
    /// value once and reuse its final block to fill the inactive lane.
    #[inline(always)]
    fn arm<S: Neon>(
        self,
        simd: S,
        scalar_blocks: usize,
        compress: impl Fn(
            S,
            &mut [S::U32x4; 8],
            &[S::U32x4; 4],
            &[S::U32x4; 16],
            S::U32x4,
            S::U32x4,
            S::U32x4,
            S::U32x4,
        ),
    ) -> Option<[[u8; 32]; 2]> {
        // All four lanes run sixteen blocks. SVE2 combines XOR and rotation,
        // so fewer live blocks are needed to amortize the unused lanes.
        let Self {
            key,
            input,
            base,
            flags,
        } = self;
        if input.len() <= scalar_blocks * 64 || input.len() > 4096 {
            return None;
        }

        // Full chunks fill the first lanes. The last chunk always occupies lane three.
        let last = (input.len() - 1) / 1024;
        let (body, tail) = input.split_at(last * 1024);
        let chunks = body.as_chunks::<1024>().0;
        let a = chunks[0].as_chunks::<64>().0;
        let b = chunks.get(1).unwrap_or(&chunks[0]).as_chunks::<64>().0;
        let c = chunks.get(2).unwrap_or(&chunks[0]).as_chunks::<64>().0;
        let end = (tail.len() - 1) / 64;
        let (blocks, final_bytes) = tail.split_at(end * 64);
        let mut padded = [0; 64];
        padded[..final_bytes.len()].copy_from_slice(final_bytes);
        let blocks = blocks.as_chunks::<64>().0;

        // Only the final lane can have a short block or an early end flag.
        let ctr = [base, base + 1, base + 2, base + last as u64];
        let low = simd.u32x4_load(&ctr.map(|n| n as u32));
        let high = simd.u32x4_load(&ctr.map(|n| (n >> 32) as u32));
        let iv = [
            simd.u32x4_load(&[IV[0]; 4]),
            simd.u32x4_load(&[IV[1]; 4]),
            simd.u32x4_load(&[IV[2]; 4]),
            simd.u32x4_load(&[IV[3]; 4]),
        ];
        let mut cv = splat_cv8_u32x4(simd, key);
        let mut saved = cv;
        for i in 0..16 {
            let m = load_transpose_4x16(
                simd,
                [&a[i], &b[i], &c[i], blocks.get(i).unwrap_or(&padded)],
            );
            let bf =
                flags | if i == 0 { CHUNK_START } else { 0 } | if i == 15 { CHUNK_END } else { 0 };
            let mut lens = [64; 4];
            let mut tags = [bf; 4];
            if i == end {
                lens[3] = final_bytes.len() as u32;
                tags[3] |= CHUNK_END;
            }
            compress(
                simd,
                &mut cv,
                &iv,
                &m,
                low,
                high,
                simd.u32x4_load(&lens),
                simd.u32x4_load(&tags),
            );
            if i == end {
                saved = cv;
            }
        }

        // Reduce only complete sibling pairs. An odd final chunk passes through.
        let mut cvs = [[0; 32]; 4];
        store_transpose_4x8(simd, &cv, &mut cvs);
        let mut tail = [[0; 32]; 4];
        store_transpose_4x8(simd, &saved, &mut tail);
        cvs[3] = tail[3];
        let mut children = [cvs[0], cvs[3]];
        let pairs = cvs.as_flattened().as_chunks::<64>().0;
        compress_parents_scalar(
            key,
            &pairs[..last - 1],
            flags | PARENT,
            &mut children[..last - 1],
        );
        Some(children)
    }
}

/// Returns the two root children of two to eight chunks. Only the last chunk can be short.
#[inline(always)]
fn short_children<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    input: &[u8],
    base: u64,
    flags: u32,
) -> [u8; 64] {
    if input.len() > 4096 {
        short_rows::<_, true>(simd, key, input, base, flags)
    } else {
        short_rows::<_, false>(simd, key, input, base, flags)
    }
}

/// Lane three holds the final chunk. A spare lane can repeat a complete
/// chunk to place its chaining value next to the final one.
///
/// ```text
/// chunks    first group   last group    children
///   3                      A B - C       AB    C
///   6         A B C D      - - E F       ABCD  EF
///   7         A B C D      E F - G       ABCD  EFG
///   8         A B C D      E F G H       ABCD  EFGH
/// ```
#[inline(always)]
fn short_rows<S: X86V4C, const WIDE: bool>(
    simd: S,
    key: &[u32; 8],
    input: &[u8],
    base: u64,
    flags: u32,
) -> [u8; 64] {
    // The first group, when present, has four complete chunks.
    let (left, right) = input.split_at(if WIDE { 4096 } else { 0 });
    let left = left.as_chunks::<1024>().0;
    let fallback = input.first_chunk::<1024>().unwrap();
    let last = (right.len() - 1) / 1024;
    let (body, tail) = right.split_at(last * 1024);
    let chunks = body.as_chunks::<1024>().0;
    let a = chunks.first().unwrap_or(fallback);
    let b = chunks.get(1).unwrap_or(a);
    let c = chunks.get(2).unwrap_or(a);
    let end = (tail.len() - 1) / 64;
    let (blocks, rest) = tail.split_at(end * 64);
    let mut padded = [0u8; 64];
    padded[..rest.len()].copy_from_slice(rest);

    // The fourth lane has its own chunk counter, final block length and end flag.
    let prefix = [base, base + 1, base + 2, base + 3];
    let prefix = simd.u32_load(
        prefix
            .map(|n| [n as u32, (n >> 32) as u32, 64, flags])
            .as_flattened(),
    );
    let base = base + if WIDE { 4 } else { 0 };
    let counters = [
        base,
        base + 1,
        if last == 1 { base } else { base + 2 },
        base + last as u64,
    ];
    let rows = counters.map(|n| [n as u32, (n >> 32) as u32, 64, flags]);
    let mid = simd.u32_load(rows.as_flattened());
    let first = simd.u32_xor(mid, broadcast_quad_zmm(simd, &[0, 0, 0, CHUNK_START]));
    let full = simd.u32_xor(mid, broadcast_quad_zmm(simd, &[0, 0, 0, CHUNK_END]));
    let mut finish = rows;
    for row in &mut finish {
        if end == 0 {
            row[3] |= CHUNK_START;
        }
        if end == 15 {
            row[3] |= CHUNK_END;
        }
    }
    finish[3][2] = rest.len() as u32;
    finish[3][3] |= CHUNK_END;
    let finish = simd.u32_load(finish.as_flattened());

    // Save the final lane when it finishes. Later iterations only need the other lanes.
    let k0 = simd.u32_broadcast_u32x4(simd.u32x4_load(key));
    let k1 = simd.u32_broadcast_u32x4(simd.u32x4_load(&key[4..]));
    let iv = simd.u32_broadcast_u32x4(simd.u32x4_load(&IV));
    let (mut x, mut y) = (k0, k1);
    let (mut lo, mut hi) = (k0, k1);
    let mut saved = (lo, hi);
    let seven = no_hoist(7usize);
    for i in 0..16 {
        let offset = i * 64;
        let d = if i < end { &blocks[offset..] } else { &padded };
        let msg = load_4_blocks_rowwise_zmm(simd, &a[offset..], &b[offset..], &c[offset..], d);
        let info = match i {
            i if i == end => finish,
            0 => first,
            15 => full,
            _ => mid,
        };
        if WIDE {
            let other = load_4_blocks_rowwise_zmm(
                simd,
                &left[0][offset..],
                &left[1][offset..],
                &left[2][offset..],
                &left[3][offset..],
            );
            let tag = match i {
                0 => CHUNK_START,
                15 => CHUNK_END,
                _ => 0,
            };
            let prefix_info = simd.u32_xor(prefix, broadcast_quad_zmm(simd, &[0, 0, 0, tag]));

            // A lone fifth chunk leaves no live lanes in the second group after its last block.
            if last == 0 && i > end {
                (x, y) = compress_4_rowwise_zmm(simd, x, y, iv, prefix_info, other, seven);
            } else {
                (x, y, lo, hi) =
                    compress_8_rowwise_zmm(simd, x, y, lo, hi, iv, prefix_info, info, other, msg);
            }
        } else {
            (lo, hi) = compress_4_rowwise_zmm(simd, lo, hi, iv, info, msg, seven);
        }
        if i == end {
            saved = (lo, hi);
        }
    }

    // The final lane joins the tree at the height of its nearest sibling.
    let mut mask = [0; 16];
    mask[12..].fill(u32::MAX);
    let mask = simd.u32_load(&mask);
    let mut right = simd.u32_shuffle_groups::<0xff>(saved.0, saved.1);
    let info = broadcast_quad_zmm(simd, &[0, 0, 64, flags | PARENT]);
    if last == 3 || (WIDE && last == 1) {
        lo = simd.u32_select(mask, saved.0, lo);
        hi = simd.u32_select(mask, saved.1, hi);
    }
    if WIDE {
        // The first level produces AB, CD, EF and GH. With six chunks,
        // duplicate E into lane two so lane three yields the final EF pair.
        let msg = pack_msg_rowwise_zmm(
            simd,
            simd.u32_shuffle_groups::<0x88>(x, lo),
            simd.u32_shuffle_groups::<0x88>(y, hi),
            simd.u32_shuffle_groups::<0xdd>(x, lo),
            simd.u32_shuffle_groups::<0xdd>(y, hi),
        );
        (lo, hi) = compress_4_rowwise_zmm(simd, k0, k1, iv, info, msg, seven);
        if last == 1 {
            right = simd.u32_shuffle_groups::<0xff>(lo, hi);
        } else if last == 2 {
            lo = simd.u32_select(mask, saved.0, lo);
            hi = simd.u32_select(mask, saved.1, hi);
        }
    }
    if WIDE || last > 1 {
        let msg = pack_msg_rowwise_zmm(
            simd,
            simd.u32_shuffle_groups::<0x08>(lo, lo),
            simd.u32_shuffle_groups::<0x08>(hi, hi),
            simd.u32_shuffle_groups::<0x0d>(lo, lo),
            simd.u32_shuffle_groups::<0x0d>(hi, hi),
        );
        (lo, hi) = compress_4_rowwise_zmm(simd, k0, k1, iv, info, msg, seven);
        if last == 3 || (WIDE && last == 2) {
            right = simd.u32_shuffle_groups::<0x55>(lo, hi);
        }
    }
    let left = simd.u32_shuffle_groups::<0x00>(lo, hi);
    let mut pair = [0u8; 64];
    simd.u32_store_le(simd.u32_shuffle_groups::<0x88>(left, right), &mut pair);
    pair
}

/// Hashes four chunks in 128-bit rows. Each lane follows one chunk through its 16 blocks.
#[inline(always)]
fn hash_4_chunks_tree_x86_v4c<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    full_chunks: &[[u8; 1024]; 4],
    base_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    align_stack_32();
    let parent_flags = flags | PARENT;
    let final_flags = if is_root {
        parent_flags | ROOT
    } else {
        parent_flags
    };
    let k0_arr: [u32; 4] = key[0..4].try_into().unwrap();
    let k1_arr: [u32; 4] = key[4..8].try_into().unwrap();
    let iv_arr: [u32; 4] = IV[0..4].try_into().unwrap();
    let key0_z = broadcast_quad_zmm(simd, &k0_arr);
    let key1_z = broadcast_quad_zmm(simd, &k1_arr);
    let iv0_z = broadcast_quad_zmm(simd, &iv_arr);
    let mut cv0 = key0_z;
    let mut cv1 = key1_z;
    let r3_base = if (base_counter as u32) <= u32::MAX - 3 {
        /// Offsets for the low counter word of each chunk when no carry is possible.
        const LANE_INC: [u32; 16] = [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];

        let base_q = broadcast_quad_zmm(
            simd,
            &[base_counter as u32, (base_counter >> 32) as u32, 64, flags],
        );
        simd.u32_add(base_q, simd.u32_load(&LANE_INC))
    } else {
        let c0 = base_counter;
        let c1 = base_counter + 1;
        let c2 = base_counter + 2;
        let c3 = base_counter + 3;
        simd.u32_load(&[
            c0 as u32,
            (c0 >> 32) as u32,
            64,
            flags,
            c1 as u32,
            (c1 >> 32) as u32,
            64,
            flags,
            c2 as u32,
            (c2 >> 32) as u32,
            64,
            flags,
            c3 as u32,
            (c3 >> 32) as u32,
            64,
            flags,
        ])
    };
    let r3_start = simd.u32_xor(r3_base, broadcast_quad_zmm(simd, &[0, 0, 0, CHUNK_START]));
    let r3_end = simd.u32_xor(r3_base, broadcast_quad_zmm(simd, &[0, 0, 0, CHUNK_END]));
    let blks0 = full_chunks[0].as_chunks::<64>().0;
    let blks1 = full_chunks[1].as_chunks::<64>().0;
    let blks2 = full_chunks[2].as_chunks::<64>().0;
    let blks3 = full_chunks[3].as_chunks::<64>().0;
    let seven = no_hoist(7usize);
    for b in 0..16 {
        let r3 = if b == 0 {
            r3_start
        } else if b == 15 {
            r3_end
        } else {
            r3_base
        };
        let msg = load_4_blocks_rowwise_zmm(simd, &blks0[b], &blks1[b], &blks2[b], &blks3[b]);
        (cv0, cv1) = compress_4_rowwise_zmm(simd, cv0, cv1, iv0_z, r3, msg, seven);
    }
    reduce_4_cvs_rowwise_zmm(
        simd,
        key,
        key0_z,
        key1_z,
        iv0_z,
        cv0,
        cv1,
        parent_flags,
        final_flags,
        seven,
    )
}

/// Hashes eight chunks as two interleaved groups of four, then combines their parents.
#[inline(always)]
fn hash_8_chunks_tree_x86_v4c<S: X86V4C>(
    simd: S,
    key: &[u32; 8],
    input: &[u8],
    base_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    let full_chunks = input.as_chunks::<1024>().0;
    align_stack_32();
    let parent_flags = flags | PARENT;
    let final_flags = if is_root {
        parent_flags | ROOT
    } else {
        parent_flags
    };
    let k0_arr: [u32; 4] = key[0..4].try_into().unwrap();
    let k1_arr: [u32; 4] = key[4..8].try_into().unwrap();
    let iv_arr: [u32; 4] = IV[0..4].try_into().unwrap();
    let key0_z = broadcast_quad_zmm(simd, &k0_arr);
    let key1_z = broadcast_quad_zmm(simd, &k1_arr);
    let iv0_z = broadcast_quad_zmm(simd, &iv_arr);
    let mut cv_a0 = key0_z;
    let mut cv_a1 = key1_z;
    let mut cv_b0 = key0_z;
    let mut cv_b1 = key1_z;
    let r3_a_base = simd.u32_load(&[
        base_counter as u32,
        (base_counter >> 32) as u32,
        64,
        flags,
        (base_counter + 1) as u32,
        ((base_counter + 1) >> 32) as u32,
        64,
        flags,
        (base_counter + 2) as u32,
        ((base_counter + 2) >> 32) as u32,
        64,
        flags,
        (base_counter + 3) as u32,
        ((base_counter + 3) >> 32) as u32,
        64,
        flags,
    ]);
    let r3_b_base = simd.u32_load(&[
        (base_counter + 4) as u32,
        ((base_counter + 4) >> 32) as u32,
        64,
        flags,
        (base_counter + 5) as u32,
        ((base_counter + 5) >> 32) as u32,
        64,
        flags,
        (base_counter + 6) as u32,
        ((base_counter + 6) >> 32) as u32,
        64,
        flags,
        (base_counter + 7) as u32,
        ((base_counter + 7) >> 32) as u32,
        64,
        flags,
    ]);
    let f_start = broadcast_quad_zmm(simd, &[0, 0, 0, CHUNK_START]);
    let f_end = broadcast_quad_zmm(simd, &[0, 0, 0, CHUNK_END]);
    let ba0 = load_4_blocks_rowwise_zmm(
        simd,
        &full_chunks[0][0..64],
        &full_chunks[1][0..64],
        &full_chunks[2][0..64],
        &full_chunks[3][0..64],
    );
    let bb0 = load_4_blocks_rowwise_zmm(
        simd,
        &full_chunks[4][0..64],
        &full_chunks[5][0..64],
        &full_chunks[6][0..64],
        &full_chunks[7][0..64],
    );
    (cv_a0, cv_a1, cv_b0, cv_b1) = compress_8_rowwise_zmm(
        simd,
        cv_a0,
        cv_a1,
        cv_b0,
        cv_b1,
        iv0_z,
        simd.u32_xor(r3_a_base, f_start),
        simd.u32_xor(r3_b_base, f_start),
        ba0,
        bb0,
    );
    for b in 1..15 {
        let boff = b * 64;
        let ba = load_4_blocks_rowwise_zmm(
            simd,
            &full_chunks[0][boff..boff + 64],
            &full_chunks[1][boff..boff + 64],
            &full_chunks[2][boff..boff + 64],
            &full_chunks[3][boff..boff + 64],
        );
        let bb = load_4_blocks_rowwise_zmm(
            simd,
            &full_chunks[4][boff..boff + 64],
            &full_chunks[5][boff..boff + 64],
            &full_chunks[6][boff..boff + 64],
            &full_chunks[7][boff..boff + 64],
        );
        (cv_a0, cv_a1, cv_b0, cv_b1) = compress_8_rowwise_zmm(
            simd, cv_a0, cv_a1, cv_b0, cv_b1, iv0_z, r3_a_base, r3_b_base, ba, bb,
        );
    }
    let ba15 = load_4_blocks_rowwise_zmm(
        simd,
        &full_chunks[0][960..1024],
        &full_chunks[1][960..1024],
        &full_chunks[2][960..1024],
        &full_chunks[3][960..1024],
    );
    let bb15 = load_4_blocks_rowwise_zmm(
        simd,
        &full_chunks[4][960..1024],
        &full_chunks[5][960..1024],
        &full_chunks[6][960..1024],
        &full_chunks[7][960..1024],
    );
    (cv_a0, cv_a1, cv_b0, cv_b1) = compress_8_rowwise_zmm(
        simd,
        cv_a0,
        cv_a1,
        cv_b0,
        cv_b1,
        iv0_z,
        simd.u32_xor(r3_a_base, f_end),
        simd.u32_xor(r3_b_base, f_end),
        ba15,
        bb15,
    );
    reduce_8_cvs_rowwise_zmm(
        simd,
        key,
        key0_z,
        key1_z,
        iv0_z,
        cv_a0,
        cv_a1,
        cv_b0,
        cv_b1,
        parent_flags,
        final_flags,
    )
}

#[inline(always)]
fn hash_16_chunks_to_cv_portable8<S: Simd>(
    simd: S,
    key: &[u32; 8],
    chunks: &[[u8; 1024]; 16],
    base_counter: u64,
    flags: u32,
    final_flags: u32,
) -> [u8; 32] {
    let mut cvs = [[0u8; 32]; 16];
    let halves = chunks.as_chunks::<8>().0;
    let out_halves = cvs.as_chunks_mut::<8>().0;
    for (h, (sub, dst)) in halves.iter().zip(out_halves.iter_mut()).enumerate() {
        hash_8_chunks_portable8(simd, key, sub, base_counter + (h * 8) as u64, flags, dst);
    }
    align_stack_32();
    let parent_flags = flags | PARENT;
    let mut p8 = [[0u8; 32]; 8];
    compress_parents_in_portable(
        simd,
        key,
        cvs.as_flattened().as_chunks::<64>().0,
        parent_flags,
        &mut p8,
    );
    let mut p4 = [[0u8; 32]; 4];
    compress_parents_in_portable(
        simd,
        key,
        p8.as_flattened().as_chunks::<64>().0,
        parent_flags,
        &mut p4,
    );
    let iv0 = simd.u32x4_load(&IV[0..4]);
    let key0 = simd.u32x4_load(&key[0..4]);
    let key1 = simd.u32x4_load(&key[4..8]);
    let pairs2 = p4.as_flattened().as_chunks::<64>().0;
    let mut root_pair = [0u8; 64];
    let (p0a, p0b) = compress_block_u32x4(simd, key0, key1, iv0, &pairs2[0], 0, 64, parent_flags);
    simd.u32x4_store_le(p0a, &mut root_pair[0..16]);
    simd.u32x4_store_le(p0b, &mut root_pair[16..32]);
    let (p1a, p1b) = compress_block_u32x4(simd, key0, key1, iv0, &pairs2[1], 0, 64, parent_flags);
    simd.u32x4_store_le(p1a, &mut root_pair[32..48]);
    simd.u32x4_store_le(p1b, &mut root_pair[48..64]);
    compress_parent_one_u32x4(simd, key0, key1, iv0, &root_pair, final_flags)
}

impl HashSliceOp<'_> {
    /// A short final group can share one loop across full and partial chunks.
    #[inline(always)]
    fn arm_tail<S: Neon>(&self, simd: S) -> Option<[u8; 32]> {
        let len = self.input.len();
        if len >= 8192 || len.is_multiple_of(4096) {
            return None;
        }

        // Try the right side first. The backend can decline short tails.
        let (prefix, rest) = self.input.split_at(len / 4096 * 4096);
        let children = |input, base| {
            simd.execute(ShortChildren {
                key: self.key,
                input,
                base,
                flags: self.flags,
            })
        };
        let right = children(rest, self.base_counter + (prefix.len() / 1024) as u64)?;

        // For five to eight chunks, reduce the two groups before the final parent.
        let compress = |pair: [[u8; 32]; 2], root| {
            let block = pair.as_flattened().try_into().unwrap();
            let flags = self.flags | PARENT | if root { ROOT } else { 0 };
            le_bytes_from_words_32(&compress_cv_scalar(self.key, block, 0, 64, flags))
        };
        let pair = if prefix.is_empty() {
            right
        } else {
            let left = children(prefix, self.base_counter)?;
            [compress(left, false), compress(right, false)]
        };
        Some(compress(pair, self.is_root))
    }
}

// Two through four chunks fit in one group and need no stack of pending subtrees.
struct ShortTree<'a> {
    tree: HashSliceOp<'a>,
    isolated: bool,
}

// Consecutive roots can reuse the wide lanes even when their lengths differ.
pub(super) fn hash_batch_item(input: &[u8]) -> [u8; 32] {
    if !(1025..=4095).contains(&input.len()) {
        return *crate::hash(input).as_bytes();
    }
    dispatch(ShortTree {
        tree: HashSliceOp {
            key: &IV,
            input,
            base_counter: 0,
            flags: 0,
            is_root: true,
        },
        isolated: false,
    })
}

// Two independent 128-bit rows can process an isolated pair on one worker.
pub(super) fn hash_partition_pair(input: &[u8], base_counter: u64) -> [u8; 32] {
    dispatch(ShortTree {
        tree: HashSliceOp {
            key: &IV,
            input,
            base_counter,
            flags: 0,
            is_root: false,
        },
        isolated: true,
    })
}

impl<S: Simd> Operation<S> for ShortTree<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        simd.execute(self.tree)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        // A single root or an isolated worker can start with the wide lanes idle.
        // Streams and batches can reuse them across consecutive trees.
        let tree = self.tree;
        let len = tree.input.len();
        if (self.isolated && len <= 2 * crate::CHUNK_LEN)
            || len <= crate::CHUNK_LEN + crate::CHUNK_LEN / 2
        {
            return crate::compress::two_chunks(
                simd,
                tree.key,
                tree.input,
                tree.base_counter,
                tree.flags,
                tree.is_root,
            );
        }

        // Three independent rows can finish a root without a fourth input.
        let pair = if self.isolated && len <= 3 * crate::CHUNK_LEN {
            debug_assert!(tree.is_root);
            #[cfg(test)]
            crate::tests::record(crate::tests::Kernel::ThreeRows);

            crate::compress::three_chunks(simd, tree.key, tree.input, tree.flags)
        } else {
            short_rows::<_, false>(simd, tree.key, tree.input, tree.base_counter, tree.flags)
        };
        let iv = simd.u32x4_load(&IV);
        let key0 = simd.u32x4_load(tree.key);
        let key1 = simd.u32x4_load(&tree.key[4..]);
        let flags = tree.flags | PARENT | if tree.is_root { ROOT } else { 0 };
        compress_parent_one_u32x4(simd, key0, key1, iv, &pair, flags)
    }
}

impl<S: Simd> Operation<S> for HashSliceOp<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        if self.input.len() <= 1024 {
            return hash_single_chunk_u32x4(
                simd,
                self.key,
                self.input,
                self.base_counter,
                self.flags,
                self.is_root,
            );
        }
        if S::U32_LANES == 8 {
            let (all_full, tail) = self.input.as_chunks::<1024>();
            let n_full = all_full.len();
            if tail.is_empty() && n_full >= 16 && n_full.is_power_of_two() {
                let parent_flags = self.flags | PARENT;
                let final_flags = if self.is_root {
                    parent_flags | ROOT
                } else {
                    parent_flags
                };
                if n_full == 16 {
                    return hash_16_chunks_to_cv_portable8(
                        simd,
                        self.key,
                        all_full.try_into().unwrap(),
                        self.base_counter,
                        self.flags,
                        final_flags,
                    );
                }
                let groups16 = all_full.as_chunks::<16>().0;
                let n_groups = groups16.len();
                let mut stack = [[0u8; 32]; MAX_STACK_DEPTH];
                let mut sp = 0usize;
                let iv0 = simd.u32x4_load(&IV[0..4]);
                let key0 = simd.u32x4_load(&self.key[0..4]);
                let key1 = simd.u32x4_load(&self.key[4..8]);
                for (g, grp) in groups16.iter().enumerate() {
                    let mut cv = hash_16_chunks_to_cv_portable8(
                        simd,
                        self.key,
                        grp,
                        self.base_counter + (g * 16) as u64,
                        self.flags,
                        parent_flags,
                    );
                    let mut total = g + 1;
                    let is_last = total == n_groups;
                    while total & 1 == 0 {
                        sp -= 1;
                        let mut blk = [0u8; 64];
                        blk[0..32].copy_from_slice(&stack[sp]);
                        blk[32..64].copy_from_slice(&cv);
                        let mf = if is_last && sp == 0 {
                            final_flags
                        } else {
                            parent_flags
                        };
                        cv = compress_parent_one_u32x4(simd, key0, key1, iv0, &blk, mf);
                        total >>= 1;
                    }
                    stack[sp] = cv;
                    sp += 1;
                }
                return stack[0];
            }
        }
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let key0 = simd.u32x4_load(&self.key[0..4]);
        let key1 = simd.u32x4_load(&self.key[4..8]);
        walk_tree_in_profile!(
            batch_chunks: 16,
            batch_log2: 4,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
            hash_chunks: |all, len, base, out| hash_chunks_in_portable(simd, self.key, &all[..len], base, self.flags, out),
            hash_single: |chunk, counter| hash_single_chunk_u32x4(simd, self.key, chunk, counter, self.flags, false),
            compress_parents: |pairs, fl, out| compress_parents_in_portable(simd, self.key, pairs, fl, out),
            compress_parent_one: |blk, fl| compress_parent_one_u32x4(simd, key0, key1, iv0, blk, fl),
        )
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [u8; 32]
    where
        S: X86V4C,
    {
        if self.input.len() <= 1024 {
            return hash_single_chunk_u32x4(
                simd,
                self.key,
                self.input,
                self.base_counter,
                self.flags,
                self.is_root,
            );
        }

        let (all_full_chunks, tail) = self.input.as_chunks::<1024>();
        let n_full = all_full_chunks.len();
        let parent_flags = self.flags | PARENT;

        // A single complete packed subtree needs no stack of partial results.
        if tail.is_empty()
            && (32..=MAX_REC_CHUNKS_X86_V4C).contains(&n_full)
            && n_full.is_power_of_two()
        {
            let final_flags = if self.is_root {
                parent_flags | ROOT
            } else {
                parent_flags
            };
            return hash_pow2_to_cv_x86_v4c(
                simd,
                self.key,
                all_full_chunks,
                self.base_counter,
                self.flags,
                final_flags,
            );
        }

        let mut cv_stack = [[0u8; 32]; MAX_STACK_DEPTH];
        let mut cv_stack_len = 0usize;
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let key0 = simd.u32x4_load(&self.key[0..4]);
        let key1 = simd.u32x4_load(&self.key[4..8]);

        // With one chunk beyond a full group, a second four-row group would
        // have three idle rows. Form the left child in four narrow columns.
        //
        //   [0 1 2 3] --> left  --+
        //                         +--> root
        //   [4] --------> right --+
        let mut done_chunks = 0usize;
        if self.is_root && self.input.len().div_ceil(crate::CHUNK_LEN) == 5 {
            let mut cvs = [[0; 32]; 4];
            hash_chunks_in_columns(
                simd,
                self.key,
                &all_full_chunks[..4],
                self.base_counter,
                self.flags,
                &mut cvs,
            );
            cv_stack[0] = reduce_four_columns(simd, self.key, self.flags, false, &cvs);
            cv_stack_len = 1;
            done_chunks = 4;
        }

        // Take the largest aligned subtree that fits the remaining full chunks and the batch limit.
        while n_full - done_chunks >= 8 || (n_full - done_chunks == 4 && tail.is_empty()) {
            let rem = n_full - done_chunks;
            let max_batch = rem.min(MAX_REC_CHUNKS_X86_V4C);
            let pow2 = 1usize << max_batch.ilog2();
            let aligned = if done_chunks == 0 {
                pow2
            } else {
                pow2.min(1usize << done_chunks.trailing_zeros().min(MAX_REC_LOG2_X86_V4C))
            };

            let is_entire_root =
                self.is_root && done_chunks == 0 && aligned == n_full && tail.is_empty();
            let final_flags = if is_entire_root {
                parent_flags | ROOT
            } else {
                parent_flags
            };
            let base = self.base_counter + done_chunks as u64;
            let sub = &all_full_chunks[done_chunks..done_chunks + aligned];

            let subtree_cv = if aligned >= 32 {
                hash_pow2_to_cv_x86_v4c(simd, self.key, sub, base, self.flags, final_flags)
            } else if aligned == 16 {
                let mut cvs_16 = [[0u8; 32]; 16];
                hash_16_chunks_x86_v4c(simd, self.key, sub, base, self.flags, &mut cvs_16);
                reduce_16_cvs_rowwise_zmm(simd, self.key, &cvs_16, parent_flags, final_flags)
            } else if aligned == 8 {
                hash_8_chunks_tree_x86_v4c(
                    simd,
                    self.key,
                    sub.as_flattened(),
                    base,
                    self.flags,
                    is_entire_root,
                )
            } else {
                hash_4_chunks_tree_x86_v4c(
                    simd,
                    self.key,
                    sub.try_into().unwrap(),
                    base,
                    self.flags,
                    is_entire_root,
                )
            };

            if is_entire_root {
                return subtree_cv;
            }

            // Merge once per trailing zero in the number of completed subtrees at this height.
            done_chunks += aligned;
            let mut new_cv = subtree_cv;
            let is_last_overall = done_chunks == n_full && tail.is_empty();
            let mut total_at_height = done_chunks >> aligned.trailing_zeros();
            while total_at_height & 1 == 0 {
                cv_stack_len -= 1;
                let mut blk = [0u8; 64];
                blk[0..32].copy_from_slice(&cv_stack[cv_stack_len]);
                blk[32..64].copy_from_slice(&new_cv);
                let merge_flags = if is_last_overall && self.is_root && cv_stack_len == 0 {
                    parent_flags | ROOT
                } else {
                    parent_flags
                };
                new_cv = compress_parent_one_u32x4(simd, key0, key1, iv0, &blk, merge_flags);
                total_at_height >>= 1;
            }
            cv_stack[cv_stack_len] = new_cv;
            cv_stack_len += 1;
        }

        // One trailing block can use a narrow compression after a full chunk.
        // Larger tails share the sixteen-block loop with the other chunks.
        let rest = &self.input[done_chunks * 1024..];
        let base = self.base_counter + done_chunks as u64;
        if rest.len() <= 1024 + 64 {
            for (i, chunk) in rest.chunks(1024).enumerate() {
                cv_stack[cv_stack_len] = hash_single_chunk_u32x4(
                    simd,
                    self.key,
                    chunk,
                    base + i as u64,
                    self.flags,
                    false,
                );
                cv_stack_len += 1;
            }
        } else {
            let pair = short_children(simd, self.key, rest, base, self.flags);
            let root = self.is_root && done_chunks == 0;
            let flags = parent_flags | if root { ROOT } else { 0 };
            cv_stack[cv_stack_len] = compress_parent_one_u32x4(simd, key0, key1, iv0, &pair, flags);
            cv_stack_len += 1;
        }

        // Fold the remaining left children into the rightmost subtree. Only the last merge can set
        // ROOT.
        let mut right = cv_stack[cv_stack_len - 1];
        cv_stack_len -= 1;
        while cv_stack_len > 0 {
            cv_stack_len -= 1;
            let mut blk = [0u8; 64];
            blk[0..32].copy_from_slice(&cv_stack[cv_stack_len]);
            blk[32..64].copy_from_slice(&right);
            let merge_flags = if self.is_root && cv_stack_len == 0 {
                parent_flags | ROOT
            } else {
                parent_flags
            };
            right = compress_parent_one_u32x4(simd, key0, key1, iv0, &blk, merge_flags);
        }
        right
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [u8; 32]
    where
        S: Neon,
    {
        if self.input.len() <= 1024 {
            return hash_single_chunk_scalar(
                self.key,
                self.input,
                self.base_counter,
                self.flags,
                self.is_root,
            );
        }
        if let Some(cv) = self.arm_tail(simd) {
            return cv;
        }

        walk_tree_in_profile!(
            batch_chunks: 32,
            batch_log2: 5,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
            hash_chunks: |all, len, base, out| hash_chunks_in_columns(simd, self.key, &all[..len], base, self.flags, out),
            hash_single: |chunk, counter| hash_single_chunk_scalar(self.key, chunk, counter, self.flags, false),
            compress_parents: |pairs, fl, out| CompressPairsOp {
                key: self.key,
                pairs,
                flags: fl,
                out_cvs: out,
            }.neon(simd),
            compress_parent_one: |blk, fl| le_bytes_from_words_32(&compress_cv_scalar(self.key, blk, 0, 64, fl)),
        )
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> [u8; 32]
    where
        S: ArmV9,
    {
        if self.input.len() <= 1024 {
            return hash_single_chunk_scalar(
                self.key,
                self.input,
                self.base_counter,
                self.flags,
                self.is_root,
            );
        }

        if let Some(cv) = self.arm_tail(simd) {
            return cv;
        }

        // A batch of 64 chunks fills twelve groups of five and one group of four.
        walk_tree_in_profile!(
            batch_chunks: 64,
            batch_log2: 6,
            input: self.input,
            base_counter: self.base_counter,
            flags: self.flags,
            is_root: self.is_root,
            hash_chunks: |all, len, base, out| hash_chunks_in_arm_v9(simd, self.key, &all[..len], base, self.flags, out),
            hash_single: |chunk, counter| hash_single_chunk_scalar(self.key, chunk, counter, self.flags, false),
            compress_parents: |pairs, fl, out| compress_parents_in_arm_v9(simd, self.key, pairs, fl, out),
            compress_parent_one: |blk, fl| le_bytes_from_words_32(&compress_cv_scalar(self.key, blk, 0, 64, fl)),
        )
    }
}

struct HashPairs64BulkOp<'a> {
    pairs: &'a [[u8; 64]],
    outputs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for HashPairs64BulkOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        CompressPairsOp {
            key: &IV,
            pairs: self.pairs,
            flags: CHUNK_START | CHUNK_END | ROOT,
            out_cvs: self.outputs,
        }
        .portable(simd);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let in_groups = self.pairs.as_chunks::<32>().0;
        let out_groups = self.outputs.as_chunks_mut::<32>().0;
        for (inp, out) in in_groups.iter().zip(out_groups.iter_mut()) {
            let mut m_ab = Aligned64([0u32; 512]);
            let ga0 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[0]),
                simd.u32_load_le(&inp[1]),
                simd.u32_load_le(&inp[2]),
                simd.u32_load_le(&inp[3]),
            );
            let ga1 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[4]),
                simd.u32_load_le(&inp[5]),
                simd.u32_load_le(&inp[6]),
                simd.u32_load_le(&inp[7]),
            );
            let ga2 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[8]),
                simd.u32_load_le(&inp[9]),
                simd.u32_load_le(&inp[10]),
                simd.u32_load_le(&inp[11]),
            );
            let ga3 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[12]),
                simd.u32_load_le(&inp[13]),
                simd.u32_load_le(&inp[14]),
                simd.u32_load_le(&inp[15]),
            );
            finish4_store_512::<_, 0, 0>(simd, ga0[0], ga1[0], ga2[0], ga3[0], &mut m_ab.0);
            finish4_store_512::<_, 1, 0>(simd, ga0[1], ga1[1], ga2[1], ga3[1], &mut m_ab.0);
            finish4_store_512::<_, 2, 0>(simd, ga0[2], ga1[2], ga2[2], ga3[2], &mut m_ab.0);
            finish4_store_512::<_, 3, 0>(simd, ga0[3], ga1[3], ga2[3], ga3[3], &mut m_ab.0);
            let gb0 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[16]),
                simd.u32_load_le(&inp[17]),
                simd.u32_load_le(&inp[18]),
                simd.u32_load_le(&inp[19]),
            );
            let gb1 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[20]),
                simd.u32_load_le(&inp[21]),
                simd.u32_load_le(&inp[22]),
                simd.u32_load_le(&inp[23]),
            );
            let gb2 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[24]),
                simd.u32_load_le(&inp[25]),
                simd.u32_load_le(&inp[26]),
                simd.u32_load_le(&inp[27]),
            );
            let gb3 = stage12_group4(
                simd,
                simd.u32_load_le(&inp[28]),
                simd.u32_load_le(&inp[29]),
                simd.u32_load_le(&inp[30]),
                simd.u32_load_le(&inp[31]),
            );
            finish4_store_512::<_, 0, 256>(simd, gb0[0], gb1[0], gb2[0], gb3[0], &mut m_ab.0);
            finish4_store_512::<_, 1, 256>(simd, gb0[1], gb1[1], gb2[1], gb3[1], &mut m_ab.0);
            finish4_store_512::<_, 2, 256>(simd, gb0[2], gb1[2], gb2[2], gb3[2], &mut m_ab.0);
            finish4_store_512::<_, 3, 256>(simd, gb0[3], gb1[3], gb2[3], gb3[3], &mut m_ab.0);
            let (cv_a, cv_b) = compress_vec_2x_64b_root(simd, &m_ab.0);
            store_transpose_16x8(simd, &cv_a, out[0..16].as_flattened_mut());
            store_transpose_16x8(simd, &cv_b, out[16..32].as_flattened_mut());
        }
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        CompressPairsOp {
            key: &IV,
            pairs: self.pairs,
            flags: CHUNK_START | CHUNK_END | ROOT,
            out_cvs: self.outputs,
        }
        .neon(simd);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        CompressPairsOp {
            key: &IV,
            pairs: self.pairs,
            flags: CHUNK_START | CHUNK_END | ROOT,
            out_cvs: self.outputs,
        }
        .arm_v9(simd);
    }
}

/// Compresses pairs.len() independent 64-byte single-block messages (root hash of each pair).
pub(crate) fn hash_pairs_64_root(pairs: &[[u8; 64]], out_hashes: &mut [[u8; 32]]) {
    assert_eq!(pairs.len(), out_hashes.len());
    if let [pair] = pairs {
        out_hashes[0] = crate::hash(pair).0;
        return;
    }
    if pairs.is_empty() {
        return;
    }
    let bulk = (pairs.len() / 32) * 32;
    if bulk > 0 {
        dispatch(HashPairs64BulkOp {
            pairs: &pairs[..bulk],
            outputs: &mut out_hashes[..bulk],
        });
        if bulk == pairs.len() {
            return;
        }
    }
    dispatch(CompressPairsOp {
        key: &IV,
        pairs: &pairs[bulk..],
        flags: CHUNK_START | CHUNK_END | ROOT,
        out_cvs: &mut out_hashes[bulk..],
    });
}

struct CompressPairsOp<'a> {
    key: &'a [u32; 8],
    pairs: &'a [[u8; 64]],
    flags: u32,
    out_cvs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for CompressPairsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        compress_parents_in_portable(simd, self.key, self.pairs, self.flags, self.out_cvs);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        compress_parents_in_x86_v4c(simd, self.key, self.pairs, self.flags, self.out_cvs);
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        let count = self.pairs.len();
        let iv = [
            simd.u32x4_load(&[IV[0]; 4]),
            simd.u32x4_load(&[IV[1]; 4]),
            simd.u32x4_load(&[IV[2]; 4]),
            simd.u32x4_load(&[IV[3]; 4]),
        ];
        let zero = simd.u32x4_load(&[0u32; 4]);
        let blk_len = simd.u32x4_load(&[64u32; 4]);
        let vflags = simd.u32x4_load(&[self.flags; 4]);
        let mut idx = 0usize;

        while idx + 4 <= count {
            let mut cv = splat_cv8_u32x4(simd, self.key);
            let m = load_transpose_4x16(
                simd,
                [
                    &self.pairs[idx],
                    &self.pairs[idx + 1],
                    &self.pairs[idx + 2],
                    &self.pairs[idx + 3],
                ],
            );
            compress_4x_u32x4(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
            let mut out4 = [[0u8; 32]; 4];
            store_transpose_4x8(simd, &cv, &mut out4);
            self.out_cvs[idx..idx + 4].copy_from_slice(&out4);
            idx += 4;
        }
        while idx < count {
            self.out_cvs[idx] = le_bytes_from_words_32(&compress_cv_scalar(
                self.key,
                &self.pairs[idx],
                0,
                64,
                self.flags,
            ));
            idx += 1;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        compress_parents_in_arm_v9(simd, self.key, self.pairs, self.flags, self.out_cvs);
    }
}

struct HashMany32BulkOp<'a> {
    inputs: &'a [[u8; 32]],
    outputs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for HashMany32BulkOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        HashMany32Op {
            inputs: self.inputs,
            outputs: self.outputs,
        }
        .portable(simd);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let in_groups = self.inputs.as_chunks::<32>().0;
        let out_groups = self.outputs.as_chunks_mut::<32>().0;
        for (inp, out) in in_groups.iter().zip(out_groups.iter_mut()) {
            let mut m_ab = Aligned64([0u32; 256]);
            let ma =
                transpose_16x8_packed32(simd, load_8_packed32(simd, inp[0..16].as_flattened()));
            for w in 0..8 {
                simd.u32_store(ma[w], &mut m_ab.0[w * 16..(w + 1) * 16]);
            }
            let mb =
                transpose_16x8_packed32(simd, load_8_packed32(simd, inp[16..32].as_flattened()));
            for w in 0..8 {
                simd.u32_store(mb[w], &mut m_ab.0[128 + w * 16..144 + w * 16]);
            }
            let (cv_a, cv_b) = compress_vec_2x_32b(simd, &m_ab.0);
            store_transpose_16x8_permuted(simd, &cv_a, out[0..16].as_flattened_mut());
            store_transpose_16x8_permuted(simd, &cv_b, out[16..32].as_flattened_mut());
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        HashMany32Op {
            inputs: self.inputs,
            outputs: self.outputs,
        }
        .arm_v9(simd);
    }
}

/// Hashes a contiguous array of 32-byte messages.
pub(crate) fn hash_many_32(inputs: &[[u8; 32]], outputs: &mut [[u8; 32]]) {
    assert_eq!(inputs.len(), outputs.len());
    if inputs.is_empty() {
        return;
    }
    let bulk = (inputs.len() / 32) * 32;
    if bulk > 0 {
        dispatch(HashMany32BulkOp {
            inputs: &inputs[..bulk],
            outputs: &mut outputs[..bulk],
        });
        if bulk == inputs.len() {
            return;
        }
    }
    dispatch(HashMany32Op {
        inputs: &inputs[bulk..],
        outputs: &mut outputs[bulk..],
    });
}

struct HashMany32Op<'a> {
    inputs: &'a [[u8; 32]],
    outputs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for HashMany32Op<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let count = self.inputs.len();
        let fl = CHUNK_START | CHUNK_END | ROOT;
        let mut idx = 0usize;

        if S::U32_LANES == 8 && count >= 8 {
            let mut m_buf = Aligned32([0u32; 72]);
            let in_groups = self.inputs.as_chunks::<8>().0;
            let out_groups = self.outputs.as_chunks_mut::<8>().0;
            for (inp, dst) in in_groups.iter().zip(out_groups.iter_mut()) {
                load_transpose_8x8_32b_into(
                    simd,
                    [
                        &inp[0], &inp[1], &inp[2], &inp[3], &inp[4], &inp[5], &inp[6], &inp[7],
                    ],
                    &mut m_buf.0,
                );
                let iv_ref = no_hoist(&IV);
                let mut cv = splat_cv8(simd, iv_ref);
                let iv = [
                    simd.u32_splat(iv_ref[0]),
                    simd.u32_splat(iv_ref[1]),
                    simd.u32_splat(iv_ref[2]),
                    simd.u32_splat(iv_ref[3]),
                ];
                let zero = simd.u32_splat(no_hoist(0u32));
                compress_vec_mem_8_32b(
                    simd,
                    &mut cv,
                    &iv,
                    keep_in_mem(&m_buf.0),
                    zero,
                    zero,
                    simd.u32_splat(no_hoist(32u32)),
                    simd.u32_splat(no_hoist(fl)),
                );
                store_transpose_8x8_portable(simd, &cv, dst);
            }
            idx = in_groups.len() * 8;
        }

        if S::U32_LANES > 1 && idx + 4 <= count {
            let mut m_buf = Aligned16([0u32; 64]);
            let in_groups = self.inputs[idx..].as_chunks::<4>().0;
            let out_groups = self.outputs[idx..].as_chunks_mut::<4>().0;
            for (inp, dst) in in_groups.iter().zip(out_groups.iter_mut()) {
                let lo = load_transpose_4x8(simd, [&inp[0], &inp[1], &inp[2], &inp[3]]);
                for w in 0..8 {
                    simd.u32x4_store(lo[w], &mut m_buf.0[w * 4..w * 4 + 4]);
                }
                let iv_ref = no_hoist(&IV);
                let mut cv = splat_cv8_u32x4(simd, iv_ref);
                let iv = [
                    simd.u32x4_load(&[iv_ref[0]; 4]),
                    simd.u32x4_load(&[iv_ref[1]; 4]),
                    simd.u32x4_load(&[iv_ref[2]; 4]),
                    simd.u32x4_load(&[iv_ref[3]; 4]),
                ];
                let zero = simd.u32x4_load(&[no_hoist(0u32); 4]);
                compress_4x_u32x4_mem(
                    simd,
                    &mut cv,
                    &iv,
                    keep_in_mem(&m_buf.0),
                    zero,
                    zero,
                    simd.u32x4_load(&[no_hoist(32u32); 4]),
                    simd.u32x4_load(&[no_hoist(fl); 4]),
                );
                store_transpose_4x8(simd, &cv, dst);
            }
            idx += in_groups.len() * 4;
        }

        while idx < count {
            self.outputs[idx] = hash_single_chunk_u32x4(simd, &IV, &self.inputs[idx], 0, 0, true);
            idx += 1;
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let count = self.inputs.len();
        let mut idx = 0usize;

        if count >= 32 {
            let bulk = (count / 32) * 32;
            simd.execute(HashMany32BulkOp {
                inputs: &self.inputs[..bulk],
                outputs: &mut self.outputs[..bulk],
            });
            idx = bulk;
            if idx == count {
                return;
            }
        }

        // Process a remaining group of 16 messages.
        if idx + 16 <= count {
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let zero = simd.u32_splat(0);
            let blk_len = simd.u32_splat(32);
            let vflags = simd.u32_splat(CHUNK_START | CHUNK_END | ROOT);
            while idx + 16 <= count {
                let mut cv = splat_cv8(simd, &IV);
                let raw = self.inputs[idx..idx + 16].as_flattened();
                let m = transpose_16x8_packed32(simd, load_8_packed32(simd, raw));
                compress_vec_32b(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
                store_transpose_16x8_permuted(
                    simd,
                    &cv,
                    self.outputs[idx..idx + 16].as_flattened_mut(),
                );
                idx += 16;
            }
        }

        while idx < count {
            self.outputs[idx] = hash_single_chunk_u32x4(simd, &IV, &self.inputs[idx], 0, 0, true);
            idx += 1;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let count = self.inputs.len();
        let fl = CHUNK_START | CHUNK_END | ROOT;
        let mut idx = 0usize;

        // For each group of four, the upper eight words use one shared zero vector. These vectors
        // start at word offsets 32 and 68.
        while idx + 9 <= count {
            let mut m_ab = Aligned16([0u32; 72]);
            let mut cv_a = splat_cv8_u32x4(simd, no_hoist(&IV));
            let mut cv_b = splat_cv8_u32x4(simd, no_hoist(&IV));
            let m_a = load_transpose_4x8(
                simd,
                [
                    &self.inputs[idx],
                    &self.inputs[idx + 1],
                    &self.inputs[idx + 2],
                    &self.inputs[idx + 3],
                ],
            );
            for w in 0..8 {
                simd.u32x4_store(m_a[w], &mut m_ab.0[w * 4..(w + 1) * 4]);
            }
            let m_b = load_transpose_4x8(
                simd,
                [
                    &self.inputs[idx + 4],
                    &self.inputs[idx + 5],
                    &self.inputs[idx + 6],
                    &self.inputs[idx + 7],
                ],
            );
            for w in 0..8 {
                simd.u32x4_store(m_b[w], &mut m_ab.0[36 + w * 4..40 + w * 4]);
            }
            let mut scv = IV;
            let sm8 = words_from_le_bytes_32(&self.inputs[idx + 8]);
            let sm = [
                sm8[0], sm8[1], sm8[2], sm8[3], sm8[4], sm8[5], sm8[6], sm8[7], 0,
            ];
            let iv_ref = no_hoist(&IV);
            let iv = [
                simd.u32x4_load(&[iv_ref[0]; 4]),
                simd.u32x4_load(&[iv_ref[1]; 4]),
                simd.u32x4_load(&[iv_ref[2]; 4]),
                simd.u32x4_load(&[iv_ref[3]; 4]),
            ];
            let m_ab_mem = keep_in_mem(&m_ab.0);
            compress_9x_hybrid_arm_v9_32b(
                simd,
                &mut cv_a,
                &mut cv_b,
                &iv,
                m_ab_mem,
                simd.u32x4_load(&[no_hoist(0u32); 4]),
                simd.u32x4_load(&[no_hoist(32u32); 4]),
                simd.u32x4_load(&[no_hoist(fl); 4]),
                &mut scv,
                keep_in_mem(&sm),
                fl,
            );
            store_transpose_4x8(simd, &cv_a, &mut self.outputs[idx..idx + 4]);
            store_transpose_4x8(simd, &cv_b, &mut self.outputs[idx + 4..idx + 8]);
            self.outputs[idx + 8] = le_bytes_from_words_32(&scv);
            idx += 9;
        }

        let iv = [
            simd.u32x4_load(&[IV[0]; 4]),
            simd.u32x4_load(&[IV[1]; 4]),
            simd.u32x4_load(&[IV[2]; 4]),
            simd.u32x4_load(&[IV[3]; 4]),
        ];
        let zero = simd.u32x4_load(&[0u32; 4]);
        let blk_len = simd.u32x4_load(&[32u32; 4]);
        let vflags = simd.u32x4_load(&[fl; 4]);

        // Combine four vector lanes with a scalar message, skipping the zero words.
        while count - idx >= 5 && !matches!(count - idx, 8 | 12) {
            let mut cv = splat_cv8_u32x4(simd, &IV);
            let mut scv = IV;
            let m = load_transpose_4x8(
                simd,
                [
                    &self.inputs[idx],
                    &self.inputs[idx + 1],
                    &self.inputs[idx + 2],
                    &self.inputs[idx + 3],
                ],
            );
            let sm = words_from_le_bytes_32(&self.inputs[idx + 4]);
            compress_5x_hybrid_arm_v9_32b(
                simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags, &mut scv, &sm, 32, fl,
            );
            store_transpose_4x8(simd, &cv, &mut self.outputs[idx..idx + 4]);
            self.outputs[idx + 4] = le_bytes_from_words_32(&scv);
            idx += 5;
        }

        while idx + 4 <= count {
            let mut cv = splat_cv8_u32x4(simd, &IV);
            let m = load_transpose_4x8(
                simd,
                [
                    &self.inputs[idx],
                    &self.inputs[idx + 1],
                    &self.inputs[idx + 2],
                    &self.inputs[idx + 3],
                ],
            );
            compress_4x_arm_v9_32b(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
            store_transpose_4x8(simd, &cv, &mut self.outputs[idx..idx + 4]);
            idx += 4;
        }

        while idx < count {
            self.outputs[idx] = hash_single_chunk_scalar(&IV, &self.inputs[idx], 0, 0, true);
            idx += 1;
        }
    }
}

// The widest compressor hashes two vectors of independent blocks.
pub(super) const BLOCK_GROUP: usize = 2 * MAX_LANES;

// Two four-lane groups can use the full-block loader.
pub(super) const MIN_BLOCKS: usize = 8;

/// Hashes groups of full blocks and returns the first view still to hash.
/// The caller already borrowed the first input, so `rest` starts one slot later.
///
/// ```text
/// input     block  rest[0]  rest[1]  rest[2] ...
/// output      0       1        2        3    ...
/// done = 2   hashed -----|  next     rest[2..]
/// ```
pub(super) struct RawBlocks<'a, 'o, T> {
    /// A worker writes these digests for the caller that supplied the blocks.
    pub handoff: bool,
    pub block: &'a [u8; 64],
    pub rest: &'a [T],
    pub outputs: &'o mut [[u8; 32]],
}

impl<'a, T: AsRef<[u8]>> RawBlocks<'a, '_, T> {
    // The first slot is already borrowed. On a mismatch, finish the prefix
    // before returning the view that starts the next run.
    #[inline(always)]
    fn gather<const N: usize>(
        blocks: &mut [&'a [u8; 64]; N],
        rest: &'a [T],
        out: &mut [[u8; 32]],
    ) -> Result<&'a [T], (usize, &'a [u8])> {
        let (batch, tail) = rest.split_at(out.len() - 1);
        for (i, input) in batch.iter().enumerate() {
            let view = input.as_ref();
            let Ok(next) = view.try_into() else {
                let refs = blocks.map(|block| block.as_slice());
                crate::hash_slices(&refs[..=i], &mut out[..=i]);
                return Err((i + 1, view));
            };
            blocks[i + 1] = next;
        }
        Ok(tail)
    }

    // A partial group repeats valid pointers in inactive lanes. Only the output
    // slice determines how many lanes the caller receives.
    #[inline(always)]
    fn groups<const N: usize>(
        self,
        mut hash: impl FnMut(&[&[u8; 64]; N], &mut [[u8; 32]]),
    ) -> (usize, Option<&'a [u8]>) {
        let mut blocks = [self.block; N];
        let mut rest = self.rest;
        let mut done = 0;
        for out in self.outputs.chunks_mut(N) {
            let tail = match Self::gather(&mut blocks, rest, out) {
                Ok(tail) => tail,
                Err((n, view)) => return (done + n, Some(view)),
            };
            hash(&blocks, out);
            done += out.len();

            // Borrow the next input once, even when it starts a partial group.
            let Some((next, tail)) = tail.split_first() else {
                return (done, None);
            };
            let view = next.as_ref();
            let Ok(next) = view.try_into() else {
                return (done, Some(view));
            };
            blocks[0] = next;
            rest = tail;
        }
        (done, None)
    }
}

// Keep the tail in one stack frame shared by all input types.
#[inline(never)]
fn hash_block_tail<S: X86V4C>(simd: S, blocks: &[&[u8; 64]; MAX_LANES], outputs: &mut [[u8; 32]]) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            // A lone block needs one narrow row. Up to two groups of four rows
            // fit in one pass. Beyond that, use a full vector.
            let flags = CHUNK_START | CHUNK_END | ROOT;
            let n = outputs.len();
            if let [out] = outputs {
                *out = hash_single_chunk_u32x4(simd, &IV, blocks[0], 0, 0, true);
            } else if n <= 8 {
                compress_partial_rows(simd, &IV, &blocks[..n], 64, flags, outputs);
            } else if n == MAX_LANES {
                compress_16_blocks_x86_v4c(simd, &IV, blocks, flags, outputs);
            } else {
                let mut digests = [[0; 32]; MAX_LANES];
                compress_16_blocks_x86_v4c(simd, &IV, blocks, flags, &mut digests);
                outputs.copy_from_slice(&digests[..n]);
            }
        },
    );
}

impl<'a, S: Simd, T: AsRef<[u8]>> Operation<S> for RawBlocks<'a, '_, T> {
    type Output = (usize, Option<&'a [u8]>);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        if S::U32_LANES < 4 {
            return (0, Some(self.block));
        }

        // Gather two eight-lane transposes, including any final four-lane group.
        self.groups::<16>(
            #[inline(always)]
            |inputs, outputs| {
                HashMany64AsRefOp {
                    inputs: &inputs[..outputs.len()],
                    outputs,
                }
                .portable(simd);
            },
        )
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        align_stack_64();

        // Keep the 32-block bounds visible through the transpose. A variable
        // group can make the compiler spill live vectors during compression.
        let mut block = self.block;
        let mut rest = self.rest;
        let mut done = 0;
        for out in self.outputs.as_chunks_mut::<BLOCK_GROUP>().0 {
            let mut blocks = [&[0u8; 64]; BLOCK_GROUP];
            blocks[0] = block;
            let tail = match Self::gather(&mut blocks, rest, out) {
                Ok(tail) => tail,
                Err((n, view)) => return (done + n, Some(view)),
            };
            hash_full_blocks(simd, &blocks, out, self.handoff);
            done += BLOCK_GROUP;

            // Borrow the next input once, even when it starts a partial group.
            let Some((next, tail)) = tail.split_first() else {
                return (done, None);
            };
            let view = next.as_ref();
            let Ok(next) = view.try_into() else {
                return (done, Some(view));
            };
            block = next;
            rest = tail;
        }

        // Finish the remaining blocks without going back through length dispatch.
        let (tail, next) = Self {
            handoff: self.handoff,
            block,
            rest,
            outputs: &mut self.outputs[done..],
        }
        .groups::<MAX_LANES>(|blocks, out| hash_block_tail(simd, blocks, out));
        (done + tail, next)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        // Each half uses eight vector lanes and one scalar lane.
        self.groups::<18>(
            #[inline(always)]
            |inputs, outputs| {
                HashMany64AsRefOp {
                    inputs: &inputs[..outputs.len()],
                    outputs,
                }
                .arm_v9(simd);
            },
        )
    }
}

// Each of the two vectors takes sixteen independent full blocks.
#[inline(always)]
fn hash_full_blocks<S: X86V4C>(
    simd: S,
    blks: &[&[u8; 64]; BLOCK_GROUP],
    out: &mut [[u8; 32]; BLOCK_GROUP],
    handoff: bool,
) {
    // Transpose both vectors into the compression schedule.
    let mut m_ab = Aligned64([0u32; 512]);
    macro_rules! load64 {
        ($idx:literal) => {
            simd.u32_load_le(blks[$idx])
        };
    }

    // The final store inverts this row order in each group of 16.
    //
    //   0  4   8  12
    //   1  5   9  13
    //   2  6  10  14
    //   3  7  11  15
    let ga0 = stage12_group4(simd, load64!(0), load64!(4), load64!(8), load64!(12));
    let ga1 = stage12_group4(simd, load64!(1), load64!(5), load64!(9), load64!(13));
    let ga2 = stage12_group4(simd, load64!(2), load64!(6), load64!(10), load64!(14));
    let ga3 = stage12_group4(simd, load64!(3), load64!(7), load64!(11), load64!(15));
    finish4_store_512::<_, 0, 0>(simd, ga0[0], ga1[0], ga2[0], ga3[0], &mut m_ab.0);
    finish4_store_512::<_, 1, 0>(simd, ga0[1], ga1[1], ga2[1], ga3[1], &mut m_ab.0);
    finish4_store_512::<_, 2, 0>(simd, ga0[2], ga1[2], ga2[2], ga3[2], &mut m_ab.0);
    finish4_store_512::<_, 3, 0>(simd, ga0[3], ga1[3], ga2[3], ga3[3], &mut m_ab.0);
    let gb0 = stage12_group4(simd, load64!(16), load64!(20), load64!(24), load64!(28));
    let gb1 = stage12_group4(simd, load64!(17), load64!(21), load64!(25), load64!(29));
    let gb2 = stage12_group4(simd, load64!(18), load64!(22), load64!(26), load64!(30));
    let gb3 = stage12_group4(simd, load64!(19), load64!(23), load64!(27), load64!(31));
    finish4_store_512::<_, 0, 256>(simd, gb0[0], gb1[0], gb2[0], gb3[0], &mut m_ab.0);
    finish4_store_512::<_, 1, 256>(simd, gb0[1], gb1[1], gb2[1], gb3[1], &mut m_ab.0);
    finish4_store_512::<_, 2, 256>(simd, gb0[2], gb1[2], gb2[2], gb3[2], &mut m_ab.0);
    finish4_store_512::<_, 3, 256>(simd, gb0[3], gb1[3], gb2[3], gb3[3], &mut m_ab.0);

    // The transpose has read every block. Skip the hint when the next view
    // overlaps this one, including runs of references to the same block.
    if handoff {
        let lines = blks.iter().zip(&blks[1..]).filter_map(|(block, next)| {
            let distance = block.as_ptr().addr().abs_diff(next.as_ptr().addr());
            (distance >= crate::BLOCK_LEN).then_some(&block[0])
        });
        simd.demote_lines(lines);
    }

    // Store the digests in the original message order.
    let (cv_a, cv_b) = compress_vec_2x_64b_root(simd, &m_ab.0);
    store_transpose_16x8_permuted(simd, &cv_a, out[0..16].as_flattened_mut());
    store_transpose_16x8_permuted(simd, &cv_b, out[16..32].as_flattened_mut());

    // Hint once per 64 bytes. The output can start partway through a cache line.
    if handoff {
        simd.demote_lines(out.as_chunks::<2>().0.iter().map(|pair| &pair[0][0]));
    }
}

struct HashMany64AsRefOp<'a, T: AsRef<[u8]>> {
    inputs: &'a [T],
    outputs: &'a mut [[u8; 32]],
}

impl<S: Simd, T: AsRef<[u8]>> Operation<S> for HashMany64AsRefOp<'_, T> {
    type Output = usize;

    #[inline(always)]
    fn portable(self, simd: S) -> usize {
        let len = self.inputs.len().min(self.outputs.len());
        let fl = CHUNK_START | CHUNK_END | ROOT;
        let mut idx = 0usize;

        if S::U32_LANES == 8 {
            let mut m_buf = Aligned64([0u32; 128]);
            // Inactive lanes keep a valid block. Only live digests reach the caller.
            let mut blocks = [&[0_u8; 64]; 8];
            for (inp, dst) in self.inputs[..len]
                .chunks(8)
                .zip(self.outputs[..len].chunks_mut(8))
            {
                if inp.len() == 1 {
                    break;
                }
                for (block, view) in blocks.iter_mut().zip(inp) {
                    let Ok(m) = view.as_ref().try_into() else {
                        return idx;
                    };
                    *block = m;
                }
                load_transpose_8x16_into(simd, blocks, &mut m_buf.0);
                let mut cv = splat_cv8(simd, &IV);
                let iv = [cv[0], cv[1], cv[2], cv[3]];
                let z = simd.u32_splat(0);
                compress_vec_mem_8(
                    simd,
                    &mut cv,
                    &iv,
                    keep_in_mem(&m_buf.0),
                    z,
                    z,
                    simd.u32_splat(64),
                    simd.u32_splat(fl),
                );
                if dst.len() == 8 {
                    store_transpose_8x8_portable(simd, &cv, dst);
                } else {
                    let mut tail = [[0; 32]; 8];
                    store_transpose_8x8_portable(simd, &cv, &mut tail);
                    dst.copy_from_slice(&tail[..dst.len()]);
                }
                idx += dst.len();
            }
        }

        if S::U32_LANES == 4 && idx + 4 <= len {
            let mut m_buf = Aligned64([0u32; 64]);
            let in_groups = self.inputs[idx..len].as_chunks::<4>().0;
            let out_groups = self.outputs[idx..len].as_chunks_mut::<4>().0;
            for (inp, dst) in in_groups.iter().zip(out_groups.iter_mut()) {
                let (Ok(b0), Ok(b1), Ok(b2), Ok(b3)) = (
                    <&[u8; 64]>::try_from(inp[0].as_ref()),
                    <&[u8; 64]>::try_from(inp[1].as_ref()),
                    <&[u8; 64]>::try_from(inp[2].as_ref()),
                    <&[u8; 64]>::try_from(inp[3].as_ref()),
                ) else {
                    break;
                };
                load_transpose_4x16_into(simd, [b0, b1, b2, b3], &mut m_buf.0);
                let iv_ref = &IV;
                let mut cv = splat_cv8_u32x4(simd, iv_ref);
                let iv = [
                    simd.u32x4_load(&[iv_ref[0]; 4]),
                    simd.u32x4_load(&[iv_ref[1]; 4]),
                    simd.u32x4_load(&[iv_ref[2]; 4]),
                    simd.u32x4_load(&[iv_ref[3]; 4]),
                ];
                let zero = simd.u32x4_load(&[0u32; 4]);
                compress_4x_u32x4_mem(
                    simd,
                    &mut cv,
                    &iv,
                    keep_in_mem(&m_buf.0),
                    zero,
                    zero,
                    simd.u32x4_load(&[64u32; 4]),
                    simd.u32x4_load(&[fl; 4]),
                );
                store_transpose_4x8(simd, &cv, dst);
                idx += 4;
            }
        }

        // Two final blocks can use the pair kernel before a possible singleton.
        if S::U32_LANES == 4
            && idx + 2 <= len
            && let (Ok(left), Ok(right)) = (
                self.inputs[idx].as_ref().try_into(),
                self.inputs[idx + 1].as_ref().try_into(),
            )
        {
            (self.outputs[idx], self.outputs[idx + 1]) = simd.execute(HashPair1BlockOp {
                left,
                right,
                left_len: 64,
                right_len: 64,
            });
            idx += 2;
        }
        while idx < len {
            let Ok(block) = self.inputs[idx].as_ref().try_into() else {
                break;
            };
            self.outputs[idx] = simd.execute(crate::compress::CompressBlock64RootOp { block });
            idx += 1;
        }
        idx
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> usize
    where
        S: X86V4C,
    {
        let len = self.inputs.len().min(self.outputs.len());
        let in_groups = self.inputs[..len].as_chunks::<32>().0;
        let out_groups = self.outputs[..len].as_chunks_mut::<32>().0;
        let mut done = 0usize;
        for (inp, out) in in_groups.iter().zip(out_groups.iter_mut()) {
            let mut blks: [&[u8; 64]; 32] = [&[0u8; 64]; 32];
            let mut all_64 = true;
            for (dst, src) in blks.iter_mut().zip(inp.iter()) {
                match <&[u8; 64]>::try_from(src.as_ref()) {
                    Ok(b) => *dst = b,
                    Err(_) => {
                        all_64 = false;
                        break;
                    }
                }
            }
            if !all_64 {
                break;
            }
            hash_full_blocks(simd, &blks, out, false);
            done += 32;
        }
        done
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> usize
    where
        S: ArmV9,
    {
        let len = self.inputs.len().min(self.outputs.len());
        let fl = CHUNK_START | CHUNK_END | ROOT;
        let mut idx = 0usize;
        while idx + 9 <= len {
            let (Ok(b0), Ok(b1), Ok(b2), Ok(b3), Ok(b4), Ok(b5), Ok(b6), Ok(b7), Ok(b8)) = (
                <&[u8; 64]>::try_from(self.inputs[idx].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 1].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 2].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 3].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 4].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 5].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 6].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 7].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 8].as_ref()),
            ) else {
                break;
            };
            let mut m_ab = Aligned16([0u32; 128]);
            let m_a = load_transpose_4x16(simd, [b0, b1, b2, b3]);
            for w in 0..16 {
                simd.u32x4_store(m_a[w], &mut m_ab.0[w * 4..(w + 1) * 4]);
            }
            let m_b = load_transpose_4x16(simd, [b4, b5, b6, b7]);
            for w in 0..16 {
                simd.u32x4_store(m_b[w], &mut m_ab.0[64 + w * 4..68 + w * 4]);
            }
            let mut scv = IV;
            let sm = words_from_le_bytes_64(b8);
            let key_ref = no_hoist(&IV);
            let mut cv_a = splat_cv8_u32x4(simd, key_ref);
            let mut cv_b = splat_cv8_u32x4(simd, key_ref);
            let iv_ref = no_hoist(&IV);
            let iv = [
                simd.u32x4_load(&[iv_ref[0]; 4]),
                simd.u32x4_load(&[iv_ref[1]; 4]),
                simd.u32x4_load(&[iv_ref[2]; 4]),
                simd.u32x4_load(&[iv_ref[3]; 4]),
            ];
            let m_ab_mem = keep_in_mem(&m_ab.0);
            compress_9x_hybrid_arm_v9(
                simd,
                &mut cv_a,
                &mut cv_b,
                &iv,
                m_ab_mem,
                simd.u32x4_load(&[no_hoist(0u32); 4]),
                simd.u32x4_load(&[no_hoist(64u32); 4]),
                simd.u32x4_load(&[no_hoist(fl); 4]),
                &mut scv,
                keep_in_mem(&sm),
                64,
                fl,
            );
            store_transpose_4x8(simd, &cv_a, &mut self.outputs[idx..idx + 4]);
            store_transpose_4x8(simd, &cv_b, &mut self.outputs[idx + 4..idx + 8]);
            self.outputs[idx + 8] = le_bytes_from_words_32(&scv);
            idx += 9;
        }
        let iv = [
            simd.u32x4_load(&[IV[0]; 4]),
            simd.u32x4_load(&[IV[1]; 4]),
            simd.u32x4_load(&[IV[2]; 4]),
            simd.u32x4_load(&[IV[3]; 4]),
        ];
        let zero = simd.u32x4_load(&[0u32; 4]);
        let blk_len = simd.u32x4_load(&[64u32; 4]);
        let vflags = simd.u32x4_load(&[fl; 4]);
        while idx + 4 <= len {
            let (Ok(b0), Ok(b1), Ok(b2), Ok(b3)) = (
                <&[u8; 64]>::try_from(self.inputs[idx].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 1].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 2].as_ref()),
                <&[u8; 64]>::try_from(self.inputs[idx + 3].as_ref()),
            ) else {
                break;
            };
            let mut cv = splat_cv8_u32x4(simd, &IV);
            let m = load_transpose_4x16(simd, [b0, b1, b2, b3]);
            if idx + 5 <= len
                && !matches!(len - idx, 8 | 12)
                && let Ok(b4) = <&[u8; 64]>::try_from(self.inputs[idx + 4].as_ref())
            {
                let mut scv = IV;
                let sm = words_from_le_bytes_64(b4);
                compress_5x_hybrid_arm_v9::<_, true>(
                    simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags, &mut scv, &sm, 0, 64, fl,
                );
                store_transpose_4x8(simd, &cv, &mut self.outputs[idx..idx + 4]);
                self.outputs[idx + 4] = le_bytes_from_words_32(&scv);
                idx += 5;
            } else {
                compress_4x_arm_v9(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
                store_transpose_4x8(simd, &cv, &mut self.outputs[idx..idx + 4]);
                idx += 4;
            }
        }

        if idx + 2 <= len
            && let (Ok(left), Ok(right)) = (
                self.inputs[idx].as_ref().try_into(),
                self.inputs[idx + 1].as_ref().try_into(),
            )
        {
            let pair = HashPair1BlockOp {
                left,
                right,
                left_len: 64,
                right_len: 64,
            };
            (self.outputs[idx], self.outputs[idx + 1]) = pair.arm_v9(simd);
            idx += 2;
        }

        // Finish the leading run one block at a time.
        while idx < len {
            let Ok(blk): Result<&[u8; 64], _> = self.inputs[idx].as_ref().try_into() else {
                break;
            };
            self.outputs[idx] = le_bytes_from_words_32(&compress_cv_scalar(&IV, blk, 0, 64, fl));
            idx += 1;
        }
        idx
    }
}

/// Batched independent 64-byte root hashing directly over generic slices.
///
/// Processes a leading run of 64-byte elements and returns the number completed.
pub(crate) fn hash_many_64_as_ref<T: AsRef<[u8]>>(inputs: &[T], outputs: &mut [[u8; 32]]) -> usize {
    debug_assert_eq!(inputs.len(), outputs.len());
    dispatch(HashMany64AsRefOp { inputs, outputs })
}

/// Reserve exact four-chunk messages and full vectors of chunks for their own kernels.
#[inline]
pub(super) const fn independent_tree_len(len: usize) -> bool {
    len > crate::CHUNK_LEN && len < MAX_LANES * crate::CHUNK_LEN && len != 4 * crate::CHUNK_LEN
}

/// A vector of equal-length trees uses the same chunk counter and flags in every lane.
///
/// The stack holds one left subtree per set bit in the number of completed chunks.
/// The final chunk folds every pending subtree, with the root flag on the last merge.
///
/// ```text
///     chunk    0       1       2       3       4
///              +---+---+       +---+---+       |
///                  +-------+-------+           |
///                          +---------root------+
/// ```
#[inline(always)]
fn tree_roots<V: Copy>(
    len: usize,
    key: [V; 8],
    mut load: impl FnMut(usize, usize) -> [V; 16],
    mut compress: impl FnMut(&mut [V; 8], &[V; 16], u32, u32, u32),
) -> [V; 8] {
    #[cfg(test)]
    crate::tests::record(crate::tests::Kernel::IndependentTrees);

    // At most fifteen chunks precede the final one, so four left children suffice.
    const LEVELS: usize = MAX_LANES.ilog2() as usize;
    let chunks = len.div_ceil(crate::CHUNK_LEN);
    debug_assert!((2..=MAX_LANES).contains(&chunks));
    let mut left = [key; LEVELS];
    let mut depth = 0;
    for chunk in 0..chunks {
        // Compress the chunk in every lane, including its final partial block.
        let base = chunk * crate::CHUNK_LEN;
        let bytes = (len - base).min(crate::CHUNK_LEN);
        let mut cv = key;
        for offset in (0..bytes).step_by(crate::BLOCK_LEN) {
            let n = (bytes - offset).min(crate::BLOCK_LEN);
            let flags = if offset == 0 { CHUNK_START } else { 0 }
                | if offset + n == bytes { CHUNK_END } else { 0 };
            let block = load(base + offset, n);
            compress(&mut cv, &block, chunk as u32, n as u32, flags);
        }

        // Merge complete pairs first. The right edge also absorbs any larger left subtrees.
        let last = chunk + 1 == chunks;
        let merges = if last {
            depth
        } else {
            (chunk + 1).trailing_zeros() as usize
        };
        for _ in 0..merges {
            depth -= 1;
            let mut block = [key[0]; 16];
            block[..8].copy_from_slice(&left[depth]);
            block[8..].copy_from_slice(&cv);
            cv = key;
            let flags = PARENT | if last && depth == 0 { ROOT } else { 0 };
            compress(&mut cv, &block, 0, crate::BLOCK_LEN as u32, flags);
        }
        if last {
            return cv;
        }
        left[depth] = cv;
        depth += 1;
    }
    unreachable!()
}

/// One vector can hold several complete trees when too few inputs remain to fill it.
///
/// ```text
/// message    A    B    C
/// lanes      A0 B0 C0 | A1 B1 C1 | A2 B2 C2
/// parents    A01 B01 C01         | A2 B2 C2
/// roots      A012 B012 C012
/// ```
#[inline(never)]
fn packed_trees<S: X86V4C>(simd: S, inputs: &[&[u8]], outputs: &mut [[u8; 32]]) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            // Each column contains the same chunk index from every message.
            let count = inputs.len();
            let len = inputs[0].len();
            let last = (len - 1) / crate::CHUNK_LEN;
            let end = (len - 1) % crate::CHUNK_LEN / crate::BLOCK_LEN;
            let n = (len - 1) % crate::BLOCK_LEN + 1;
            let mut rows = [inputs[0]; 16];
            let mut counters = [0; 16];
            let mut mask = [0; 16];
            for chunk in 0..=last {
                for (i, message) in inputs.iter().enumerate() {
                    let lane = chunk * count + i;
                    rows[lane] = &message[chunk * crate::CHUNK_LEN..];
                    counters[lane] = chunk as u32;
                    if chunk == last {
                        mask[lane] = u32::MAX;
                    }
                }
            }

            // Save the final column at its own end block. Reuse a complete chunk
            // for subsequent loads in those lanes.
            let key = splat_cv8(simd, &IV);
            let iv = [key[0], key[1], key[2], key[3]];
            let zero = simd.u32_splat(0);
            let counter = simd.u32_load(&counters);
            let mask = simd.u32_load(&mask);
            let mut cv = key;
            let mut saved = cv;
            let full = simd.u32_splat(64);
            for b in 0..16 {
                let offset = 64 * b;
                let mut size = full;
                let flags = if b == 0 {
                    CHUNK_START
                } else if b == 15 {
                    CHUNK_END
                } else {
                    0
                };
                let mut tags = simd.u32_splat(flags);
                let block = if b == end {
                    let mut block = [zero; 16];
                    for (word, row) in block.iter_mut().zip(&rows) {
                        let slice = &row[offset..row.len().min(offset + 64)];
                        *word = simd.u8_as_u32(simd.u8_load_partial(slice));
                    }
                    rows[last * count..(last + 1) * count].fill(inputs[0]);
                    size = simd.u32_select(mask, simd.u32_splat(n as u32), full);
                    tags = simd.u32_select(mask, simd.u32_splat(flags | CHUNK_END), tags);
                    block
                } else {
                    load_16_slices_64(simd, &rows, offset)
                };
                let m = transpose_16x16(simd, block);
                compress_vec(simd, &mut cv, &iv, &m, counter, zero, size, tags);
                if b == end {
                    saved = cv;
                }
            }
            for i in 0..8 {
                cv[i] = simd.u32_select(mask, saved[i], cv[i]);
            }

            // Pair neighboring columns. An unpaired right edge skips this level.
            let mut columns = last + 1;
            while columns > 1 {
                let pairs = columns / 2;
                let mut index = [0; 16];
                for j in 0..pairs {
                    for i in 0..count {
                        index[j * count + i] = (2 * j * count + i) as u32;
                    }
                }
                let left = simd.u32_load(&index);
                let right = simd.u32_add(left, simd.u32_splat(count as u32));
                let mut m = [zero; 16];
                for i in 0..8 {
                    m[i] = simd.u32_permute(cv[i], left);
                    m[i + 8] = simd.u32_permute(cv[i], right);
                }
                let flags = PARENT | if columns == 2 { ROOT } else { 0 };
                let mut parent = key;
                compress_vec(
                    simd,
                    &mut parent,
                    &iv,
                    &m,
                    zero,
                    zero,
                    full,
                    simd.u32_splat(flags),
                );
                if columns % 2 == 1 {
                    let mut select = core::array::from_fn::<_, 16, _>(|i| i as u32);
                    for i in 0..count {
                        select[pairs * count + i] = (16 + 2 * pairs * count + i) as u32;
                    }
                    let select = simd.u32_load(&select);
                    for i in 0..8 {
                        parent[i] = simd.u32_permute2(parent[i], cv[i], select);
                    }
                }
                cv = parent;
                columns = columns.div_ceil(2);
            }

            // The first column now holds the roots in message order.
            let mut roots = [[0; 32]; 16];
            store_transpose_16x8(simd, &cv, roots.as_flattened_mut());
            outputs.copy_from_slice(&roots[..count]);
        },
    );
}

/// Four two-chunk trees fit in two groups of four 128-bit rows.
/// The second group stops when its shorter chunks end.
#[inline(always)]
fn two_chunk_rows<S: X86V4C>(simd: S, inputs: &[&[u8]], outputs: &mut [[u8; 32]]) {
    let len = inputs[0].len();
    let first = simd.u32_broadcast_u32x4(simd.u32x4_load(&IV));
    let second = simd.u32_broadcast_u32x4(simd.u32x4_load(&IV[4..]));
    let (mut a, mut b, mut c, mut d) = (first, second, first, second);
    let seven = no_hoist(7);
    let mut messages = [inputs[0]; 4];
    messages[..inputs.len()].copy_from_slice(inputs);

    // Compress each chunk at its own counter and mark both ends independently.
    for offset in (0..crate::CHUNK_LEN).step_by(crate::BLOCK_LEN) {
        let start = if offset == 0 { CHUNK_START } else { 0 };
        let left = messages.map(
            #[inline(always)]
            |m| simd.u32_load_le(&m[offset..]),
        );
        let left = blocks_to_rows(simd, left);
        let flags = start
            | if offset + crate::BLOCK_LEN == crate::CHUNK_LEN {
                CHUNK_END
            } else {
                0
            };
        let info = broadcast_quad_zmm(simd, &[0, 0, 64, flags]);
        let pos = offset + crate::CHUNK_LEN;
        if pos < len {
            let n = (len - pos).min(64);
            let flags = start | if pos + n == len { CHUNK_END } else { 0 };
            let tail = broadcast_quad_zmm(simd, &[1, 0, n as u32, flags]);
            let right = messages.map(
                #[inline(always)]
                |m| simd.u8_as_u32(simd.u8_load_partial(&m[pos..pos + n])),
            );
            let right = blocks_to_rows(simd, right);
            (a, b, c, d) = compress_8_rowwise_zmm(simd, a, b, c, d, first, info, tail, left, right);
        } else {
            (a, b) = compress_4_rowwise_zmm(simd, a, b, first, info, left, seven);
        }
    }

    // Each row holds a left child in (a, b) and its right child in (c, d).
    let block = pack_msg_rowwise_zmm(simd, a, b, c, d);
    let flags = broadcast_quad_zmm(simd, &[0, 0, 64, PARENT | ROOT]);
    let (lo, hi) = compress_4_rowwise_zmm(simd, first, second, first, flags, block, seven);
    let mut roots = [[0; 32]; 4];
    store_four_digests(simd, lo, hi, roots.as_flattened_mut());
    outputs.copy_from_slice(&roots[..outputs.len()]);
}

#[inline(always)]
fn transpose_slices<S: X86V4C>(simd: S, inputs: &[&[u8]], offset: usize, n: usize) -> [S::U32; 16] {
    let rows = if n == 64 {
        load_16_slices_64(simd, inputs, offset)
    } else {
        core::array::from_fn(|i| {
            simd.u8_as_u32(simd.u8_load_partial(&inputs[i][offset..offset + n]))
        })
    };
    transpose_16x16(simd, rows)
}

#[inline(never)]
fn tree_pairs_32<S: X86V4C>(simd: S, inputs: &[&[u8]; 32], outputs: &mut [[u8; 32]; 32]) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            let key = splat_cv8(simd, &IV);
            let zero = simd.u32_splat(0);
            let mut m = Aligned64([0u32; 512]);

            // Interleave the two groups of independent trees through the root.
            let cv = tree_roots(
                inputs[0].len(),
                key.map(|v| [v, v]),
                #[inline(always)]
                |off, n| {
                    let a = transpose_slices(simd, &inputs[..16], off, n);
                    let b = transpose_slices(simd, &inputs[16..], off, n);
                    core::array::from_fn(|i| [a[i], b[i]])
                },
                #[inline(always)]
                |cv, block, counter, n, flags| {
                    // The two-vector compressor reads transposed words from memory.
                    let mut a = cv.map(|x| x[0]);
                    let mut b = cv.map(|x| x[1]);
                    for (i, w) in block.iter().enumerate() {
                        simd.u32_store(w[0], &mut m.0[i * 16..i * 16 + 16]);
                        simd.u32_store(w[1], &mut m.0[256 + i * 16..256 + i * 16 + 16]);
                    }
                    let t = simd.u32_splat(counter);
                    compress_vec_2x(simd, &mut a, &mut b, &m.0, t, zero, t, zero, n, flags);
                    *cv = core::array::from_fn(|i| [a[i], b[i]]);
                },
            );

            // Return each half to the original message order.
            store_transpose_16x8(simd, &cv.map(|x| x[0]), outputs[..16].as_flattened_mut());
            store_transpose_16x8(simd, &cv.map(|x| x[1]), outputs[16..].as_flattened_mut());
        },
    )
}

/// A run of equal-length messages satisfying [independent_tree_len], with one output per input.
pub(super) struct Trees<'a> {
    pub inputs: &'a [&'a [u8]],
    pub outputs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for Trees<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, _: S) {
        crate::hash_each(self.inputs, self.outputs);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // Keep full pairs of vectors together, then choose a layout for the tail.
        let len = self.inputs[0].len();
        let chunks = len.div_ceil(crate::CHUNK_LEN);
        let (groups, tail) = self.inputs.as_chunks::<32>();
        let (outputs, rest) = self.outputs.as_chunks_mut::<32>();
        for (src, dst) in groups.iter().zip(outputs) {
            tree_pairs_32(simd, src, dst);
        }

        // Use rows for a few two-chunk messages, then pack chunks or trees into lanes.
        for (src, dst) in tail.chunks(16).zip(rest.chunks_mut(16)) {
            let count = src.len();
            if chunks == 2 && (2..=4).contains(&count) {
                two_chunk_rows(simd, src, dst);
                continue;
            }

            // Packing chunks saves passes on short runs. Once only one tree fits,
            // prefer a vector of independent trees at three quarters occupancy.
            const DENSE: usize = 3 * MAX_LANES / 4;
            let width = MAX_LANES / chunks;
            if (width > 1 && count.div_ceil(width) < chunks) || (width == 1 && count < DENSE) {
                for (batch, out) in src.chunks(width).zip(dst.chunks_mut(width)) {
                    // One or two sparse trees fit the narrower row kernels.
                    if batch.len() >= 3 || batch.len() * chunks >= DENSE {
                        packed_trees(simd, batch, out);
                    } else {
                        crate::hash_each(batch, out);
                    }
                }
                continue;
            }

            // Each remaining lane follows one message through its entire tree.
            let mut refs = [src[0]; 16];
            refs[..count].copy_from_slice(src);
            let key = splat_cv8(simd, &IV);
            let iv = [key[0], key[1], key[2], key[3]];
            let zero = simd.u32_splat(0);
            let cv = tree_roots(
                len,
                key,
                #[inline(always)]
                |offset, n| transpose_slices(simd, &refs, offset, n),
                #[inline(always)]
                |cv, block, counter, n, flags| {
                    compress_vec(
                        simd,
                        cv,
                        &iv,
                        block,
                        simd.u32_splat(counter),
                        zero,
                        simd.u32_splat(n),
                        simd.u32_splat(flags),
                    );
                },
            );
            let mut roots = [[0; 32]; 16];
            store_transpose_16x8(simd, &cv, roots.as_flattened_mut());
            dst.copy_from_slice(&roots[..count]);
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        // Complete the group with valid inputs and store only live results.
        let len = self.inputs[0].len();
        for (src, dst) in self.inputs.chunks(4).zip(self.outputs.chunks_mut(4)) {
            if src.len() < len.div_ceil(crate::CHUNK_LEN).min(4) {
                crate::hash_each(src, dst);
                continue;
            }
            let mut refs = [src[0]; 4];
            refs[..src.len()].copy_from_slice(src);
            let key = splat_cv8_u32x4(simd, &IV);
            let iv = [key[0], key[1], key[2], key[3]];
            let zero = simd.u32x4_load(&[0; 4]);
            let cv = tree_roots(
                len,
                key,
                #[inline(always)]
                |offset, n| {
                    if n == crate::BLOCK_LEN {
                        let blocks = refs.map(
                            #[inline(always)]
                            |m| m[offset..offset + 64].try_into().unwrap(),
                        );
                        load_transpose_4x16(simd, blocks)
                    } else {
                        let mut tmp = [[0u8; 64]; 4];
                        for (dst, m) in tmp.iter_mut().zip(refs) {
                            dst[..n].copy_from_slice(&m[offset..offset + n]);
                        }
                        load_transpose_4x16(simd, tmp.each_ref())
                    }
                },
                #[inline(always)]
                |cv, block, counter, n, flags| {
                    compress_4x_arm_v9(
                        simd,
                        cv,
                        &iv,
                        block,
                        simd.u32x4_load(&[counter; 4]),
                        zero,
                        simd.u32x4_load(&[n; 4]),
                        simd.u32x4_load(&[flags; 4]),
                    );
                },
            );
            let mut roots = [[0; 32]; 4];
            store_transpose_4x8(simd, &cv, &mut roots);
            dst.copy_from_slice(&roots[..dst.len()]);
        }
    }
}

/// Two vectors of sixteen chunks hold eight independent four-chunk trees.
const FOUR_CHUNK_WIDTH: usize = 8;

/// Messages per kernel group. Other lengths use the ordinary single-chunk or subtree plan.
pub(super) struct BatchWidth(pub usize);

impl<S: Simd> Operation<S> for BatchWidth {
    type Output = Option<NonZeroUsize>;

    #[inline(always)]
    fn portable(self, _: S) -> Self::Output {
        if self.0 == crate::BLOCK_LEN && S::U32_LANES >= 4 {
            NonZeroUsize::new(S::U32_LANES)
        } else {
            None
        }
    }

    #[inline(always)]
    fn x86_v4c(self, _: S) -> Self::Output
    where
        S: X86V4C,
    {
        if self.0 == crate::BLOCK_LEN {
            NonZeroUsize::new(BLOCK_GROUP)
        } else if self.0 == 4 * crate::CHUNK_LEN {
            NonZeroUsize::new(FOUR_CHUNK_WIDTH)
        } else {
            independent_tree_len(self.0).then_some(NonZeroUsize::MIN)
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        if independent_tree_len(self.0) {
            return Some(NonZeroUsize::MIN);
        }
        self.portable(simd)
    }
}

struct HashMany4kAsRefOp<'a, T: AsRef<[u8]>> {
    inputs: &'a [T],
    outputs: &'a mut [[u8; 32]],
}

impl<S: Simd, T: AsRef<[u8]>> Operation<S> for HashMany4kAsRefOp<'_, T> {
    type Output = usize;

    #[inline(always)]
    fn portable(self, _simd: S) -> usize {
        0
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> usize
    where
        S: X86V4C,
    {
        /// Four chunk counters per 4 KiB message, repeated across four messages.
        const T_LO_4K: [u32; 16] = [0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3];

        /// All chunk counters within one message fit in the low word.
        const T_HI_4K: [u32; 16] = [0u32; 16];

        let len = self.inputs.len().min(self.outputs.len());
        let mut m_ab = Aligned64([0u32; 512]);
        let mut pairs16_buf = Aligned64([0u32; 256]);
        let key0_z = broadcast_quad_zmm(simd, &[IV[0], IV[1], IV[2], IV[3]]);
        let key1_z = broadcast_quad_zmm(simd, &[IV[4], IV[5], IV[6], IV[7]]);
        let r3_root = broadcast_quad_zmm(simd, &[0, 0, 64, PARENT | ROOT]);
        let mut done = 0usize;
        while len - done >= 2 {
            // Each message has its own tree. Unused lanes can read zeros without
            // affecting any digest in a short group.
            let mut group = [&[0u8; 4096]; FOUR_CHUNK_WIDTH];
            let mut count = 0;
            for (slot, input) in group.iter_mut().zip(&self.inputs[done..len]) {
                let Ok(message) = input.as_ref().try_into() else {
                    break;
                };
                *slot = message;
                count += 1;
            }
            if count < 2 {
                break;
            }
            let [m0, m1, m2, m3, m4, m5, m6, m7] = group;
            let mut cv_a = splat_cv8(simd, no_hoist(&IV));
            let mut cv_b = cv_a;
            for b in 0..16 {
                let boff = b * 64;
                let ga0 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m0[boff..boff + 64]),
                    simd.u32_load_le(&m0[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m0[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m0[3072 + boff..3136 + boff]),
                );
                let ga1 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m1[boff..boff + 64]),
                    simd.u32_load_le(&m1[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m1[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m1[3072 + boff..3136 + boff]),
                );
                let ga2 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m2[boff..boff + 64]),
                    simd.u32_load_le(&m2[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m2[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m2[3072 + boff..3136 + boff]),
                );
                let ga3 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m3[boff..boff + 64]),
                    simd.u32_load_le(&m3[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m3[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m3[3072 + boff..3136 + boff]),
                );
                finish4_store_512::<_, 0, 0>(simd, ga0[0], ga1[0], ga2[0], ga3[0], &mut m_ab.0);
                finish4_store_512::<_, 1, 0>(simd, ga0[1], ga1[1], ga2[1], ga3[1], &mut m_ab.0);
                finish4_store_512::<_, 2, 0>(simd, ga0[2], ga1[2], ga2[2], ga3[2], &mut m_ab.0);
                finish4_store_512::<_, 3, 0>(simd, ga0[3], ga1[3], ga2[3], ga3[3], &mut m_ab.0);
                let gb0 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m4[boff..boff + 64]),
                    simd.u32_load_le(&m4[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m4[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m4[3072 + boff..3136 + boff]),
                );
                let gb1 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m5[boff..boff + 64]),
                    simd.u32_load_le(&m5[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m5[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m5[3072 + boff..3136 + boff]),
                );
                let gb2 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m6[boff..boff + 64]),
                    simd.u32_load_le(&m6[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m6[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m6[3072 + boff..3136 + boff]),
                );
                let gb3 = stage12_group4(
                    simd,
                    simd.u32_load_le(&m7[boff..boff + 64]),
                    simd.u32_load_le(&m7[1024 + boff..1088 + boff]),
                    simd.u32_load_le(&m7[2048 + boff..2112 + boff]),
                    simd.u32_load_le(&m7[3072 + boff..3136 + boff]),
                );
                finish4_store_512::<_, 0, 256>(simd, gb0[0], gb1[0], gb2[0], gb3[0], &mut m_ab.0);
                finish4_store_512::<_, 1, 256>(simd, gb0[1], gb1[1], gb2[1], gb3[1], &mut m_ab.0);
                finish4_store_512::<_, 2, 256>(simd, gb0[2], gb1[2], gb2[2], gb3[2], &mut m_ab.0);
                finish4_store_512::<_, 3, 256>(simd, gb0[3], gb1[3], gb2[3], gb3[3], &mut m_ab.0);
                let cf = if b == 0 {
                    CHUNK_START
                } else if b == 15 {
                    CHUNK_END
                } else {
                    0
                };
                compress_vec_2x_rolled(
                    simd, &mut cv_a, &mut cv_b, &m_ab.0, &T_LO_4K, &T_HI_4K, &T_LO_4K, &T_HI_4K,
                    64u32, cf,
                );
            }
            let pairs16 = pack_32_cvs_to_16_pairs(simd, &cv_a, &cv_b);
            for w in 0..16 {
                simd.u32_store(pairs16[w], &mut pairs16_buf.0[w * 16..(w + 1) * 16]);
            }
            let mut p_cv = splat_cv8(simd, no_hoist(&IV));
            let iv_ref = no_hoist(&IV);
            let iv = [
                simd.u32_splat(iv_ref[0]),
                simd.u32_splat(iv_ref[1]),
                simd.u32_splat(iv_ref[2]),
                simd.u32_splat(iv_ref[3]),
            ];
            let zero = simd.u32_splat(0u32);
            compress_vec_mem(
                simd,
                &mut p_cv,
                &iv,
                keep_in_mem(&pairs16_buf.0),
                zero,
                zero,
                simd.u32_splat(64u32),
                simd.u32_splat(PARENT),
            );
            let mut p_cvs = [[0u8; 32]; 16];
            store_transpose_16x8(simd, &p_cv, p_cvs.as_flattened_mut());
            let root_pairs = p_cvs.as_flattened().as_chunks::<64>().0;
            let ba = load_4_blocks_rowwise_zmm(
                simd,
                &root_pairs[0],
                &root_pairs[2],
                &root_pairs[4],
                &root_pairs[6],
            );
            let bb = load_4_blocks_rowwise_zmm(
                simd,
                &root_pairs[1],
                &root_pairs[3],
                &root_pairs[5],
                &root_pairs[7],
            );
            let (ra0, ra1, rb0, rb1) = compress_8_rowwise_zmm(
                simd, key0_z, key1_z, key0_z, key1_z, key0_z, r3_root, r3_root, ba, bb,
            );

            // Full groups go straight to the output. A short group can only
            // write the roots for the inputs it consumed.
            let dst = &mut self.outputs[done..done + count];
            let mut partial = [[0u8; 32]; FOUR_CHUNK_WIDTH];
            let out = if count == FOUR_CHUNK_WIDTH {
                dst.as_flattened_mut()
            } else {
                partial.as_flattened_mut()
            };
            store_four_digests(simd, ra0, ra1, &mut out[..128]);
            store_four_digests(simd, rb0, rb1, &mut out[128..]);
            if count < FOUR_CHUNK_WIDTH {
                dst.copy_from_slice(&partial[..count]);
            }
            done += count;
        }
        done
    }
}

/// Batched independent 4 KiB root hashing directly over generic slices.
pub(crate) fn hash_many_4k_as_ref<T: AsRef<[u8]>>(inputs: &[T], outputs: &mut [[u8; 32]]) -> usize {
    debug_assert_eq!(inputs.len(), outputs.len());
    dispatch(HashMany4kAsRefOp { inputs, outputs })
}

#[inline(always)]
fn load_2_blocks_rowwise_zmm<S: X86V4C>(simd: S, left: &[u8; 64], right: &[u8; 64]) -> [S::U32; 4] {
    let zl = simd.u32_load_le(left);
    let zr = simd.u32_load_le(right);
    let m0 = simd.u32_shuffle_groups::<0x00>(zl, zr);
    let m1 = simd.u32_shuffle_groups::<0x55>(zl, zr);
    let m2 = simd.u32_shuffle_groups::<0xAA>(zl, zr);
    let m3 = simd.u32_shuffle_groups::<0xFF>(zl, zr);
    pack_msg_rowwise_zmm(simd, m0, m1, m2, m3)
}

#[inline(always)]
fn extract_pair_from_zmm<S: X86V4C>(simd: S, o0: S::U32, o1: S::U32) -> ([u8; 32], [u8; 32]) {
    let lo = simd.u32_shuffle_groups::<0x00>(o0, o1);
    let hi = simd.u32_shuffle_groups::<0xAA>(o0, o1);
    let pair = simd.u32_shuffle_groups::<0x88>(lo, hi);
    let mut buf = Aligned64([0u8; 64]);
    simd.u32_store_le(pair, &mut buf.0);
    let mut out_l = [0u8; 32];
    let mut out_r = [0u8; 32];
    out_l.copy_from_slice(&buf.0[0..32]);
    out_r.copy_from_slice(&buf.0[32..64]);
    (out_l, out_r)
}

struct HashPair1BlockOp<'a> {
    left: &'a [u8; 64],
    right: &'a [u8; 64],
    left_len: u32,
    right_len: u32,
}

impl<S: Simd> Operation<S> for HashPair1BlockOp<'_> {
    type Output = ([u8; 32], [u8; 32]);

    #[inline(always)]
    fn portable(self, simd: S) -> ([u8; 32], [u8; 32]) {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let iv1 = simd.u32x4_load(&IV[4..8]);
        let flags = CHUNK_START | CHUNK_END | ROOT;
        let (la0, la1) =
            compress_block_u32x4(simd, iv0, iv1, iv0, self.left, 0, self.left_len, flags);
        let (ra0, ra1) =
            compress_block_u32x4(simd, iv0, iv1, iv0, self.right, 0, self.right_len, flags);
        let mut out_l = [0u8; 32];
        let mut out_r = [0u8; 32];
        simd.u32x4_store_le(la0, &mut out_l[0..16]);
        simd.u32x4_store_le(la1, &mut out_l[16..32]);
        simd.u32x4_store_le(ra0, &mut out_r[0..16]);
        simd.u32x4_store_le(ra1, &mut out_r[16..32]);
        (out_l, out_r)
    }

    #[inline(always)]
    fn neon(self, simd: S) -> ([u8; 32], [u8; 32])
    where
        S: Neon,
    {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let iv1 = simd.u32x4_load(&IV[4..8]);
        let flags = CHUNK_START | CHUNK_END | ROOT;
        let r3_l = simd.u32x4_load(&[0, 0, self.left_len, flags]);
        let r3_r = simd.u32x4_load(&[0, 0, self.right_len, flags]);
        let (la0, la1, ra0, ra1) = compress_2_interleaved_u32x4(
            simd, iv0, iv1, iv0, iv1, iv0, r3_l, r3_r, self.left, self.right,
        );
        let mut out_l = [0u8; 32];
        let mut out_r = [0u8; 32];
        simd.u32x4_store_le(la0, &mut out_l[0..16]);
        simd.u32x4_store_le(la1, &mut out_l[16..32]);
        simd.u32x4_store_le(ra0, &mut out_r[0..16]);
        simd.u32x4_store_le(ra1, &mut out_r[16..32]);
        (out_l, out_r)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> ([u8; 32], [u8; 32])
    where
        S: ArmV9,
    {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let iv1 = simd.u32x4_load(&IV[4..8]);
        let flags = CHUNK_START | CHUNK_END | ROOT;
        let r3_l = simd.u32x4_load(&[0, 0, self.left_len, flags]);
        let r3_r = simd.u32x4_load(&[0, 0, self.right_len, flags]);
        let (la0, la1, ra0, ra1) = compress_2_interleaved_u32x4_arm_v9(
            simd, iv0, iv1, iv0, iv1, iv0, r3_l, r3_r, self.left, self.right,
        );
        let mut out_l = [0u8; 32];
        let mut out_r = [0u8; 32];
        simd.u32x4_store_le(la0, &mut out_l[0..16]);
        simd.u32x4_store_le(la1, &mut out_l[16..32]);
        simd.u32x4_store_le(ra0, &mut out_r[0..16]);
        simd.u32x4_store_le(ra1, &mut out_r[16..32]);
        (out_l, out_r)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> ([u8; 32], [u8; 32])
    where
        S: X86V4C,
    {
        let iv0 = broadcast_quad_zmm(simd, &[IV[0], IV[1], IV[2], IV[3]]);
        let iv1 = broadcast_quad_zmm(simd, &[IV[4], IV[5], IV[6], IV[7]]);
        let flags = CHUNK_START | CHUNK_END | ROOT;
        let r3 = simd.u32_shuffle_groups::<0x00>(
            broadcast_quad_zmm(simd, &[0, 0, self.left_len, flags]),
            broadcast_quad_zmm(simd, &[0, 0, self.right_len, flags]),
        );
        let msg = load_2_blocks_rowwise_zmm(simd, self.left, self.right);
        let seven = no_hoist(7usize);
        let (o0, o1) = compress_4_rowwise_zmm(simd, iv0, iv1, iv0, r3, msg, seven);
        extract_pair_from_zmm(simd, o0, o1)
    }
}

struct HashPair2BlocksOp<'a> {
    left0: &'a [u8; 64],
    left1: &'a [u8; 64],
    left1_len: u32,
    right0: &'a [u8; 64],
    right1: &'a [u8; 64],
    right1_len: u32,
}

impl<S: Simd> Operation<S> for HashPair2BlocksOp<'_> {
    type Output = ([u8; 32], [u8; 32]);

    #[inline(always)]
    fn portable(self, simd: S) -> ([u8; 32], [u8; 32]) {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let iv1 = simd.u32x4_load(&IV[4..8]);
        let (lc0, lc1) = compress_block_u32x4(simd, iv0, iv1, iv0, self.left0, 0, 64, CHUNK_START);
        let (la0, la1) = compress_block_u32x4(
            simd,
            lc0,
            lc1,
            iv0,
            self.left1,
            0,
            self.left1_len,
            CHUNK_END | ROOT,
        );
        let (rc0, rc1) = compress_block_u32x4(simd, iv0, iv1, iv0, self.right0, 0, 64, CHUNK_START);
        let (ra0, ra1) = compress_block_u32x4(
            simd,
            rc0,
            rc1,
            iv0,
            self.right1,
            0,
            self.right1_len,
            CHUNK_END | ROOT,
        );
        let mut out_l = [0u8; 32];
        let mut out_r = [0u8; 32];
        simd.u32x4_store_le(la0, &mut out_l[0..16]);
        simd.u32x4_store_le(la1, &mut out_l[16..32]);
        simd.u32x4_store_le(ra0, &mut out_r[0..16]);
        simd.u32x4_store_le(ra1, &mut out_r[16..32]);
        (out_l, out_r)
    }

    #[inline(always)]
    fn neon(self, simd: S) -> ([u8; 32], [u8; 32])
    where
        S: Neon,
    {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let iv1 = simd.u32x4_load(&IV[4..8]);
        let r3_0 = simd.u32x4_load(&[0, 0, 64, CHUNK_START]);
        let (lc0, lc1, rc0, rc1) = compress_2_interleaved_u32x4(
            simd,
            iv0,
            iv1,
            iv0,
            iv1,
            iv0,
            r3_0,
            r3_0,
            self.left0,
            self.right0,
        );
        let r3_1l = simd.u32x4_load(&[0, 0, self.left1_len, CHUNK_END | ROOT]);
        let r3_1r = simd.u32x4_load(&[0, 0, self.right1_len, CHUNK_END | ROOT]);
        let (la0, la1, ra0, ra1) = compress_2_interleaved_u32x4(
            simd,
            lc0,
            lc1,
            rc0,
            rc1,
            iv0,
            r3_1l,
            r3_1r,
            self.left1,
            self.right1,
        );
        let mut out_l = [0u8; 32];
        let mut out_r = [0u8; 32];
        simd.u32x4_store_le(la0, &mut out_l[0..16]);
        simd.u32x4_store_le(la1, &mut out_l[16..32]);
        simd.u32x4_store_le(ra0, &mut out_r[0..16]);
        simd.u32x4_store_le(ra1, &mut out_r[16..32]);
        (out_l, out_r)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> ([u8; 32], [u8; 32])
    where
        S: ArmV9,
    {
        let iv0 = simd.u32x4_load(&IV[0..4]);
        let iv1 = simd.u32x4_load(&IV[4..8]);
        let r3_0 = simd.u32x4_load(&[0, 0, 64, CHUNK_START]);
        let (lc0, lc1, rc0, rc1) = compress_2_interleaved_u32x4_arm_v9(
            simd,
            iv0,
            iv1,
            iv0,
            iv1,
            iv0,
            r3_0,
            r3_0,
            self.left0,
            self.right0,
        );
        let r3_1l = simd.u32x4_load(&[0, 0, self.left1_len, CHUNK_END | ROOT]);
        let r3_1r = simd.u32x4_load(&[0, 0, self.right1_len, CHUNK_END | ROOT]);
        let (la0, la1, ra0, ra1) = compress_2_interleaved_u32x4_arm_v9(
            simd,
            lc0,
            lc1,
            rc0,
            rc1,
            iv0,
            r3_1l,
            r3_1r,
            self.left1,
            self.right1,
        );
        let mut out_l = [0u8; 32];
        let mut out_r = [0u8; 32];
        simd.u32x4_store_le(la0, &mut out_l[0..16]);
        simd.u32x4_store_le(la1, &mut out_l[16..32]);
        simd.u32x4_store_le(ra0, &mut out_r[0..16]);
        simd.u32x4_store_le(ra1, &mut out_r[16..32]);
        (out_l, out_r)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> ([u8; 32], [u8; 32])
    where
        S: X86V4C,
    {
        let iv0 = broadcast_quad_zmm(simd, &[IV[0], IV[1], IV[2], IV[3]]);
        let iv1 = broadcast_quad_zmm(simd, &[IV[4], IV[5], IV[6], IV[7]]);
        let seven = no_hoist(7usize);
        let r3_0 = broadcast_quad_zmm(simd, &[0, 0, 64, CHUNK_START]);
        let msg0 = load_2_blocks_rowwise_zmm(simd, self.left0, self.right0);
        let (cv0, cv1) = compress_4_rowwise_zmm(simd, iv0, iv1, iv0, r3_0, msg0, seven);
        let r3_1 = simd.u32_shuffle_groups::<0x00>(
            broadcast_quad_zmm(simd, &[0, 0, self.left1_len, CHUNK_END | ROOT]),
            broadcast_quad_zmm(simd, &[0, 0, self.right1_len, CHUNK_END | ROOT]),
        );
        let msg1 = load_2_blocks_rowwise_zmm(simd, self.left1, self.right1);
        let (o0, o1) = compress_4_rowwise_zmm(simd, cv0, cv1, iv0, r3_1, msg1, seven);
        extract_pair_from_zmm(simd, o0, o1)
    }
}

/// Compresses two independent single-block (<= 64-byte) root messages simultaneously.
#[inline]
pub(crate) fn hash_pair_1_block(
    left: &[u8; 64],
    right: &[u8; 64],
    left_len: u32,
    right_len: u32,
) -> ([u8; 32], [u8; 32]) {
    dispatch(HashPair1BlockOp {
        left,
        right,
        left_len,
        right_len,
    })
}

/// Compresses two independent two-block (65..=128-byte) root messages simultaneously.
#[inline]
pub(crate) fn hash_pair_2_blocks(
    left0: &[u8; 64],
    left1: &[u8; 64],
    left1_len: u32,
    right0: &[u8; 64],
    right1: &[u8; 64],
    right1_len: u32,
) -> ([u8; 32], [u8; 32]) {
    dispatch(HashPair2BlocksOp {
        left0,
        left1,
        left1_len,
        right0,
        right1,
        right1_len,
    })
}

/// Batched independent single-chunk (len <= 1024) hashing for equal-length messages.
pub(crate) fn hash_many_equal_single_chunk(inputs: &[&[u8]], len: usize, outputs: &mut [[u8; 32]]) {
    assert_eq!(inputs.len(), outputs.len());
    assert!(len <= 1024);
    if inputs.is_empty() {
        return;
    }
    if len == 0 {
        outputs.fill(crate::hash(&[]).0);
        return;
    }
    if len == 64 && inputs.len() >= BLOCK_GROUP {
        let done = hash_many_64_as_ref(inputs, outputs);
        if done == inputs.len() {
            return;
        }
        dispatch(HashManyShortOp {
            inputs: &inputs[done..],
            len,
            outputs: &mut outputs[done..],
        });
        return;
    }
    dispatch(HashManyShortOp {
        inputs,
        len,
        outputs,
    });
}

#[inline(never)]
fn exec_hash_many_32_to_64<S: X86V4C>(
    simd: S,
    inp: &[&[u8]; 32],
    out: &mut [[u8; 32]; 32],
    len: usize,
) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            let mut m_ab = Aligned64([0u32; 512]);
            let a_in: &[&[u8]; 16] = inp[0..16].try_into().unwrap();
            let b_in: &[&[u8]; 16] = inp[16..32].try_into().unwrap();
            transpose_block_16::<_, 0>(simd, a_in, len, &mut m_ab.0);
            transpose_block_16::<_, 256>(simd, b_in, len, &mut m_ab.0);
            let (cv_a, cv_b) = compress_vec_2x_64b_root_len(simd, &m_ab.0, len as u32);
            store_transpose_16x8(simd, &cv_a, out[0..16].as_flattened_mut());
            store_transpose_16x8(simd, &cv_b, out[16..32].as_flattened_mut());
        },
    );
}

#[inline(never)]
fn exec_hash_many_lt32_bulk<S: X86V4C>(
    simd: S,
    inputs: &[&[u8]],
    outputs: &mut [[u8; 32]],
    len: usize,
) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            let in_groups = inputs.as_chunks::<32>().0;
            let out_groups = outputs.as_chunks_mut::<32>().0;
            for (inp, out) in in_groups.iter().zip(out_groups.iter_mut()) {
                let mut m_ab = Aligned64([0u32; 256]);
                load_transpose_32_lo8_into(simd, inp, 0, len, &mut m_ab.0);
                let (cv_a, cv_b) = compress_vec_2x_32b_root_len(simd, &m_ab.0, len as u32);
                store_transpose_16x8(simd, &cv_a, out[0..16].as_flattened_mut());
                store_transpose_16x8(simd, &cv_b, out[16..32].as_flattened_mut());
            }
        },
    );
}

#[inline(never)]
fn exec_hash_many_multi_block_bulk<S: X86V4C>(
    simd: S,
    inputs: &[&[u8]],
    outputs: &mut [[u8; 32]],
    len: usize,
) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            let num_blocks = len.div_ceil(64).max(1);
            let last_len = len - (num_blocks - 1) * 64;
            let zero = simd.u32_splat(0);
            let in_groups = inputs.as_chunks::<32>().0;
            let out_groups = outputs.as_chunks_mut::<32>().0;
            let mut buf = Aligned64([[0u8; 64]; 16]);
            let mut m_ab = Aligned64([0u32; 512]);
            for (inp, out) in in_groups.iter().zip(out_groups.iter_mut()) {
                let mut cv_a = splat_cv8(simd, &IV);
                let mut cv_b = cv_a;

                // Full blocks and tails over 32 bytes share the same compression loop.
                let full_or_wide_blocks = if last_len <= 32 {
                    num_blocks - 1
                } else {
                    num_blocks
                };
                for b in 0..full_or_wide_blocks {
                    let boff = b * 64;
                    let blen = if b + 1 == num_blocks { last_len } else { 64 };
                    let bf = if b == 0 { CHUNK_START } else { 0 }
                        | if b + 1 == num_blocks {
                            CHUNK_END | ROOT
                        } else {
                            0
                        };
                    if blen == 64 {
                        macro_rules! ldf {
                            ($i:literal) => {
                                simd.u32_load_le(&inp[$i][boff..boff + 64])
                            };
                        }
                        let ga0 = stage12_group4(simd, ldf!(0), ldf!(1), ldf!(2), ldf!(3));
                        let ga1 = stage12_group4(simd, ldf!(4), ldf!(5), ldf!(6), ldf!(7));
                        let ga2 = stage12_group4(simd, ldf!(8), ldf!(9), ldf!(10), ldf!(11));
                        let ga3 = stage12_group4(simd, ldf!(12), ldf!(13), ldf!(14), ldf!(15));
                        finish4_store_512::<_, 0, 0>(
                            simd,
                            ga0[0],
                            ga1[0],
                            ga2[0],
                            ga3[0],
                            &mut m_ab.0,
                        );
                        finish4_store_512::<_, 1, 0>(
                            simd,
                            ga0[1],
                            ga1[1],
                            ga2[1],
                            ga3[1],
                            &mut m_ab.0,
                        );
                        finish4_store_512::<_, 2, 0>(
                            simd,
                            ga0[2],
                            ga1[2],
                            ga2[2],
                            ga3[2],
                            &mut m_ab.0,
                        );
                        finish4_store_512::<_, 3, 0>(
                            simd,
                            ga0[3],
                            ga1[3],
                            ga2[3],
                            ga3[3],
                            &mut m_ab.0,
                        );
                        let gb0 = stage12_group4(simd, ldf!(16), ldf!(17), ldf!(18), ldf!(19));
                        let gb1 = stage12_group4(simd, ldf!(20), ldf!(21), ldf!(22), ldf!(23));
                        let gb2 = stage12_group4(simd, ldf!(24), ldf!(25), ldf!(26), ldf!(27));
                        let gb3 = stage12_group4(simd, ldf!(28), ldf!(29), ldf!(30), ldf!(31));
                        finish4_store_512::<_, 0, 256>(
                            simd,
                            gb0[0],
                            gb1[0],
                            gb2[0],
                            gb3[0],
                            &mut m_ab.0,
                        );
                        finish4_store_512::<_, 1, 256>(
                            simd,
                            gb0[1],
                            gb1[1],
                            gb2[1],
                            gb3[1],
                            &mut m_ab.0,
                        );
                        finish4_store_512::<_, 2, 256>(
                            simd,
                            gb0[2],
                            gb1[2],
                            gb2[2],
                            gb3[2],
                            &mut m_ab.0,
                        );
                        finish4_store_512::<_, 3, 256>(
                            simd,
                            gb0[3],
                            gb1[3],
                            gb2[3],
                            gb3[3],
                            &mut m_ab.0,
                        );
                    } else {
                        let a_in: &[&[u8]; 16] = inp[0..16].try_into().unwrap();
                        let b_in: &[&[u8]; 16] = inp[16..32].try_into().unwrap();
                        stage_transpose_16_32_to_64::<_, 0>(
                            simd,
                            a_in,
                            boff,
                            blen,
                            &mut buf.0,
                            &mut m_ab.0,
                        );
                        stage_transpose_16_32_to_64::<_, 256>(
                            simd,
                            b_in,
                            boff,
                            blen,
                            &mut buf.0,
                            &mut m_ab.0,
                        );
                    }
                    compress_vec_2x(
                        simd,
                        &mut cv_a,
                        &mut cv_b,
                        &m_ab.0,
                        zero,
                        zero,
                        zero,
                        zero,
                        blen as u32,
                        bf,
                    );
                }

                // A short final block lets the kernel omit the trailing zero words.
                if last_len <= 32 {
                    let boff = (num_blocks - 1) * 64;
                    let bf = CHUNK_END | ROOT;
                    if last_len <= 8 {
                        let mut m_lo2 = Aligned64([0u32; 64]);
                        load_transpose_32_lo2_into(inp, boff, last_len, &mut m_lo2.0);
                        compress_vec_2x_8b_general(
                            simd,
                            &mut cv_a,
                            &mut cv_b,
                            &m_lo2.0,
                            last_len as u32,
                            bf,
                        );
                    } else {
                        let mut m_lo8 = Aligned64([0u32; 256]);
                        load_transpose_32_lo8_into(simd, inp, boff, last_len, &mut m_lo8.0);
                        compress_vec_2x_32b_general(
                            simd,
                            &mut cv_a,
                            &mut cv_b,
                            &m_lo8.0,
                            last_len as u32,
                            bf,
                        );
                    }
                }
                store_transpose_16x8(simd, &cv_a, out[0..16].as_flattened_mut());
                store_transpose_16x8(simd, &cv_b, out[16..32].as_flattened_mut());
            }
        },
    );
}

struct HashManyShortOp<'a> {
    inputs: &'a [&'a [u8]],
    len: usize,
    outputs: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for HashManyShortOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let count = self.inputs.len();
        let lanes = S::U32_LANES;
        let num_blocks = self.len.div_ceil(64).max(1);
        let last_len = if self.len == 0 {
            0
        } else {
            self.len - (num_blocks - 1) * 64
        };
        // Exact blocks can use the full-block transpose. A longer backing
        // slice can still supply a valid prefix through the general loads.
        let mut idx = 0;
        if self.len == 64 {
            idx = HashMany64AsRefOp {
                inputs: self.inputs,
                outputs: self.outputs,
            }
            .portable(simd);
            if idx == count {
                return;
            }
        }

        if lanes == 8 && count >= 8 {
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let zero = simd.u32_splat(0);
            if self.len == 32 {
                let blk_len = simd.u32_splat(32);
                let vflags = simd.u32_splat(CHUNK_START | CHUNK_END | ROOT);
                let mut m_buf = Aligned32([0u32; 72]);
                while idx + 8 <= count {
                    let mut cv = splat_cv8(simd, &IV);
                    load_transpose_8x8_32b_into(
                        simd,
                        [
                            self.inputs[idx][..32].try_into().unwrap(),
                            self.inputs[idx + 1][..32].try_into().unwrap(),
                            self.inputs[idx + 2][..32].try_into().unwrap(),
                            self.inputs[idx + 3][..32].try_into().unwrap(),
                            self.inputs[idx + 4][..32].try_into().unwrap(),
                            self.inputs[idx + 5][..32].try_into().unwrap(),
                            self.inputs[idx + 6][..32].try_into().unwrap(),
                            self.inputs[idx + 7][..32].try_into().unwrap(),
                        ],
                        &mut m_buf.0,
                    );
                    compress_vec_mem_8_32b(
                        simd,
                        &mut cv,
                        &iv,
                        keep_in_mem(&m_buf.0),
                        zero,
                        zero,
                        blk_len,
                        vflags,
                    );
                    store_transpose_8x8_portable(simd, &cv, &mut self.outputs[idx..idx + 8]);
                    idx += 8;
                }
            } else {
                let mut m_buf = Aligned32([0u32; 128]);
                while idx + 8 <= count {
                    let mut cv = splat_cv8(simd, &IV);
                    for b in 0..num_blocks {
                        let boff = b * 64;
                        let blen = if b + 1 == num_blocks { last_len } else { 64 };
                        let bf = if b == 0 { CHUNK_START } else { 0 }
                            | if b + 1 == num_blocks {
                                CHUNK_END | ROOT
                            } else {
                                0
                            };
                        if blen == 64 {
                            load_transpose_8x16_into(
                                simd,
                                [
                                    self.inputs[idx][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 1][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 2][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 3][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 4][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 5][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 6][boff..boff + 64].try_into().unwrap(),
                                    self.inputs[idx + 7][boff..boff + 64].try_into().unwrap(),
                                ],
                                &mut m_buf.0,
                            );
                        } else {
                            let mut pad = [[0u8; 64]; 8];
                            for l in 0..8 {
                                pad[l][..blen]
                                    .copy_from_slice(&self.inputs[idx + l][boff..boff + blen]);
                            }
                            load_transpose_8x16_into(
                                simd,
                                [
                                    &pad[0], &pad[1], &pad[2], &pad[3], &pad[4], &pad[5], &pad[6],
                                    &pad[7],
                                ],
                                &mut m_buf.0,
                            );
                        }
                        compress_vec_mem_8(
                            simd,
                            &mut cv,
                            &iv,
                            keep_in_mem(&m_buf.0),
                            zero,
                            zero,
                            simd.u32_splat(blen as u32),
                            simd.u32_splat(bf),
                        );
                    }
                    store_transpose_8x8_portable(simd, &cv, &mut self.outputs[idx..idx + 8]);
                    idx += 8;
                }
            }
        } else if lanes > 1 && count >= lanes {
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let zero = simd.u32_splat(0);
            let mut word_buf = [[0u32; MAX_LANES]; 16];
            let mut cv_out = [[0u32; MAX_LANES]; 8];

            while idx + lanes <= count {
                let mut cv = splat_cv8(simd, &IV);
                for b in 0..num_blocks {
                    let boff = b * 64;
                    let blen = if b + 1 == num_blocks { last_len } else { 64 };
                    let bf = if b == 0 { CHUNK_START } else { 0 }
                        | if b + 1 == num_blocks {
                            CHUNK_END | ROOT
                        } else {
                            0
                        };
                    for l in 0..lanes {
                        let mut tmp = [0u8; 64];
                        tmp[..blen].copy_from_slice(&self.inputs[idx + l][boff..boff + blen]);
                        for w in 0..16 {
                            word_buf[w][l] =
                                u32::from_le_bytes(tmp[4 * w..4 * w + 4].try_into().unwrap());
                        }
                    }
                    let m = load_word_buf16(simd, &word_buf, lanes);
                    compress_vec(
                        simd,
                        &mut cv,
                        &iv,
                        &m,
                        zero,
                        zero,
                        simd.u32_splat(blen as u32),
                        simd.u32_splat(bf),
                    );
                }
                for w in 0..8 {
                    simd.u32_store(cv[w], &mut cv_out[w][..lanes]);
                }
                for l in 0..lanes {
                    for w in 0..8 {
                        self.outputs[idx + l][4 * w..4 * w + 4]
                            .copy_from_slice(&cv_out[w][l].to_le_bytes());
                    }
                }
                idx += lanes;
            }
        }

        while idx < count {
            self.outputs[idx] = simd.execute(crate::compress::HashSingleChunkRootOp {
                input: &self.inputs[idx][..self.len],
            });
            idx += 1;
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let count = self.inputs.len();
        let num_blocks = self.len.div_ceil(64).max(1);
        let last_len = if self.len == 0 {
            0
        } else {
            self.len - (num_blocks - 1) * 64
        };
        let iv = [
            simd.u32_splat(IV[0]),
            simd.u32_splat(IV[1]),
            simd.u32_splat(IV[2]),
            simd.u32_splat(IV[3]),
        ];
        let zero = simd.u32_splat(0);
        let mut idx = 0usize;

        // Keep the aligned 32-message buffers in separate stack frames so smaller batches can skip
        // them.
        if count >= 32 {
            let bulk = (count / 32) * 32;
            if num_blocks == 1 {
                if last_len >= 32 {
                    let groups = self.inputs.as_chunks::<32>().0;
                    let destinations = self.outputs.as_chunks_mut::<32>().0;
                    for (inp, out) in groups.iter().zip(destinations) {
                        exec_hash_many_32_to_64(simd, inp, out, last_len);
                    }
                } else {
                    exec_hash_many_lt32_bulk(
                        simd,
                        &self.inputs[..bulk],
                        &mut self.outputs[..bulk],
                        last_len,
                    );
                }
            } else {
                exec_hash_many_multi_block_bulk(
                    simd,
                    &self.inputs[..bulk],
                    &mut self.outputs[..bulk],
                    self.len,
                );
            }
            idx = bulk;
        }

        // Past one vector and a row group, the tail needs two vector passes.
        // With full blocks, run them together and discard the duplicate lanes.
        const ROWS: usize = 8;
        if count - idx > MAX_LANES + ROWS && num_blocks > 1 && last_len == crate::BLOCK_LEN {
            let tail = &self.inputs[idx..];
            let group: [_; 32] = core::array::from_fn(|i| tail.get(i).copied().unwrap_or(tail[0]));
            let mut digests = [[0; 32]; 32];
            exec_hash_many_multi_block_bulk(simd, &group, &mut digests, self.len);
            self.outputs[idx..].copy_from_slice(&digests[..tail.len()]);
            return;
        }

        // Process the next group of 16 messages.
        while idx < count {
            let rem = count - idx;
            if (2..=ROWS).contains(&rem) {
                compress_partial_rows(
                    simd,
                    &IV,
                    &self.inputs[idx..],
                    self.len,
                    CHUNK_START | CHUNK_END | ROOT,
                    &mut self.outputs[idx..],
                );
                return;
            }
            if rem == 1 {
                break;
            }

            let take = rem.min(16);
            let group = &self.inputs[idx..idx + take];
            let mut cv = splat_cv8(simd, &IV);
            for b in 0..num_blocks {
                let boff = b * 64;
                let blen = if b + 1 == num_blocks { last_len } else { 64 };
                let bf = if b == 0 { CHUNK_START } else { 0 }
                    | if b + 1 == num_blocks {
                        CHUNK_END | ROOT
                    } else {
                        0
                    };
                let m = if take == 16 {
                    transpose_slices(simd, group, boff, blen)
                } else if blen == 64 {
                    let rows = core::array::from_fn(|i| {
                        group
                            .get(i)
                            .map_or(zero, |msg| simd.u32_load_le(&msg[boff..boff + 64]))
                    });
                    transpose_16x16(simd, rows)
                } else {
                    let rows = core::array::from_fn(|i| {
                        let Some(input) = group.get(i) else {
                            return zero;
                        };
                        simd.u8_as_u32(simd.u8_load_partial(&input[boff..boff + blen]))
                    });
                    transpose_16x16(simd, rows)
                };
                compress_vec(
                    simd,
                    &mut cv,
                    &iv,
                    &m,
                    zero,
                    zero,
                    simd.u32_splat(blen as u32),
                    simd.u32_splat(bf),
                );
            }
            let out = &mut self.outputs[idx..idx + take];
            if take == 16 {
                store_transpose_16x8(simd, &cv, out.as_flattened_mut());
            } else {
                let mut buf = [[0u8; 32]; 16];
                store_transpose_16x8(simd, &cv, buf.as_flattened_mut());
                for (dst, src) in out.iter_mut().zip(&buf) {
                    *dst = *src;
                }
            }
            idx += take;
        }

        while idx < count {
            self.outputs[idx] =
                hash_single_chunk_u32x4(simd, &IV, &self.inputs[idx][..self.len], 0, 0, true);
            idx += 1;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let count = self.inputs.len();
        let num_blocks = self.len.div_ceil(64).max(1);
        let last_len = if self.len == 0 {
            0
        } else {
            self.len - (num_blocks - 1) * 64
        };
        let mut idx = 0usize;

        // Process nine messages per group across all blocks.
        while idx + 9 <= count {
            let mut cv_a = splat_cv8_u32x4(simd, no_hoist(&IV));
            let mut cv_b = splat_cv8_u32x4(simd, no_hoist(&IV));
            let mut scv = IV;
            let mut m_ab = Aligned16([0u32; 128]);
            for b in 0..num_blocks {
                let boff = b * 64;
                let blen = if b + 1 == num_blocks { last_len } else { 64 };
                let bf = if b == 0 { CHUNK_START } else { 0 }
                    | if b + 1 == num_blocks {
                        CHUNK_END | ROOT
                    } else {
                        0
                    };
                let sm = if blen == 64 {
                    let b0: &[u8; 64] = self.inputs[idx][boff..boff + 64].try_into().unwrap();
                    let b1: &[u8; 64] = self.inputs[idx + 1][boff..boff + 64].try_into().unwrap();
                    let b2: &[u8; 64] = self.inputs[idx + 2][boff..boff + 64].try_into().unwrap();
                    let b3: &[u8; 64] = self.inputs[idx + 3][boff..boff + 64].try_into().unwrap();
                    let m_a = load_transpose_4x16(simd, [b0, b1, b2, b3]);
                    for w in 0..16 {
                        simd.u32x4_store(m_a[w], &mut m_ab.0[w * 4..(w + 1) * 4]);
                    }
                    let b4: &[u8; 64] = self.inputs[idx + 4][boff..boff + 64].try_into().unwrap();
                    let b5: &[u8; 64] = self.inputs[idx + 5][boff..boff + 64].try_into().unwrap();
                    let b6: &[u8; 64] = self.inputs[idx + 6][boff..boff + 64].try_into().unwrap();
                    let b7: &[u8; 64] = self.inputs[idx + 7][boff..boff + 64].try_into().unwrap();
                    let m_b = load_transpose_4x16(simd, [b4, b5, b6, b7]);
                    for w in 0..16 {
                        simd.u32x4_store(m_b[w], &mut m_ab.0[64 + w * 4..68 + w * 4]);
                    }
                    let b8: &[u8; 64] = self.inputs[idx + 8][boff..boff + 64].try_into().unwrap();
                    words_from_le_bytes_64(b8)
                } else {
                    let mut tmp = [[0u8; 64]; 9];
                    for i in 0..9 {
                        tmp[i][..blen].copy_from_slice(&self.inputs[idx + i][boff..boff + blen]);
                    }
                    let m_a = load_transpose_4x16(simd, [&tmp[0], &tmp[1], &tmp[2], &tmp[3]]);
                    for w in 0..16 {
                        simd.u32x4_store(m_a[w], &mut m_ab.0[w * 4..(w + 1) * 4]);
                    }
                    let m_b = load_transpose_4x16(simd, [&tmp[4], &tmp[5], &tmp[6], &tmp[7]]);
                    for w in 0..16 {
                        simd.u32x4_store(m_b[w], &mut m_ab.0[64 + w * 4..68 + w * 4]);
                    }
                    words_from_le_bytes_64(&tmp[8])
                };
                let iv_ref = no_hoist(&IV);
                let iv = [
                    simd.u32x4_load(&[iv_ref[0]; 4]),
                    simd.u32x4_load(&[iv_ref[1]; 4]),
                    simd.u32x4_load(&[iv_ref[2]; 4]),
                    simd.u32x4_load(&[iv_ref[3]; 4]),
                ];
                let m_ab_mem = keep_in_mem(&m_ab.0);
                compress_9x_hybrid_arm_v9(
                    simd,
                    &mut cv_a,
                    &mut cv_b,
                    &iv,
                    m_ab_mem,
                    simd.u32x4_load(&[no_hoist(0u32); 4]),
                    simd.u32x4_load(&[no_hoist(blen as u32); 4]),
                    simd.u32x4_load(&[no_hoist(bf); 4]),
                    &mut scv,
                    keep_in_mem(&sm),
                    blen as u32,
                    bf,
                );
            }
            store_transpose_4x8(simd, &cv_a, &mut self.outputs[idx..idx + 4]);
            store_transpose_4x8(simd, &cv_b, &mut self.outputs[idx + 4..idx + 8]);
            self.outputs[idx + 8] = le_bytes_from_words_32(&scv);
            idx += 9;
        }

        let iv = [
            simd.u32x4_load(&[IV[0]; 4]),
            simd.u32x4_load(&[IV[1]; 4]),
            simd.u32x4_load(&[IV[2]; 4]),
            simd.u32x4_load(&[IV[3]; 4]),
        ];
        let zero = simd.u32x4_load(&[0u32; 4]);

        // Interleave four SVE2 lanes with one scalar message across all blocks.
        while count - idx >= 5 && !matches!(count - idx, 8 | 12) {
            let mut cv = splat_cv8_u32x4(simd, &IV);
            let mut scv = IV;
            for b in 0..num_blocks {
                let boff = b * 64;
                let blen = if b + 1 == num_blocks { last_len } else { 64 };
                let bf = if b == 0 { CHUNK_START } else { 0 }
                    | if b + 1 == num_blocks {
                        CHUNK_END | ROOT
                    } else {
                        0
                    };
                let (m, sm) = if blen == 64 {
                    let b0: &[u8; 64] = self.inputs[idx][boff..boff + 64].try_into().unwrap();
                    let b1: &[u8; 64] = self.inputs[idx + 1][boff..boff + 64].try_into().unwrap();
                    let b2: &[u8; 64] = self.inputs[idx + 2][boff..boff + 64].try_into().unwrap();
                    let b3: &[u8; 64] = self.inputs[idx + 3][boff..boff + 64].try_into().unwrap();
                    let b4: &[u8; 64] = self.inputs[idx + 4][boff..boff + 64].try_into().unwrap();
                    (
                        load_transpose_4x16(simd, [b0, b1, b2, b3]),
                        words_from_le_bytes_64(b4),
                    )
                } else {
                    let mut tmp = [[0u8; 64]; 5];
                    for i in 0..5 {
                        tmp[i][..blen].copy_from_slice(&self.inputs[idx + i][boff..boff + blen]);
                    }
                    (
                        load_transpose_4x16(simd, [&tmp[0], &tmp[1], &tmp[2], &tmp[3]]),
                        words_from_le_bytes_64(&tmp[4]),
                    )
                };
                compress_5x_hybrid_arm_v9::<_, false>(
                    simd,
                    &mut cv,
                    &iv,
                    &m,
                    zero,
                    zero,
                    simd.u32x4_load(&[blen as u32; 4]),
                    simd.u32x4_load(&[bf; 4]),
                    &mut scv,
                    &sm,
                    0,
                    blen as u32,
                    bf,
                );
            }
            store_transpose_4x8(simd, &cv, &mut self.outputs[idx..idx + 4]);
            self.outputs[idx + 4] = le_bytes_from_words_32(&scv);
            idx += 5;
        }

        while idx + 4 <= count {
            let mut cv = splat_cv8_u32x4(simd, &IV);
            for b in 0..num_blocks {
                let boff = b * 64;
                let blen = if b + 1 == num_blocks { last_len } else { 64 };
                let bf = if b == 0 { CHUNK_START } else { 0 }
                    | if b + 1 == num_blocks {
                        CHUNK_END | ROOT
                    } else {
                        0
                    };
                let m = if blen == 64 {
                    let b0: &[u8; 64] = self.inputs[idx][boff..boff + 64].try_into().unwrap();
                    let b1: &[u8; 64] = self.inputs[idx + 1][boff..boff + 64].try_into().unwrap();
                    let b2: &[u8; 64] = self.inputs[idx + 2][boff..boff + 64].try_into().unwrap();
                    let b3: &[u8; 64] = self.inputs[idx + 3][boff..boff + 64].try_into().unwrap();
                    load_transpose_4x16(simd, [b0, b1, b2, b3])
                } else {
                    let mut tmp = [[0u8; 64]; 4];
                    for i in 0..4 {
                        tmp[i][..blen].copy_from_slice(&self.inputs[idx + i][boff..boff + blen]);
                    }
                    load_transpose_4x16(simd, [&tmp[0], &tmp[1], &tmp[2], &tmp[3]])
                };
                compress_4x_arm_v9(
                    simd,
                    &mut cv,
                    &iv,
                    &m,
                    zero,
                    zero,
                    simd.u32x4_load(&[blen as u32; 4]),
                    simd.u32x4_load(&[bf; 4]),
                );
            }
            store_transpose_4x8(simd, &cv, &mut self.outputs[idx..idx + 4]);
            idx += 4;
        }

        // Interleave the two remaining messages, keeping their chaining values separate.
        if idx + 2 <= count {
            let iv = simd.u32x4_load(&IV[..4]);
            let other = simd.u32x4_load(&IV[4..]);
            let (mut a, mut b, mut c, mut d) = (iv, other, iv, other);
            for i in 0..num_blocks {
                let from = i * crate::BLOCK_LEN;
                let to = (from + crate::BLOCK_LEN).min(self.len);
                let flags = if i == 0 { CHUNK_START } else { 0 }
                    | if i + 1 == num_blocks {
                        CHUNK_END | ROOT
                    } else {
                        0
                    };
                let info = simd.u32x4_load(&[0, 0, (to - from) as u32, flags]);
                let left = &self.inputs[idx][from..to];
                let right = &self.inputs[idx + 1][from..to];
                let (lbuf, rbuf);
                let (l, r) = if to - from == crate::BLOCK_LEN {
                    (left.try_into().unwrap(), right.try_into().unwrap())
                } else {
                    lbuf = crate::pack_parts_64(&[left]);
                    rbuf = crate::pack_parts_64(&[right]);
                    (&lbuf, &rbuf)
                };
                (a, b, c, d) =
                    compress_2_interleaved_u32x4_arm_v9(simd, a, b, c, d, iv, info, info, l, r);
            }
            simd.u32x4_store_le(a, &mut self.outputs[idx][..16]);
            simd.u32x4_store_le(b, &mut self.outputs[idx][16..]);
            simd.u32x4_store_le(c, &mut self.outputs[idx + 1][..16]);
            simd.u32x4_store_le(d, &mut self.outputs[idx + 1][16..]);
            idx += 2;
        }

        while idx < count {
            self.outputs[idx] =
                hash_single_chunk_scalar(&IV, &self.inputs[idx][..self.len], 0, 0, true);
            idx += 1;
        }
    }
}

/// Fills `out` with consecutive output blocks starting at `base_counter`. The output length must be
/// a multiple of 64 bytes.
pub(crate) fn fill_xof_blocks(
    cv: &[u32; 8],
    block: &[u8; 64],
    block_len: u32,
    flags: u32,
    base_counter: u64,
    out: &mut [u8],
) {
    debug_assert_eq!(out.len() % 64, 0);
    if out.is_empty() {
        return;
    }
    dispatch(FillXofBlocksOp {
        cv,
        block,
        block_len,
        flags: flags | ROOT,
        base_counter,
        out,
    });
}

#[inline(never)]
fn exec_fill_xof_32_bulk<S: X86V4C>(
    simd: S,
    cv: &[u32; 8],
    block: &[u8; 64],
    block_len: u32,
    flags: u32,
    base_counter: u64,
    out: &mut [[u8; 2048]],
) {
    simd.execute(
        #[inline(always)]
        move |simd: S| {
            // All output blocks share the root message and chaining value.
            let block_words = words_from_le_bytes_64(block);
            let mut m_shared = Aligned64([0u32; 512]);
            for w in 0..16 {
                let v = simd.u32_splat(block_words[w]);
                simd.u32_store(v, &mut m_shared.0[w * 16..(w + 1) * 16]);
                simd.u32_store(v, &mut m_shared.0[256 + w * 16..272 + w * 16]);
            }

            // Build both halves of each counter when a group crosses a 32-bit boundary.
            for (chunk_idx, dst) in out.iter_mut().enumerate() {
                barrier_mem(&mut m_shared.0);
                let c0 = base_counter + (chunk_idx * 32) as u64;
                let (t_lo_a, t_hi_a, t_lo_b, t_hi_b) = if (c0 as u32) <= u32::MAX - 31 {
                    let base_lo = simd.u32_splat(c0 as u32);
                    let iota_a =
                        simd.u32_load(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
                    let iota_b = simd.u32_load(&[
                        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
                    ]);
                    let hi = simd.u32_splat((c0 >> 32) as u32);
                    (
                        simd.u32_add(base_lo, iota_a),
                        hi,
                        simd.u32_add(base_lo, iota_b),
                        hi,
                    )
                } else {
                    let mut la = [0u32; 16];
                    let mut ha = [0u32; 16];
                    let mut lb = [0u32; 16];
                    let mut hb = [0u32; 16];
                    for l in 0..16 {
                        let ca = c0 + l as u64;
                        la[l] = ca as u32;
                        ha[l] = (ca >> 32) as u32;
                        let cb = c0 + (16 + l) as u64;
                        lb[l] = cb as u32;
                        hb[l] = (cb >> 32) as u32;
                    }
                    (
                        simd.u32_load(&la),
                        simd.u32_load(&ha),
                        simd.u32_load(&lb),
                        simd.u32_load(&hb),
                    )
                };

                // Emit the two groups of 16 blocks in counter order.
                let iv = [
                    simd.u32_splat(IV[0]),
                    simd.u32_splat(IV[1]),
                    simd.u32_splat(IV[2]),
                    simd.u32_splat(IV[3]),
                ];
                let (out_a, out_b) = compress_vec_2x_xof(
                    simd,
                    cv,
                    &iv,
                    &m_shared.0,
                    t_lo_a,
                    t_hi_a,
                    t_lo_b,
                    t_hi_b,
                    simd.u32_splat(block_len),
                    simd.u32_splat(flags),
                );
                let tr_a = transpose_16x16(simd, out_a);
                for l in 0..16 {
                    simd.u32_store_le(tr_a[l], &mut dst[l * 64..(l + 1) * 64]);
                }
                let tr_b = transpose_16x16(simd, out_b);
                for l in 0..16 {
                    simd.u32_store_le(tr_b[l], &mut dst[(16 + l) * 64..(17 + l) * 64]);
                }
            }
        },
    );
}

struct FillXofBlocksOp<'a> {
    cv: &'a [u32; 8],
    block: &'a [u8; 64],
    block_len: u32,
    flags: u32,
    base_counter: u64,
    out: &'a mut [u8],
}

impl<S: Simd> Operation<S> for FillXofBlocksOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let total_blocks = self.out.len() / 64;
        let lanes = S::U32_LANES;
        let mut blk_idx = 0usize;

        if lanes == 8 && total_blocks >= 8 {
            let block_words = words_from_le_bytes_64(self.block);
            let mut m_shared = Aligned32([0u32; 128]);
            for w in 0..16 {
                simd.u32_store(
                    simd.u32_splat(block_words[w]),
                    &mut m_shared.0[w * 8..w * 8 + 8],
                );
            }
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let vlen = simd.u32_splat(self.block_len);
            let vflags = simd.u32_splat(self.flags);
            let mut t_lo_arr = [0u32; 8];
            let mut t_hi_arr = [0u32; 8];
            let mut out_tmp = Aligned32([0u32; 128]);

            while blk_idx + 8 <= total_blocks {
                for l in 0..8 {
                    let c = self.base_counter + (blk_idx + l) as u64;
                    t_lo_arr[l] = c as u32;
                    t_hi_arr[l] = (c >> 32) as u32;
                }
                let cv_splat = splat_cv8(simd, self.cv);
                let mut v = [
                    cv_splat[0],
                    cv_splat[1],
                    cv_splat[2],
                    cv_splat[3],
                    cv_splat[4],
                    cv_splat[5],
                    cv_splat[6],
                    cv_splat[7],
                    iv[0],
                    iv[1],
                    iv[2],
                    iv[3],
                    simd.u32_load(&t_lo_arr),
                    simd.u32_load(&t_hi_arr),
                    vlen,
                    vflags,
                ];
                run_rounds_mem8_rolled(simd, &mut v, keep_in_mem(&m_shared.0));
                for i in 0..8 {
                    let lo = simd.u32_xor(v[i], v[i + 8]);
                    let hi = simd.u32_xor(v[i + 8], cv_splat[i]);
                    simd.u32_store(lo, &mut out_tmp.0[i * 8..i * 8 + 8]);
                    simd.u32_store(hi, &mut out_tmp.0[(i + 8) * 8..(i + 8) * 8 + 8]);
                }
                for half in 0..2 {
                    let base = half * 4;
                    let q0 = transpose_4x4(
                        simd,
                        [
                            simd.u32x4_load(&out_tmp.0[base..base + 4]),
                            simd.u32x4_load(&out_tmp.0[8 + base..12 + base]),
                            simd.u32x4_load(&out_tmp.0[16 + base..20 + base]),
                            simd.u32x4_load(&out_tmp.0[24 + base..28 + base]),
                        ],
                    );
                    let q1 = transpose_4x4(
                        simd,
                        [
                            simd.u32x4_load(&out_tmp.0[32 + base..36 + base]),
                            simd.u32x4_load(&out_tmp.0[40 + base..44 + base]),
                            simd.u32x4_load(&out_tmp.0[48 + base..52 + base]),
                            simd.u32x4_load(&out_tmp.0[56 + base..60 + base]),
                        ],
                    );
                    let q2 = transpose_4x4(
                        simd,
                        [
                            simd.u32x4_load(&out_tmp.0[64 + base..68 + base]),
                            simd.u32x4_load(&out_tmp.0[72 + base..76 + base]),
                            simd.u32x4_load(&out_tmp.0[80 + base..84 + base]),
                            simd.u32x4_load(&out_tmp.0[88 + base..92 + base]),
                        ],
                    );
                    let q3 = transpose_4x4(
                        simd,
                        [
                            simd.u32x4_load(&out_tmp.0[96 + base..100 + base]),
                            simd.u32x4_load(&out_tmp.0[104 + base..108 + base]),
                            simd.u32x4_load(&out_tmp.0[112 + base..116 + base]),
                            simd.u32x4_load(&out_tmp.0[120 + base..124 + base]),
                        ],
                    );
                    for l in 0..4 {
                        let off = (blk_idx + base + l) * 64;
                        simd.u32x4_store_le(q0[l], &mut self.out[off..off + 16]);
                        simd.u32x4_store_le(q1[l], &mut self.out[off + 16..off + 32]);
                        simd.u32x4_store_le(q2[l], &mut self.out[off + 32..off + 48]);
                        simd.u32x4_store_le(q3[l], &mut self.out[off + 48..off + 64]);
                    }
                }
                blk_idx += 8;
            }
        } else if lanes > 1 && total_blocks >= lanes {
            let block_words = words_from_le_bytes_64(self.block);
            let m = splat_m16(simd, &block_words);
            let cv_splat = splat_cv8(simd, self.cv);
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let vlen = simd.u32_splat(self.block_len);
            let vflags = simd.u32_splat(self.flags);
            let mut t_lo_arr = [0u32; MAX_LANES];
            let mut t_hi_arr = [0u32; MAX_LANES];
            let mut out_words = [[0u32; MAX_LANES]; 16];

            while blk_idx + lanes <= total_blocks {
                for l in 0..lanes {
                    let c = self.base_counter + (blk_idx + l) as u64;
                    t_lo_arr[l] = c as u32;
                    t_hi_arr[l] = (c >> 32) as u32;
                }
                let mut v = [
                    cv_splat[0],
                    cv_splat[1],
                    cv_splat[2],
                    cv_splat[3],
                    cv_splat[4],
                    cv_splat[5],
                    cv_splat[6],
                    cv_splat[7],
                    iv[0],
                    iv[1],
                    iv[2],
                    iv[3],
                    simd.u32_load(&t_lo_arr[..lanes]),
                    simd.u32_load(&t_hi_arr[..lanes]),
                    vlen,
                    vflags,
                ];
                crate::compress::unroll_rounds!(round_vec_m, simd, &mut v ; &m);
                for i in 0..8 {
                    let lo = simd.u32_xor(v[i], v[i + 8]);
                    let hi = simd.u32_xor(v[i + 8], cv_splat[i]);
                    simd.u32_store(lo, &mut out_words[i][..lanes]);
                    simd.u32_store(hi, &mut out_words[i + 8][..lanes]);
                }
                for l in 0..lanes {
                    let dst = &mut self.out[(blk_idx + l) * 64..(blk_idx + l + 1) * 64];
                    for w in 0..16 {
                        dst[4 * w..4 * w + 4].copy_from_slice(&out_words[w][l].to_le_bytes());
                    }
                }
                blk_idx += lanes;
            }
        }

        while blk_idx < total_blocks {
            let dst: &mut [u8; 64] = (&mut self.out[blk_idx * 64..(blk_idx + 1) * 64])
                .try_into()
                .unwrap();
            compress_xof_u32x4(
                simd,
                self.cv,
                self.block,
                self.base_counter + blk_idx as u64,
                self.block_len,
                self.flags,
                dst,
            );
            blk_idx += 1;
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let total_blocks = self.out.len() / 64;
        let mut blk_idx = 0usize;

        if total_blocks >= 32 {
            let out_chunks = self.out.as_chunks_mut::<2048>().0;
            let n = out_chunks.len();
            exec_fill_xof_32_bulk(
                simd,
                self.cv,
                self.block,
                self.block_len,
                self.flags,
                self.base_counter,
                out_chunks,
            );
            blk_idx = n * 32;
        }

        if blk_idx + 16 <= total_blocks {
            let block_words = words_from_le_bytes_64(self.block);
            let m = splat_m16(simd, &block_words);
            let cv_splat = splat_cv8(simd, self.cv);
            let iv = [
                simd.u32_splat(IV[0]),
                simd.u32_splat(IV[1]),
                simd.u32_splat(IV[2]),
                simd.u32_splat(IV[3]),
            ];
            let vlen = simd.u32_splat(self.block_len);
            let vflags = simd.u32_splat(self.flags);

            while blk_idx + 16 <= total_blocks {
                let mut t_lo = [0u32; 16];
                let mut t_hi = [0u32; 16];
                for l in 0..16 {
                    let c = self.base_counter + (blk_idx + l) as u64;
                    t_lo[l] = c as u32;
                    t_hi[l] = (c >> 32) as u32;
                }
                let mut v = [
                    cv_splat[0],
                    cv_splat[1],
                    cv_splat[2],
                    cv_splat[3],
                    cv_splat[4],
                    cv_splat[5],
                    cv_splat[6],
                    cv_splat[7],
                    iv[0],
                    iv[1],
                    iv[2],
                    iv[3],
                    simd.u32_load(&t_lo),
                    simd.u32_load(&t_hi),
                    vlen,
                    vflags,
                ];
                crate::compress::unroll_rounds!(round_vec_m, simd, &mut v ; &m);
                let mut out_vecs = [v[0]; 16];
                for i in 0..8 {
                    out_vecs[i] = simd.u32_xor(v[i], v[i + 8]);
                    out_vecs[i + 8] = simd.u32_xor(v[i + 8], cv_splat[i]);
                }
                let transposed = transpose_16x16(simd, out_vecs);
                for (l, &row) in transposed.iter().enumerate() {
                    let off = (blk_idx + l) * 64;
                    simd.u32_store_le(row, &mut self.out[off..off + 64]);
                }
                blk_idx += 16;
            }
        }

        while blk_idx < total_blocks {
            let dst: &mut [u8; 64] = (&mut self.out[blk_idx * 64..(blk_idx + 1) * 64])
                .try_into()
                .unwrap();
            compress_xof_u32x4(
                simd,
                self.cv,
                self.block,
                self.base_counter + blk_idx as u64,
                self.block_len,
                self.flags,
                dst,
            );
            blk_idx += 1;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let total_blocks = self.out.len() / 64;
        let mut blk_idx = 0usize;

        if total_blocks >= 4 {
            let block_words = words_from_le_bytes_64(self.block);
            let m = splat_m16_u32x4(simd, &block_words);
            let cv_splat = splat_cv8_u32x4(simd, self.cv);
            let iv = [
                simd.u32x4_load(&[IV[0]; 4]),
                simd.u32x4_load(&[IV[1]; 4]),
                simd.u32x4_load(&[IV[2]; 4]),
                simd.u32x4_load(&[IV[3]; 4]),
            ];
            let vlen = simd.u32x4_load(&[self.block_len; 4]);
            let vflags = simd.u32x4_load(&[self.flags; 4]);

            while blk_idx + 4 <= total_blocks {
                let mut t_lo = [0u32; 4];
                let mut t_hi = [0u32; 4];
                for l in 0..4 {
                    let c = self.base_counter + (blk_idx + l) as u64;
                    t_lo[l] = c as u32;
                    t_hi[l] = (c >> 32) as u32;
                }
                let mut v = [
                    cv_splat[0],
                    cv_splat[1],
                    cv_splat[2],
                    cv_splat[3],
                    cv_splat[4],
                    cv_splat[5],
                    cv_splat[6],
                    cv_splat[7],
                    iv[0],
                    iv[1],
                    iv[2],
                    iv[3],
                    simd.u32x4_load(&t_lo),
                    simd.u32x4_load(&t_hi),
                    vlen,
                    vflags,
                ];
                crate::compress::unroll_rounds!(round_arm_v9_m, simd, &mut v ; &m);
                let mut lo = [v[0]; 8];
                let mut hi = [v[0]; 8];
                for i in 0..8 {
                    lo[i] = simd.u32x4_xor(v[i], v[i + 8]);
                    hi[i] = simd.u32x4_xor(v[i + 8], cv_splat[i]);
                }
                let q0 = transpose_4x4(simd, [lo[0], lo[1], lo[2], lo[3]]);
                let q1 = transpose_4x4(simd, [lo[4], lo[5], lo[6], lo[7]]);
                let q2 = transpose_4x4(simd, [hi[0], hi[1], hi[2], hi[3]]);
                let q3 = transpose_4x4(simd, [hi[4], hi[5], hi[6], hi[7]]);
                for l in 0..4 {
                    let off = (blk_idx + l) * 64;
                    simd.u32x4_store_le(q0[l], &mut self.out[off..off + 16]);
                    simd.u32x4_store_le(q1[l], &mut self.out[off + 16..off + 32]);
                    simd.u32x4_store_le(q2[l], &mut self.out[off + 32..off + 48]);
                    simd.u32x4_store_le(q3[l], &mut self.out[off + 48..off + 64]);
                }
                blk_idx += 4;
            }
        }

        while blk_idx < total_blocks {
            let dst: &mut [u8; 64] = (&mut self.out[blk_idx * 64..(blk_idx + 1) * 64])
                .try_into()
                .unwrap();
            compress_xof_u32x4_arm_v9(
                simd,
                self.cv,
                self.block,
                self.base_counter + blk_idx as u64,
                self.block_len,
                self.flags,
                dst,
            );
            blk_idx += 1;
        }
    }
}

/// Advances independent hash chains in lockstep. Each step hashes one 64-byte block.
pub(crate) fn hash_chains_64_16(
    prefix: &[u8; 16],
    adrs: &mut [[u8; 32]],
    vals: &mut [[u8; 16]],
    start_step: u32,
    steps: u32,
) {
    assert_eq!(adrs.len(), vals.len());
    if steps == 0 {
        return;
    }
    assert!(
        start_step.checked_add(steps - 1).is_some(),
        "hash_chains step counter must not overflow"
    );
    if vals.is_empty() {
        return;
    }
    dispatch(HashChainsOp {
        prefix,
        adrs,
        vals,
        start_step,
        steps,
    });
}

struct HashChainsOp<'a> {
    prefix: &'a [u8; 16],
    adrs: &'a mut [[u8; 32]],
    vals: &'a mut [[u8; 16]],
    start_step: u32,
    steps: u32,
}

impl<S: Simd> Operation<S> for HashChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let count = self.vals.len();
        let lanes = S::U32_LANES;
        let prefix_w = [
            u32::from_le_bytes([
                self.prefix[0],
                self.prefix[1],
                self.prefix[2],
                self.prefix[3],
            ]),
            u32::from_le_bytes([
                self.prefix[4],
                self.prefix[5],
                self.prefix[6],
                self.prefix[7],
            ]),
            u32::from_le_bytes([
                self.prefix[8],
                self.prefix[9],
                self.prefix[10],
                self.prefix[11],
            ]),
            u32::from_le_bytes([
                self.prefix[12],
                self.prefix[13],
                self.prefix[14],
                self.prefix[15],
            ]),
        ];
        let iv = [
            simd.u32_splat(IV[0]),
            simd.u32_splat(IV[1]),
            simd.u32_splat(IV[2]),
            simd.u32_splat(IV[3]),
        ];
        let zero = simd.u32_splat(0);
        let blk_len = simd.u32_splat(64);
        let vflags = simd.u32_splat(CHUNK_START | CHUNK_END | ROOT);
        let mut idx = 0usize;

        while lanes > 1 && idx < count {
            let take = (count - idx).min(lanes);
            let mut m = [zero; 16];
            for w in 0..4 {
                m[w] = simd.u32_splat(prefix_w[w]);
            }
            let mut adrs_words = [[0u32; MAX_LANES]; 7];
            let mut val_words = [[0u32; MAX_LANES]; 4];
            for l in 0..lanes {
                let j = idx + l.min(take - 1);
                for w in 0..7 {
                    adrs_words[w][l] =
                        u32::from_le_bytes(self.adrs[j][4 * w..4 * w + 4].try_into().unwrap());
                }
                for w in 0..4 {
                    val_words[w][l] =
                        u32::from_le_bytes(self.vals[j][4 * w..4 * w + 4].try_into().unwrap());
                }
            }
            for w in 0..7 {
                m[4 + w] = simd.u32_load(&adrs_words[w][..lanes]);
            }
            for w in 0..4 {
                m[12 + w] = simd.u32_load(&val_words[w][..lanes]);
            }

            let iv_cv = splat_cv8(simd, &IV);
            for i in 0..self.steps {
                let step = self.start_step + i;
                m[11] = simd.u32_splat(step.swap_bytes());
                let mut cv = iv_cv;
                compress_vec(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
                m[12] = cv[0];
                m[13] = cv[1];
                m[14] = cv[2];
                m[15] = cv[3];
            }

            for w in 0..4 {
                simd.u32_store(m[12 + w], &mut val_words[w][..lanes]);
            }
            let final_step = (self.start_step + (self.steps - 1)).to_be_bytes();
            for l in 0..take {
                let j = idx + l;
                self.adrs[j][28..32].copy_from_slice(&final_step);
                for (w, words) in val_words.iter().enumerate() {
                    self.vals[j][4 * w..4 * w + 4].copy_from_slice(&words[l].to_le_bytes());
                }
            }
            idx += take;
        }

        let mut block = [0u8; 64];
        block[0..16].copy_from_slice(self.prefix);
        while idx < count {
            block[16..48].copy_from_slice(&self.adrs[idx]);
            block[48..64].copy_from_slice(&self.vals[idx]);
            for i in 0..self.steps {
                let step = self.start_step + i;
                block[44..48].copy_from_slice(&step.to_be_bytes());
                let cv = compress_cv_scalar(&IV, &block, 0, 64, CHUNK_START | CHUNK_END | ROOT);
                let out = le_bytes_from_words_32(&cv);
                block[48..64].copy_from_slice(&out[..16]);
            }
            let final_step = (self.start_step + (self.steps - 1)).to_be_bytes();
            self.adrs[idx][28..32].copy_from_slice(&final_step);
            self.vals[idx].copy_from_slice(&block[48..64]);
            idx += 1;
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        let count = self.vals.len();
        let prefix_w = [
            u32::from_le_bytes([
                self.prefix[0],
                self.prefix[1],
                self.prefix[2],
                self.prefix[3],
            ]),
            u32::from_le_bytes([
                self.prefix[4],
                self.prefix[5],
                self.prefix[6],
                self.prefix[7],
            ]),
            u32::from_le_bytes([
                self.prefix[8],
                self.prefix[9],
                self.prefix[10],
                self.prefix[11],
            ]),
            u32::from_le_bytes([
                self.prefix[12],
                self.prefix[13],
                self.prefix[14],
                self.prefix[15],
            ]),
        ];
        let iv = [
            simd.u32x4_load(&[IV[0]; 4]),
            simd.u32x4_load(&[IV[1]; 4]),
            simd.u32x4_load(&[IV[2]; 4]),
            simd.u32x4_load(&[IV[3]; 4]),
        ];
        let zero = simd.u32x4_load(&[0u32; 4]);
        let blk_len = simd.u32x4_load(&[64u32; 4]);
        let vflags = simd.u32x4_load(&[CHUNK_START | CHUNK_END | ROOT; 4]);
        let iv_cv = splat_cv8_u32x4(simd, &IV);
        let mut idx = 0usize;

        while idx < count {
            let take = (count - idx).min(4);
            let mut m = [zero; 16];
            for w in 0..4 {
                m[w] = simd.u32x4_load(&[prefix_w[w]; 4]);
            }
            let mut adrs_words = [[0u32; 4]; 7];
            let mut val_words = [[0u32; 4]; 4];
            for l in 0..4 {
                let j = idx + l.min(take - 1);
                for w in 0..7 {
                    adrs_words[w][l] =
                        u32::from_le_bytes(self.adrs[j][4 * w..4 * w + 4].try_into().unwrap());
                }
                for w in 0..4 {
                    val_words[w][l] =
                        u32::from_le_bytes(self.vals[j][4 * w..4 * w + 4].try_into().unwrap());
                }
            }
            for w in 0..7 {
                m[4 + w] = simd.u32x4_load(&adrs_words[w]);
            }
            for w in 0..4 {
                m[12 + w] = simd.u32x4_load(&val_words[w]);
            }

            for i in 0..self.steps {
                let step = self.start_step + i;
                m[11] = simd.u32x4_load(&[step.swap_bytes(); 4]);
                let mut cv = iv_cv;
                compress_4x_arm_v9(simd, &mut cv, &iv, &m, zero, zero, blk_len, vflags);
                m[12] = cv[0];
                m[13] = cv[1];
                m[14] = cv[2];
                m[15] = cv[3];
            }

            let out_rows = transpose_4x4(simd, [m[12], m[13], m[14], m[15]]);
            let final_step = (self.start_step + (self.steps - 1)).to_be_bytes();
            for (l, &row) in out_rows.iter().take(take).enumerate() {
                let j = idx + l;
                self.adrs[j][28..32].copy_from_slice(&final_step);
                simd.u32x4_store_le(row, &mut self.vals[j]);
            }
            idx += take;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_invariants::minifuzz;
    use commonware_simd::{
        check_dispatch,
        emulated::{EmulatedArmV9, EmulatedNeon, EmulatedX86V3, EmulatedX86V4C},
    };
    use core::array;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn independent_trees_match_across_profiles() {
        struct Run<'a>(&'a [&'a [u8]]);
        impl<S: Simd> Operation<S> for &Run<'_> {
            type Output = [[u8; 32]; 35];

            fn portable(self, simd: S) -> Self::Output {
                let mut out = [[0xa5; 32]; 35];
                simd.execute(Trees {
                    inputs: self.0,
                    outputs: &mut out[1..1 + self.0.len()],
                });
                out
            }
        }

        // Vary the final block across row, packed, single-vector and paired-vector groups.
        // Odd chunk counts carry an unpaired right child through one or more levels.
        for (len, counts) in [
            (1025, &[2, 4, 5, 8, 9, 16, 33][..]),
            (1088, &[3, 7, 15, 32]),
            (2048, &[4, 8, 17]),
            (2049, &[3, 5, 6, 11, 31]),
            (3072, &[2, 4, 9, 32]),
            (4095, &[3, 8, 15]),
            (4097, &[2, 3, 10, 16]),
            (6 * 1024, &[2, 9, 31]),
            (7 * 1024 - 33, &[2, 11, 32]),
            (8 * 1024, &[8, 9, 16]),
            (8 * 1024 + 1, &[11, 12, 33]),
            (12 * 1024, &[3, 11, 12]),
            (16 * 1024 - 1, &[2, 16, 33]),
        ] {
            let data = pattern(len + 33);
            let inputs: [_; 33] = array::from_fn(|i| &data[i..i + len]);
            let digests = inputs.map(|message| *blake3::hash(message).as_bytes());

            // Compare all live roots and the untouched guards on both sides.
            for &count in counts {
                let mut expected = [[0xa5; 32]; 35];
                expected[1..1 + count].copy_from_slice(&digests[..count]);
                assert_eq!(
                    check_dispatch(&Run(&inputs[..count])),
                    expected,
                    "{count} messages of {len} bytes"
                );
            }
        }
    }

    #[test]
    fn four_chunk_groups_stop_at_the_first_short_message() {
        // Vary the last group's width and leave a short message before the next run.
        let data = pattern(4096 + 16);
        for count in [2, 3, 4, 5, 6, 7, 8, 14] {
            let mut inputs: [_; 16] = array::from_fn(|i| &data[i..i + 4096]);
            inputs[count] = &data[..1];
            let mut outputs = [[0; 32]; 16];
            let done = EmulatedX86V4C.execute(HashMany4kAsRefOp {
                inputs: &inputs,
                outputs: &mut outputs,
            });

            // Only the leading run can have produced digests.
            assert_eq!(done, count);
            for i in 0..done {
                assert_eq!(&outputs[i], blake3::hash(inputs[i]).as_bytes());
            }
            assert!(outputs[done..].iter().all(|digest| *digest == [0; 32]));
        }
    }

    #[test]
    fn raw_block_fallback_keeps_the_first_view() {
        use commonware_simd::emulated::EmulatedScalar;

        struct Unread;

        impl AsRef<[u8]> for Unread {
            fn as_ref(&self) -> &[u8] {
                panic!("fallback borrowed a later input");
            }
        }

        // Offer a complete group so the profile alone determines the fallback.
        let first = [0x35; 64];
        let rest = [const { Unread }; 31];
        let mut out = [[0xa5; 32]; 32];
        let (done, next) = EmulatedScalar.execute(RawBlocks {
            handoff: false,
            block: &first,
            rest: &rest,
            outputs: &mut out,
        });

        // The caller resumes at the first slot with its original view.
        assert_eq!(done, 0);
        assert!(core::ptr::eq(next.unwrap(), first.as_slice()));
        assert_eq!(out, [[0xa5; 32]; 32]);
    }

    #[test]
    fn raw_block_prefix_retains_the_next_view() {
        fn check<S: Simd>(simd: S, count: usize) {
            // Overlap the inputs and keep a guard on either end of the output.
            let data = pattern(64 + count);
            let blocks: Vec<_> = (0..count).map(|i| &data[i..i + 64]).collect();
            let expected: Vec<_> = blocks.iter().map(|b| *blake3::hash(b).as_bytes()).collect();

            // Stop at every possible change of length, including the start of a group.
            for stop in 1..=count {
                let mut inputs = blocks.clone();
                if stop < count {
                    inputs[stop] = &data[stop..stop + 63];
                }
                let mut out = vec![[0xa5; 32]; count + 2];
                let (done, next) = simd.execute(RawBlocks {
                    handoff: true,
                    block: inputs[0].try_into().unwrap(),
                    rest: &inputs[1..],
                    outputs: &mut out[1..=count],
                });
                assert_eq!(done, stop);
                assert_eq!(next, inputs.get(stop).copied());
                assert_eq!(out[0], [0xa5; 32]);
                assert_eq!(&out[1..=done], &expected[..done]);
                assert!(out[done + 1..].iter().all(|d| *d == [0xa5; 32]));
            }
        }

        // Reach row groups and full or partial vectors on either side of a 32-block group.
        for count in [
            1, 4, 8, 9, 15, 16, 17, 31, 32, 33, 40, 41, 47, 48, 49, 63, 64, 65,
        ] {
            check(EmulatedX86V4C, count);
        }
        check(EmulatedX86V3, 32);
        check(EmulatedArmV9, 36);
        check(EmulatedNeon, 32);
    }

    #[test]
    fn hash_many_short_uses_only_the_requested_prefix() {
        fn check<S: Simd>(simd: S) {
            // Every view extends past the requested final byte.
            let data = pattern(crate::CHUNK_LEN + 80);
            let inputs: [_; 65] = array::from_fn(|i| &data[i..]);
            for len in [
                31, 32, 33, 40, 63, 64, 65, 72, 96, 97, 127, 128, 129, 192, 256, 1024,
            ] {
                let expected = inputs.map(|m| *blake3::hash(&m[..len]).as_bytes());

                // Cover a partial row, a partial vector and both halves of the bulk transpose.
                for count in [2, 3, 4, 7, 9, 15, 24, 25, 31, 32, 63, 65] {
                    let mut out = [[0xa5; 32]; 67];
                    simd.execute(HashManyShortOp {
                        inputs: &inputs[..count],
                        len,
                        outputs: &mut out[1..=count],
                    });
                    assert_eq!(&out[1..=count], &expected[..count]);
                    assert_eq!(out[0], [0xa5; 32]);
                    assert!(out[count + 1..].iter().all(|d| *d == [0xa5; 32]));
                }
            }
        }

        check(EmulatedX86V4C);
        check(EmulatedX86V3);
        check(EmulatedArmV9);
        check(EmulatedNeon);
    }

    #[test]
    fn arm_block_tails_match_reference() {
        // Guard both ends of the output and vary the alignment in every lane.
        let data = pattern(64 + 2 * MAX_LANES);
        let views: [&[u8]; 2 * MAX_LANES] = array::from_fn(|i| &data[i + 1..]);
        let blocks = views.map(|view| view.first_chunk::<64>().unwrap());
        let digests = blocks.map(|block| *blake3::hash(block).as_bytes());
        for count in 1..blocks.len() {
            let check = |hash: &dyn Fn(&mut [[u8; 32]])| {
                let mut out = vec![[0xa5; 32]; count + 2];
                hash(&mut out[1..=count]);
                assert_eq!(out[0], [0xa5; 32]);
                assert_eq!(out[1..=count], digests[..count]);
                assert_eq!(out[count + 1], [0xa5; 32]);
            };

            // Every message is one complete block, including the last partial group.
            check(&|outputs| {
                let done = EmulatedArmV9.execute(HashMany64AsRefOp {
                    inputs: &blocks[..count],
                    outputs,
                });
                assert_eq!(done, count);
            });

            // The equal-length API can hash the first block of a longer view.
            check(&|outputs| {
                EmulatedArmV9.execute(HashManyShortOp {
                    inputs: &views[..count],
                    len: 64,
                    outputs,
                });
            });
        }
    }

    #[test]
    fn short_trees_match_reference() {
        use blake3::hazmat::HasherExt as _;

        // End the right child on both sides of each block boundary.
        let key = [0x59; 32];
        let words = crate::compress::words_from_le_bytes_32(&key);
        let data = pattern(4096);
        let lengths = (0..=32)
            .flat_map(|i| [1024 + i * 64, 1025 + i * 64])
            .skip(1)
            .chain([2047, 3071, 4095]);
        for len in lengths {
            let input = &data[1..=len];
            for base in [0, (1u64 << 32) + 4] {
                let root = base == 0;

                // Non-root digests include the high word of each child counter.
                let mut reference = blake3::Hasher::new_keyed(&key);
                reference.set_input_offset(base * 1024).update(input);
                let expected = if root {
                    *reference.finalize().as_bytes()
                } else {
                    reference.finalize_non_root()
                };

                // Batches and isolated calls share root semantics. Only a pair
                // can reach an isolated worker at a nonzero chunk offset.
                for isolated in [false, true] {
                    if isolated && !root && len > 2 * crate::CHUNK_LEN {
                        continue;
                    }
                    let tree = ShortTree {
                        tree: HashSliceOp {
                            key: &words,
                            input,
                            base_counter: base,
                            flags: crate::compress::KEYED_HASH,
                            is_root: root,
                        },
                        isolated,
                    };
                    assert_eq!(
                        EmulatedX86V4C.execute(tree),
                        expected,
                        "{len} bytes at {base}, isolated = {isolated}"
                    );
                }
            }
        }
    }

    #[test]
    fn all_profiles_agree_on_hash_slice() {
        // Check the dedicated paths for complete subtrees of 4, 8 and 16 chunks.
        {
            let data4 = pattern(4096);
            struct Run4<'a>(&'a [[u8; 1024]; 4]);
            impl<S: Simd> Operation<S> for &Run4<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(Hash4ChunksOp {
                        key: &IV,
                        chunks: self.0,
                        base_counter: 0,
                        flags: 0,
                        is_root: true,
                    })
                }
            }
            let c4: &[[u8; 1024]; 4] = data4.as_chunks::<1024>().0.try_into().unwrap();
            assert_eq!(check_dispatch(&Run4(c4)), *blake3::hash(&data4).as_bytes());

            let data8 = pattern(8192);
            struct Run8<'a>(&'a [u8]);
            impl<S: Simd> Operation<S> for &Run8<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(Hash8ChunksOp {
                        key: &IV,
                        input: self.0,
                        base_counter: 0,
                        flags: 0,
                        is_root: true,
                    })
                }
            }
            assert_eq!(
                check_dispatch(&Run8(&data8)),
                *blake3::hash(&data8).as_bytes()
            );

            let data16 = pattern(16_384);
            struct Run16<'a>(&'a [u8]);
            impl<S: Simd> Operation<S> for &Run16<'_> {
                type Output = [u8; 32];
                fn portable(self, simd: S) -> [u8; 32] {
                    simd.execute(Hash16ChunksOp {
                        key: &IV,
                        input: self.0,
                        base_counter: 0,
                        flags: 0,
                        is_root: true,
                    })
                }
            }
            assert_eq!(
                check_dispatch(&Run16(&data16)),
                *blake3::hash(&data16).as_bytes()
            );
        }

        // Cover packed reductions with and without prefetch, partial tiles, and counter carry.
        for (len, base_counter, is_root) in [
            (0usize, 0u64, true),
            (64, 0, true),
            (1024, 0, true),
            (1025, 0, true),
            (1408, 0, true),
            (1409, 0, true),
            (1536, 0, true),
            (2048, 0, true),
            (2304, 0, true),
            (3072, 0, true),
            (3839, 0, true),
            (4096, 0, true),
            (4097, 0, true),
            (4160, 0, true),
            (4161, 0, true),
            (4470, 0, true),
            (5120, 0, true),
            (5121, 0, true),
            (5504, 0, true),
            (5505, 0, true),
            (7935, 0, true),
            (8192, 0, true),
            (16_384, 0, true),
            (32_768, 0, true),
            (65_536, 0, true),
            (67_000, 0, true),
            (98_304, 0, true),
            (131_072, 0, true),
            (131_072, 128, false),
            (262_144, 0, true),
            (263_000, 0, true),
            (524_288, 0, true),
            // Cross the 32-bit boundary so a low counter word carries into the high word.
            (3839, (1u64 << 32) - 2, false),
            (7935, (1u64 << 32) - 4, false),
            (35_000, (1u64 << 32) - 3, false),
        ] {
            let data = pattern(len);
            let got = check_dispatch(&RunHashSlice {
                data: &data,
                base_counter,
                is_root,
            });
            if is_root && base_counter == 0 {
                assert_eq!(got, *blake3::hash(&data).as_bytes());
            }
        }
    }

    #[test]
    fn all_profiles_agree_on_batch_and_xof_ops() {
        // Compare batched root hashes with independent hashes of the same 64-byte pairs.
        for count in [1usize, 2, 3, 4, 5, 8, 11, 12, 16, 17, 32, 33, 64] {
            let pairs: Vec<[u8; 64]> = (0..count)
                .map(|i| array::from_fn(|j| ((i * 29 + j * 7) & 0xff) as u8))
                .collect();
            let expected: Vec<[u8; 32]> =
                pairs.iter().map(|p| *blake3::hash(p).as_bytes()).collect();

            // Run the general pair operation even when the last group is incomplete.
            struct RunPairs<'a>(&'a [[u8; 64]]);
            impl<S: Simd> Operation<S> for &RunPairs<'_> {
                type Output = Vec<[u8; 32]>;
                fn portable(self, simd: S) -> Vec<[u8; 32]> {
                    let mut out = vec![[0u8; 32]; self.0.len()];
                    simd.execute(CompressPairsOp {
                        key: &IV,
                        pairs: self.0,
                        flags: CHUNK_START | CHUNK_END | ROOT,
                        out_cvs: &mut out,
                    });
                    out
                }
            }
            assert_eq!(check_dispatch(&RunPairs(&pairs)), expected);

            // The bulk operation accepts only complete groups of 32 pairs.
            if count >= 32 && count % 32 == 0 {
                struct RunPairsBulk<'a>(&'a [[u8; 64]]);
                impl<S: Simd> Operation<S> for &RunPairsBulk<'_> {
                    type Output = Vec<[u8; 32]>;
                    fn portable(self, simd: S) -> Vec<[u8; 32]> {
                        let mut out = vec![[0u8; 32]; self.0.len()];
                        simd.execute(HashPairs64BulkOp {
                            pairs: self.0,
                            outputs: &mut out,
                        });
                        out
                    }
                }
                assert_eq!(check_dispatch(&RunPairsBulk(&pairs)), expected);
            }
        }

        // Check the parent kernel directly, including its portable path.
        {
            let pairs: Vec<[u8; 64]> = (0..32)
                .map(|i| array::from_fn(|j| ((i * 37 + j * 11) & 0xff) as u8))
                .collect();
            let pa: &[[u8; 64]; 16] = (&pairs[..16]).try_into().unwrap();
            let pb: &[[u8; 64]; 16] = (&pairs[16..32]).try_into().unwrap();
            struct RunParents32<'a>(&'a [[u8; 64]; 16], &'a [[u8; 64]; 16]);
            impl<S: Simd> Operation<S> for &RunParents32<'_> {
                type Output = Vec<[u8; 32]>;
                fn portable(self, simd: S) -> Vec<[u8; 32]> {
                    let mut out = vec![[0u8; 32]; 32];
                    simd.execute(Compress32ParentsOp {
                        key: &IV,
                        pairs_a: self.0,
                        pairs_b: self.1,
                        flags: CHUNK_START | CHUNK_END | ROOT,
                        out_cvs: &mut out,
                    });
                    out
                }
            }
            let expected: Vec<[u8; 32]> =
                pairs.iter().map(|p| *blake3::hash(p).as_bytes()).collect();
            assert_eq!(check_dispatch(&RunParents32(pa, pb)), expected);
        }

        // Check packed 32-byte messages across full groups and tails.
        for count in [1usize, 4, 5, 8, 16, 17, 32, 33, 64] {
            let inputs: Vec<[u8; 32]> = (0..count)
                .map(|i| array::from_fn(|j| ((i * 31 + j * 13) & 0xff) as u8))
                .collect();
            let expected: Vec<[u8; 32]> =
                inputs.iter().map(|m| *blake3::hash(m).as_bytes()).collect();
            struct RunMany32<'a>(&'a [[u8; 32]]);
            impl<S: Simd> Operation<S> for &RunMany32<'_> {
                type Output = Vec<[u8; 32]>;
                fn portable(self, simd: S) -> Vec<[u8; 32]> {
                    let mut out = vec![[0u8; 32]; self.0.len()];
                    simd.execute(HashMany32Op {
                        inputs: self.0,
                        outputs: &mut out,
                    });
                    out
                }
            }
            assert_eq!(check_dispatch(&RunMany32(&inputs)), expected);

            // Use the packed bulk operation only when no messages remain for a tail.
            if count >= 32 && count % 32 == 0 {
                struct RunMany32Bulk<'a>(&'a [[u8; 32]]);
                impl<S: Simd> Operation<S> for &RunMany32Bulk<'_> {
                    type Output = Vec<[u8; 32]>;
                    fn portable(self, simd: S) -> Vec<[u8; 32]> {
                        let mut out = vec![[0u8; 32]; self.0.len()];
                        simd.execute(HashMany32BulkOp {
                            inputs: self.0,
                            outputs: &mut out,
                        });
                        out
                    }
                }
                assert_eq!(check_dispatch(&RunMany32Bulk(&inputs)), expected);
            }
        }

        // Interrupt a run of 64-byte inputs with a shorter message.
        for (count, mismatch_at) in [(32usize, None), (64, None), (64, Some(40))] {
            let mut msgs: Vec<Vec<u8>> = (0..count)
                .map(|i| (0..64).map(|j| ((i * 19 + j * 5) & 0xff) as u8).collect())
                .collect();
            if let Some(pos) = mismatch_at {
                msgs[pos].truncate(32);
            }
            struct RunMany64<'a>(&'a [Vec<u8>]);
            impl<S: Simd> Operation<S> for &RunMany64<'_> {
                type Output = (usize, Vec<[u8; 32]>);
                fn portable(self, simd: S) -> (usize, Vec<[u8; 32]>) {
                    let mut out = vec![[0u8; 32]; self.0.len()];
                    let done = simd.execute(HashMany64AsRefOp {
                        inputs: self.0,
                        outputs: &mut out,
                    });
                    (done, out)
                }
            }

            // A backend can stop before the mismatched input to avoid a partial group. Check the
            // returned prefix on that path. A uniform batch must agree across all backends.
            if let Some(mismatch) = mismatch_at {
                let (done, out) = dispatch(&RunMany64(&msgs));
                assert!(done <= mismatch);
                for i in 0..done {
                    assert_eq!(out[i], *blake3::hash(&msgs[i]).as_bytes());
                }
            } else {
                let (done, out) = check_dispatch(&RunMany64(&msgs));
                assert_eq!(done, count);
                for (m, got) in msgs.iter().zip(&out) {
                    assert_eq!(*got, *blake3::hash(m).as_bytes());
                }
            }
        }

        // Use 35 messages so the 32-lane path has a tail. Vary the length across the padding
        // boundaries and into multi-block inputs.
        for len in [
            0usize, 1, 3, 4, 7, 8, 9, 15, 16, 31, 32, 33, 36, 40, 63, 64, 65, 72, 73, 96, 100, 128,
            256, 1024,
        ] {
            let msgs: Vec<Vec<u8>> = (0..35)
                .map(|i| {
                    (0..len)
                        .map(|j| ((i * 23 + j * 11 + len) & 0xff) as u8)
                        .collect()
                })
                .collect();
            let refs: Vec<&[u8]> = msgs.iter().map(|v| v.as_slice()).collect();
            let expected: Vec<[u8; 32]> =
                msgs.iter().map(|m| *blake3::hash(m).as_bytes()).collect();
            struct RunManyShort<'a>(&'a [&'a [u8]], usize);
            impl<S: Simd> Operation<S> for &RunManyShort<'_> {
                type Output = Vec<[u8; 32]>;
                fn portable(self, simd: S) -> Vec<[u8; 32]> {
                    let mut out = vec![[0u8; 32]; self.0.len()];
                    simd.execute(HashManyShortOp {
                        inputs: self.0,
                        len: self.1,
                        outputs: &mut out,
                    });
                    out
                }
            }
            assert_eq!(check_dispatch(&RunManyShort(&refs, len)), expected);
        }

        // Check paired inputs that use one or two blocks each.
        for (l_len, r_len) in [(0usize, 0usize), (32, 32), (36, 40), (64, 64), (0, 64)] {
            let mut l_blk = [0u8; 64];
            let mut r_blk = [0u8; 64];
            for (i, b) in l_blk.iter_mut().enumerate().take(l_len) {
                *b = ((i * 17 + l_len * 3 + 5) & 0xff) as u8;
            }
            for (i, b) in r_blk.iter_mut().enumerate().take(r_len) {
                *b = ((i * 29 + r_len * 7 + 11) & 0xff) as u8;
            }
            let expected = (
                *blake3::hash(&l_blk[..l_len]).as_bytes(),
                *blake3::hash(&r_blk[..r_len]).as_bytes(),
            );
            struct RunPair1<'a>(&'a [u8; 64], &'a [u8; 64], u32, u32);
            impl<S: Simd> Operation<S> for &RunPair1<'_> {
                type Output = ([u8; 32], [u8; 32]);
                fn portable(self, simd: S) -> ([u8; 32], [u8; 32]) {
                    simd.execute(HashPair1BlockOp {
                        left: self.0,
                        right: self.1,
                        left_len: self.2,
                        right_len: self.3,
                    })
                }
            }
            assert_eq!(
                check_dispatch(&RunPair1(&l_blk, &r_blk, l_len as u32, r_len as u32)),
                expected
            );
        }
        for (l1_len, r1_len) in [(8usize, 8usize), (1, 64), (64, 64)] {
            let l_full: Vec<u8> = (0..64 + l1_len)
                .map(|i| ((i * 13 + l1_len * 5 + 1) & 0xff) as u8)
                .collect();
            let r_full: Vec<u8> = (0..64 + r1_len)
                .map(|i| ((i * 31 + r1_len * 9 + 7) & 0xff) as u8)
                .collect();
            let l0: [u8; 64] = l_full[..64].try_into().unwrap();
            let mut l1 = [0u8; 64];
            l1[..l1_len].copy_from_slice(&l_full[64..]);
            let r0: [u8; 64] = r_full[..64].try_into().unwrap();
            let mut r1 = [0u8; 64];
            r1[..r1_len].copy_from_slice(&r_full[64..]);
            let expected = (
                *blake3::hash(&l_full).as_bytes(),
                *blake3::hash(&r_full).as_bytes(),
            );
            struct RunPair2<'a>(
                &'a [u8; 64],
                &'a [u8; 64],
                u32,
                &'a [u8; 64],
                &'a [u8; 64],
                u32,
            );
            impl<S: Simd> Operation<S> for &RunPair2<'_> {
                type Output = ([u8; 32], [u8; 32]);
                fn portable(self, simd: S) -> ([u8; 32], [u8; 32]) {
                    simd.execute(HashPair2BlocksOp {
                        left0: self.0,
                        left1: self.1,
                        left1_len: self.2,
                        right0: self.3,
                        right1: self.4,
                        right1_len: self.5,
                    })
                }
            }
            assert_eq!(
                check_dispatch(&RunPair2(&l0, &l1, l1_len as u32, &r0, &r1, r1_len as u32)),
                expected
            );
        }

        // Cross the low counter boundary in both complete output groups and tails.
        let block: [u8; 64] = array::from_fn(|i| (i * 7 + 3) as u8);
        for (out_len, base_counter) in [
            (64usize, 0u64),
            (320, 0),
            (1088, (1u64 << 32) - 3),
            (2112, 0),
            (2112, (1u64 << 32) - 5),
        ] {
            struct RunXof<'a>(&'a [u8; 64], usize, u64);
            impl<S: Simd> Operation<S> for &RunXof<'_> {
                type Output = Vec<u8>;
                fn portable(self, simd: S) -> Vec<u8> {
                    let mut out = vec![0u8; self.1];
                    simd.execute(FillXofBlocksOp {
                        cv: &IV,
                        block: self.0,
                        block_len: 64,
                        flags: CHUNK_START | CHUNK_END | ROOT,
                        base_counter: self.2,
                        out: &mut out,
                    });
                    out
                }
            }
            let got = check_dispatch(&RunXof(&block, out_len, base_counter));
            let mut expected = vec![0u8; out_len];
            let mut xof = blake3::Hasher::new().update(&block).finalize_xof();
            xof.set_position(base_counter * 64);
            xof.fill(&mut expected);
            assert_eq!(got, expected);
        }

        // Compare both the addresses and values after five steps from a nonzero counter.
        let prefix = [0xA5u8; 16];
        let adrs: Vec<[u8; 32]> = (0..19)
            .map(|i| array::from_fn(|j| ((i * 11 + j * 3) & 0xff) as u8))
            .collect();
        let vals: Vec<[u8; 16]> = (0..19)
            .map(|i| array::from_fn(|j| ((i * 17 + j * 5) & 0xff) as u8))
            .collect();
        struct RunChains<'a>(&'a [u8; 16], &'a [[u8; 32]], &'a [[u8; 16]]);
        impl<S: Simd> Operation<S> for &RunChains<'_> {
            type Output = (Vec<[u8; 32]>, Vec<[u8; 16]>);
            fn portable(self, simd: S) -> Self::Output {
                let mut a = self.1.to_vec();
                let mut v = self.2.to_vec();
                simd.execute(HashChainsOp {
                    prefix: self.0,
                    adrs: &mut a,
                    vals: &mut v,
                    start_step: 2,
                    steps: 5,
                });
                (a, v)
            }
        }
        check_dispatch(&RunChains(&prefix, &adrs, &vals));
    }

    struct RunHashSlice<'a> {
        data: &'a [u8],
        base_counter: u64,
        is_root: bool,
    }

    impl<S: Simd> Operation<S> for &RunHashSlice<'_> {
        type Output = [u8; 32];
        fn portable(self, simd: S) -> [u8; 32] {
            simd.execute(HashSliceOp {
                key: &IV,
                input: self.data,
                base_counter: self.base_counter,
                flags: 0,
                is_root: self.is_root,
            })
        }
    }

    struct RunPairsRoot<'a>(&'a [[u8; 64]]);

    impl<S: Simd> Operation<S> for &RunPairsRoot<'_> {
        type Output = Vec<[u8; 32]>;
        fn portable(self, simd: S) -> Vec<[u8; 32]> {
            let mut out = vec![[0u8; 32]; self.0.len()];
            let bulk = (self.0.len() / 32) * 32;
            if bulk > 0 {
                simd.execute(HashPairs64BulkOp {
                    pairs: &self.0[..bulk],
                    outputs: &mut out[..bulk],
                });
            }
            if bulk < self.0.len() {
                simd.execute(CompressPairsOp {
                    key: &IV,
                    pairs: &self.0[bulk..],
                    flags: CHUNK_START | CHUNK_END | ROOT,
                    out_cvs: &mut out[bulk..],
                });
            }
            out
        }
    }

    #[test]
    fn minifuzz_hash_slice_and_batch_ops() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(32)
            .test(|u| {
                // Randomized multi-chunk slice lengths including 32 KiB+ AVX-512 packed paths.
                let len = if u.arbitrary::<bool>()? {
                    u.int_in_range(0usize..=4096)?
                } else {
                    u.int_in_range(32_768usize..=70_000)?
                };
                let seed: u8 = u.arbitrary()?;
                let data: Vec<u8> = (0..len)
                    .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 8)) as u8))
                    .collect();
                assert_eq!(
                    check_dispatch(&RunHashSlice {
                        data: &data,
                        base_counter: 0,
                        is_root: true,
                    }),
                    *blake3::hash(&data).as_bytes()
                );

                // Vary the number of full groups and trailing pairs.
                let count = u.int_in_range(1usize..=66)?;
                let pairs: Vec<[u8; 64]> = (0..count)
                    .map(|i| array::from_fn(|j| seed.wrapping_add((i * 17 + j * 13) as u8)))
                    .collect();
                let got = check_dispatch(&RunPairsRoot(&pairs));
                for (p, h) in pairs.iter().zip(&got) {
                    assert_eq!(*h, *blake3::hash(p).as_bytes());
                }
                Ok(())
            });
    }

    #[test]
    fn hash_many_short_32_prefix_on_longer_slices_all_backends() {
        // Leave 16 extra bytes in each source slice to expose reads past the prefix.
        let storage: Vec<[u8; 48]> = (0..18usize)
            .map(|i| array::from_fn(|j| (i * 23 + j * 11) as u8))
            .collect();
        let refs: Vec<&[u8]> = storage.iter().map(|b| &b[..]).collect();
        struct RunShort<'a>(&'a [&'a [u8]]);
        impl<S: Simd> Operation<S> for &RunShort<'_> {
            type Output = Vec<[u8; 32]>;
            fn portable(self, simd: S) -> Vec<[u8; 32]> {
                let mut out = vec![[0u8; 32]; self.0.len()];
                simd.execute(HashManyShortOp {
                    inputs: self.0,
                    len: 32,
                    outputs: &mut out,
                });
                out
            }
        }

        // Every backend must hash exactly the first 32 bytes of each slice.
        let got = check_dispatch(&RunShort(&refs));
        for (buf, h) in storage.iter().zip(&got) {
            assert_eq!(*h, *blake3::hash(&buf[..32]).as_bytes());
        }
    }
}
