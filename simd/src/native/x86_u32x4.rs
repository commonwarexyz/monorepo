//! SSE implementations of the fixed four-word instructions shared by x86-64 tokens.
//!
//! Every x86-64 token's construction check implies SSE4.1 and the earlier SSE levels,
//! so a token may call these entries after its construction succeeded.

use core::arch::x86_64::*;

#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn load(input: &[u32]) -> __m128i {
    assert!(input.len() >= 4);
    // SAFETY: This entry enables the required feature. Slice bounds above establish
    // the readable or writable extent for unaligned memory operations.
    unsafe { _mm_loadu_si128(input.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn store(value: __m128i, output: &mut [u32]) {
    assert!(output.len() >= 4);
    // SAFETY: This entry enables the required feature. Slice bounds above establish
    // the readable or writable extent for unaligned memory operations.
    unsafe { _mm_storeu_si128(output.as_mut_ptr().cast(), value) }
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn add(a: __m128i, b: __m128i) -> __m128i {
    _mm_add_epi32(a, b)
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn shuffle<const MASK: i32>(value: __m128i) -> __m128i {
    assert!((0..256).contains(&MASK));
    _mm_shuffle_epi32::<MASK>(value)
}

#[inline]
#[target_feature(enable = "ssse3")]
unsafe fn byte_swap_words(value: __m128i) -> __m128i {
    _mm_shuffle_epi8(
        value,
        _mm_set_epi32(0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203),
    )
}

#[inline]
#[target_feature(enable = "ssse3")]
pub(super) unsafe fn load_be(input: &[u8]) -> __m128i {
    assert!(input.len() >= 16);
    // SAFETY: This entry enables the required feature. Slice bounds above establish
    // the readable or writable extent for unaligned memory operations.
    unsafe { byte_swap_words(_mm_loadu_si128(input.as_ptr().cast())) }
}

#[inline]
#[target_feature(enable = "ssse3")]
pub(super) unsafe fn load_be2(input: &[u8]) -> __m128i {
    assert!(input.len() >= 8);
    // SAFETY: This entry enables the required feature. Slice bounds above establish
    // the readable or writable extent for unaligned memory operations.
    unsafe { byte_swap_words(_mm_loadl_epi64(input.as_ptr().cast())) }
}

#[inline]
#[target_feature(enable = "ssse3")]
pub(super) unsafe fn store_be(value: __m128i, output: &mut [u8]) {
    assert!(output.len() >= 16);
    // SAFETY: This entry enables the required feature. Slice bounds above establish
    // the readable or writable extent for unaligned memory operations.
    unsafe { _mm_storeu_si128(output.as_mut_ptr().cast(), byte_swap_words(value)) }
}

#[inline]
#[target_feature(enable = "ssse3")]
pub(super) unsafe fn align<const N: i32>(a: __m128i, b: __m128i) -> __m128i {
    assert!((0..=4).contains(&N));
    match N {
        0 => a,
        1 => _mm_alignr_epi8::<4>(b, a),
        2 => _mm_alignr_epi8::<8>(b, a),
        3 => _mm_alignr_epi8::<12>(b, a),
        4 => b,
        _ => unreachable!(),
    }
}

#[inline]
#[target_feature(enable = "sse4.1")]
pub(super) unsafe fn blend<const MASK: i32>(a: __m128i, b: __m128i) -> __m128i {
    assert!((0..16).contains(&MASK));
    macro_rules! blend_imm {
        ($($m:literal => $w:literal),* $(,)?) => {
            match MASK {
                $($m => _mm_blend_epi16::<$w>(a, b),)*
                _ => unreachable!(),
            }
        };
    }
    blend_imm!(
        0x0 => 0x00, 0x1 => 0x03, 0x2 => 0x0C, 0x3 => 0x0F,
        0x4 => 0x30, 0x5 => 0x33, 0x6 => 0x3C, 0x7 => 0x3F,
        0x8 => 0xC0, 0x9 => 0xC3, 0xA => 0xCC, 0xB => 0xCF,
        0xC => 0xF0, 0xD => 0xF3, 0xE => 0xFC, 0xF => 0xFF,
    )
}

/// Loads four little-endian words from the first 16 bytes.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn load_le(input: &[u8]) -> __m128i {
    assert!(input.len() >= 16);

    // SAFETY: This entry enables SSE2. Slice bounds establish 16 readable bytes.
    unsafe { _mm_loadu_si128(input.as_ptr().cast()) }
}

/// Stores four little-endian words in the first 16 bytes.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn store_le(value: __m128i, output: &mut [u8]) {
    assert!(output.len() >= 16);

    // SAFETY: This entry enables SSE2. Slice bounds establish 16 writable bytes.
    unsafe { _mm_storeu_si128(output.as_mut_ptr().cast(), value) }
}

/// Combines two four-word vectors with a bitwise XOR.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn xor(a: __m128i, b: __m128i) -> __m128i {
    _mm_xor_si128(a, b)
}

/// Rotates each 32-bit word right by `N` bits.
///
/// # Safety
///
/// The CPU must support SSSE3.
#[inline]
#[target_feature(enable = "ssse3")]
pub(super) unsafe fn rotate_right<const N: u32>(value: __m128i) -> __m128i {
    assert!(N < 32);
    macro_rules! rot_imm {
        ($($k:literal => $rev:literal),* $(,)?) => {
            match N {
                0 => value,
                8 => _mm_shuffle_epi8(
                    value,
                    _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12),
                ),
                16 => _mm_shuffle_epi8(
                    value,
                    _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13),
                ),
                $($k => _mm_or_si128(_mm_srli_epi32::<$k>(value), _mm_slli_epi32::<$rev>(value)),)*
                _ => unreachable!(),
            }
        };
    }
    rot_imm!(
        1 => 31, 2 => 30, 3 => 29, 4 => 28, 5 => 27, 6 => 26, 7 => 25,
        9 => 23, 10 => 22, 11 => 21, 12 => 20, 13 => 19, 14 => 18, 15 => 17,
        17 => 15, 18 => 14, 19 => 13, 20 => 12, 21 => 11, 22 => 10, 23 => 9,
        24 => 8, 25 => 7, 26 => 6, 27 => 5, 28 => 4, 29 => 3, 30 => 2, 31 => 1,
    )
}

/// Interleaves the low pair of words from each input.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn zip_lo(a: __m128i, b: __m128i) -> __m128i {
    _mm_unpacklo_epi32(a, b)
}

/// Interleaves the high pair of words from each input.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn zip_hi(a: __m128i, b: __m128i) -> __m128i {
    _mm_unpackhi_epi32(a, b)
}

/// Joins the low 64 bits of each input.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn zip64_lo(a: __m128i, b: __m128i) -> __m128i {
    _mm_unpacklo_epi64(a, b)
}

/// Joins the high 64 bits of each input.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn zip64_hi(a: __m128i, b: __m128i) -> __m128i {
    _mm_unpackhi_epi64(a, b)
}

/// Collects even words from the first input followed by the second.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn unzip_lo(a: __m128i, b: __m128i) -> __m128i {
    _mm_castps_si128(_mm_shuffle_ps::<0x88>(
        _mm_castsi128_ps(a),
        _mm_castsi128_ps(b),
    ))
}

/// Collects odd words from the first input followed by the second.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn unzip_hi(a: __m128i, b: __m128i) -> __m128i {
    _mm_castps_si128(_mm_shuffle_ps::<0xDD>(
        _mm_castsi128_ps(a),
        _mm_castsi128_ps(b),
    ))
}

/// Prefetches the start of a nonempty slice for reading.
///
/// # Safety
///
/// The CPU must support SSE2.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn prefetch_read(data: &[u8]) {
    if !data.is_empty() {
        _mm_prefetch(data.as_ptr().cast(), _MM_HINT_T0);
    }
}
