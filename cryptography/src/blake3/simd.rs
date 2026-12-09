//! SIMD-accelerated 16-lane keyed zero-prefix BLAKE3 WOTS+C kernels (x86_64 AVX-512 and AVX2).

#[cfg(any(
    feature = "std",
    target_feature = "avx2",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
use super::DIGEST_LENGTH;
use super::{Digest, WotsLanesX16};

#[cfg(any(
    feature = "std",
    target_feature = "avx2",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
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

// BLAKE3 domain flags.
#[cfg(any(
    feature = "std",
    target_feature = "avx2",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
const FLAG_CHUNK_START: i32 = 1;
#[cfg(any(
    feature = "std",
    target_feature = "avx2",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
const FLAG_CHUNK_END_ROOT: i32 = 2 | 8;
// CHUNK_START (1) | CHUNK_END (2) | ROOT (8) = 11.
#[cfg(any(
    feature = "std",
    target_feature = "avx2",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
const FLAGS_HASH_SINGLE: i32 = FLAG_CHUNK_START | FLAG_CHUNK_END_ROOT;

/// Number of independent lanes processed by the SIMD short-message batch kernel.
pub(super) const X16_LANES: usize = 16;

/// Maximum message length (one BLAKE3 chunk) handled by the SIMD short-message kernel.
pub(super) const MAX_SHORT_LEN: usize = blake3::CHUNK_LEN;

/// Minimum equal-length run size where the SIMD batch kernel beats serial blake3::hash.
#[inline]
pub(super) fn minimum_x16_batch_len() -> Option<usize> {
    #[cfg(feature = "std")]
    {
        if (std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl"))
            || std::arch::is_x86_feature_detected!("avx2")
        {
            Some(4)
        } else {
            None
        }
    }
    #[cfg(not(feature = "std"))]
    {
        cfg_if::cfg_if! {
            if #[cfg(any(
                all(
                    target_feature = "avx512f",
                    target_feature = "avx512bw",
                    target_feature = "avx512vl",
                ),
                target_feature = "avx2",
            ))] {
                Some(4)
            } else {
                None
            }
        }
    }
}

/// Hash 16 equal-length messages (len <= 1024, single BLAKE3 chunk) in parallel SIMD lanes.
#[inline]
pub(super) fn hash_x16_short(messages: [&[u8]; X16_LANES]) -> Option<[Digest; X16_LANES]> {
    let len = messages[0].len();
    if len > MAX_SHORT_LEN || !messages[1..].iter().all(|m| m.len() == len) {
        return None;
    }
    #[cfg(feature = "std")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            // SAFETY: Runtime CPU feature detection confirmed AVX-512F/BW/VL and equal length <= 1024.
            return Some(unsafe { hash_x16_short_avx512(messages, len) });
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime CPU feature detection confirmed AVX2 and equal length <= 1024.
            return Some(unsafe { hash_x16_short_avx2_pair(messages, len) });
        }
        None
    }
    #[cfg(not(feature = "std"))]
    {
        cfg_if::cfg_if! {
            if #[cfg(all(
                target_feature = "avx512f",
                target_feature = "avx512bw",
                target_feature = "avx512vl",
            ))] {
                // SAFETY: Target features verified at compile time and equal length <= 1024.
                Some(unsafe { hash_x16_short_avx512(messages, len) })
            } else if #[cfg(target_feature = "avx2")] {
                // SAFETY: Target feature verified at compile time and equal length <= 1024.
                Some(unsafe { hash_x16_short_avx2_pair(messages, len) })
            } else {
                let _ = messages;
                None
            }
        }
    }
}

// KEYED_HASH (16) | CHUNK_START (1) | CHUNK_END (2) | ROOT (8) = 27.
#[cfg(any(
    feature = "std",
    target_feature = "avx2",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
const FLAGS_KEYED_SINGLE: i32 = 27;

#[cfg(any(feature = "std", target_feature = "avx2"))]
const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// Derives 16 per-chain 32-byte BLAKE3 keys for `(label, counter, chain_idx = 0..16)`
/// using AVX-512 (16-wide) or AVX2 (two 8-wide passes). Returns `true` if a SIMD kernel ran.
#[inline]
pub(super) fn derive_chain_keys_x16(prefix: &[u32; 6], out_keys: &mut [[u32; 16]; 8]) -> bool {
    #[cfg(feature = "std")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            // SAFETY: Runtime CPU feature detection confirmed AVX-512F/BW/VL.
            unsafe { derive_chain_keys_avx512(prefix, out_keys) };
            return true;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime CPU feature detection confirmed AVX2.
            unsafe { derive_chain_keys_avx2_pair(prefix, out_keys) };
            return true;
        }
        false
    }
    #[cfg(not(feature = "std"))]
    {
        cfg_if::cfg_if! {
            if #[cfg(all(
                target_feature = "avx512f",
                target_feature = "avx512bw",
                target_feature = "avx512vl",
            ))] {
                // SAFETY: Target features verified at compile time.
                unsafe { derive_chain_keys_avx512(prefix, out_keys) };
                true
            } else if #[cfg(target_feature = "avx2")] {
                // SAFETY: Target feature verified at compile time.
                unsafe { derive_chain_keys_avx2_pair(prefix, out_keys) };
                true
            } else {
                let _ = (prefix, out_keys);
                false
            }
        }
    }
}

/// Runs `steps` word-major keyed zero-prefix 64-byte WOTS+C BLAKE3 chain steps across 16 lanes
/// using AVX-512 (16-wide) or AVX2 (two 8-wide passes). Returns `true` if a SIMD kernel ran.
#[inline]
pub(super) fn step_wots_x16(lanes: &mut WotsLanesX16, steps: usize) -> bool {
    #[cfg(feature = "std")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            // SAFETY: Runtime CPU feature detection confirmed AVX-512F/BW/VL.
            unsafe { step_wots_avx512(lanes, steps) };
            return true;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime CPU feature detection confirmed AVX2.
            unsafe { step_wots_avx2_pair(lanes, steps) };
            return true;
        }
        false
    }
    #[cfg(not(feature = "std"))]
    {
        cfg_if::cfg_if! {
            if #[cfg(all(
                target_feature = "avx512f",
                target_feature = "avx512bw",
                target_feature = "avx512vl",
            ))] {
                // SAFETY: Target features verified at compile time.
                unsafe { step_wots_avx512(lanes, steps) };
                true
            } else if #[cfg(target_feature = "avx2")] {
                // SAFETY: Target feature verified at compile time.
                unsafe { step_wots_avx2_pair(lanes, steps) };
                true
            } else {
                let _ = (lanes, steps);
                false
            }
        }
    }
}

#[cfg(any(
    feature = "std",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn g_x16(
    a: &mut core::arch::x86_64::__m512i,
    b: &mut core::arch::x86_64::__m512i,
    c: &mut core::arch::x86_64::__m512i,
    d: &mut core::arch::x86_64::__m512i,
    mx: Option<core::arch::x86_64::__m512i>,
    my: Option<core::arch::x86_64::__m512i>,
) {
    use core::arch::x86_64::*;
    *a = _mm512_add_epi32(*a, *b);
    if let Some(x) = mx {
        *a = _mm512_add_epi32(*a, x);
    }
    *d = _mm512_ror_epi32(_mm512_xor_si512(*d, *a), 16);
    *c = _mm512_add_epi32(*c, *d);
    *b = _mm512_ror_epi32(_mm512_xor_si512(*b, *c), 12);

    *a = _mm512_add_epi32(*a, *b);
    if let Some(y) = my {
        *a = _mm512_add_epi32(*a, y);
    }
    *d = _mm512_ror_epi32(_mm512_xor_si512(*d, *a), 8);
    *c = _mm512_add_epi32(*c, *d);
    *b = _mm512_ror_epi32(_mm512_xor_si512(*b, *c), 7);
}

#[cfg(any(
    feature = "std",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn derive_chain_keys_avx512(prefix: &[u32; 6], out_keys: &mut [[u32; 16]; 8]) {
    use core::arch::x86_64::*;

    let m0 = _mm512_set1_epi32(prefix[0] as i32);
    let m1 = _mm512_set1_epi32(prefix[1] as i32);
    let m2 = _mm512_set1_epi32(prefix[2] as i32);
    let m3 = _mm512_set1_epi32(prefix[3] as i32);
    let m4 = _mm512_set1_epi32(prefix[4] as i32);
    let m5 = _mm512_set1_epi32(prefix[5] as i32);
    let m6 = _mm512_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);

    let mut v0 = _mm512_set1_epi32(BLAKE3_IV[0] as i32);
    let mut v1 = _mm512_set1_epi32(BLAKE3_IV[1] as i32);
    let mut v2 = _mm512_set1_epi32(BLAKE3_IV[2] as i32);
    let mut v3 = _mm512_set1_epi32(BLAKE3_IV[3] as i32);
    let mut v4 = _mm512_set1_epi32(BLAKE3_IV[4] as i32);
    let mut v5 = _mm512_set1_epi32(BLAKE3_IV[5] as i32);
    let mut v6 = _mm512_set1_epi32(BLAKE3_IV[6] as i32);
    let mut v7 = _mm512_set1_epi32(BLAKE3_IV[7] as i32);
    let mut v8 = v0;
    let mut v9 = v1;
    let mut v10 = v2;
    let mut v11 = v3;
    let mut v12 = _mm512_setzero_si512();
    let mut v13 = _mm512_setzero_si512();
    let mut v14 = _mm512_set1_epi32(25);
    let mut v15 = _mm512_set1_epi32(FLAGS_HASH_SINGLE);

    // SAFETY: AVX-512F/BW/VL are enabled on this function.
    unsafe {
        // Round 0: [0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15] (m7..m15 are zero)
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, Some(m0), Some(m1));
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, Some(m2), Some(m3));
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, Some(m4), Some(m5));
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, Some(m6), None);
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, None);
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, None);
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);

        // Round 1: [2,6,3,10, 7,0,4,13, 1,11,12,5, 9,14,15,8]
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, Some(m2), Some(m6));
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, Some(m3), None);
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, Some(m0));
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, Some(m4), None);
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, Some(m1), None);
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, Some(m5));
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);

        // Round 2: [3,4,10,12, 13,2,7,14, 6,5,9,0, 11,15,8,1]
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, Some(m3), Some(m4));
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, None);
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, Some(m2));
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, None);
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, Some(m6), Some(m5));
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, Some(m0));
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, Some(m1));

        // Round 3: [10,7,12,9, 14,3,13,15, 4,0,11,2, 5,8,1,6]
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, None);
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, Some(m3));
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, None);
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, Some(m4), Some(m0));
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, Some(m2));
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m5), None);
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, Some(m1), Some(m6));

        // Round 4: [12,13,9,11, 15,10,14,8, 7,2,5,3, 0,1,6,4]
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, None);
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, None);
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, None);
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, Some(m2));
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, Some(m5), Some(m3));
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m0), Some(m1));
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, Some(m6), Some(m4));

        // Round 5: [9,14,11,5, 8,12,15,1, 13,3,0,10, 2,6,4,7]
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, Some(m5));
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, None);
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, Some(m1));
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, Some(m3));
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, Some(m0), None);
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m2), Some(m6));
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, Some(m4), None);

        // Round 6: [11,15,5,0, 1,9,8,6, 14,10,2,12, 3,4,7,13]
        g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
        g_x16(&mut v1, &mut v5, &mut v9, &mut v13, Some(m5), Some(m0));
        g_x16(&mut v2, &mut v6, &mut v10, &mut v14, Some(m1), None);
        g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, Some(m6));
        g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, None);
        g_x16(&mut v1, &mut v6, &mut v11, &mut v12, Some(m2), None);
        g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m3), Some(m4));
        g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);
    }

    // SAFETY: `out_keys` holds 8 arrays of 16 `u32` words; unaligned store is always safe.
    unsafe {
        _mm512_storeu_si512(out_keys[0].as_mut_ptr().cast(), _mm512_xor_si512(v0, v8));
        _mm512_storeu_si512(out_keys[1].as_mut_ptr().cast(), _mm512_xor_si512(v1, v9));
        _mm512_storeu_si512(out_keys[2].as_mut_ptr().cast(), _mm512_xor_si512(v2, v10));
        _mm512_storeu_si512(out_keys[3].as_mut_ptr().cast(), _mm512_xor_si512(v3, v11));
        _mm512_storeu_si512(out_keys[4].as_mut_ptr().cast(), _mm512_xor_si512(v4, v12));
        _mm512_storeu_si512(out_keys[5].as_mut_ptr().cast(), _mm512_xor_si512(v5, v13));
        _mm512_storeu_si512(out_keys[6].as_mut_ptr().cast(), _mm512_xor_si512(v6, v14));
        _mm512_storeu_si512(out_keys[7].as_mut_ptr().cast(), _mm512_xor_si512(v7, v15));
    }
}

#[cfg(any(
    feature = "std",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn step_wots_avx512(lanes: &mut WotsLanesX16, steps: usize) {
    use core::arch::x86_64::*;

    // SAFETY: `WotsLanesX16` is 64-byte aligned and every field holds 16 initialized `u32` words.
    let (k0, k1, k2, k3, k4, k5, k6, k7, mut m11, mut m12, mut m13, mut m14, mut m15) = unsafe {
        (
            _mm512_load_si512(lanes.key[0].as_ptr().cast()),
            _mm512_load_si512(lanes.key[1].as_ptr().cast()),
            _mm512_load_si512(lanes.key[2].as_ptr().cast()),
            _mm512_load_si512(lanes.key[3].as_ptr().cast()),
            _mm512_load_si512(lanes.key[4].as_ptr().cast()),
            _mm512_load_si512(lanes.key[5].as_ptr().cast()),
            _mm512_load_si512(lanes.key[6].as_ptr().cast()),
            _mm512_load_si512(lanes.key[7].as_ptr().cast()),
            _mm512_load_si512(lanes.val[0].as_ptr().cast()),
            _mm512_load_si512(lanes.val[1].as_ptr().cast()),
            _mm512_load_si512(lanes.val[2].as_ptr().cast()),
            _mm512_load_si512(lanes.val[3].as_ptr().cast()),
            _mm512_load_si512(lanes.pos.as_ptr().cast()),
        )
    };

    // Precompute Round 0 Columns 0..3, Diagonal 0, and first half of Diagonal 1
    // (because m0..m10 are all zero in `[0u8; 44] || val[16] || pos_le[4]`).
    let (mut p0, mut p1, mut p2, mut p3) = (k0, k1, k2, k3);
    let (mut p4, mut p5, mut p6, mut p7) = (k4, k5, k6, k7);
    let (mut p8, mut p9, mut p10, mut p11) = (
        _mm512_set1_epi32(BLAKE3_IV[0] as i32),
        _mm512_set1_epi32(BLAKE3_IV[1] as i32),
        _mm512_set1_epi32(BLAKE3_IV[2] as i32),
        _mm512_set1_epi32(BLAKE3_IV[3] as i32),
    );
    let (mut p12, mut p13, mut p14, mut p15) = (
        _mm512_setzero_si512(),
        _mm512_setzero_si512(),
        _mm512_set1_epi32(64),
        _mm512_set1_epi32(FLAGS_KEYED_SINGLE),
    );
    // SAFETY: AVX-512F/BW/VL are enabled on this function.
    unsafe {
        g_x16(&mut p0, &mut p4, &mut p8, &mut p12, None, None);
        g_x16(&mut p1, &mut p5, &mut p9, &mut p13, None, None);
        g_x16(&mut p2, &mut p6, &mut p10, &mut p14, None, None);
        g_x16(&mut p3, &mut p7, &mut p11, &mut p15, None, None);
        g_x16(&mut p0, &mut p5, &mut p10, &mut p15, None, None);
        p1 = _mm512_add_epi32(p1, p6);
        p12 = _mm512_ror_epi32(_mm512_xor_si512(p12, p1), 16);
        p11 = _mm512_add_epi32(p11, p12);
        p6 = _mm512_ror_epi32(_mm512_xor_si512(p6, p11), 12);
    }

    let one = _mm512_set1_epi32(1);

    for _ in 0..steps {
        let mut v0 = p0;
        let mut v1 = p1;
        let mut v2 = p2;
        let mut v3 = p3;
        let mut v4 = p4;
        let mut v5 = p5;
        let mut v6 = p6;
        let mut v7 = p7;
        let mut v8 = p8;
        let mut v9 = p9;
        let mut v10 = p10;
        let mut v11 = p11;
        let mut v12 = p12;
        let mut v13 = p13;
        let mut v14 = p14;
        let mut v15 = p15;

        // SAFETY: AVX-512F/BW/VL are enabled on this function.
        unsafe {
            // Finish Round 0 Diagonal 1 (my = m11) + Diagonals 2..3.
            v1 = _mm512_add_epi32(_mm512_add_epi32(v1, v6), m11);
            v12 = _mm512_ror_epi32(_mm512_xor_si512(v12, v1), 8);
            v11 = _mm512_add_epi32(v11, v12);
            v6 = _mm512_ror_epi32(_mm512_xor_si512(v6, v11), 7);
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m12), Some(m13));
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, Some(m14), Some(m15));

            // Round 1: [2,6,3,10, 7,0,4,13, 1,11,12,5, 9,14,15,8]
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, None);
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, None);
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, Some(m13));
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, Some(m11));
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, Some(m12), None);
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, Some(m14));
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, Some(m15), None);

            // Round 2: [3,4,10,12, 13,2,7,14, 6,5,9,0, 11,15,8,1]
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, Some(m12));
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, Some(m13), None);
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, Some(m14));
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, None);
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, None);
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m11), Some(m15));
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);

            // Round 3: [10,7,12,9, 14,3,13,15, 4,0,11,2, 5,8,1,6]
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, None);
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, Some(m12), None);
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, Some(m14), None);
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, Some(m13), Some(m15));
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, None);
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, Some(m11), None);
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);

            // Round 4: [12,13,9,11, 15,10,14,8, 7,2,5,3, 0,1,6,4]
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, Some(m12), Some(m13));
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, Some(m11));
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, Some(m15), None);
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, Some(m14), None);
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, None, None);
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, None);
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);

            // Round 5: [9,14,11,5, 8,12,15,1, 13,3,0,10, 2,6,4,7]
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, None, Some(m14));
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, Some(m11), None);
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, Some(m12));
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, Some(m15), None);
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, Some(m13), None);
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, None);
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, None);

            // Round 6: [11,15,5,0, 1,9,8,6, 14,10,2,12, 3,4,7,13]
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, Some(m11), Some(m15));
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, None, None);
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, None, None);
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, None, None);
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, Some(m14), None);
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, None, Some(m12));
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, None, None);
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, None, Some(m13));
        }

        m11 = _mm512_xor_si512(v0, v8);
        m12 = _mm512_xor_si512(v1, v9);
        m13 = _mm512_xor_si512(v2, v10);
        m14 = _mm512_xor_si512(v3, v11);
        m15 = _mm512_add_epi32(m15, one);
    }

    // SAFETY: `WotsLanesX16` is 64-byte aligned and uniquely borrowed.
    unsafe {
        _mm512_store_si512(lanes.val[0].as_mut_ptr().cast(), m11);
        _mm512_store_si512(lanes.val[1].as_mut_ptr().cast(), m12);
        _mm512_store_si512(lanes.val[2].as_mut_ptr().cast(), m13);
        _mm512_store_si512(lanes.val[3].as_mut_ptr().cast(), m14);
        _mm512_store_si512(lanes.pos.as_mut_ptr().cast(), m15);
    }
}

#[cfg(any(feature = "std", target_feature = "avx2"))]
#[inline]
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
unsafe fn g_x8(
    a: &mut core::arch::x86_64::__m256i,
    b: &mut core::arch::x86_64::__m256i,
    c: &mut core::arch::x86_64::__m256i,
    d: &mut core::arch::x86_64::__m256i,
    mx: Option<core::arch::x86_64::__m256i>,
    my: Option<core::arch::x86_64::__m256i>,
    rot16: core::arch::x86_64::__m256i,
    rot8: core::arch::x86_64::__m256i,
) {
    use core::arch::x86_64::*;
    *a = _mm256_add_epi32(*a, *b);
    if let Some(x) = mx {
        *a = _mm256_add_epi32(*a, x);
    }
    let t = _mm256_xor_si256(*d, *a);
    *d = _mm256_shuffle_epi8(t, rot16);
    *c = _mm256_add_epi32(*c, *d);
    let t = _mm256_xor_si256(*b, *c);
    *b = _mm256_or_si256(_mm256_srli_epi32(t, 12), _mm256_slli_epi32(t, 20));

    *a = _mm256_add_epi32(*a, *b);
    if let Some(y) = my {
        *a = _mm256_add_epi32(*a, y);
    }
    let t = _mm256_xor_si256(*d, *a);
    *d = _mm256_shuffle_epi8(t, rot8);
    *c = _mm256_add_epi32(*c, *d);
    let t = _mm256_xor_si256(*b, *c);
    *b = _mm256_or_si256(_mm256_srli_epi32(t, 7), _mm256_slli_epi32(t, 25));
}

#[cfg(any(feature = "std", target_feature = "avx2"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn derive_chain_keys_avx2_pair(prefix: &[u32; 6], out_keys: &mut [[u32; 16]; 8]) {
    use core::arch::x86_64::*;

    let rot16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    let rot8 = _mm256_setr_epi8(
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8,
        13, 14, 15, 12,
    );
    let m0 = _mm256_set1_epi32(prefix[0] as i32);
    let m1 = _mm256_set1_epi32(prefix[1] as i32);
    let m2 = _mm256_set1_epi32(prefix[2] as i32);
    let m3 = _mm256_set1_epi32(prefix[3] as i32);
    let m4 = _mm256_set1_epi32(prefix[4] as i32);
    let m5 = _mm256_set1_epi32(prefix[5] as i32);

    for (half, idx_vec) in [
        (0usize, _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7)),
        (8usize, _mm256_setr_epi32(8, 9, 10, 11, 12, 13, 14, 15)),
    ] {
        let mut v = [
            _mm256_set1_epi32(BLAKE3_IV[0] as i32),
            _mm256_set1_epi32(BLAKE3_IV[1] as i32),
            _mm256_set1_epi32(BLAKE3_IV[2] as i32),
            _mm256_set1_epi32(BLAKE3_IV[3] as i32),
            _mm256_set1_epi32(BLAKE3_IV[4] as i32),
            _mm256_set1_epi32(BLAKE3_IV[5] as i32),
            _mm256_set1_epi32(BLAKE3_IV[6] as i32),
            _mm256_set1_epi32(BLAKE3_IV[7] as i32),
            _mm256_set1_epi32(BLAKE3_IV[0] as i32),
            _mm256_set1_epi32(BLAKE3_IV[1] as i32),
            _mm256_set1_epi32(BLAKE3_IV[2] as i32),
            _mm256_set1_epi32(BLAKE3_IV[3] as i32),
            _mm256_setzero_si256(),
            _mm256_setzero_si256(),
            _mm256_set1_epi32(25),
            _mm256_set1_epi32(FLAGS_HASH_SINGLE),
        ];
        let mw: [Option<__m256i>; 16] = [
            Some(m0), Some(m1), Some(m2), Some(m3), Some(m4), Some(m5), Some(idx_vec), None,
            None, None, None, None, None, None, None, None,
        ];
        for s in &MSG_SCHEDULE {
            // SAFETY: AVX2 is enabled on this function.
            unsafe {
                let (mut a, mut b, mut c, mut d) = (v[0], v[4], v[8], v[12]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[0]], mw[s[1]], rot16, rot8);
                (v[0], v[4], v[8], v[12]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[1], v[5], v[9], v[13]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[2]], mw[s[3]], rot16, rot8);
                (v[1], v[5], v[9], v[13]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[2], v[6], v[10], v[14]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[4]], mw[s[5]], rot16, rot8);
                (v[2], v[6], v[10], v[14]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[3], v[7], v[11], v[15]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[6]], mw[s[7]], rot16, rot8);
                (v[3], v[7], v[11], v[15]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[0], v[5], v[10], v[15]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[8]], mw[s[9]], rot16, rot8);
                (v[0], v[5], v[10], v[15]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[1], v[6], v[11], v[12]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[10]], mw[s[11]], rot16, rot8);
                (v[1], v[6], v[11], v[12]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[2], v[7], v[8], v[13]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[12]], mw[s[13]], rot16, rot8);
                (v[2], v[7], v[8], v[13]) = (a, b, c, d);
                let (mut a, mut b, mut c, mut d) = (v[3], v[4], v[9], v[14]);
                g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[14]], mw[s[15]], rot16, rot8);
                (v[3], v[4], v[9], v[14]) = (a, b, c, d);
            }
        }
        // SAFETY: `out_keys[w][half..half+8]` holds 8 writable `u32` words.
        unsafe {
            for w in 0..8 {
                _mm256_storeu_si256(
                    out_keys[w][half..].as_mut_ptr().cast(),
                    _mm256_xor_si256(v[w], v[w + 8]),
                );
            }
        }
    }
}

#[cfg(any(feature = "std", target_feature = "avx2"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn step_wots_avx2_pair(lanes: &mut WotsLanesX16, steps: usize) {
    use core::arch::x86_64::*;

    let rot16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    let rot8 = _mm256_setr_epi8(
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8,
        13, 14, 15, 12,
    );
    let one = _mm256_set1_epi32(1);

    for half in [0usize, 8usize] {
        // SAFETY: `WotsLanesX16` is 64-byte aligned, so both 32-byte halves are aligned.
        let (k, mut m11, mut m12, mut m13, mut m14, mut m15) = unsafe {
            (
                [
                    _mm256_load_si256(lanes.key[0][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[1][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[2][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[3][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[4][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[5][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[6][half..].as_ptr().cast()),
                    _mm256_load_si256(lanes.key[7][half..].as_ptr().cast()),
                ],
                _mm256_load_si256(lanes.val[0][half..].as_ptr().cast()),
                _mm256_load_si256(lanes.val[1][half..].as_ptr().cast()),
                _mm256_load_si256(lanes.val[2][half..].as_ptr().cast()),
                _mm256_load_si256(lanes.val[3][half..].as_ptr().cast()),
                _mm256_load_si256(lanes.pos[half..].as_ptr().cast()),
            )
        };

        for _ in 0..steps {
            let mut v = [
                k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7],
                _mm256_set1_epi32(BLAKE3_IV[0] as i32),
                _mm256_set1_epi32(BLAKE3_IV[1] as i32),
                _mm256_set1_epi32(BLAKE3_IV[2] as i32),
                _mm256_set1_epi32(BLAKE3_IV[3] as i32),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
                _mm256_set1_epi32(64),
                _mm256_set1_epi32(FLAGS_KEYED_SINGLE),
            ];
            let mw: [Option<__m256i>; 16] = [
                None, None, None, None, None, None, None, None,
                None, None, None, Some(m11), Some(m12), Some(m13), Some(m14), Some(m15),
            ];
            for s in &MSG_SCHEDULE {
                // SAFETY: AVX2 is enabled on this function.
                unsafe {
                    let (mut a, mut b, mut c, mut d) = (v[0], v[4], v[8], v[12]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[0]], mw[s[1]], rot16, rot8);
                    (v[0], v[4], v[8], v[12]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[1], v[5], v[9], v[13]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[2]], mw[s[3]], rot16, rot8);
                    (v[1], v[5], v[9], v[13]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[2], v[6], v[10], v[14]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[4]], mw[s[5]], rot16, rot8);
                    (v[2], v[6], v[10], v[14]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[3], v[7], v[11], v[15]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[6]], mw[s[7]], rot16, rot8);
                    (v[3], v[7], v[11], v[15]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[0], v[5], v[10], v[15]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[8]], mw[s[9]], rot16, rot8);
                    (v[0], v[5], v[10], v[15]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[1], v[6], v[11], v[12]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[10]], mw[s[11]], rot16, rot8);
                    (v[1], v[6], v[11], v[12]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[2], v[7], v[8], v[13]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[12]], mw[s[13]], rot16, rot8);
                    (v[2], v[7], v[8], v[13]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[3], v[4], v[9], v[14]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[14]], mw[s[15]], rot16, rot8);
                    (v[3], v[4], v[9], v[14]) = (a, b, c, d);
                }
            }
            m11 = _mm256_xor_si256(v[0], v[8]);
            m12 = _mm256_xor_si256(v[1], v[9]);
            m13 = _mm256_xor_si256(v[2], v[10]);
            m14 = _mm256_xor_si256(v[3], v[11]);
            m15 = _mm256_add_epi32(m15, one);
        }

        // SAFETY: `WotsLanesX16` is 64-byte aligned and uniquely borrowed.
        unsafe {
            _mm256_store_si256(lanes.val[0][half..].as_mut_ptr().cast(), m11);
            _mm256_store_si256(lanes.val[1][half..].as_mut_ptr().cast(), m12);
            _mm256_store_si256(lanes.val[2][half..].as_mut_ptr().cast(), m13);
            _mm256_store_si256(lanes.val[3][half..].as_mut_ptr().cast(), m14);
            _mm256_store_si256(lanes.pos[half..].as_mut_ptr().cast(), m15);
        }
    }
}

#[cfg(any(
    feature = "std",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn transpose_16x16_avx512(
    rows: &[core::arch::x86_64::__m512i; 16],
) -> [core::arch::x86_64::__m512i; 16] {
    use core::arch::x86_64::*;

    let mut u = [_mm512_setzero_si512(); 16];
    for g in 0..4 {
        let base = g * 4;
        let t0 = _mm512_unpacklo_epi32(rows[base], rows[base + 1]);
        let t1 = _mm512_unpackhi_epi32(rows[base], rows[base + 1]);
        let t2 = _mm512_unpacklo_epi32(rows[base + 2], rows[base + 3]);
        let t3 = _mm512_unpackhi_epi32(rows[base + 2], rows[base + 3]);

        u[base] = _mm512_unpacklo_epi64(t0, t2);
        u[base + 1] = _mm512_unpackhi_epi64(t0, t2);
        u[base + 2] = _mm512_unpacklo_epi64(t1, t3);
        u[base + 3] = _mm512_unpackhi_epi64(t1, t3);
    }

    let mut cols = [_mm512_setzero_si512(); 16];
    for k in 0..4 {
        let a = u[k];
        let b = u[4 + k];
        let c = u[8 + k];
        let d = u[12 + k];

        let p0 = _mm512_shuffle_i32x4::<0x44>(a, b);
        let p1 = _mm512_shuffle_i32x4::<0xEE>(a, b);
        let p2 = _mm512_shuffle_i32x4::<0x44>(c, d);
        let p3 = _mm512_shuffle_i32x4::<0xEE>(c, d);

        cols[k] = _mm512_shuffle_i32x4::<0x88>(p0, p2);
        cols[4 + k] = _mm512_shuffle_i32x4::<0xDD>(p0, p2);
        cols[8 + k] = _mm512_shuffle_i32x4::<0x88>(p1, p3);
        cols[12 + k] = _mm512_shuffle_i32x4::<0xDD>(p1, p3);
    }
    cols
}

#[cfg(any(
    feature = "std",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn compress_block_x16_avx512(
    cv: &mut [core::arch::x86_64::__m512i; 8],
    m: &[core::arch::x86_64::__m512i; 16],
    block_len: i32,
    flags: i32,
) {
    use core::arch::x86_64::*;

    let mut v0 = cv[0];
    let mut v1 = cv[1];
    let mut v2 = cv[2];
    let mut v3 = cv[3];
    let mut v4 = cv[4];
    let mut v5 = cv[5];
    let mut v6 = cv[6];
    let mut v7 = cv[7];
    let mut v8 = _mm512_set1_epi32(BLAKE3_IV[0] as i32);
    let mut v9 = _mm512_set1_epi32(BLAKE3_IV[1] as i32);
    let mut v10 = _mm512_set1_epi32(BLAKE3_IV[2] as i32);
    let mut v11 = _mm512_set1_epi32(BLAKE3_IV[3] as i32);
    let mut v12 = _mm512_setzero_si512();
    let mut v13 = _mm512_setzero_si512();
    let mut v14 = _mm512_set1_epi32(block_len);
    let mut v15 = _mm512_set1_epi32(flags);

    for s in &MSG_SCHEDULE {
        // SAFETY: AVX-512F/BW/VL are enabled on this function.
        unsafe {
            g_x16(&mut v0, &mut v4, &mut v8, &mut v12, Some(m[s[0]]), Some(m[s[1]]));
            g_x16(&mut v1, &mut v5, &mut v9, &mut v13, Some(m[s[2]]), Some(m[s[3]]));
            g_x16(&mut v2, &mut v6, &mut v10, &mut v14, Some(m[s[4]]), Some(m[s[5]]));
            g_x16(&mut v3, &mut v7, &mut v11, &mut v15, Some(m[s[6]]), Some(m[s[7]]));
            g_x16(&mut v0, &mut v5, &mut v10, &mut v15, Some(m[s[8]]), Some(m[s[9]]));
            g_x16(&mut v1, &mut v6, &mut v11, &mut v12, Some(m[s[10]]), Some(m[s[11]]));
            g_x16(&mut v2, &mut v7, &mut v8, &mut v13, Some(m[s[12]]), Some(m[s[13]]));
            g_x16(&mut v3, &mut v4, &mut v9, &mut v14, Some(m[s[14]]), Some(m[s[15]]));
        }
    }

    cv[0] = _mm512_xor_si512(v0, v8);
    cv[1] = _mm512_xor_si512(v1, v9);
    cv[2] = _mm512_xor_si512(v2, v10);
    cv[3] = _mm512_xor_si512(v3, v11);
    cv[4] = _mm512_xor_si512(v4, v12);
    cv[5] = _mm512_xor_si512(v5, v13);
    cv[6] = _mm512_xor_si512(v6, v14);
    cv[7] = _mm512_xor_si512(v7, v15);
}

#[cfg(any(
    feature = "std",
    all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
    ),
))]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn hash_x16_short_avx512(
    messages: [&[u8]; X16_LANES],
    len: usize,
) -> [Digest; X16_LANES] {
    use core::arch::x86_64::*;

    let mut cv = [
        _mm512_set1_epi32(BLAKE3_IV[0] as i32),
        _mm512_set1_epi32(BLAKE3_IV[1] as i32),
        _mm512_set1_epi32(BLAKE3_IV[2] as i32),
        _mm512_set1_epi32(BLAKE3_IV[3] as i32),
        _mm512_set1_epi32(BLAKE3_IV[4] as i32),
        _mm512_set1_epi32(BLAKE3_IV[5] as i32),
        _mm512_set1_epi32(BLAKE3_IV[6] as i32),
        _mm512_set1_epi32(BLAKE3_IV[7] as i32),
    ];

    let num_blocks = len.max(1).div_ceil(64);
    for blk in 0..num_blocks {
        let offset = blk * 64;
        let is_first = blk == 0;
        let is_last = blk + 1 == num_blocks;
        let block_len = if is_last { len - offset } else { 64 };
        let flags = (if is_first { FLAG_CHUNK_START } else { 0 })
            | (if is_last { FLAG_CHUNK_END_ROOT } else { 0 });

        let m = if block_len == 64 {
            let mut rows = [_mm512_setzero_si512(); 16];
            for lane in 0..16 {
                // SAFETY: Every message has length >= offset + 64.
                rows[lane] = unsafe {
                    _mm512_loadu_si512(messages[lane].as_ptr().add(offset).cast())
                };
            }
            // SAFETY: AVX-512F/BW/VL enabled.
            unsafe { transpose_16x16_avx512(&rows) }
        } else if block_len == 8 {
            // Hot path for 72-byte MMR internal nodes (block 1 has 8 bytes = 2 words).
            let mut w0 = [0u32; 16];
            let mut w1 = [0u32; 16];
            for lane in 0..16 {
                let s = &messages[lane][offset..offset + 8];
                w0[lane] = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                w1[lane] = u32::from_le_bytes([s[4], s[5], s[6], s[7]]);
            }
            let z = _mm512_setzero_si512();
            // SAFETY: w0 and w1 hold 16 initialized u32 words.
            unsafe {
                [
                    _mm512_loadu_si512(w0.as_ptr().cast()),
                    _mm512_loadu_si512(w1.as_ptr().cast()),
                    z, z, z, z, z, z, z, z, z, z, z, z, z, z,
                ]
            }
        } else {
            let mut padded = [[0u8; 64]; 16];
            for lane in 0..16 {
                padded[lane][..block_len]
                    .copy_from_slice(&messages[lane][offset..offset + block_len]);
            }
            let mut rows = [_mm512_setzero_si512(); 16];
            for lane in 0..16 {
                // SAFETY: padded[lane] has 64 initialized bytes.
                rows[lane] = unsafe { _mm512_loadu_si512(padded[lane].as_ptr().cast()) };
            }
            // SAFETY: AVX-512F/BW/VL enabled.
            unsafe { transpose_16x16_avx512(&rows) }
        };

        // SAFETY: AVX-512F/BW/VL enabled.
        unsafe { compress_block_x16_avx512(&mut cv, &m, block_len as i32, flags) };
    }

    let mut words = [[0u32; 16]; 8];
    for w in 0..8 {
        // SAFETY: words[w] holds 16 u32 words.
        unsafe { _mm512_storeu_si512(words[w].as_mut_ptr().cast(), cv[w]) };
    }
    let mut out = [Digest([0u8; DIGEST_LENGTH]); X16_LANES];
    for lane in 0..16 {
        for w in 0..8 {
            out[lane].0[w * 4..w * 4 + 4].copy_from_slice(&words[w][lane].to_le_bytes());
        }
    }
    out
}

#[cfg(any(feature = "std", target_feature = "avx2"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn hash_x16_short_avx2_pair(
    messages: [&[u8]; X16_LANES],
    len: usize,
) -> [Digest; X16_LANES] {
    use core::arch::x86_64::*;

    let rot16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    );
    let rot8 = _mm256_setr_epi8(
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
    );

    let mut out = [Digest([0u8; DIGEST_LENGTH]); X16_LANES];
    let num_blocks = len.max(1).div_ceil(64);
    for half in [0usize, 8usize] {
        let mut cv = [
            _mm256_set1_epi32(BLAKE3_IV[0] as i32),
            _mm256_set1_epi32(BLAKE3_IV[1] as i32),
            _mm256_set1_epi32(BLAKE3_IV[2] as i32),
            _mm256_set1_epi32(BLAKE3_IV[3] as i32),
            _mm256_set1_epi32(BLAKE3_IV[4] as i32),
            _mm256_set1_epi32(BLAKE3_IV[5] as i32),
            _mm256_set1_epi32(BLAKE3_IV[6] as i32),
            _mm256_set1_epi32(BLAKE3_IV[7] as i32),
        ];

        for blk in 0..num_blocks {
            let offset = blk * 64;
            let is_first = blk == 0;
            let is_last = blk + 1 == num_blocks;
            let block_len = if is_last { len - offset } else { 64 };
            let flags = (if is_first { FLAG_CHUNK_START } else { 0 })
                | (if is_last { FLAG_CHUNK_END_ROOT } else { 0 });

            let mut words = [[0u32; 8]; 16];
            for lane in 0..8 {
                let mut padded = [0u8; 64];
                padded[..block_len]
                    .copy_from_slice(&messages[half + lane][offset..offset + block_len]);
                for w in 0..16 {
                    words[w][lane] = u32::from_le_bytes([
                        padded[w * 4],
                        padded[w * 4 + 1],
                        padded[w * 4 + 2],
                        padded[w * 4 + 3],
                    ]);
                }
            }
            let mw: [Option<__m256i>; 16] = core::array::from_fn(|w| {
                // SAFETY: words[w] holds 8 initialized u32 words.
                Some(unsafe { _mm256_loadu_si256(words[w].as_ptr().cast()) })
            });

            let mut v = [
                cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                _mm256_set1_epi32(BLAKE3_IV[0] as i32),
                _mm256_set1_epi32(BLAKE3_IV[1] as i32),
                _mm256_set1_epi32(BLAKE3_IV[2] as i32),
                _mm256_set1_epi32(BLAKE3_IV[3] as i32),
                _mm256_setzero_si256(),
                _mm256_setzero_si256(),
                _mm256_set1_epi32(block_len as i32),
                _mm256_set1_epi32(flags),
            ];
            for s in &MSG_SCHEDULE {
                // SAFETY: AVX2 is enabled on this function.
                unsafe {
                    let (mut a, mut b, mut c, mut d) = (v[0], v[4], v[8], v[12]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[0]], mw[s[1]], rot16, rot8);
                    (v[0], v[4], v[8], v[12]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[1], v[5], v[9], v[13]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[2]], mw[s[3]], rot16, rot8);
                    (v[1], v[5], v[9], v[13]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[2], v[6], v[10], v[14]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[4]], mw[s[5]], rot16, rot8);
                    (v[2], v[6], v[10], v[14]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[3], v[7], v[11], v[15]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[6]], mw[s[7]], rot16, rot8);
                    (v[3], v[7], v[11], v[15]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[0], v[5], v[10], v[15]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[8]], mw[s[9]], rot16, rot8);
                    (v[0], v[5], v[10], v[15]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[1], v[6], v[11], v[12]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[10]], mw[s[11]], rot16, rot8);
                    (v[1], v[6], v[11], v[12]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[2], v[7], v[8], v[13]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[12]], mw[s[13]], rot16, rot8);
                    (v[2], v[7], v[8], v[13]) = (a, b, c, d);
                    let (mut a, mut b, mut c, mut d) = (v[3], v[4], v[9], v[14]);
                    g_x8(&mut a, &mut b, &mut c, &mut d, mw[s[14]], mw[s[15]], rot16, rot8);
                    (v[3], v[4], v[9], v[14]) = (a, b, c, d);
                }
            }
            for w in 0..8 {
                cv[w] = _mm256_xor_si256(v[w], v[w + 8]);
            }
        }

        let mut out_words = [[0u32; 8]; 8];
        for w in 0..8 {
            // SAFETY: out_words[w] holds 8 u32 words.
            unsafe { _mm256_storeu_si256(out_words[w].as_mut_ptr().cast(), cv[w]) };
        }
        for lane in 0..8 {
            for w in 0..8 {
                out[half + lane].0[w * 4..w * 4 + 4]
                    .copy_from_slice(&out_words[w][lane].to_le_bytes());
            }
        }
    }
    out
}
