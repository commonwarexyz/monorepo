//! WOTS+C chain evaluation and salt search with `commonware-simd`.
//!
//! BLAKE3 and SHA-256 process 32-bit words. SHA-256 can also interleave independent streams with
//! SHA-NI on x86v4c or SHA2 instructions on Arm. SHA3-256 uses 64-bit Keccak lanes. On Armv9 an
//! extra state runs in integer registers alongside the two vector lanes.

#[cfg(not(feature = "std"))]
use alloc::vec;
use commonware_cryptography::{
    hash::{LaneKernel, find_counter, run_chains, run_lockstep},
    secret::WipeOnDrop,
};
use commonware_cryptography_blake3::{KeyedBlocks, KeyedCounterBlocks};
use commonware_cryptography_keccak as keccak;
use commonware_cryptography_sha2::sha256;
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch, emulated::EmulatedScalar};
use core::ops::{Deref, DerefMut};
#[cfg(feature = "std")]
use std::vec;
use zeroize::{DefaultIsZeroes, Zeroize, optimization_barrier};

/// Largest node in bytes across the supported profiles.
pub const MAX_N: usize = 32;

/// Maximum `u32` lane count across all `commonware-simd` backends.
const MAX_U32_LANES: usize = 16;

/// Maximum `u64` lane count across all `commonware-simd` backends.
const MAX_U64_LANES: usize = 8;

/// Consecutive lane offsets `0..MAX_U32_LANES` added to base counters in SIMD salt grinds.
const LANE_OFFSETS: [u32; MAX_U32_LANES] = {
    let mut offsets = [0; MAX_U32_LANES];
    let mut i = 0;
    while i < MAX_U32_LANES {
        offsets[i] = i as u32;
        i += 1;
    }
    offsets
};

/// One chain advancement job for cross-chain or cross-signature SIMD batching.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChainJob {
    /// Public tweak shared by all chains of one one-time key.
    pub key: [u8; 32],
    /// The first `n` bytes hold the node that this job advances in place.
    pub val: [u8; MAX_N],
    /// Packed chain index and starting position. Each step increments the position by one.
    pub start_pos: u32,
    /// Number of chain steps to execute.
    pub steps: u32,
}

impl DefaultIsZeroes for ChainJob {}

impl ChainJob {
    /// A job without steps.
    pub const ZERO: Self = Self {
        key: [0; 32],
        val: [0; MAX_N],
        start_pos: 0,
        steps: 0,
    };
}

/// Says if the nodes of a batch are secret.
///
/// This is a value and not a type parameter, so that each gear has one copy with its step inlined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    /// The nodes come from a signature.
    Public,
    /// The nodes come from a seed. The kernel that buffers them is wiped.
    Secret,
}

/// Borrows a kernel for one batch. Secret nodes are wiped on return and on unwind.
struct Borrowed<'a, K: GearKernel> {
    kernel: &'a mut K,
    visibility: Visibility,
}

impl<K: GearKernel> Deref for Borrowed<'_, K> {
    type Target = K;

    #[inline(always)]
    fn deref(&self) -> &K {
        self.kernel
    }
}

impl<K: GearKernel> DerefMut for Borrowed<'_, K> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut K {
        self.kernel
    }
}

impl<K: GearKernel> Drop for Borrowed<'_, K> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.visibility == Visibility::Secret {
            self.kernel.zeroize();
        }
        #[cfg(test)]
        tests::record(self.kernel.lanes(), self.visibility);
    }
}

/// Writes the digits from low to high and returns their sum. Profiles whose digits do not fill
/// 128 bits reject a digest if any spare high bit is set (top 2 bits for W512, top 8 bits for
/// W1024, top 7 bits for W2048).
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
    } else if w == 1024 {
        debug_assert_eq!(n, 16);
        let w0 = u32::from_le_bytes(digest[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(digest[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(digest[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(digest[12..16].try_into().unwrap());
        if (w3 >> 24) != 0 {
            return None;
        }
        let raw = [
            w0 & 0x3ff,
            (w0 >> 10) & 0x3ff,
            (w0 >> 20) & 0x3ff,
            ((w0 >> 30) | (w1 << 2)) & 0x3ff,
            (w1 >> 8) & 0x3ff,
            (w1 >> 18) & 0x3ff,
            ((w1 >> 28) | (w2 << 4)) & 0x3ff,
            (w2 >> 6) & 0x3ff,
            (w2 >> 16) & 0x3ff,
            ((w2 >> 26) | (w3 << 6)) & 0x3ff,
            (w3 >> 4) & 0x3ff,
            (w3 >> 14) & 0x3ff,
        ];
        for (i, d) in raw.into_iter().enumerate() {
            out[i] = d as u16;
            sum += d;
        }
    } else if w == 2048 {
        debug_assert_eq!(n, 16);
        let w0 = u32::from_le_bytes(digest[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(digest[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(digest[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(digest[12..16].try_into().unwrap());
        if (w3 >> 25) != 0 {
            return None;
        }
        let raw = [
            w0 & 0x7ff,
            (w0 >> 11) & 0x7ff,
            ((w0 >> 22) | (w1 << 10)) & 0x7ff,
            (w1 >> 1) & 0x7ff,
            (w1 >> 12) & 0x7ff,
            ((w1 >> 23) | (w2 << 9)) & 0x7ff,
            (w2 >> 2) & 0x7ff,
            (w2 >> 13) & 0x7ff,
            ((w2 >> 24) | (w3 << 8)) & 0x7ff,
            (w3 >> 3) & 0x7ff,
            (w3 >> 14) & 0x7ff,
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

/// Returns zero in a lane exactly when its digit sum matches and all required high bits are zero.
/// The largest supported digit sum is `11 * 2,047 = 22,517` and spare high bits occupy at most
/// 8 bits, so the result always fits in 16 bits.
#[inline(always)]
fn simd_digit_diff<S: Simd>(simd: S, words: &[S::U32], w: usize, target_v: S::U32) -> S::U32 {
    if w == 512 {
        // Fourteen nine-bit digits occupy bits 0..126. Pack two digits per word at bits 0..9
        // and 18..27 (max low sum 3,994 < 2^18, max high sum 3,160 < 2^14) and sum straddling
        // pieces directly since their bit positions are disjoint.
        let m_pair = simd.u32_splat(0x07FC_01FF);
        let t0 = simd.u32_and(words[0], m_pair);
        let t1 = simd.u32_and(simd.u32_shr::<9>(words[0]), m_pair);
        let t2 = simd.u32_and(simd.u32_shl::<5>(words[1]), simd.u32_splat(0x07FC_01E0));
        let t3 = simd.u32_and(simd.u32_shr::<4>(words[1]), m_pair);
        let t4 = simd.u32_shr::<31>(words[1]);
        let t5 = simd.u32_and(simd.u32_shl::<1>(words[2]), simd.u32_splat(0x07FC_01FE));
        let t6 = simd.u32_and(simd.u32_shr::<8>(words[2]), m_pair);
        let t7 = simd.u32_and(simd.u32_shl::<6>(words[3]), simd.u32_splat(0x07FC_01C0));
        let t8 = simd.u32_and(simd.u32_shr::<3>(words[3]), m_pair);
        let acc = simd.u32_add(
            simd.u32_add(
                simd.u32_add(simd.u32_add(t0, t1), simd.u32_add(t2, t3)),
                simd.u32_add(simd.u32_add(t4, t5), simd.u32_add(t6, t7)),
            ),
            t8,
        );
        let sum = simd.u32_add(
            simd.u32_and(acc, simd.u32_splat(0x0003_FFFF)),
            simd.u32_shr::<18>(acc),
        );
        let top2 = simd.u32_shr::<30>(words[3]);
        return simd.u32_or(simd.u32_xor(sum, target_v), top2);
    }
    if w == 1024 {
        // Twelve ten-bit digits occupy bits 0..120. Pack pairs at bits 0..10 and 20..30
        // (max low sum 9,126 < 2^20, max high sum 3,150 < 2^12) and sum straddling pieces directly.
        let t0 = simd.u32_and(words[0], simd.u32_splat(0x3FF0_03FF));
        let t1 = simd.u32_and(simd.u32_shr::<10>(words[0]), simd.u32_splat(0x0030_03FF));
        let t2 = simd.u32_and(simd.u32_shl::<2>(words[1]), simd.u32_splat(0x3FF0_03FC));
        let t3 = simd.u32_and(simd.u32_shr::<8>(words[1]), simd.u32_splat(0x00F0_03FF));
        let t4 = simd.u32_and(simd.u32_shl::<4>(words[2]), simd.u32_splat(0x3FF0_03F0));
        let t5 = simd.u32_and(simd.u32_shr::<6>(words[2]), simd.u32_splat(0x03F0_03FF));
        let t6 = simd.u32_and(simd.u32_shl::<6>(words[3]), simd.u32_splat(0x0000_03C0));
        let m10 = simd.u32_splat(0x0000_03FF);
        let t7 = simd.u32_and(simd.u32_shr::<4>(words[3]), m10);
        let t8 = simd.u32_and(simd.u32_shr::<14>(words[3]), m10);
        let acc = simd.u32_add(
            simd.u32_add(
                simd.u32_add(simd.u32_add(t0, t1), simd.u32_add(t2, t3)),
                simd.u32_add(simd.u32_add(t4, t5), simd.u32_add(t6, t7)),
            ),
            t8,
        );
        let sum = simd.u32_add(
            simd.u32_and(acc, simd.u32_splat(0x000F_FFFF)),
            simd.u32_shr::<20>(acc),
        );
        let top8 = simd.u32_shr::<24>(words[3]);
        return simd.u32_or(simd.u32_xor(sum, target_v), top8);
    }
    if w == 2048 {
        // Eleven eleven-bit digits occupy the low 121 bits. Include all seven spare bits in the
        // rejection test.
        let m11 = simd.u32_splat(0x7FF);
        let d0 = simd.u32_and(words[0], m11);
        let d1 = simd.u32_and(simd.u32_shr::<11>(words[0]), m11);
        let d2 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<22>(words[0]), simd.u32_shl::<10>(words[1])),
            m11,
        );
        let d3 = simd.u32_and(simd.u32_shr::<1>(words[1]), m11);
        let d4 = simd.u32_and(simd.u32_shr::<12>(words[1]), m11);
        let d5 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<23>(words[1]), simd.u32_shl::<9>(words[2])),
            m11,
        );
        let d6 = simd.u32_and(simd.u32_shr::<2>(words[2]), m11);
        let d7 = simd.u32_and(simd.u32_shr::<13>(words[2]), m11);
        let d8 = simd.u32_and(
            simd.u32_or(simd.u32_shr::<24>(words[2]), simd.u32_shl::<8>(words[3])),
            m11,
        );
        let d9 = simd.u32_and(simd.u32_shr::<3>(words[3]), m11);
        let d10 = simd.u32_and(simd.u32_shr::<14>(words[3]), m11);
        let sum = simd.u32_add(
            simd.u32_add(
                simd.u32_add(simd.u32_add(d0, d1), simd.u32_add(d2, d3)),
                simd.u32_add(simd.u32_add(d4, d5), simd.u32_add(d6, d7)),
            ),
            simd.u32_add(simd.u32_add(d8, d9), d10),
        );
        let top7 = simd.u32_shr::<25>(words[3]);
        return simd.u32_or(simd.u32_xor(sum, target_v), top7);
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

/// Folds both bytes of each 16-bit difference into byte 0 so `u8_eq(..., 0)` checks `diff == 0`.
#[inline(always)]
fn simd_u16_zero_mask<S: Simd>(simd: S, diff: S::U32, hi_ff: S::U32, zero_u8: S::U8) -> S::U8 {
    let folded = simd.u32_or(simd.u32_or(diff, simd.u32_shr::<8>(diff)), hi_ff);
    simd.u8_eq(simd.u32_as_u8(folded), zero_u8)
}

#[inline(always)]
fn simd_any_u8_zero<S: Simd>(simd: S, value: S::U32, hi_ff: S::U32, zero_u8: S::U8) -> bool {
    let folded = simd.u32_or(value, hi_ff);
    simd.u8_any(simd.u8_eq(simd.u32_as_u8(folded), zero_u8))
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
        let one = simd.u32_splat(1);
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
                let mut diffs = [one; SLOTS];
                if SLOTS > 1 && self.n == 16 && (self.w == 1024 || self.w == 2048) {
                    // Reject slots with no lane meeting the top zero-bit filter before unpacking
                    // digits.
                    for (slot, dst) in diffs.iter_mut().enumerate() {
                        let start = slot * stride;
                        let top = if self.w == 1024 {
                            simd.u32_shr::<24>(out[start + 3])
                        } else {
                            simd.u32_shr::<25>(out[start + 3])
                        };
                        if !simd_any_u8_zero(simd, top, hi_ff, zero) {
                            continue;
                        }
                        let diff =
                            simd_digit_diff(simd, &out[start..start + words], self.w, target);
                        any = simd.u8_or(any, simd_u16_zero_mask(simd, diff, hi_ff, zero));
                        *dst = diff;
                    }
                } else {
                    for (slot, dst) in diffs.iter_mut().enumerate() {
                        let start = slot * stride;
                        let diff =
                            simd_digit_diff(simd, &out[start..start + words], self.w, target);
                        any = simd.u8_or(any, simd_u16_zero_mask(simd, diff, hi_ff, zero));
                        *dst = diff;
                    }
                }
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
    fn blake3<S: Simd, const SLOTS: usize, const PREFIX: usize>(
        &self,
        simd: S,
    ) -> (u32, [u8; MAX_N]) {
        // The salt occupies the end of the keyed block. Only word 15 varies.
        let zero = simd.u32_splat(0);
        let mut key = [zero; 8];
        for (word, bytes) in key.iter_mut().zip(self.base_key.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }
        let mut prefix = [zero; PREFIX];
        for (word, bytes) in prefix.iter_mut().zip(self.salt_prefix.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }
        let offsets = simd.u32_load(&LANE_OFFSETS);

        // For 16-byte nodes, two four-lane groups produce 32 candidate digests from eight blocks.
        if SLOTS == 4 && PREFIX == 3 && S::U32_LANES == 4 {
            return self.blake3_x2::<S, PREFIX>(simd, key, prefix, offsets);
        }

        let kernel = KeyedCounterBlocks::<S, PREFIX>::new(simd, key, prefix);
        self.search::<S, SLOTS, 16>(
            simd,
            S::U32_LANES * SLOTS,
            #[inline(always)]
            |first, _| {
                let ctr = simd.u32_add(simd.u32_splat(first / SLOTS as u32), offsets);
                kernel.hash::<1>(&[ctr])[0]
            },
        )
    }

    #[inline(always)]
    fn blake3_x2<S: Simd, const PREFIX: usize>(
        &self,
        simd: S,
        key: [S::U32; 8],
        prefix: [S::U32; PREFIX],
        offsets: S::U32,
    ) -> (u32, [u8; MAX_N]) {
        const SLOTS: usize = 4;
        let kernel = KeyedCounterBlocks::<S, PREFIX>::new(simd, key, prefix);
        let target = simd.u32_splat(self.target_sum);
        let hi_ff = simd.u32_splat(0xFFFF_FF00);
        let one = simd.u32_splat(1);
        let zero = simd.u8_splat(0);
        let group_step = simd.u32_splat(S::U32_LANES as u32);
        let group_candidates = S::U32_LANES * SLOTS;

        find_counter(
            0..=u32::MAX,
            2 * group_candidates,
            #[inline(always)]
            |first, _| {
                let c0 = simd.u32_add(simd.u32_splat(first / SLOTS as u32), offsets);
                let c1 = simd.u32_add(c0, group_step);
                let outs = kernel.hash(&[c0, c1]);
                let mut any = zero;
                let mut diffs = [[one; SLOTS]; 2];
                if self.w == 1024 || self.w == 2048 {
                    for g in 0..2 {
                        for (slot, dst) in diffs[g].iter_mut().enumerate() {
                            let start = slot * 4;
                            let top = if self.w == 1024 {
                                simd.u32_shr::<24>(outs[g][start + 3])
                            } else {
                                simd.u32_shr::<25>(outs[g][start + 3])
                            };
                            if !simd_any_u8_zero(simd, top, hi_ff, zero) {
                                continue;
                            }
                            let diff =
                                simd_digit_diff(simd, &outs[g][start..start + 4], self.w, target);
                            any = simd.u8_or(any, simd_u16_zero_mask(simd, diff, hi_ff, zero));
                            *dst = diff;
                        }
                    }
                } else {
                    for g in 0..2 {
                        for (slot, dst) in diffs[g].iter_mut().enumerate() {
                            let start = slot * 4;
                            let diff =
                                simd_digit_diff(simd, &outs[g][start..start + 4], self.w, target);
                            any = simd.u8_or(any, simd_u16_zero_mask(simd, diff, hi_ff, zero));
                            *dst = diff;
                        }
                    }
                }
                if !simd.u8_any(any) {
                    return None;
                }
                let mut rows = [[[0u32; MAX_U32_LANES]; SLOTS]; 2];
                for g in 0..2 {
                    for (row, diff) in rows[g].iter_mut().zip(diffs[g]) {
                        simd.u32_store(diff, row);
                    }
                }
                Some((rows, outs))
            },
            #[inline(always)]
            |(diffs, outs), offset| {
                let g = offset / group_candidates;
                let rem = offset % group_candidates;
                let lane = rem / SLOTS;
                let slot = rem % SLOTS;
                if diffs[g][slot][lane] != 0 {
                    return None;
                }
                let mut digest = [0; MAX_N];
                let mut row = [0; MAX_U32_LANES];
                for (dst, &word) in digest[..16]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&outs[g][slot * 4..])
                {
                    simd.u32_store(word, &mut row);
                    *dst = row[lane].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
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

impl Blake3GrindOp<'_> {
    /// AVX-512 2x16-lane BLAKE3 counter grind using native `u32_eq_mask` directly.
    #[inline(always)]
    fn x86_v4c_16<S: X86V4C>(self, simd: S) -> (u32, [u8; MAX_N]) {
        const { assert!(S::U32_LANES == 16) };
        const SLOTS: usize = 4;
        let op = self.0;
        let zero = simd.u32_splat(0);
        let mut key = [zero; 8];
        for (word, bytes) in key.iter_mut().zip(op.base_key.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }
        let mut prefix = [zero; 3];
        for (word, bytes) in prefix.iter_mut().zip(op.salt_prefix.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_le_bytes(*bytes));
        }
        let offsets = simd.u32_load(&LANE_OFFSETS);
        let kernel = KeyedCounterBlocks::<S, 3>::new(simd, key, prefix);
        let target = simd.u32_splat(op.target_sum);
        let group_step = simd.u32_splat(16);
        let group_candidates = 16 * SLOTS;

        find_counter(
            0..=u32::MAX,
            2 * group_candidates,
            #[inline(always)]
            |first, _| {
                let c0 = simd.u32_add(simd.u32_splat(first / SLOTS as u32), offsets);
                let c1 = simd.u32_add(c0, group_step);
                let outs = kernel.hash(&[c0, c1]);
                let mut masks = [[0u16; SLOTS]; 2];
                let mut any = 0u16;
                if op.w == 1024 || op.w == 2048 {
                    for g in 0..2 {
                        for (slot, dst) in masks[g].iter_mut().enumerate() {
                            let start = slot * 4;
                            let top = if op.w == 1024 {
                                simd.u32_shr::<24>(outs[g][start + 3])
                            } else {
                                simd.u32_shr::<25>(outs[g][start + 3])
                            };
                            if simd.u32_eq_mask(top, zero) == 0 {
                                continue;
                            }
                            let diff =
                                simd_digit_diff(simd, &outs[g][start..start + 4], op.w, target);
                            let m = simd.u32_eq_mask(diff, zero);
                            *dst = m;
                            any |= m;
                        }
                    }
                } else {
                    for g in 0..2 {
                        for (slot, dst) in masks[g].iter_mut().enumerate() {
                            let start = slot * 4;
                            let diff =
                                simd_digit_diff(simd, &outs[g][start..start + 4], op.w, target);
                            let m = simd.u32_eq_mask(diff, zero);
                            *dst = m;
                            any |= m;
                        }
                    }
                }
                if any == 0 {
                    return None;
                }
                Some((masks, outs))
            },
            #[inline(always)]
            |(masks, outs), offset| {
                let g = offset / group_candidates;
                let rem = offset % group_candidates;
                let lane = rem / SLOTS;
                let slot = rem % SLOTS;
                if ((masks[g][slot] >> lane) & 1) == 0 {
                    return None;
                }
                let mut digest = [0; MAX_N];
                let mut row = [0; MAX_U32_LANES];
                for (dst, &word) in digest[..16]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&outs[g][slot * 4..])
                {
                    simd.u32_store(word, &mut row);
                    *dst = row[lane].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }
}

impl<S: Simd> Operation<S> for Blake3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        if self.0.n == 16 {
            self.x86_v4c_16(simd)
        } else {
            self.portable(simd)
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        match self.0.n {
            16 => self.0.blake3::<S, 4, 3>(simd),
            24 => self.0.blake3::<S, 2, 5>(simd),
            32 => self.0.blake3::<S, 2, 7>(simd),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }

    // For W16, reducing the batch from 32 salts to eight limits work past the first match.
    #[inline(always)]
    fn wasm(self, simd: S) -> Self::Output {
        if self.0.w == 16 {
            EmulatedScalar.execute(self)
        } else {
            self.portable(simd)
        }
    }
}

/// One word of a node for each lane.
type LaneWords = [u32; MAX_U32_LANES];

/// The table that a batch of secret chains fills.
struct Table<'a> {
    /// A row holds one word at one chain position.
    words: &'a mut [u32],
    /// Number of jobs in a row.
    stride: usize,
}

/// Advances BLAKE3 chains and records every node.
struct Blake3ChainsOp<'a> {
    /// Each job advances one node under its own tweak and position.
    jobs: &'a mut [ChainJob],
    /// Active bytes per node.
    n: usize,
    table: Table<'a>,
}

/// A group keeps its nodes and step counts in the same lanes until all jobs finish.
#[derive(Clone, Copy)]
struct WordGroup<S: Simd> {
    nodes: [S::U32; 8],
    position: S::U32,
    remaining: S::U32,
}

struct SwapBytes<S: Simd>(S::U32);

impl<S: Simd> Operation<S> for SwapBytes<S> {
    type Output = S::U32;

    #[inline(always)]
    fn portable(self, simd: S) -> S::U32 {
        simd.u32_select(
            simd.u32_splat(0xff00_ff00),
            simd.u32_rotate_right::<8>(self.0),
            simd.u32_rotate_right::<24>(self.0),
        )
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> S::U32
    where
        S: X86V4C,
    {
        swap_bytes_x86_v4c(simd, self.0)
    }
}

#[inline(always)]
fn swap_bytes<S: Simd>(simd: S, word: S::U32) -> S::U32 {
    simd.execute(SwapBytes(word))
}

#[inline(always)]
fn swap_bytes_x86_v4c<S: X86V4C>(simd: S, word: S::U32) -> S::U32 {
    const MASK: [[u8; 16]; 4] = [[3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12]; 4];
    let indices = simd.u8_load(MASK.as_flattened());
    simd.u8_as_u32(simd.u8_shuffle128(simd.u32_as_u8(word), indices))
}

/// Split a row into columns of one little-endian word per job. A row with idle lanes goes through
/// `buffer`, which the caller wipes.
#[inline(always)]
fn write_row<S: Simd>(
    simd: S,
    table: &mut [u32],
    stride: usize,
    active: usize,
    words: &[S::U32],
    buffer: &mut LaneWords,
) {
    for (i, &word) in words.iter().enumerate() {
        let dst = &mut table[i * stride..][..active];
        if active == S::U32_LANES {
            simd.u32_store(word, dst);
        } else {
            simd.u32_store(word, buffer);
            dst.copy_from_slice(&buffer[..active]);
        }
    }
}

/// Positions in a shared table are relative to the entire input, including earlier groups.
///
/// ```text
/// row     = completed steps * words per node + word
/// column  = first job + group * lanes + lane
/// ```
#[inline(always)]
fn table_writer<S: Simd>(
    simd: S,
    table: &mut Table<'_>,
    first: usize,
) -> impl FnMut(usize, usize, usize, &[S::U32], &mut LaneWords) {
    #[inline(always)]
    move |group, step, active, row, buffer| {
        let start = step * row.len() * table.stride + first + group * S::U32_LANES;
        write_row(
            simd,
            &mut table.words[start..],
            table.stride,
            active,
            row,
            buffer,
        );
    }
}

/// The nodes of the groups that [word_chains] advances.
struct WordState<S: Simd, const GROUPS: usize> {
    simd: S,
    groups: [WordGroup<S>; GROUPS],
    /// Words on their way between jobs, vectors and the table.
    nodes: [LaneWords; 8],
    /// The nodes of a group in the byte order of the table.
    row: [S::U32; 8],
}

impl<S: Simd, const GROUPS: usize> WordState<S, GROUPS> {
    #[inline(always)]
    fn new(simd: S) -> Self {
        let zero = simd.u32_splat(0);
        Self {
            simd,
            groups: [WordGroup {
                nodes: [zero; 8],
                position: zero,
                remaining: zero,
            }; GROUPS],
            nodes: [[0; MAX_U32_LANES]; 8],
            row: [zero; 8],
        }
    }
}

impl<S: Simd, const GROUPS: usize> Zeroize for WordState<S, GROUPS> {
    #[inline(always)]
    fn zeroize(&mut self) {
        let zero = self.simd.u32_splat(0);
        for group in &mut self.groups {
            group.nodes = [zero; 8];
        }
        self.nodes = [[0; MAX_U32_LANES]; 8];
        self.row = [zero; 8];
        optimization_barrier(self);
    }
}

/// Advances one batch of secret chains in a [WordState].
struct WordChainsOp<'a, S: Simd, const GROUPS: usize, const BIG_ENDIAN: bool, P, H, R> {
    state: &'a mut WordState<S, GROUPS>,
    jobs: [&'a mut [ChainJob]; GROUPS],
    words: usize,
    prepare: P,
    hash: H,
    record: R,
}

/// BLAKE3 and SHA-256 share the lane layout. Each keeps nodes in its compression
/// byte order between steps and converts only when loading or saving a node.
///
/// The nodes are secret. `state` is wiped on return and on unwind. The kernel runs as an operation of
/// its own, because the cleanup of a guard inside it can keep the compiler from inlining a step.
#[inline(always)]
fn word_chains<S: Simd, const GROUPS: usize, const BIG_ENDIAN: bool, K>(
    state: &mut WordState<S, GROUPS>,
    jobs: [&mut [ChainJob]; GROUPS],
    words: usize,
    prepare: impl FnOnce([[S::U32; 8]; GROUPS]) -> K,
    hash: impl Fn(&K, &[WordGroup<S>; GROUPS]) -> [[S::U32; 8]; GROUPS],
    record: impl FnMut(usize, usize, usize, &[S::U32], &mut LaneWords),
) {
    let simd = state.simd;
    let mut state = WipeOnDrop::new(state);
    simd.execute(WordChainsOp::<_, GROUPS, BIG_ENDIAN, _, _, _> {
        state: &mut state,
        jobs,
        words,
        prepare,
        hash,
        record,
    });
}

impl<S, const GROUPS: usize, const BIG_ENDIAN: bool, K, P, H, R> Operation<S>
    for WordChainsOp<'_, S, GROUPS, BIG_ENDIAN, P, H, R>
where
    S: Simd,
    P: FnOnce([[S::U32; 8]; GROUPS]) -> K,
    H: Fn(&K, &[WordGroup<S>; GROUPS]) -> [[S::U32; 8]; GROUPS],
    R: FnMut(usize, usize, usize, &[S::U32], &mut LaneWords),
{
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self {
            state,
            jobs,
            words,
            prepare,
            hash,
            mut record,
        } = self;
        let WordState {
            groups, nodes, row, ..
        } = state;

        // Transpose keys and nodes so each lane can use a distinct tweak.
        let zero = simd.u32_splat(0);
        let one = simd.u32_splat(1);
        let mut keys = [[zero; 8]; GROUPS];
        for g in 0..GROUPS {
            nodes.fill([0; MAX_U32_LANES]);
            let mut key = [[0; MAX_U32_LANES]; 8];
            let mut positions = [0; MAX_U32_LANES];
            let mut remaining = [0; MAX_U32_LANES];
            for (lane, job) in jobs[g].iter().enumerate() {
                for (row, &bytes) in key.iter_mut().zip(job.key.as_chunks::<4>().0) {
                    row[lane] = if BIG_ENDIAN {
                        u32::from_be_bytes(bytes)
                    } else {
                        u32::from_le_bytes(bytes)
                    };
                }
                for (row, &bytes) in nodes[..words].iter_mut().zip(job.val.as_chunks::<4>().0) {
                    row[lane] = if BIG_ENDIAN {
                        u32::from_be_bytes(bytes)
                    } else {
                        u32::from_le_bytes(bytes)
                    };
                }
                positions[lane] = job.start_pos;
                remaining[lane] = job.steps;
            }
            for (dst, row) in keys[g].iter_mut().zip(&key) {
                *dst = simd.u32_load(row);
            }
            for (dst, row) in groups[g].nodes.iter_mut().zip(&*nodes) {
                *dst = simd.u32_load(row);
            }
            groups[g].position = simd.u32_load(&positions);
            groups[g].remaining = simd.u32_load(&remaining);
        }

        // Bind the cached compression state to this batch's keys.
        let kernel = prepare(keys);
        run_lockstep(
            groups,
            jobs.iter()
                .flat_map(|group| group.iter().map(|job| job.steps)),
            #[inline(always)]
            |groups, _, all_active| {
                let next = hash(&kernel, groups);
                for (group, output) in groups.iter_mut().zip(next) {
                    if all_active {
                        group.nodes[..words].copy_from_slice(&output[..words]);
                        group.remaining = simd.u32_sub(group.remaining, one);
                    } else {
                        let decrement = simd.u32_min(group.remaining, one);
                        let mask = simd.u32_sub(zero, decrement);
                        group.remaining = simd.u32_sub(group.remaining, decrement);
                        for (node, value) in group.nodes[..words].iter_mut().zip(output) {
                            *node = simd.u32_select(mask, value, *node);
                        }
                    }
                    group.position = simd.u32_add(group.position, one);
                }
            },
            #[inline(always)]
            |groups, step| {
                for (g, group) in groups.iter().enumerate() {
                    if BIG_ENDIAN {
                        for (dst, &word) in row[..words].iter_mut().zip(&group.nodes[..words]) {
                            *dst = swap_bytes(simd, word);
                        }
                        record(
                            g,
                            step as usize,
                            jobs[g].len(),
                            &row[..words],
                            &mut nodes[0],
                        );
                    } else {
                        let row = &group.nodes[..words];
                        record(g, step as usize, jobs[g].len(), row, &mut nodes[0]);
                    }
                }
            },
        );

        // Ignore padding lanes and preserve the caller's job order.
        for (group, jobs) in groups.iter_mut().zip(jobs) {
            for (w, &word) in group.nodes[..words].iter().enumerate() {
                let row = &mut nodes[0];
                simd.u32_store(word, row);
                for (job, &mut value) in jobs.iter_mut().zip(row) {
                    let bytes = if BIG_ENDIAN {
                        value.to_be_bytes()
                    } else {
                        value.to_le_bytes()
                    };
                    job.val[w * 4..w * 4 + 4].copy_from_slice(&bytes);
                }
            }
            for job in jobs {
                job.start_pos += job.steps;
                job.steps = 0;
            }
        }
    }
}

/// Each keyed block ends in the node followed by its little-endian position.
#[inline(always)]
fn blake3_groups<S: Simd, const WORDS: usize, const GROUPS: usize>(
    state: &mut WordState<S, GROUPS>,
    jobs: [&mut [ChainJob]; GROUPS],
    record: impl FnMut(usize, usize, usize, &[S::U32], &mut LaneWords),
) {
    let simd = state.simd;
    word_chains::<_, GROUPS, false, _>(
        state,
        jobs,
        WORDS - 1,
        #[inline(always)]
        |keys| KeyedBlocks::<S, WORDS, GROUPS>::new(simd, keys),
        #[inline(always)]
        |kernel, groups| {
            let zero = simd.u32_splat(0);
            let mut tails = [[zero; WORDS]; GROUPS];
            for (tail, group) in tails.iter_mut().zip(groups) {
                tail[..WORDS - 1].copy_from_slice(&group.nodes[..WORDS - 1]);
                tail[WORDS - 1] = group.position;
            }
            let hashes = kernel.hash(&tails);
            let mut out = [[zero; 8]; GROUPS];
            for (dst, hash) in out.iter_mut().zip(hashes) {
                dst.copy_from_slice(&hash[..8]);
            }
            out
        },
        record,
    );
}

impl<S: Simd> Operation<S> for Blake3ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        // Interleave two full groups of independent chains.
        let lanes = S::U32_LANES;
        let mut rest = self.jobs;
        let mut base = 0;
        if (lanes == 16 || lanes == 4) && self.n == 16 {
            while rest.len() >= 2 * lanes {
                let (pair, tail) = rest.split_at_mut(2 * lanes);
                let (a, b) = pair.split_at_mut(lanes);
                blake3_groups::<_, 5, 2>(
                    &mut WordState::new(simd),
                    [a, b],
                    table_writer(simd, &mut self.table, base),
                );
                rest = tail;
                base += 2 * lanes;
            }
        }

        // A final partial group writes only its active columns.
        for group in rest.chunks_mut(lanes) {
            let record = table_writer(simd, &mut self.table, base);
            match self.n {
                16 => blake3_groups::<_, 5, 1>(&mut WordState::new(simd), [group], record),
                24 => blake3_groups::<_, 7, 1>(&mut WordState::new(simd), [group], record),
                32 => blake3_groups::<_, 9, 1>(&mut WordState::new(simd), [group], record),
                _ => unreachable!("unsupported WOTS+C node length"),
            }
            base += group.len();
        }
    }
}

// Prepared keys record each chain in a fixed table column. Without a table, lanes can
// take new jobs as they finish. Verification and stateless signing derive step counts
// from public digits. Table-free key generation runs every chain for w - 1 steps.
//
// Longest processing time first (LPT) leaves short jobs to fill gaps. Each burst
// runs until the next completion. Only job indices move, so tips stay in input order.
//
//   jobs     A = 5, B = 3, C = 2
//   lane 0   A A A | A A
//   lane 1   B B B | C C
//                  ^ refill
//
// Chains of equal length need no ordering. They run in groups that keep every lane busy.
//
// A gear runs at one SIMD width. Once the queue empties, `min_live` estimates how
// many busy lanes it needs to beat the next narrower gear.

/// Maximum simultaneous SIMD lanes driven by one gear kernel (2x16 AVX-512 BLAKE3 or SHA-256).
const MAX_GEAR_LANES: usize = 2 * MAX_U32_LANES;

/// Job count kept on the stack for the LPT index list before falling back to heap allocation.
const STACK_SCHEDULE_JOBS: usize = 128;

/// Jobs per group when every job takes the same number of steps. The count is a multiple of both
/// the power-of-two widths and the three Armv9 SHA3 lanes.
const UNIFORM_GROUP_JOBS: usize = 3 * MAX_GEAR_LANES;
const _: () = assert!(UNIFORM_GROUP_JOBS <= STACK_SCHEDULE_JOBS);

/// Minimum steps on the `min_live`-th longest job to use a wide gear with a short queue.
const MIN_WIDE_BURST: u32 = 8;

/// Minimum live chains for two four-lane BLAKE3 groups, based on the NEON cost ratio
/// `ceil(4 * t8 / t4)`.
const BLAKE3_X8_MIN_LIVE: usize = 6;

/// Marginal-cost crossover for 32-lane vs 16-lane AVX-512 BLAKE3 (`ceil(16 * t32 / t16)`).
const BLAKE3_X32_MIN_LIVE: usize = 22;

/// Marginal-cost crossover for 32-lane vs 16-lane AVX-512 SHA-256 (`ceil(16 * t32 / t16)`).
const SHA256_X32_MIN_LIVE: usize = 22;

/// Marginal-cost crossover for 16-lane AVX-512 vs 2-lane SHA-NI SHA-256 (`ceil(2 * t16 / t2)`).
const SHA256_X16_MIN_LIVE: usize = 8;

/// Marginal-cost crossover for 4-lane vs 2-lane NEON SHA-256.
const SHA256_NEON4_MIN_LIVE: usize = 3;

/// Multi-lane SIMD kernel driven by [Queue::run] in lockstep bursts.
///
/// Every caller job must satisfy `start_pos + steps <= u32::MAX` (WOTS+C packs chain index < 32
/// and position < 2048 into `start_pos`).
///
/// The kernel buffers nodes between calls. [Zeroize] clears them all.
trait GearKernel: Zeroize {
    /// Number of lanes stepped in parallel, between 1 and [MAX_GEAR_LANES].
    fn lanes(&self) -> usize;

    /// Loads `job` into `lane`.
    fn load(&mut self, lane: usize, job: &ChainJob);

    /// Advances every lane by `steps` consecutive chain steps in lockstep.
    fn step_n(&mut self, steps: u32);

    /// Writes `lane`'s updated node and position back into `job`.
    fn save(&self, lane: usize, job: &mut ChainJob);
}

/// Fills `active` with indices of jobs where `steps > 0`, ordered descending by `steps`.
fn init_lpt_order(jobs: &[ChainJob], active: &mut [usize]) -> usize {
    let mut n_active = 0usize;
    let mut uniform = true;
    let mut first_steps = 0u32;
    for (i, job) in jobs.iter().enumerate() {
        assert!(
            job.start_pos.checked_add(job.steps).is_some(),
            "WOTS+C chain position overflow"
        );
        if job.steps == 0 {
            continue;
        }
        if n_active == 0 {
            first_steps = job.steps;
        } else if job.steps != first_steps {
            uniform = false;
        }
        active[n_active] = i;
        n_active += 1;
    }
    if n_active <= 1 || uniform {
        return n_active;
    }
    if n_active <= 64 {
        for i in 1..n_active {
            let idx = active[i];
            let s = jobs[idx].steps;
            let mut k = i;
            while k > 0 && jobs[active[k - 1]].steps < s {
                active[k] = active[k - 1];
                k -= 1;
            }
            active[k] = idx;
        }
    } else {
        active[..n_active].sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
    }
    n_active
}

/// The jobs of one schedule that still have steps, for gears that run one after another.
struct Queue<'a> {
    jobs: &'a mut [ChainJob],
    /// Starts with the indices of the `n_active` jobs that are left, in order of decreasing work.
    active: &'a mut [usize],
    n_active: usize,
    /// Applies to every job and every gear.
    visibility: Visibility,
}

impl Queue<'_> {
    /// Runs a gear until no job is left, or until the next narrower gear is better. A skipped gear
    /// leaves the queue unchanged. A handoff saves each unfinished job's node, next position and
    /// remaining steps, then puts its index at the front of `active` in order of decreasing work.
    #[inline(always)]
    fn run<K: GearKernel>(&mut self, kernel: &mut K, min_live: usize) {
        let Self {
            jobs,
            active,
            n_active,
            visibility,
        } = self;
        *n_active = run_gear_lpt(*visibility, kernel, jobs, active, *n_active, min_live);
    }
}

/// Implements [Queue::run] and returns the number of jobs that are left.
#[inline(always)]
fn run_gear_lpt<K: GearKernel>(
    visibility: Visibility,
    kernel: &mut K,
    jobs: &mut [ChainJob],
    active: &mut [usize],
    n_active: usize,
    min_live: usize,
) -> usize {
    let lanes = kernel.lanes();
    debug_assert!((1..=MAX_GEAR_LANES).contains(&lanes));

    // Skip a width that would have too few busy lanes or too little work before a handoff.
    if n_active < min_live
        || (min_live > 1
            && n_active < lanes + min_live
            && jobs[active[min_live - 1]].steps < MIN_WIDE_BURST)
    {
        return n_active;
    }

    let mut kernel = Borrowed { kernel, visibility };
    let mut job_idx = [0usize; MAX_GEAR_LANES];
    let mut rem = [0u32; MAX_GEAR_LANES];
    let mut next = 0usize;
    let mut live = 0usize;

    for l in 0..lanes {
        if next < n_active {
            let j = active[next];
            next += 1;
            job_idx[l] = j;
            rem[l] = jobs[j].steps;
            kernel.load(l, &jobs[j]);
            live += 1;
        }
    }

    let mut remaining_out = 0usize;
    while live > 0 {
        if next == n_active && live < min_live {
            // With no pending jobs, the next gear can reuse the front of the queue.
            for l in 0..lanes {
                let r = rem[l];
                if r > 0 {
                    let j = job_idx[l];
                    kernel.save(l, &mut jobs[j]);
                    jobs[j].steps = r;
                    let mut k = remaining_out;
                    while k > 0 && jobs[active[k - 1]].steps < r {
                        active[k] = active[k - 1];
                        k -= 1;
                    }
                    active[k] = j;
                    remaining_out += 1;
                }
            }
            break;
        }

        let mut delta = u32::MAX;
        for &r in &rem[..lanes] {
            if r > 0 && r < delta {
                delta = r;
            }
        }
        kernel.step_n(delta);

        for l in 0..lanes {
            if rem[l] == 0 {
                continue;
            }
            rem[l] -= delta;
            if rem[l] == 0 {
                let j = job_idx[l];
                kernel.save(l, &mut jobs[j]);
                jobs[j].steps = 0;
                if next < n_active {
                    let nj = active[next];
                    next += 1;
                    job_idx[l] = nj;
                    rem[l] = jobs[nj].steps;
                    kernel.load(l, &jobs[nj]);
                } else {
                    live -= 1;
                }
            }
        }
    }

    remaining_out
}

/// Executes `run` on groups of jobs with an LPT queue for each. Jobs with mixed step counts
/// form one group so that short jobs can fill gaps left by long ones.
///
/// The index slice lives on the stack for up to [STACK_SCHEDULE_JOBS] jobs. Groups of equal-length
/// jobs always fit.
#[inline(always)]
fn with_lpt_schedule(
    jobs: &mut [ChainJob],
    visibility: Visibility,
    mut run: impl FnMut(&mut Queue<'_>),
) {
    let Some((first, rest)) = jobs.split_first() else {
        return;
    };
    let group = if rest.iter().all(|job| job.steps == first.steps) {
        UNIFORM_GROUP_JOBS
    } else {
        jobs.len()
    };
    for jobs in jobs.chunks_mut(group) {
        let mut stack_buf;
        let mut heap_buf;
        let active: &mut [usize] = if jobs.len() <= STACK_SCHEDULE_JOBS {
            stack_buf = [0usize; STACK_SCHEDULE_JOBS];
            &mut stack_buf[..jobs.len()]
        } else {
            heap_buf = vec![0usize; jobs.len()];
            &mut heap_buf
        };
        let n_active = init_lpt_order(jobs, active);
        if n_active > 0 {
            run(&mut Queue {
                jobs,
                active,
                n_active,
                visibility,
            });
        }
    }
}

/// Persistent-lane BLAKE3 gear keeping keys, nodes and positions in SoA lane buffers.
struct Blake3Gear<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize> {
    simd: S,
    raw_keys: [[[u8; 32]; MAX_U32_LANES]; GROUPS],
    keys: [[[u32; MAX_U32_LANES]; 8]; GROUPS],
    nodes: [[[u32; MAX_U32_LANES]; OUT]; GROUPS],
    pos: [[u32; MAX_U32_LANES]; GROUPS],
    /// The nodes and positions while the lanes advance.
    tails: [[S::U32; WORDS]; GROUPS],
    cached: Option<KeyedBlocks<S, WORDS, GROUPS>>,
    keys_dirty: bool,
}

impl<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize>
    Blake3Gear<S, WORDS, OUT, GROUPS>
{
    #[inline(always)]
    fn new(simd: S) -> Self {
        Self {
            simd,
            raw_keys: [[[0; 32]; MAX_U32_LANES]; GROUPS],
            keys: [[[0; MAX_U32_LANES]; 8]; GROUPS],
            nodes: [[[0; MAX_U32_LANES]; OUT]; GROUPS],
            pos: [[0; MAX_U32_LANES]; GROUPS],
            tails: [[simd.u32_splat(0); WORDS]; GROUPS],
            cached: None,
            keys_dirty: true,
        }
    }
}

impl<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize> GearKernel
    for Blake3Gear<S, WORDS, OUT, GROUPS>
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U32_LANES * GROUPS
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        let g = lane / S::U32_LANES;
        let l = lane % S::U32_LANES;
        if self.raw_keys[g][l] != job.key || self.cached.is_none() {
            self.raw_keys[g][l] = job.key;
            for (row, &bytes) in self.keys[g].iter_mut().zip(job.key.as_chunks::<4>().0) {
                row[l] = u32::from_le_bytes(bytes);
            }
            self.keys_dirty = true;
        }
        for (row, &bytes) in self.nodes[g].iter_mut().zip(job.val.as_chunks::<4>().0) {
            row[l] = u32::from_le_bytes(bytes);
        }
        self.pos[g][l] = job.start_pos;
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        if self.keys_dirty || self.cached.is_none() {
            let zero = simd.u32_splat(0);
            let mut key_vecs = [[zero; 8]; GROUPS];
            for (dst_g, src_g) in key_vecs.iter_mut().zip(&self.keys) {
                for (dst, row) in dst_g.iter_mut().zip(src_g) {
                    *dst = simd.u32_load(row);
                }
            }
            self.cached = Some(KeyedBlocks::new(simd, key_vecs));
            self.keys_dirty = false;
        }
        let kernel = self.cached.as_ref().unwrap();
        let one = simd.u32_splat(1);

        let tails = &mut self.tails;
        for g in 0..GROUPS {
            for w in 0..OUT {
                tails[g][w] = simd.u32_load(&self.nodes[g][w]);
            }
            tails[g][OUT] = simd.u32_load(&self.pos[g]);
        }

        for _ in 0..steps {
            let hashes = kernel.hash_prefix::<OUT>(tails);
            for (tail, hash) in tails.iter_mut().zip(hashes) {
                tail[..OUT].copy_from_slice(&hash);
                tail[OUT] = simd.u32_add(tail[OUT], one);
            }
        }

        for g in 0..GROUPS {
            for w in 0..OUT {
                simd.u32_store(tails[g][w], &mut self.nodes[g][w]);
            }
            simd.u32_store(tails[g][OUT], &mut self.pos[g]);
        }
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        let g = lane / S::U32_LANES;
        let l = lane % S::U32_LANES;
        for w in 0..OUT {
            job.val[w * 4..w * 4 + 4].copy_from_slice(&self.nodes[g][w][l].to_le_bytes());
        }
        job.start_pos = self.pos[g][l];
    }
}

impl<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize> Zeroize
    for Blake3Gear<S, WORDS, OUT, GROUPS>
{
    #[inline(always)]
    fn zeroize(&mut self) {
        self.nodes = [[[0; MAX_U32_LANES]; OUT]; GROUPS];
        self.tails = [[self.simd.u32_splat(0); WORDS]; GROUPS];
        optimization_barrier(self);
    }
}

/// Interleave two independent groups of 16-byte nodes, then finish the tail with one.
struct Blake3GearOp<'a, 'b> {
    queue: &'a mut Queue<'b>,
    n: usize,
}

impl Blake3GearOp<'_, '_> {
    /// Runs the wide gear for 16-byte nodes.
    #[inline(always)]
    fn run_wide_16<S: Simd>(&mut self, simd: S) {
        let min_live = match S::U32_LANES {
            4 => BLAKE3_X8_MIN_LIVE,
            16 => BLAKE3_X32_MIN_LIVE,
            _ => return,
        };
        let mut wide = Blake3Gear::<S, 5, 4, 2>::new(simd);
        self.queue.run(&mut wide, min_live);
    }
}

impl<S: Simd> Operation<S> for Blake3GearOp<'_, '_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        match self.n {
            16 => {
                self.run_wide_16(simd);
                if self.queue.n_active > 0 {
                    let mut narrow = Blake3Gear::<S, 5, 4, 1>::new(simd);
                    self.queue.run(&mut narrow, 1);
                }
            }
            24 => {
                let mut gear = Blake3Gear::<S, 7, 6, 1>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            32 => {
                let mut gear = Blake3Gear::<S, 9, 8, 1>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

pub(crate) fn blake3_run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
    with_lpt_schedule(jobs, visibility, |queue| {
        dispatch(Blake3GearOp { queue, n })
    });
}

pub(crate) fn blake3_fill_table(jobs: &mut [ChainJob], n: usize, words: &mut [u32], stride: usize) {
    let table = Table { words, stride };
    dispatch(Blake3ChainsOp { jobs, n, table });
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
        let mut tables = [self.tbl_a, self.tbl_b];
        blake3_groups::<_, 5, 2>(
            &mut WordState::new(simd),
            [self.jobs_a, self.jobs_b],
            #[inline(always)]
            |g, step, active, row, buffer| {
                let start = step * row.len() * 16;
                write_row(simd, &mut tables[g][start..], 16, active, row, buffer);
            },
        );
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        for (jobs, table) in [(self.jobs_a, self.tbl_a), (self.jobs_b, self.tbl_b)] {
            Blake3ChainsOp {
                jobs,
                n: 16,
                table: Table {
                    words: table,
                    stride: 16,
                },
            }
            .portable(simd);
        }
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
    /// The blocks of one step.
    input: [Sha256Block<S>; L],
    /// The words of a digest after the first four.
    rest: [u32; 4],
}

impl<S: Simd, const L: usize, K, C> Zeroize for Sha256Streams<'_, S, L, K, C> {
    fn zeroize(&mut self) {
        self.blocks = [[0; 16]; L];
        self.input = [[self.simd.u32x4_load(&[0; 4]); 4]; L];
        self.rest = [0; 4];
        optimization_barrier(self);
    }
}

impl<S: Simd, const L: usize, K, C> Sha256Streams<'_, S, L, K, C> {
    /// Table rows hold one word of the same step across all jobs.
    #[inline(always)]
    fn record(&mut self, lane: usize, job: usize, step: u32) {
        let words = self.op.n / 4;
        let Table {
            words: table,
            stride,
        } = &mut self.op.table;
        for (i, &word) in self.blocks[lane][..words].iter().enumerate() {
            table[(step as usize * words + i) * *stride + job] = word.swap_bytes();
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
        for (dst, block) in self.input.iter_mut().zip(&self.blocks) {
            for (q, word) in dst.iter_mut().enumerate() {
                *word = simd.u32x4_load(&block[4 * q..]);
            }
        }
        let out = (self.compress)(&self.mids, self.input);

        // Retain the position and padding after the truncated digest.
        for (block, [abcd, efgh]) in self.blocks.iter_mut().zip(out) {
            simd.u32x4_store(abcd, block);
            if self.op.n > 16 {
                simd.u32x4_store(efgh, &mut self.rest);
                block[4..self.op.n / 4].copy_from_slice(&self.rest[..self.op.n / 4 - 4]);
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
    let zero = simd.u32x4_load(&[0; 4]);
    let mut kernel = Sha256Streams {
        simd,
        op,
        key_midstate,
        compress,
        cached: None,
        mids: [[zero; 2]; L],
        blocks: [tail; L],
        input: [[zero; 4]; L],
        rest: [0; 4],
    };

    run_secret_chains(&mut kernel, count);
}

/// Processes the jobs in order. Wipes the kernel on return and on unwind.
#[inline(always)]
fn run_secret_chains(kernel: &mut (impl LaneKernel + Zeroize), count: usize) {
    run_chains(&mut *WipeOnDrop::new(kernel), 0..count);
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
        let mid = sha256_key_midstate(
            simd,
            self.0.base_key,
            #[inline(always)]
            |mid, blocks| sha256::compress_neon(simd, mid, blocks),
        );
        if self.0.n == 16 {
            return self.neon_16(simd, mid);
        }
        let op = self.0;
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
                let zero = simd.u32x4_load(&[0; 4]);
                let mut input = [[zero; 4]; 4];
                for (dst, block) in input.iter_mut().zip(&blocks) {
                    for (q, word) in dst.iter_mut().enumerate() {
                        *word = simd.u32x4_load(&block[4 * q..]);
                    }
                }
                let states = sha256::compress_neon(simd, &[mid; 4], input);

                // Transpose the state halves into one candidate per lane.
                let mut out = [simd.u32_splat(0); 8];
                for half in 0..2 {
                    let [a, b, c, d] = [
                        states[0][half],
                        states[1][half],
                        states[2][half],
                        states[3][half],
                    ];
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
        match self.0.n {
            16 => self.run_x86_v4c::<S, 4, 3>(simd),
            24 => self.run_x86_v4c::<S, 6, 5>(simd),
            32 => self.run_x86_v4c::<S, 8, 7>(simd),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

impl Sha256GrindOp<'_> {
    /// Four-stream NEON grind for 16-byte nodes. Keeps only the three shared constant block
    /// quarters in registers and skips transposing words 0..3 when W1024/W2048 top bits miss.
    #[inline(always)]
    fn neon_16<S: Neon>(self, simd: S, mid: Sha256State<S>) -> (u32, [u8; MAX_N]) {
        const { assert!(S::U32_LANES == 4) };
        let op = self.0;
        let base = op.sha256_block();
        let w1 = simd.u32x4_load(&base[4..8]);
        let w2 = simd.u32x4_load(&base[8..12]);
        let w3 = simd.u32x4_load(&base[12..16]);
        let mut q0 = [[base[0], base[1], base[2], 0]; 4];
        let target = simd.u32_splat(op.target_sum);
        let zero = simd.u32_splat(0);

        find_counter(
            0..=u32::MAX,
            4,
            #[inline(always)]
            |first, _| {
                let mut input = [[w1; 4]; 4];
                for lane in 0..4 {
                    q0[lane][3] = first.wrapping_add(lane as u32).swap_bytes();
                    input[lane] = [simd.u32x4_load(&q0[lane]), w1, w2, w3];
                }
                let states = sha256::compress_neon(simd, &[mid; 4], input);

                // Transpose word D first so W1024/W2048 can skip the remaining three words and
                // digit sum on ~98%/97% of batches.
                let [a, b, c, d] = [states[0][0], states[1][0], states[2][0], states[3][0]];
                let ab_hi = simd.u32x4_zip_hi(a, b);
                let cd_hi = simd.u32x4_zip_hi(c, d);
                let d_vec = simd.u32x4_zip64_hi(ab_hi, cd_hi);
                if op.w == 1024 || op.w == 2048 {
                    let mask = if op.w == 1024 { 0xFFu32 } else { 0xFEu32 };
                    let mut d_words = [0u32; 4];
                    simd.u32x4_store(d_vec, &mut d_words);
                    if (d_words[0] & mask) != 0
                        && (d_words[1] & mask) != 0
                        && (d_words[2] & mask) != 0
                        && (d_words[3] & mask) != 0
                    {
                        return None;
                    }
                }

                let ab_lo = simd.u32x4_zip_lo(a, b);
                let cd_lo = simd.u32x4_zip_lo(c, d);
                let words_be = [
                    simd.u32x4_zip64_lo(ab_lo, cd_lo),
                    simd.u32x4_zip64_hi(ab_lo, cd_lo),
                    simd.u32x4_zip64_lo(ab_hi, cd_hi),
                    d_vec,
                ];
                let mut out = [zero; 4];
                for (dst, word) in out.iter_mut().zip(words_be) {
                    let mut bytes = [0u8; 16];
                    simd.u32x4_store_be(word, &mut bytes);
                    *dst = simd.u32_load_le(&bytes);
                }
                let diff = simd_digit_diff(simd, &out, op.w, target);
                let eq = simd.u32_eq(diff, zero);
                if !simd.u8_any(simd.u32_as_u8(eq)) {
                    return None;
                }
                let mut rows = [0u32; MAX_U32_LANES];
                simd.u32_store(diff, &mut rows);
                Some((rows, out))
            },
            #[inline(always)]
            |(diffs, out), lane| {
                if diffs[lane] != 0 {
                    return None;
                }
                let mut digest = [0u8; MAX_N];
                let mut row = [0u32; MAX_U32_LANES];
                for (dst, &word) in digest[..16].as_chunks_mut::<4>().0.iter_mut().zip(out) {
                    simd.u32_store(word, &mut row);
                    *dst = row[lane].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }

    /// Two-group 32-lane AVX-512 grind with precomputed leading rounds, compile-time zero
    /// padding words, and big-endian top-bit prefiltering for W1024/W2048.
    #[inline(always)]
    fn run_x86_v4c<S: X86V4C, const WORDS: usize, const SKIP: usize>(
        self,
        simd: S,
    ) -> (u32, [u8; MAX_N]) {
        const { assert!(S::U32_LANES == 16) };
        let op = self.0;
        let mut key_block = [0u32; 16];
        for (word, bytes) in key_block.iter_mut().zip(op.base_key.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        let mid_scalar = sha256::compress_scalar(sha256::IV, key_block);
        let mut prefix_scalar = [0u32; SKIP];
        for (dst, bytes) in prefix_scalar
            .iter_mut()
            .zip(op.salt_prefix.as_chunks::<4>().0)
        {
            *dst = u32::from_be_bytes(*bytes);
        }
        let prepared = sha256::PreparedBlock::<S, SKIP>::new(simd, mid_scalar, prefix_scalar);

        let zero = simd.u32_splat(0);
        let pad = simd.u32_splat(0x8000_0000);
        let bit_len = simd.u32_splat(((64 + WORDS * 4) * 8) as u32);
        let offsets = simd.u32_load(&LANE_OFFSETS);
        let group_step = simd.u32_splat(16);
        let target = simd.u32_splat(op.target_sum);

        find_counter(
            0..=u32::MAX,
            32,
            #[inline(always)]
            |first, _| {
                let mut b0 = [zero; 16];
                let mut b1 = [zero; 16];
                let c0 = simd.u32_add(simd.u32_splat(first), offsets);
                let c1 = simd.u32_add(c0, group_step);
                b0[SKIP] = swap_bytes_x86_v4c(simd, c0);
                b1[SKIP] = swap_bytes_x86_v4c(simd, c1);
                b0[WORDS] = pad;
                b1[WORDS] = pad;
                b0[15] = bit_len;
                b1[15] = bit_len;

                let mut states = prepared.compress::<2>([b0, b1]);
                let mut masks = [0u16; 2];
                if WORDS == 4 && (op.w == 1024 || op.w == 2048) {
                    // In big-endian word 3, digest byte 15 sits in the low 8 bits.
                    let top_mask = simd.u32_splat(if op.w == 1024 { 0xFF } else { 0xFE });
                    for g in 0..2 {
                        if simd.u32_eq_mask(simd.u32_and(states[g][3], top_mask), zero) == 0 {
                            continue;
                        }
                        for word in &mut states[g][..WORDS] {
                            *word = swap_bytes_x86_v4c(simd, *word);
                        }
                        let diff = simd_digit_diff(simd, &states[g][..WORDS], op.w, target);
                        masks[g] = simd.u32_eq_mask(diff, zero);
                    }
                } else {
                    for g in 0..2 {
                        for word in &mut states[g][..WORDS] {
                            *word = swap_bytes_x86_v4c(simd, *word);
                        }
                        let diff = simd_digit_diff(simd, &states[g][..WORDS], op.w, target);
                        masks[g] = simd.u32_eq_mask(diff, zero);
                    }
                }
                if (masks[0] | masks[1]) == 0 {
                    return None;
                }
                Some((masks, states))
            },
            #[inline(always)]
            |(masks, states), offset| {
                let g = offset / 16;
                let lane = offset % 16;
                if ((masks[g] >> lane) & 1) == 0 {
                    return None;
                }
                let mut digest = [0u8; MAX_N];
                let mut row = [0u32; MAX_U32_LANES];
                for (dst, &word) in digest[..WORDS * 4]
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&states[g][..WORDS])
                {
                    simd.u32_store(word, &mut row);
                    *dst = row[lane].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }

    #[inline(always)]
    fn run_words<S: Simd>(
        self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) -> (u32, [u8; MAX_N]) {
        // Absorb the common key block before varying the salt.
        let op = self.0;
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for (dst, &w) in iv.iter_mut().zip(&sha256::IV) {
            *dst = simd.u32_splat(w);
        }
        let mut key = [zero; 16];
        for (word, bytes) in key.iter_mut().zip(op.base_key.as_chunks::<4>().0) {
            *word = simd.u32_splat(u32::from_be_bytes(*bytes));
        }
        let mid = compress(&iv, key);
        let mut block = [zero; 16];
        for (dst, w) in block.iter_mut().zip(op.sha256_block()) {
            *dst = simd.u32_splat(w);
        }

        let offsets = simd.u32_load(&LANE_OFFSETS);
        let words = op.n / 4;

        // Add consecutive lane offsets in SIMD and byte-swap only the active digest words.
        op.search::<S, 1, 8>(
            simd,
            S::U32_LANES,
            #[inline(always)]
            |first, _| {
                let ctr = simd.u32_add(simd.u32_splat(first), offsets);
                block[words - 1] = swap_bytes(simd, ctr);

                let mut state = compress(&mid, block);
                for word in &mut state[..words] {
                    *word = swap_bytes(simd, *word);
                }
                state
            },
        )
    }
}

struct Sha256ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Table<'a>,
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
                    simd.zero_upper();
                    sha256_key_midstate(
                        simd,
                        key,
                        #[inline(always)]
                        |mid, blocks| sha256::compress_sha_ni(simd, mid, blocks),
                    )
                },
                #[inline(always)]
                |mids, blocks| {
                    // run_chains may call Sha256Streams::load on refills between steps (which
                    // compares and copies 32-byte keys with wide ops), so each step is its own
                    // SHA-NI burst.
                    simd.zero_upper();
                    sha256::compress_sha_ni(simd, mids, blocks)
                },
            );
        } else {
            match self.n {
                16 => self.run_x86_v4c::<S, 4>(simd),
                24 => self.run_x86_v4c::<S, 6>(simd),
                32 => self.run_x86_v4c::<S, 8>(simd),
                _ => unreachable!("unsupported WOTS+C node length"),
            }
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.n {
            16 => self.run_words::<S, 4>(
                simd,
                #[inline(always)]
                |state, block| sha256::compress_many(simd, state, block),
            ),
            24 => self.run_words::<S, 6>(
                simd,
                #[inline(always)]
                |state, block| sha256::compress_many(simd, state, block),
            ),
            32 => self.run_words::<S, 8>(
                simd,
                #[inline(always)]
                |state, block| sha256::compress_many(simd, state, block),
            ),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

/// Returns an empty word, the first word of the padding, and the length of a key block and a step.
///
/// A step calls this itself. As captures they would reach the kernel of [word_chains] in memory,
/// and the compiler could not fold the constant words of the message schedule.
#[inline(always)]
fn sha256_padding<S: Simd, const WORDS: usize>(simd: S) -> (S::U32, S::U32, S::U32) {
    (
        simd.u32_splat(0),
        simd.u32_splat(0x8000_0000),
        simd.u32_splat(((64 + WORDS * 4 + 4) * 8) as u32),
    )
}

impl Sha256ChainsOp<'_> {
    #[inline(always)]
    fn run_x86_v4c<S: X86V4C, const WORDS: usize>(mut self, simd: S) {
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for (dst, &w) in iv.iter_mut().zip(&sha256::IV) {
            *dst = simd.u32_splat(w);
        }
        let ivs = [iv, iv];
        let mut offset = 0;
        let mut rem = self.jobs;
        while rem.len() >= SHA256_X32_MIN_LIVE {
            let take = rem.len().min(2 * S::U32_LANES);
            let (chunk, rest) = rem.split_at_mut(take);
            let (left, right) = chunk.split_at_mut(S::U32_LANES);
            word_chains::<_, 2, true, _>(
                &mut WordState::new(simd),
                [left, right],
                WORDS,
                #[inline(always)]
                |keys| {
                    let mut blocks = [[zero; 16]; 2];
                    blocks[0][..8].copy_from_slice(&keys[0]);
                    blocks[1][..8].copy_from_slice(&keys[1]);
                    sha256::compress_many_x86_v4c_groups::<S, 2>(simd, &ivs, blocks)
                },
                #[inline(always)]
                |mids, groups| {
                    let (empty, pad, bit_len) = sha256_padding::<S, WORDS>(simd);
                    let mut blocks = [[empty; 16]; 2];
                    for g in 0..2 {
                        blocks[g][..WORDS].copy_from_slice(&groups[g].nodes[..WORDS]);
                        blocks[g][WORDS] = swap_bytes_x86_v4c(simd, groups[g].position);
                        blocks[g][WORDS + 1] = pad;
                        blocks[g][15] = bit_len;
                    }
                    sha256::compress_many_x86_v4c_groups::<S, 2>(simd, mids, blocks)
                },
                table_writer(simd, &mut self.table, offset),
            );
            offset += take;
            rem = rest;
        }
        for jobs in rem.chunks_mut(S::U32_LANES) {
            let len = jobs.len();
            word_chains::<_, 1, true, _>(
                &mut WordState::new(simd),
                [jobs],
                WORDS,
                #[inline(always)]
                |[key]| {
                    let mut block = [zero; 16];
                    block[..8].copy_from_slice(&key);
                    sha256::compress_many_x86_v4c(simd, &iv, block)
                },
                #[inline(always)]
                |mid, [group]| {
                    let (empty, pad, bit_len) = sha256_padding::<S, WORDS>(simd);
                    let mut block = [empty; 16];
                    block[..WORDS].copy_from_slice(&group.nodes[..WORDS]);
                    block[WORDS] = swap_bytes_x86_v4c(simd, group.position);
                    block[WORDS + 1] = pad;
                    block[15] = bit_len;
                    [sha256::compress_many_x86_v4c(simd, mid, block)]
                },
                table_writer(simd, &mut self.table, offset),
            );
            offset += len;
        }
    }

    #[inline(always)]
    fn run_words<S: Simd, const WORDS: usize>(
        mut self,
        simd: S,
        compress: impl Fn(&[S::U32; 8], [S::U32; 16]) -> [S::U32; 8],
    ) {
        // The first block contains the key. The second ends in a position and SHA-256 padding.
        let zero = simd.u32_splat(0);
        let mut iv = [zero; 8];
        for (dst, &w) in iv.iter_mut().zip(&sha256::IV) {
            *dst = simd.u32_splat(w);
        }
        for (i, jobs) in self.jobs.chunks_mut(S::U32_LANES).enumerate() {
            word_chains::<_, 1, true, _>(
                &mut WordState::new(simd),
                [jobs],
                WORDS,
                #[inline(always)]
                |[key]| {
                    let mut block = [zero; 16];
                    block[..8].copy_from_slice(&key);
                    compress(&iv, block)
                },
                #[inline(always)]
                |mid, [group]| {
                    let (empty, pad, bit_len) = sha256_padding::<S, WORDS>(simd);
                    let mut block = [empty; 16];
                    block[..WORDS].copy_from_slice(&group.nodes[..WORDS]);
                    block[WORDS] = swap_bytes(simd, group.position);
                    block[WORDS + 1] = pad;
                    block[15] = bit_len;
                    [compress(mid, block)]
                },
                table_writer(simd, &mut self.table, i * S::U32_LANES),
            );
        }
    }
}

/// 64-entry 4-probe stack cache for SHA-256 key midstates across multi-signature batches.
struct Sha256MidCache<T: Copy> {
    valid: u64,
    keys: [[u8; 32]; 64],
    mids: [T; 64],
}

impl<T: Copy> Sha256MidCache<T> {
    #[inline(always)]
    const fn new(default: T) -> Self {
        Self {
            valid: 0,
            keys: [[0; 32]; 64],
            mids: [default; 64],
        }
    }

    #[inline(always)]
    fn get_or_compute(&mut self, key: &[u8; 32], compute: impl FnOnce(&[u8; 32]) -> T) -> T {
        let base = usize::from((key[0] ^ key[1]) & 0x3f);
        let mut insert_slot = base;
        for probe in 0..4 {
            let slot = (base + probe) & 0x3f;
            if (self.valid & (1u64 << slot)) == 0 {
                insert_slot = slot;
                break;
            }
            if self.keys[slot] == *key {
                return self.mids[slot];
            }
        }
        let mid = compute(key);
        self.valid |= 1u64 << insert_slot;
        self.keys[insert_slot] = *key;
        self.mids[insert_slot] = mid;
        mid
    }
}

/// Word-parallel SHA-256 across `GROUPS` groups of `S::U32_LANES` chains each.
struct Sha256WordGear<'c, S: Simd, const WORDS: usize, const GROUPS: usize, C> {
    simd: S,
    compress: C,
    mid_cache: &'c mut Sha256MidCache<[u32; 8]>,
    mids: [[[u32; MAX_U32_LANES]; 8]; GROUPS],
    nodes: [[[u32; MAX_U32_LANES]; WORDS]; GROUPS],
    /// The nodes while the lanes advance.
    vectors: [[S::U32; WORDS]; GROUPS],
    pos: [[u32; MAX_U32_LANES]; GROUPS],
}

impl<'c, S: Simd, const WORDS: usize, const GROUPS: usize, C>
    Sha256WordGear<'c, S, WORDS, GROUPS, C>
where
    C: Fn(&[[S::U32; 8]; GROUPS], [[S::U32; 16]; GROUPS]) -> [[S::U32; 8]; GROUPS],
{
    #[inline(always)]
    fn new(simd: S, mid_cache: &'c mut Sha256MidCache<[u32; 8]>, compress: C) -> Self {
        Self {
            simd,
            compress,
            mid_cache,
            mids: [[[0; MAX_U32_LANES]; 8]; GROUPS],
            nodes: [[[0; MAX_U32_LANES]; WORDS]; GROUPS],
            vectors: [[simd.u32_splat(0); WORDS]; GROUPS],
            pos: [[0; MAX_U32_LANES]; GROUPS],
        }
    }
}

impl<S: Simd, const WORDS: usize, const GROUPS: usize, C> GearKernel
    for Sha256WordGear<'_, S, WORDS, GROUPS, C>
where
    C: Fn(&[[S::U32; 8]; GROUPS], [[S::U32; 16]; GROUPS]) -> [[S::U32; 8]; GROUPS],
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        GROUPS * S::U32_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        let g = lane / S::U32_LANES;
        let l = lane % S::U32_LANES;
        // The public tweak fills the first half of a zero-padded key block.
        let mid = self.mid_cache.get_or_compute(
            &job.key,
            #[inline(always)]
            |key| {
                let mut block = [0; 16];
                for (word, bytes) in block.iter_mut().zip(key.as_chunks::<4>().0) {
                    *word = u32::from_be_bytes(*bytes);
                }
                sha256::compress_scalar(sha256::IV, block)
            },
        );

        // A later cache eviction must leave the active lane's midstate intact.
        for (row, word) in self.mids[g].iter_mut().zip(mid) {
            row[l] = word;
        }
        for (row, &bytes) in self.nodes[g].iter_mut().zip(job.val.as_chunks::<4>().0) {
            row[l] = u32::from_be_bytes(bytes);
        }
        self.pos[g][l] = job.start_pos;
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let zero = simd.u32_splat(0);
        let one = simd.u32_splat(1);
        let pad = simd.u32_splat(0x8000_0000);
        let bit_len = simd.u32_splat(((64 + WORDS * 4 + 4) * 8) as u32);

        let mut mids = [[zero; 8]; GROUPS];
        let nodes = &mut self.vectors;
        let mut pos = [zero; GROUPS];
        for g in 0..GROUPS {
            for (dst, row) in mids[g].iter_mut().zip(&self.mids[g]) {
                *dst = simd.u32_load(row);
            }
            for (dst, row) in nodes[g].iter_mut().zip(&self.nodes[g]) {
                *dst = simd.u32_load(row);
            }
            pos[g] = simd.u32_load(&self.pos[g]);
        }

        for _ in 0..steps {
            let mut blocks = [[zero; 16]; GROUPS];
            for g in 0..GROUPS {
                blocks[g][..WORDS].copy_from_slice(&nodes[g]);
                blocks[g][WORDS] = swap_bytes(simd, pos[g]);
                blocks[g][WORDS + 1] = pad;
                blocks[g][15] = bit_len;
            }
            let out = (self.compress)(&mids, blocks);
            for g in 0..GROUPS {
                nodes[g].copy_from_slice(&out[g][..WORDS]);
                pos[g] = simd.u32_add(pos[g], one);
            }
        }

        for g in 0..GROUPS {
            for (row, &word) in self.nodes[g].iter_mut().zip(&nodes[g]) {
                simd.u32_store(word, row);
            }
            simd.u32_store(pos[g], &mut self.pos[g]);
        }
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        let g = lane / S::U32_LANES;
        let l = lane % S::U32_LANES;
        for w in 0..WORDS {
            job.val[w * 4..w * 4 + 4].copy_from_slice(&self.nodes[g][w][l].to_be_bytes());
        }
        job.start_pos = self.pos[g][l];
    }
}

impl<S: Simd, const WORDS: usize, const GROUPS: usize, C> Zeroize
    for Sha256WordGear<'_, S, WORDS, GROUPS, C>
{
    #[inline(always)]
    fn zeroize(&mut self) {
        self.nodes = [[[0; MAX_U32_LANES]; WORDS]; GROUPS];
        self.vectors = [[self.simd.u32_splat(0); WORDS]; GROUPS];
        optimization_barrier(self);
    }
}

/// Persistent-lane hardware-SHA stream gear (1/2 streams on SHA-NI, 1/2/4 streams on NEON).
struct Sha256StreamGear<'c, S: Simd, const L: usize, B, K, C> {
    simd: S,
    n: usize,
    before_burst: B,
    key_midstate: K,
    compress: C,
    mid_cache: &'c mut Sha256MidCache<Sha256State<S>>,
    mids: [Sha256State<S>; L],
    blocks: [[u32; 16]; L],
    /// The blocks while the lanes advance.
    input: [Sha256Block<S>; L],
    /// The words of a digest after the first four.
    rest: [u32; 4],
    pos: [u32; L],
}

impl<'c, S: Simd, const L: usize, B, K, C> Sha256StreamGear<'c, S, L, B, K, C>
where
    B: Fn(),
    K: Fn(&[u8; 32]) -> Sha256State<S>,
    C: Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
{
    #[inline(always)]
    fn new(
        simd: S,
        n: usize,
        mid_cache: &'c mut Sha256MidCache<Sha256State<S>>,
        before_burst: B,
        key_midstate: K,
        compress: C,
    ) -> Self {
        let zero = simd.u32x4_load(&[0; 4]);
        let mut tail = [0u32; 16];
        tail[n / 4 + 1] = 0x8000_0000;
        tail[15] = ((64 + n + 4) * 8) as u32;
        Self {
            simd,
            n,
            before_burst,
            key_midstate,
            compress,
            mid_cache,
            mids: [[zero; 2]; L],
            blocks: [tail; L],
            input: [[zero; 4]; L],
            rest: [0; 4],
            pos: [0; L],
        }
    }
}

impl<S: Simd, const L: usize, B, K, C> GearKernel for Sha256StreamGear<'_, S, L, B, K, C>
where
    B: Fn(),
    K: Fn(&[u8; 32]) -> Sha256State<S>,
    C: Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        L
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        let words = self.n / 4;
        for (word, bytes) in self.blocks[lane][..words]
            .iter_mut()
            .zip(job.val.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        self.pos[lane] = job.start_pos;
        self.blocks[lane][words] = job.start_pos.swap_bytes();
        self.mids[lane] = self
            .mid_cache
            .get_or_compute(&job.key, |k| (self.key_midstate)(k));
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let input = &mut self.input;
        (self.before_burst)();
        if self.n == 16 {
            // Keep the 16-byte node and fixed padding words in registers across the entire burst.
            for (dst, block) in input.iter_mut().zip(&self.blocks) {
                for (q, word) in dst.iter_mut().enumerate() {
                    *word = simd.u32x4_load(&block[4 * q..]);
                }
            }
            for _ in 0..steps {
                let out = (self.compress)(&self.mids, *input);
                for (lane, [abcd, _]) in out.into_iter().enumerate() {
                    input[lane][0] = abcd;
                    let next = self.pos[lane] + 1;
                    self.pos[lane] = next;
                    input[lane][1] = simd.u32x4_load(&[next.swap_bytes(), 0x8000_0000, 0, 0]);
                }
            }
            for (lane, block) in self.blocks.iter_mut().enumerate() {
                simd.u32x4_store(input[lane][0], block);
                block[4] = self.pos[lane].swap_bytes();
            }
            return;
        }

        let words = self.n / 4;
        for _ in 0..steps {
            for (dst, block) in input.iter_mut().zip(&self.blocks) {
                for (q, word) in dst.iter_mut().enumerate() {
                    *word = simd.u32x4_load(&block[4 * q..]);
                }
            }
            let out = (self.compress)(&self.mids, *input);
            for (lane, [abcd, efgh]) in out.into_iter().enumerate() {
                let block = &mut self.blocks[lane];
                simd.u32x4_store(abcd, block);
                simd.u32x4_store(efgh, &mut self.rest);
                block[4..words].copy_from_slice(&self.rest[..words - 4]);
                let next = self.pos[lane] + 1;
                self.pos[lane] = next;
                block[words] = next.swap_bytes();
            }
        }
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        for (bytes, word) in job.val[..self.n]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.blocks[lane])
        {
            *bytes = word.to_be_bytes();
        }
        job.start_pos = self.pos[lane];
    }
}

impl<S: Simd, const L: usize, B, K, C> Zeroize for Sha256StreamGear<'_, S, L, B, K, C> {
    #[inline(always)]
    fn zeroize(&mut self) {
        self.blocks = [[0; 16]; L];
        self.input = [[self.simd.u32x4_load(&[0; 4]); 4]; L];
        self.rest = [0; 4];
        optimization_barrier(self);
    }
}

#[inline(always)]
fn run_sha256_neon_gear<S: Neon, const L: usize>(
    queue: &mut Queue<'_>,
    simd: S,
    n: usize,
    mid_cache: &mut Sha256MidCache<Sha256State<S>>,
) {
    let min_live = if L == 4 { SHA256_NEON4_MIN_LIVE } else { L };
    let mut gear = Sha256StreamGear::<S, L, _, _, _>::new(
        simd,
        n,
        mid_cache,
        #[inline(always)]
        || {},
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
    queue.run(&mut gear, min_live);
}

#[inline(always)]
fn run_sha256_shani_gear<S: X86V4C, const L: usize>(
    queue: &mut Queue<'_>,
    simd: S,
    n: usize,
    mid_cache: &mut Sha256MidCache<Sha256State<S>>,
) {
    let mut gear = Sha256StreamGear::<S, L, _, _, _>::new(
        simd,
        n,
        mid_cache,
        #[inline(always)]
        || simd.zero_upper(),
        #[inline(always)]
        |key| {
            simd.zero_upper();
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
    queue.run(&mut gear, L);
}

/// Runs 32-lane and 16-lane AVX-512 (or portable word-parallel) SHA-256 and leaves the rest to
/// [Sha256NarrowGearOp].
struct Sha256WideGearOp<'a, 'b> {
    queue: &'a mut Queue<'b>,
    n: usize,
}

impl<S: Simd> Operation<S> for Sha256WideGearOp<'_, '_> {
    type Output = ();

    #[inline(always)]
    fn neon(self, _simd: S)
    where
        S: Neon,
    {
        // Hardware SHA2 streams beat 4-lane word-parallel SHA-256 at every count.
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        match self.n {
            16 => self.run_x86_v4c::<S, 4>(simd),
            24 => self.run_x86_v4c::<S, 6>(simd),
            32 => self.run_x86_v4c::<S, 8>(simd),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.n {
            16 => self.run_portable::<S, 4>(simd),
            24 => self.run_portable::<S, 6>(simd),
            32 => self.run_portable::<S, 8>(simd),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

impl Sha256WideGearOp<'_, '_> {
    #[inline(always)]
    fn run_x86_v4c<S: X86V4C, const WORDS: usize>(self, simd: S) {
        if self.queue.n_active < SHA256_X16_MIN_LIVE {
            return;
        }
        let mut mid_cache = Sha256MidCache::new([0; 8]);
        if self.queue.n_active >= SHA256_X32_MIN_LIVE {
            let mut wide = Sha256WordGear::<S, WORDS, 2, _>::new(
                simd,
                &mut mid_cache,
                #[inline(always)]
                |mids, blocks| sha256::compress_many_x86_v4c_groups::<S, 2>(simd, mids, blocks),
            );
            self.queue.run(&mut wide, SHA256_X32_MIN_LIVE);
        }
        if self.queue.n_active < SHA256_X16_MIN_LIVE {
            return;
        }
        let mut gear = Sha256WordGear::<S, WORDS, 1, _>::new(
            simd,
            &mut mid_cache,
            #[inline(always)]
            |mids, blocks| sha256::compress_many_x86_v4c_groups::<S, 1>(simd, mids, blocks),
        );
        self.queue.run(&mut gear, SHA256_X16_MIN_LIVE);
    }

    #[inline(always)]
    fn run_portable<S: Simd, const WORDS: usize>(self, simd: S) {
        let mut mid_cache = Sha256MidCache::new([0; 8]);
        let mut gear = Sha256WordGear::<S, WORDS, 1, _>::new(
            simd,
            &mut mid_cache,
            #[inline(always)]
            |mids, blocks| [sha256::compress_many(simd, &mids[0], blocks[0])],
        );
        self.queue.run(&mut gear, 1);
    }
}

/// Finishes SHA-256 with up to two SHA-NI streams on x86-v4c or four SHA2 streams on NEON.
struct Sha256NarrowGearOp<'a, 'b> {
    queue: &'a mut Queue<'b>,
    n: usize,
}

impl<S: Simd> Operation<S> for Sha256NarrowGearOp<'_, '_> {
    type Output = ();

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        let zero = simd.u32x4_load(&[0; 4]);
        let mut mid_cache = Sha256MidCache::new([zero; 2]);
        run_sha256_neon_gear::<S, 4>(self.queue, simd, self.n, &mut mid_cache);
        if self.queue.n_active > 0 {
            run_sha256_neon_gear::<S, 2>(self.queue, simd, self.n, &mut mid_cache);
        }
        if self.queue.n_active > 0 {
            run_sha256_neon_gear::<S, 1>(self.queue, simd, self.n, &mut mid_cache);
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let zero = simd.u32x4_load(&[0; 4]);
        let mut mid_cache = Sha256MidCache::new([zero; 2]);
        run_sha256_shani_gear::<S, 2>(self.queue, simd, self.n, &mut mid_cache);
        if self.queue.n_active > 0 {
            run_sha256_shani_gear::<S, 1>(self.queue, simd, self.n, &mut mid_cache);
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.n {
            16 => self.run_portable::<S, 4>(simd),
            24 => self.run_portable::<S, 6>(simd),
            32 => self.run_portable::<S, 8>(simd),
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

impl Sha256NarrowGearOp<'_, '_> {
    #[inline(always)]
    fn run_portable<S: Simd, const WORDS: usize>(self, simd: S) {
        let mut mid_cache = Sha256MidCache::new([0; 8]);
        let mut gear = Sha256WordGear::<S, WORDS, 1, _>::new(
            simd,
            &mut mid_cache,
            #[inline(always)]
            |mids, blocks| [sha256::compress_many(simd, &mids[0], blocks[0])],
        );
        self.queue.run(&mut gear, 1);
    }
}

pub(crate) fn sha256_run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
    with_lpt_schedule(jobs, visibility, |queue| {
        dispatch(Sha256WideGearOp { queue, n });
        if queue.n_active > 0 {
            dispatch(Sha256NarrowGearOp { queue, n });
        }
    });
}

pub(crate) fn sha256_fill_table(jobs: &mut [ChainJob], n: usize, words: &mut [u32], stride: usize) {
    let table = Table { words, stride };
    dispatch(Sha256ChainsOp { jobs, n, table });
}

/// Bytes absorbed per SHA3-256 permutation, including any padding.
const SHA3_RATE: usize = 136;

/// SHA3-256 absorbs each chain step or salt candidate in a single block.
/// On Armv9 one additional lane runs in integer registers.
type Sha3Words = [u64; MAX_U64_LANES];

struct Sha3Block([Sha3Words; SHA3_RATE / 8]);

impl Sha3Block {
    #[inline(always)]
    fn load<S: Simd>(&self, simd: S, state: &mut [S::U64; keccak::WORDS]) {
        *state = [simd.u64_splat(0); keccak::WORDS];
        for (word, row) in state.iter_mut().zip(&self.0) {
            *word = simd.u64_load(row);
        }
    }

    #[inline(always)]
    fn digest<S: Simd>(simd: S, state: &[S::U64; keccak::WORDS], out: &mut [Sha3Words; 4]) {
        for (word, digest) in state.iter().zip(out) {
            simd.u64_store(*word, digest);
        }
    }

    /// `state` holds the vectors while they are permuted. The caller wipes it if they are secret.
    #[inline(always)]
    fn permute_portable<S: Simd>(
        &self,
        simd: S,
        digest: &mut [Sha3Words; 4],
        state: &mut [S::U64; keccak::WORDS],
    ) {
        self.load(simd, state);
        keccak::permute_many(simd, state);
        Self::digest(simd, state, digest);
    }

    /// Works like [Self::permute_portable]. `extra` holds the state of the scalar lane.
    #[inline(always)]
    fn permute_arm_v9<S: ArmV9>(
        &self,
        simd: S,
        digest: &mut [Sha3Words; 4],
        state: &mut [S::U64; keccak::WORDS],
        extra: &mut [u64; keccak::WORDS],
    ) {
        // The third lane follows the two vector lanes in each row.
        self.load(simd, state);
        *extra = [0; keccak::WORDS];
        for (word, row) in extra.iter_mut().zip(&self.0) {
            *word = row[S::U64_LANES];
        }
        keccak::permute_hybrid(simd, state, extra);

        // The scalar lane keeps its place after the vector lanes.
        Self::digest(simd, state, digest);
        for (row, word) in digest.iter_mut().zip(extra) {
            row[S::U64_LANES] = *word;
        }
    }
}

pub(crate) struct Sha3GrindOp<'a>(pub(crate) Grind<'a>);

impl Sha3GrindOp<'_> {
    /// Packs the constant SHA3-256 salt block words and returns `(words, ctr_word_idx)`.
    #[inline(always)]
    fn base_words(&self) -> ([u64; SHA3_RATE / 8], usize) {
        let op = &self.0;
        let in_len = 32 + op.n;
        let mut base = [0u8; SHA3_RATE];
        base[..32].copy_from_slice(op.base_key);
        base[32..in_len - 4].copy_from_slice(&op.salt_prefix[..op.n - 4]);
        base[in_len] = 0x06;
        base[SHA3_RATE - 1] = 0x80;
        let mut words = [0u64; SHA3_RATE / 8];
        for (dst, bytes) in words.iter_mut().zip(base.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*bytes);
        }
        (words, in_len / 8 - 1)
    }

    #[inline(always)]
    fn run<S: Simd>(self, simd: S) -> (u32, [u8; MAX_N]) {
        // The counter occupies the top half of the last salt word.
        let (base_words, ctr_word) = self.base_words();
        let op = self.0;
        let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
        for (row, &word) in block.0.iter_mut().zip(&base_words) {
            row.fill(word);
        }
        let mut digest = [[0; MAX_U64_LANES]; 4];
        let mut state = [simd.u64_splat(0); keccak::WORDS];
        let low = base_words[ctr_word];
        let digest_words = op.n / 8;

        op.search::<S, 1, 8>(
            simd,
            S::U64_LANES,
            #[inline(always)]
            |first, count| {
                for (lane, slot) in block.0[ctr_word][..count].iter_mut().enumerate() {
                    *slot = low | (u64::from(first + lane as u32) << 32);
                }
                block.permute_portable(simd, &mut digest, &mut state);

                // Split only the active Keccak words into consecutive low and high digit words.
                let mut out = [simd.u32_splat(0); 8];
                for (pair, row) in out
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(&digest[..digest_words])
                {
                    let mut lo = [0; MAX_U32_LANES];
                    let mut hi = [0; MAX_U32_LANES];
                    for (lane, &word) in row[..S::U64_LANES].iter().enumerate() {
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

impl<S: Simd> Operation<S> for Sha3GrindOp<'_> {
    type Output = (u32, [u8; MAX_N]);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        self.run(simd)
    }

    // For W16, check each candidate before computing the next permutation.
    #[inline(always)]
    fn wasm(self, simd: S) -> Self::Output {
        if self.0.w == 16 {
            self.run(EmulatedScalar)
        } else {
            self.run(simd)
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        const { assert!(S::U64_LANES == 8 && S::U32_LANES == 16) };
        // Keep the constant absorbed words in registers and check W1024/W2048 top bits on u64
        // before unpacking to u32.
        const LANE_OFFSETS_64: [u64; MAX_U64_LANES] = [0, 1, 2, 3, 4, 5, 6, 7];
        const UNPACK_LO: [u32; MAX_U32_LANES] = [0, 2, 4, 6, 8, 10, 12, 14, 0, 0, 0, 0, 0, 0, 0, 0];
        const UNPACK_HI: [u32; MAX_U32_LANES] = [1, 3, 5, 7, 9, 11, 13, 15, 0, 0, 0, 0, 0, 0, 0, 0];

        let (base_words, ctr_word) = self.base_words();
        let op = self.0;
        let zero64 = simd.u64_splat(0);
        let zero32 = simd.u32_splat(0);
        let mut base_v = [zero64; keccak::WORDS];
        for (dst, &w) in base_v.iter_mut().zip(&base_words) {
            *dst = simd.u64_splat(w);
        }
        let low = simd.u64_splat(base_words[ctr_word]);
        let offsets = simd.u64_load(&LANE_OFFSETS_64);
        let idx_lo = simd.u32_load(&UNPACK_LO);
        let idx_hi = simd.u32_load(&UNPACK_HI);
        let target = simd.u32_splat(op.target_sum);
        let words32 = op.n / 4;
        let words64 = op.n / 8;

        find_counter(
            0..=u32::MAX,
            S::U64_LANES,
            #[inline(always)]
            |first, _| {
                let mut state = base_v;
                let ctrs = simd.u64_add(simd.u64_splat(u64::from(first)), offsets);
                state[ctr_word] = simd.u64_or(low, simd.u64_shl::<32>(ctrs));
                keccak::permute_many(simd, &mut state);

                // For 16-byte W1024/W2048, reject batches with zero top-bit hits directly in u64.
                if op.n == 16 && op.w == 1024 {
                    if simd.u64_eq_mask(simd.u64_shr::<56>(state[1]), zero64) == 0 {
                        return None;
                    }
                } else if op.n == 16
                    && op.w == 2048
                    && simd.u64_eq_mask(simd.u64_shr::<57>(state[1]), zero64) == 0
                {
                    return None;
                }

                let mut out32 = [zero32; 8];
                for i in 0..words64 {
                    let raw = simd.u64_as_u32(state[i]);
                    out32[2 * i] = simd.u32_permute(raw, idx_lo);
                    out32[2 * i + 1] = simd.u32_permute(raw, idx_hi);
                }
                let diff = simd_digit_diff(simd, &out32[..words32], op.w, target);
                let mask = simd.u32_eq_mask(diff, zero32) & 0x00FF;
                if mask == 0 {
                    return None;
                }
                let mut out64 = [[0u64; MAX_U64_LANES]; 4];
                for i in 0..words64 {
                    simd.u64_store(state[i], &mut out64[i]);
                }
                Some((mask, out64))
            },
            #[inline(always)]
            |(mask, out64), offset| {
                if ((mask >> offset) & 1) == 0 {
                    return None;
                }
                let mut digest = [0u8; MAX_N];
                for (dst, row) in digest[..op.n].as_chunks_mut::<8>().0.iter_mut().zip(out64) {
                    *dst = row[offset].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        const { assert!(S::U64_LANES == 2 && S::U32_LANES == 4) };
        // Keep constant absorbed words in vector and scalar registers across the grind loop.
        let (base_words, ctr_word) = self.base_words();
        let op = self.0;
        let zero64 = simd.u64_splat(0);
        let zero32 = simd.u32_splat(0);
        let mut base_v = [zero64; keccak::WORDS];
        let mut base_s = [0u64; keccak::WORDS];
        for (i, &w) in base_words.iter().enumerate() {
            base_v[i] = simd.u64_splat(w);
            base_s[i] = w;
        }
        let low_s = base_words[ctr_word];
        let low_v = simd.u64_splat(low_s);
        let offsets = simd.u64_load(&[0, 1]);
        let lane_mask = simd.u32_load(&[u32::MAX, u32::MAX, u32::MAX, 0]);
        let target = simd.u32_splat(op.target_sum);
        let words64 = op.n / 8;
        let words32 = op.n / 4;

        find_counter(
            0..=u32::MAX,
            3,
            #[inline(always)]
            |first, _| {
                let mut state = base_v;
                let mut extra = base_s;
                let ctrs_v = simd.u64_add(simd.u64_splat(u64::from(first)), offsets);
                state[ctr_word] = simd.u64_or(low_v, simd.u64_shl::<32>(ctrs_v));
                extra[ctr_word] = low_s | (u64::from(first.wrapping_add(2)) << 32);
                keccak::permute_hybrid(simd, &mut state, &mut extra);

                // For 16-byte W1024/W2048, reject batches with zero top-bit hits before unpacking.
                if op.n == 16 && op.w == 1024 {
                    let s1_0 = simd.u64_extract::<0>(state[1]);
                    let s1_1 = simd.u64_extract::<1>(state[1]);
                    if (s1_0 >> 56) != 0 && (s1_1 >> 56) != 0 && (extra[1] >> 56) != 0 {
                        return None;
                    }
                } else if op.n == 16 && op.w == 2048 {
                    let s1_0 = simd.u64_extract::<0>(state[1]);
                    let s1_1 = simd.u64_extract::<1>(state[1]);
                    if (s1_0 >> 57) != 0 && (s1_1 >> 57) != 0 && (extra[1] >> 57) != 0 {
                        return None;
                    }
                }

                // Pack all 3 lanes into 4-lane U32 vectors and run SIMD digit sum check.
                let mut out32 = [zero32; 8];
                let mut out64 = [[0u64; 3]; 4];
                for i in 0..words64 {
                    let mut pair = [0u64; 2];
                    simd.u64_store(state[i], &mut pair);
                    let w0 = pair[0];
                    let w1 = pair[1];
                    let w2 = extra[i];
                    out64[i] = [w0, w1, w2];
                    out32[2 * i] = simd.u32_load(&[w0 as u32, w1 as u32, w2 as u32, 0]);
                    out32[2 * i + 1] = simd.u32_load(&[
                        (w0 >> 32) as u32,
                        (w1 >> 32) as u32,
                        (w2 >> 32) as u32,
                        0,
                    ]);
                }
                let diff = simd_digit_diff(simd, &out32[..words32], op.w, target);
                let eq = simd.u32_and(simd.u32_eq(diff, zero32), lane_mask);
                if !simd.u8_any(simd.u32_as_u8(eq)) {
                    return None;
                }
                let mut hits = [0u32; MAX_U32_LANES];
                simd.u32_store(eq, &mut hits);
                Some((hits, out64))
            },
            #[inline(always)]
            |(hits, out64), offset| {
                if hits[offset] == 0 {
                    return None;
                }
                let mut digest = [0u8; MAX_N];
                for (dst, row) in digest[..op.n].as_chunks_mut::<8>().0.iter_mut().zip(out64) {
                    *dst = row[offset].to_le_bytes();
                }
                Some(digest)
            },
        )
        .expect("WOTS+C salt counter exhausted")
    }
}

struct Sha3ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Table<'a>,
}

/// The buffers that a group of table chains goes through.
struct Sha3State<S: Simd> {
    simd: S,
    block: Sha3Block,
    digest: [Sha3Words; 4],
    /// The vectors while they are permuted.
    vectors: [S::U64; keccak::WORDS],
    /// The scalar lane on Armv9.
    extra: [u64; keccak::WORDS],
}

impl<S: Simd> Sha3State<S> {
    #[inline(always)]
    fn new(simd: S) -> Self {
        Self {
            simd,
            block: Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]),
            digest: [[0; MAX_U64_LANES]; 4],
            vectors: [simd.u64_splat(0); keccak::WORDS],
            extra: [0; keccak::WORDS],
        }
    }
}

impl<S: Simd> Zeroize for Sha3State<S> {
    #[inline(always)]
    fn zeroize(&mut self) {
        *self = Self::new(self.simd);
        optimization_barrier(self);
    }
}

impl Sha3ChainsOp<'_> {
    /// Wipes `state` on return and on unwind.
    #[inline(always)]
    fn run<S: Simd>(
        mut self,
        lanes: usize,
        state: &mut Sha3State<S>,
        permute: impl Fn(&mut Sha3State<S>),
    ) {
        let mut state = WipeOnDrop::new(state);
        let words = self.n / 8;
        let pos = 4 + words;
        for (group, jobs) in self.jobs.chunks_mut(lanes).enumerate() {
            // All steps share the key and the last padding bit.
            let block = &mut state.block;
            block.0 = [[0; MAX_U64_LANES]; SHA3_RATE / 8];
            for (lane, job) in jobs.iter().enumerate() {
                for (row, bytes) in block.0.iter_mut().zip(job.key.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                for (row, bytes) in block.0[4..pos].iter_mut().zip(job.val.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                block.0[16][lane] = 1 << 63;
            }

            // Keep each completed node in its column for the remaining table rows.
            run_lockstep(
                &mut *state,
                jobs.iter().map(|job| job.steps),
                #[inline(always)]
                |state, step, all_active| {
                    for (lane, job) in jobs.iter().enumerate() {
                        state.block.0[pos][lane] = u64::from(job.start_pos + step) | (0x06 << 32);
                    }
                    permute(state);
                    let Sha3State { block, digest, .. } = state;
                    for (lane, job) in jobs.iter().enumerate() {
                        if all_active || step < job.steps {
                            for (row, word) in block.0[4..pos].iter_mut().zip(&*digest) {
                                row[lane] = word[lane];
                            }
                        }
                    }
                },
                #[inline(always)]
                |state, step| {
                    let Table {
                        words: table,
                        stride,
                    } = &mut self.table;
                    for (i, row) in state.block.0[4..pos].iter().enumerate() {
                        let offset = 2 * (step as usize * words + i) * *stride + group * lanes;
                        for (lane, &word) in row[..jobs.len()].iter().enumerate() {
                            table[offset + lane] = word as u32;
                            table[offset + *stride + lane] = (word >> 32) as u32;
                        }
                    }
                },
            );

            // Return the last live node of each chain in the original byte order.
            for (lane, job) in jobs.iter_mut().enumerate() {
                for (row, bytes) in state.block.0[4..pos]
                    .iter()
                    .zip(job.val.as_chunks_mut::<8>().0)
                {
                    *bytes = row[lane].to_le_bytes();
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
        }
    }
}

impl<S: Simd> Operation<S> for Sha3ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run(
            S::U64_LANES,
            &mut Sha3State::new(simd),
            #[inline(always)]
            |state| {
                let Sha3State {
                    block,
                    digest,
                    vectors,
                    ..
                } = state;
                block.permute_portable(simd, digest, vectors);
            },
        );
    }

    #[inline(always)]
    fn wasm(mut self, simd: S) {
        // Each chain owns a column. Offset the last column but keep the full row stride.
        if !self.jobs.len().is_multiple_of(2) {
            let (pairs, tail) = self.jobs.split_at_mut(self.jobs.len() - 1);
            let Table { words, stride } = &mut self.table;
            EmulatedScalar.execute(Sha3ChainsOp {
                jobs: tail,
                n: self.n,
                table: Table {
                    words: &mut words[pairs.len()..],
                    stride: *stride,
                },
            });
            self.jobs = pairs;
        }
        self.portable(simd);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.run(
            S::U64_LANES + 1,
            &mut Sha3State::new(simd),
            #[inline(always)]
            |state| {
                let Sha3State {
                    block,
                    digest,
                    vectors,
                    extra,
                    ..
                } = state;
                block.permute_arm_v9(simd, digest, vectors, extra);
            },
        );
    }
}

/// SHA3-256 keeps key and node words in vectors within each burst.
struct Sha3PortableGear<S: Simd, const WORDS: usize> {
    simd: S,
    keys: [Sha3Words; 4],
    nodes: [Sha3Words; WORDS],
    /// The nodes while the lanes advance.
    vectors: [S::U64; WORDS],
    pos: Sha3Words,
}

impl<S: Simd, const WORDS: usize> Sha3PortableGear<S, WORDS> {
    #[inline(always)]
    fn new(simd: S) -> Self {
        Self {
            simd,
            keys: [[0; MAX_U64_LANES]; 4],
            nodes: [[0; MAX_U64_LANES]; WORDS],
            vectors: [simd.u64_splat(0); WORDS],
            pos: [0; MAX_U64_LANES],
        }
    }
}

impl<S: Simd, const WORDS: usize> GearKernel for Sha3PortableGear<S, WORDS> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U64_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        for (row, bytes) in self.keys.iter_mut().zip(job.key.as_chunks::<8>().0) {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        for (row, bytes) in self.nodes.iter_mut().zip(job.val.as_chunks::<8>().0) {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        self.pos[lane] = u64::from(job.start_pos) | (0x06 << 32);
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let zero = simd.u64_splat(0);
        let one = simd.u64_splat(1);
        let last_pad = simd.u64_splat(1u64 << 63);
        let mut keys = [zero; 4];
        for (dst, row) in keys.iter_mut().zip(&self.keys) {
            *dst = simd.u64_load(row);
        }
        let nodes = &mut self.vectors;
        for (dst, row) in nodes.iter_mut().zip(&self.nodes) {
            *dst = simd.u64_load(row);
        }
        let mut pos = simd.u64_load(&self.pos);

        for _ in 0..steps {
            let mut state = [zero; keccak::WORDS];
            state[..4].copy_from_slice(&keys);
            state[4..4 + WORDS].copy_from_slice(&nodes[..]);
            state[4 + WORDS] = pos;
            state[16] = last_pad;
            keccak::permute_many(simd, &mut state);
            nodes.copy_from_slice(&state[..WORDS]);
            pos = simd.u64_add(pos, one);
        }

        for (row, &word) in self.nodes.iter_mut().zip(&*nodes) {
            simd.u64_store(word, row);
        }
        simd.u64_store(pos, &mut self.pos);
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        for (row, bytes) in self.nodes.iter().zip(job.val.as_chunks_mut::<8>().0) {
            *bytes = row[lane].to_le_bytes();
        }
        job.start_pos = self.pos[lane] as u32;
    }
}

impl<S: Simd, const WORDS: usize> Zeroize for Sha3PortableGear<S, WORDS> {
    #[inline(always)]
    fn zeroize(&mut self) {
        self.nodes = [[0; MAX_U64_LANES]; WORDS];
        self.vectors = [self.simd.u64_splat(0); WORDS];
        optimization_barrier(self);
    }
}

/// Armv9 hybrid SHA3-256 gear (2 vector lanes + 1 scalar register lane).
struct Sha3ArmV9Gear<S: ArmV9, const WORDS: usize> {
    simd: S,
    block: Sha3Block,
    /// The nodes of the vector lanes while they advance.
    vectors: [S::U64; WORDS],
    /// The node and the state of the scalar lane while it advances.
    scalars: [u64; WORDS],
    extra: [u64; keccak::WORDS],
    pos: [u32; MAX_U64_LANES],
}

impl<S: ArmV9, const WORDS: usize> Sha3ArmV9Gear<S, WORDS> {
    #[inline(always)]
    fn new(simd: S) -> Self {
        let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
        block.0[16].fill(1 << 63);
        Self {
            simd,
            block,
            vectors: [simd.u64_splat(0); WORDS],
            scalars: [0; WORDS],
            extra: [0; keccak::WORDS],
            pos: [0; MAX_U64_LANES],
        }
    }
}

impl<S: ArmV9, const WORDS: usize> GearKernel for Sha3ArmV9Gear<S, WORDS> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U64_LANES + 1
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        for (row, bytes) in self.block.0.iter_mut().zip(job.key.as_chunks::<8>().0) {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        for (row, bytes) in self.block.0[4..4 + WORDS]
            .iter_mut()
            .zip(job.val.as_chunks::<8>().0)
        {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        self.pos[lane] = job.start_pos;
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let extra_lane = S::U64_LANES;
        let zero = simd.u64_splat(0);
        let one = simd.u64_splat(1);
        let last_pad = simd.u64_splat(1u64 << 63);

        // Keep keys, nodes and positions in vector and scalar registers across the burst.
        let mut keys_v = [zero; 4];
        let mut keys_s = [0u64; 4];
        for i in 0..4 {
            keys_v[i] = simd.u64_load(&self.block.0[i]);
            keys_s[i] = self.block.0[i][extra_lane];
        }
        let (nodes_v, nodes_s) = (&mut self.vectors, &mut self.scalars);
        for i in 0..WORDS {
            nodes_v[i] = simd.u64_load(&self.block.0[4 + i]);
            nodes_s[i] = self.block.0[4 + i][extra_lane];
        }
        let mut pos_arr = [0u64; MAX_U64_LANES];
        for lane in 0..extra_lane {
            pos_arr[lane] = u64::from(self.pos[lane]) | (0x06 << 32);
        }
        let mut pos_v = simd.u64_load(&pos_arr);
        let mut pos_s = u64::from(self.pos[extra_lane]) | (0x06 << 32);

        for _ in 0..steps {
            let mut state = [zero; keccak::WORDS];
            let extra = &mut self.extra;
            *extra = [0u64; keccak::WORDS];
            state[..4].copy_from_slice(&keys_v);
            state[4..4 + WORDS].copy_from_slice(&nodes_v[..]);
            state[4 + WORDS] = pos_v;
            state[16] = last_pad;
            extra[..4].copy_from_slice(&keys_s);
            extra[4..4 + WORDS].copy_from_slice(&nodes_s[..]);
            extra[4 + WORDS] = pos_s;
            extra[16] = 1u64 << 63;
            keccak::permute_hybrid(simd, &mut state, extra);
            nodes_v.copy_from_slice(&state[..WORDS]);
            nodes_s.copy_from_slice(&extra[..WORDS]);
            pos_v = simd.u64_add(pos_v, one);
            pos_s += 1;
        }

        for i in 0..WORDS {
            simd.u64_store(nodes_v[i], &mut self.block.0[4 + i]);
            self.block.0[4 + i][extra_lane] = nodes_s[i];
        }
        simd.u64_store(pos_v, &mut pos_arr);
        for lane in 0..extra_lane {
            self.pos[lane] = pos_arr[lane] as u32;
        }
        self.pos[extra_lane] = pos_s as u32;
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        for (row, bytes) in self.block.0[4..4 + WORDS]
            .iter()
            .zip(job.val.as_chunks_mut::<8>().0)
        {
            *bytes = row[lane].to_le_bytes();
        }
        job.start_pos = self.pos[lane];
    }
}

impl<S: ArmV9, const WORDS: usize> Zeroize for Sha3ArmV9Gear<S, WORDS> {
    #[inline(always)]
    fn zeroize(&mut self) {
        self.block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
        self.vectors = [self.simd.u64_splat(0); WORDS];
        self.scalars = [0; WORDS];
        self.extra = [0; keccak::WORDS];
        optimization_barrier(self);
    }
}

/// Refills SHA3-256 lanes as chains finish.
struct Sha3GearOp<'a, 'b> {
    queue: &'a mut Queue<'b>,
    n: usize,
}

impl<S: Simd> Operation<S> for Sha3GearOp<'_, '_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.n {
            16 => {
                let mut gear = Sha3PortableGear::<S, 2>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            24 => {
                let mut gear = Sha3PortableGear::<S, 3>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            32 => {
                let mut gear = Sha3PortableGear::<S, 4>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }

    #[inline(always)]
    fn wasm(self, simd: S) {
        if self.n != 16 {
            return self.portable(simd);
        }

        // The scalar pass handles a lone chain or a short queue skipped by the two-lane pass.
        let mut gear = Sha3PortableGear::<S, 2>::new(simd);
        self.queue.run(&mut gear, 2);
        if self.queue.n_active > 0 {
            let mut tail = Sha3PortableGear::<_, 2>::new(EmulatedScalar);
            self.queue.run(&mut tail, 1);
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        match self.n {
            16 => {
                let mut gear = Sha3ArmV9Gear::<S, 2>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            24 => {
                let mut gear = Sha3ArmV9Gear::<S, 3>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            32 => {
                let mut gear = Sha3ArmV9Gear::<S, 4>::new(simd);
                self.queue.run(&mut gear, 1);
            }
            _ => unreachable!("unsupported WOTS+C node length"),
        }
    }
}

pub(crate) fn sha3_run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
    with_lpt_schedule(jobs, visibility, |queue| dispatch(Sha3GearOp { queue, n }));
}

pub(crate) fn sha3_fill_table(jobs: &mut [ChainJob], n: usize, words: &mut [u32], stride: usize) {
    let table = Table { words, stride };
    dispatch(Sha3ChainsOp { jobs, n, table });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{Blake3, MAX_L, Sha3, Sha256, private::HashSuite as _};
    use commonware_invariants::minifuzz;
    use commonware_simd::{
        check_dispatch,
        emulated::{
            EmulatedArmV9, EmulatedNeon, EmulatedWasmSimd128, EmulatedX86V3, EmulatedX86V4C,
        },
    };
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use sha2::{Digest as _, Sha256 as ReferenceSha256};
    use sha3::Sha3_256;
    use std::{
        cell::{Cell, RefCell},
        iter,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    /// Computes the first `n` bytes of a keyed BLAKE3 hash over one full block.
    ///
    /// ```text
    ///   zero prefix  |  node  |  position (LE)
    ///   60 - n bytes |  n B   |  4 B
    /// ```
    #[inline]
    fn blake3_chain_step_scalar(key: &[u8; 32], val: &[u8], pos: u32, n: usize, out: &mut [u8]) {
        let mut block = [0u8; 64];
        let val_off = 60 - n;
        block[val_off..60].copy_from_slice(&val[..n]);
        block[60..64].copy_from_slice(&pos.to_le_bytes());
        let h = blake3::keyed_hash(key, &block);
        out[..n].copy_from_slice(&h.as_bytes()[..n]);
    }

    /// Computes `SHA-256(key || 32 zero bytes || node || pos_le)[..n]`.
    #[inline]
    fn sha256_chain_step_scalar(key: &[u8; 32], val: &[u8], pos: u32, n: usize, out: &mut [u8]) {
        let mut pad = [0u8; 64];
        pad[..32].copy_from_slice(key);
        let mut h = ReferenceSha256::new();
        h.update(pad);
        h.update(&val[..n]);
        h.update(pos.to_le_bytes());
        let d = h.finalize();
        out[..n].copy_from_slice(&d[..n]);
    }

    /// Returns the first `n` bytes of `SHA3-256(key || node || pos_le)`.
    #[inline]
    fn sha3_chain_step_scalar(key: &[u8; 32], val: &[u8], pos: u32, n: usize, out: &mut [u8]) {
        let mut h = Sha3_256::new();
        h.update(key);
        h.update(&val[..n]);
        h.update(pos.to_le_bytes());
        let d = h.finalize();
        out[..n].copy_from_slice(&d[..n]);
    }

    /// Fails in a later step.
    struct Fails<'a, K> {
        kernel: &'a mut K,
        steps: u32,
    }

    impl<K> Fails<'_, K> {
        const fn count(&mut self) {
            self.steps = self.steps.strict_sub(1);
        }
    }

    impl<K: Zeroize> Zeroize for Fails<'_, K> {
        fn zeroize(&mut self) {
            self.kernel.zeroize();
        }
    }

    impl<K: GearKernel> GearKernel for Fails<'_, K> {
        fn lanes(&self) -> usize {
            self.kernel.lanes()
        }

        fn load(&mut self, lane: usize, job: &ChainJob) {
            self.kernel.load(lane, job);
        }

        fn step_n(&mut self, steps: u32) {
            self.count();
            self.kernel.step_n(steps);
        }

        fn save(&self, lane: usize, job: &mut ChainJob) {
            self.kernel.save(lane, job);
        }
    }

    impl<K: LaneKernel> LaneKernel for Fails<'_, K> {
        fn lanes(&self) -> usize {
            self.kernel.lanes()
        }

        fn load(&mut self, lane: usize, job: usize) -> u32 {
            self.kernel.load(lane, job)
        }

        fn step(&mut self) {
            self.count();
            self.kernel.step();
        }

        fn advance(&mut self, lane: usize, job: usize) {
            self.kernel.advance(lane, job);
        }

        fn save(&mut self, lane: usize, job: usize) {
            self.kernel.save(lane, job);
        }
    }

    /// Number of steps that [Fails] allows, and whether a run fails with it.
    const RUNS: [(u32, bool); 2] = [(100, false), (1, true)];

    fn unwinds(run: impl FnOnce()) -> bool {
        catch_unwind(AssertUnwindSafe(run)).is_err()
    }

    /// Returns whether any value is not zero.
    fn holds<T: Copy + Default + PartialEq>(values: impl AsRef<[T]>) -> bool {
        values.as_ref().iter().any(|&value| value != T::default())
    }

    fn u32s<S: Simd>(simd: S, vectors: &[S::U32]) -> Vec<u32> {
        let mut words = vec![0; vectors.len() * S::U32_LANES];
        for (words, &vector) in words.chunks_mut(S::U32_LANES).zip(vectors) {
            simd.u32_store(vector, words);
        }
        words
    }

    fn u64s<S: Simd>(simd: S, vectors: &[S::U64]) -> Vec<u64> {
        let mut words = vec![0; vectors.len() * S::U64_LANES];
        for (words, &vector) in words.chunks_mut(S::U64_LANES).zip(vectors) {
            simd.u64_store(vector, words);
        }
        words
    }

    /// Runs a gear to the end and until it fails. `held` says which of its buffers are not zero.
    fn check_gear<K: GearKernel, const N: usize>(kernel: &mut K, held: impl Fn(&K) -> [bool; N]) {
        for (steps, fails) in RUNS {
            for visibility in [Visibility::Public, Visibility::Secret] {
                let mut jobs = make_jobs(MAX_GEAR_LANES + 5, 32, false);
                let mut active = vec![0; jobs.len()];
                let count = init_lpt_order(&jobs, &mut active);
                let mut gear = Fails { kernel, steps };
                let failed = unwinds(|| {
                    run_gear_lpt(visibility, &mut gear, &mut jobs, &mut active, count, 1);
                });
                assert_eq!(failed, fails);
                assert_eq!(held(kernel), [visibility == Visibility::Public; N]);
            }
        }
    }

    #[test]
    fn gears_wipe_secret_nodes() {
        let simd = EmulatedX86V4C;
        check_gear(&mut Blake3Gear::<_, 9, 8, 2>::new(simd), |gear| {
            [
                holds(gear.nodes.as_flattened().as_flattened()),
                holds(u32s(simd, gear.tails.as_flattened())),
            ]
        });

        let cache = &mut Sha256MidCache::new([0; 8]);
        let mut gear = Sha256WordGear::<_, 8, 2, _>::new(simd, cache, |mids, blocks| {
            sha256::compress_many_x86_v4c_groups::<_, 2>(simd, mids, blocks)
        });
        check_gear(&mut gear, |gear| {
            [
                holds(gear.nodes.as_flattened().as_flattened()),
                holds(u32s(simd, gear.vectors.as_flattened())),
            ]
        });

        let cache = &mut Sha256MidCache::new([[0; 4]; 2]);
        let mut gear = Sha256StreamGear::<_, 2, _, _, _>::new(
            simd,
            32,
            cache,
            || {},
            |key| {
                let compress = |mid: &_, blocks| sha256::compress_sha_ni(simd, mid, blocks);
                sha256_key_midstate(simd, key, compress)
            },
            |mids, blocks| sha256::compress_sha_ni(simd, mids, blocks),
        );
        check_gear(&mut gear, |gear| {
            [
                holds(gear.blocks.as_flattened()),
                holds(gear.input.as_flattened().as_flattened()),
                holds(gear.rest),
            ]
        });

        check_gear(&mut Sha3PortableGear::<_, 4>::new(simd), |gear| {
            [
                holds(gear.nodes.as_flattened()),
                holds(u64s(simd, &gear.vectors)),
            ]
        });

        let simd = EmulatedArmV9;
        check_gear(&mut Sha3ArmV9Gear::<_, 4>::new(simd), |gear| {
            [
                holds(gear.block.0.as_flattened()),
                holds(u64s(simd, &gear.vectors)),
                holds(gear.scalars),
                holds(gear.extra),
            ]
        });
    }

    std::thread_local! {
        /// The width and the flag of each gear that this thread ran.
        static GEARS: RefCell<Vec<(usize, Visibility)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(lanes: usize, visibility: Visibility) {
        GEARS.with_borrow_mut(|gears| gears.push((lanes, visibility)));
    }

    /// Returns the width and the flag of each gear that `run` ran.
    fn gears(run: impl FnOnce()) -> Vec<(usize, Visibility)> {
        GEARS.take();
        run();
        GEARS.take()
    }

    /// Runs each hash family on a backend, and returns the widths of the gears in the order in which they
    /// ran. Each gear must get the flag that the caller gives.
    fn widths<S: Simd>(simd: S, jobs: &[ChainJob], n: usize) -> [Vec<usize>; 3] {
        let run = |run: fn(S, &mut Queue<'_>, usize)| {
            let [public, secret] = [Visibility::Public, Visibility::Secret].map(|visibility| {
                let gears = gears(|| {
                    with_lpt_schedule(&mut jobs.to_vec(), visibility, |queue| run(simd, queue, n));
                });
                gears
                    .into_iter()
                    .map(|(lanes, flag)| {
                        assert_eq!(flag, visibility);
                        lanes
                    })
                    .collect::<Vec<_>>()
            });
            assert_eq!(public, secret);
            public
        };
        [
            run(|simd, queue, n| simd.execute(Blake3GearOp { queue, n })),
            run(|simd, queue, n| {
                simd.execute(Sha256WideGearOp { queue, n });
                if queue.n_active > 0 {
                    simd.execute(Sha256NarrowGearOp { queue, n });
                }
            }),
            run(|simd, queue, n| simd.execute(Sha3GearOp { queue, n })),
        ]
    }

    /// The chains keep each width busy until only the next one is worth it. This is SHA-256 on AVX-512:
    ///
    /// ```text
    ///     lanes    chains at the start    steps left at the start
    ///     32       32                     160, 144, 14 x 136, 16 x 117
    ///     16       16                     43, 27, 14 x 19
    ///     2        2                      24, 8
    ///     1        1                      16
    /// ```
    #[test]
    fn gears_get_the_flag_of_the_batch() {
        let steps = [160, 144].into_iter();
        let steps = steps.chain(iter::repeat_n(136, 14)).chain([117; 16]);
        let mut jobs = make_jobs(32, 32, false);
        for (job, steps) in jobs.iter_mut().zip(steps) {
            job.steps = steps;
        }

        // BLAKE3, SHA-256 and SHA3-256. Only nodes of 16 bytes use the wide gear of BLAKE3, and the
        // scalar gear of SHA3-256 on Wasm.
        let check = |found: [Vec<usize>; 3], expected: [&[usize]; 3]| assert_eq!(found, expected);
        check(widths(EmulatedScalar, &jobs, 16), [&[2], &[2], &[1]]);
        check(widths(EmulatedX86V3, &jobs, 16), [&[8], &[8], &[4]]);
        check(
            widths(EmulatedX86V4C, &jobs, 16),
            [&[32, 16], &[32, 16, 2, 1], &[8]],
        );
        check(widths(EmulatedNeon, &jobs, 16), [&[8, 4], &[4, 2, 1], &[2]]);
        check(
            widths(EmulatedArmV9, &jobs, 16),
            [&[8, 4], &[4, 2, 1], &[3]],
        );
        check(
            widths(EmulatedWasmSimd128, &jobs, 16),
            [&[8, 4], &[4], &[2, 1]],
        );

        // The entries of each family, on the backend of this machine.
        for visibility in [Visibility::Public, Visibility::Secret] {
            for run in [blake3_run_chains, sha256_run_chains, sha3_run_chains] {
                for n in [16, 24, 32] {
                    let gears = gears(|| run(&mut jobs.to_vec(), n, visibility));
                    assert!(!gears.is_empty());
                    assert!(gears.iter().all(|(_, flag)| *flag == visibility));
                }
            }
        }
    }

    /// Runs table chains to the end and until they fail.
    #[test]
    fn tables_wipe_their_working_values() {
        let simd = EmulatedX86V4C;
        let init = make_jobs(16, 32, false);
        let words = &mut vec![0; 20 * 8 * 16];
        for (steps, fails) in RUNS {
            // BLAKE3 and wide SHA-256 share this state.
            let mut state = WordState::new(simd);
            let mut steps_left = steps;
            let failed = unwinds(|| {
                let jobs = &mut init.clone()[..];
                blake3_groups::<_, 9, 1>(&mut state, [jobs], |_, _, _, row, buffer| {
                    simd.u32_store(row[0], buffer);
                    steps_left = steps_left.strict_sub(1);
                });
            });
            assert_eq!(failed, fails);
            assert!(!holds(u32s(simd, &state.groups[0].nodes)));
            assert!(!holds(state.nodes.as_flattened()));

            // SHA-256 also swaps the bytes of each word for the table.
            let mut state = WordState::new(simd);
            let mut steps_left = steps;
            let failed = unwinds(|| {
                word_chains::<_, 1, true, _>(
                    &mut state,
                    [&mut init.clone()],
                    8,
                    |_| (),
                    |(), [group]| [group.nodes],
                    |_, _, _, _, _| steps_left = steps_left.strict_sub(1),
                );
            });
            assert_eq!(failed, fails);
            assert!(!holds(u32s(simd, &state.groups[0].nodes)));
            assert!(!holds(u32s(simd, &state.row)));

            // The narrow streams of SHA-256 process one job per lane.
            let mut streams = Sha256Streams {
                simd,
                op: Sha256ChainsOp {
                    jobs: &mut init.clone(),
                    n: 32,
                    table: Table { words, stride: 16 },
                },
                key_midstate: |key: &_| {
                    let compress = |mid: &_, blocks| sha256::compress_sha_ni(simd, mid, blocks);
                    sha256_key_midstate(simd, key, compress)
                },
                compress: |mids: &_, blocks| sha256::compress_sha_ni(simd, mids, blocks),
                cached: None,
                mids: [[[0; 4]; 2]; 2],
                blocks: [[0; 16]; 2],
                input: [[[0; 4]; 4]; 2],
                rest: [0; 4],
            };
            let kernel = &mut streams;
            let mut kernel = Fails {
                kernel,
                steps: steps * 2,
            };
            assert_eq!(unwinds(|| run_secret_chains(&mut kernel, 16)), fails);
            assert!(!holds(streams.blocks.as_flattened()));
            assert!(!holds(streams.input.as_flattened().as_flattened()));
            assert!(!holds(streams.rest));

            // SHA3 uses the scalar lane only on Armv9.
            let mut state = Sha3State::new(simd);
            let steps_left = Cell::new(steps);
            let failed = unwinds(|| {
                let op = Sha3ChainsOp {
                    jobs: &mut init.clone(),
                    n: 32,
                    table: Table { words, stride: 16 },
                };
                op.run(8, &mut state, |state| {
                    steps_left.set(steps_left.get().strict_sub(1));
                    let Sha3State {
                        block,
                        digest,
                        vectors,
                        extra,
                        ..
                    } = state;
                    block.permute_portable(simd, digest, vectors);
                    extra.fill(1);
                });
            });
            assert_eq!(failed, fails);
            assert!(!holds(state.block.0.as_flattened()));
            assert!(!holds(state.digest.as_flattened()));
            assert!(!holds(u64s(simd, &state.vectors)));
            assert!(!holds(state.extra));
        }
    }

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
        /// The backends write other rows after the last step of a short chain.
        compare_tables: bool,
    }

    impl<S: Simd> Operation<S> for &RunBlake3Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let stride = jobs.len();
            let mut tbl = vec![0u32; (max_steps + 1) * (self.n / 4) * stride];
            simd.execute(Blake3ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: Table {
                    words: &mut tbl,
                    stride,
                },
            });
            tbl.truncate(if self.compare_tables { tbl.len() } else { 0 });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunSha256Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        /// The backends write other rows after the last step of a short chain.
        compare_tables: bool,
    }

    impl<S: Simd> Operation<S> for &RunSha256Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let stride = jobs.len();
            let mut tbl = vec![0u32; (max_steps + 1) * (self.n / 4) * stride];
            simd.execute(Sha256ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: Table {
                    words: &mut tbl,
                    stride,
                },
            });
            tbl.truncate(if self.compare_tables { tbl.len() } else { 0 });
            (jobs.into_iter().map(|j| j.val).collect(), tbl)
        }
    }

    struct RunSha3Chains<'a> {
        jobs: &'a [ChainJob],
        n: usize,
        /// The backends write other rows after the last step of a short chain.
        compare_tables: bool,
    }

    impl<S: Simd> Operation<S> for &RunSha3Chains<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let stride = jobs.len();
            let mut tbl = vec![0u32; (max_steps + 1) * (self.n / 4) * stride];
            simd.execute(Sha3ChainsOp {
                jobs: &mut jobs,
                n: self.n,
                table: Table {
                    words: &mut tbl,
                    stride,
                },
            });
            tbl.truncate(if self.compare_tables { tbl.len() } else { 0 });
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
        fn check_first_match(&self) -> u32 {
            // Pair the selected counter with the scalar hash for this suite.
            let (counter, digest) = check_dispatch(self);
            let key = *self.base_key;

            // Check every earlier counter independently of the batch and slot layout.
            let mut salt = [0; MAX_N];
            salt[..self.n - 4].copy_from_slice(&self.salt_prefix[..self.n - 4]);
            let mut expected = [0; MAX_N];
            for i in 0..=counter {
                salt[self.n - 4..self.n].copy_from_slice(&i.to_le_bytes());
                expected = match self.kind {
                    0 => Blake3::salt_hash(&key.into(), &salt, self.n),
                    1 => Sha256::salt_hash(&key.into(), &salt, self.n),
                    _ => Sha3::salt_hash(&key.into(), &salt, self.n),
                };
                assert_eq!(
                    extract_digits(&expected, self.n, self.w, &mut [0; MAX_L])
                        == Some(self.target_sum),
                    i == counter,
                );
            }
            assert_eq!(digest, expected);

            // Flipping any digest bit must change the digit sum or set a forbidden high bit.
            for bit in 0..self.n * 8 {
                let mut changed = digest;
                changed[bit / 8] ^= 1 << (bit % 8);
                assert_ne!(
                    extract_digits(&changed, self.n, self.w, &mut [0; MAX_L]),
                    Some(self.target_sum),
                    "changing bit {bit} left the digest admissible"
                );
            }
            counter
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
        // Keep the salt prefix fixed while varying node widths and target sums.
        let base_key = [0xABu8; 32];
        let salt_prefix = [0xCDu8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            // Exercise batches that share a key and batches drawn from different keys.
            for same_key in [false, true] {
                let init = make_jobs(20, n, same_key);
                let (got_vals, _) = check_dispatch(&RunBlake3Chains {
                    jobs: &init,
                    n,
                    compare_tables: false,
                });
                let mut simd_jobs = init.clone();
                blake3_run_chains(&mut simd_jobs, n, Visibility::Public);

                // Recompute each chain independently from its original value and position.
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
            check_dispatch(&RunBlake3Chains {
                jobs: &tbl_jobs,
                n,
                compare_tables: true,
            });

            // A valid prefix may also consist entirely of zeros.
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

        // Fixed prefixes keep W1024 and W2048 grinds short while reaching a second full 128-lane
        // batch after an all-miss group. For W2048, the winner has byte 15 == 1 and no lane in its
        // prefilter group has byte 15 == 0, so a broken 8-bit prefilter fails here.
        for (w, s, prefix_word, expected) in [
            (1024usize, 7200u32, 29937u32, 197u32),
            (2048, 13300, 22771, 210),
        ] {
            let mut grind_prefix = salt_prefix;
            grind_prefix[..4].copy_from_slice(&prefix_word.to_le_bytes());
            let counter = RunGrind {
                base_key: &base_key,
                salt_prefix: &grind_prefix,
                n: 16,
                w,
                target_sum: s,
                kind: 0,
            }
            .check_first_match();
            assert_eq!(counter, expected);
        }

        // Exercise one full pair of 16-lane groups and a second batch with three trailing jobs.
        for count in [32usize, 35usize] {
            let init = make_jobs(count, 16, true);
            let (got_vals, _) = check_dispatch(&RunBlake3Chains {
                jobs: &init,
                n: 16,
                compare_tables: false,
            });
            let mut simd_jobs = init.clone();
            blake3_run_chains(&mut simd_jobs, 16, Visibility::Public);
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
        check_dispatch(&RunBlake3Chains {
            jobs: &tbl32,
            n: 16,
            compare_tables: true,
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
                    table: Table {
                        words: &mut tbl,
                        stride: total,
                    },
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
        // A partial group after two full groups must use the same table stride.
        for (count, same_key) in [(32, true), (35, false)] {
            let mut jobs = make_jobs(count, 16, same_key);
            for (i, job) in jobs.iter_mut().enumerate() {
                job.steps = (i % 6) as u32;
            }
            check_dispatch(&RunMixedTable(&jobs));
        }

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
        let (out_a, out_b, _, _) = check_dispatch(&RunTwoKeys { ja: &ja, jb: &jb });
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
    }

    /// SHA-256 chains and salt searches must agree with scalar results across all profiles.
    #[test]
    fn sha256_chains_and_grind_match_scalar_and_all_profiles() {
        // Use a fixed key and salt prefix for all SHA-256 parameter sets.
        let base_key = [0x42u8; 32];
        let salt_prefix = [0x99u8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            // Compare chains of unequal lengths with independent scalar steps. Job 1 uses an
            // all-zero key to cover initialization of the midstate cache.
            let mut init = make_jobs(20, n, false);
            init[1].key = [0u8; 32];
            let (got_vals, _) = check_dispatch(&RunSha256Chains {
                jobs: &init,
                n,
                compare_tables: false,
            });
            let mut simd_jobs = init.clone();
            sha256_run_chains(&mut simd_jobs, n, Visibility::Public);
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

            // Equal lengths make every row of the precomputed table observable.
            let mut tbl_jobs = make_jobs(16, n, true);
            for j in &mut tbl_jobs {
                j.start_pos = 0;
                j.steps = 5;
            }
            check_dispatch(&RunSha256Chains {
                jobs: &tbl_jobs,
                n,
                compare_tables: true,
            });

            // Short batches exercise SHA-NI on x86, including an idle final stream.
            for len in 1..=5 {
                check_dispatch(&RunSha256Chains {
                    jobs: &init[..len],
                    n,
                    compare_tables: false,
                });
            }
            check_dispatch(&RunSha256Chains {
                jobs: &tbl_jobs[..3],
                n,
                compare_tables: true,
            });

            // The first matching salt counter must be independent of the batch width.
            // For W512, prefix 4476 hits counter 37 (lane 5 on 16- and 8-lane profiles, lane 1 on
            // 4-lane), exercising multiple batches and non-zero lanes without long grinds.
            let mut grind_prefix = salt_prefix;
            if w == 512 {
                grind_prefix[..4].copy_from_slice(&4476u32.to_le_bytes());
            }
            let counter = RunGrind {
                base_key: &base_key,
                salt_prefix: &grind_prefix,
                n,
                w,
                target_sum: s,
                kind: 1,
            }
            .check_first_match();
            if w == 512 {
                assert_eq!(counter, 37);
            }
        }

        // Fixed prefixes keep W1024 and W2048 grinds short while reaching a second 32-lane batch
        // after an all-miss group. For W2048, the winner has byte 15 == 1 and no lane in its
        // prefilter group has byte 15 == 0, so a broken 8-bit prefilter fails here.
        for (w, s, prefix_word, expected) in [
            (1024usize, 7200u32, 59714u32, 57u32),
            (2048, 13300, 190600, 86),
        ] {
            let mut grind_prefix = salt_prefix;
            grind_prefix[..4].copy_from_slice(&prefix_word.to_le_bytes());
            let counter = RunGrind {
                base_key: &base_key,
                salt_prefix: &grind_prefix,
                n: 16,
                w,
                target_sum: s,
                kind: 1,
            }
            .check_first_match();
            assert_eq!(counter, expected);
        }

        // Exercise the 32-lane AVX-512 SHA-256 table path with partial right groups (24), one full
        // pair (32), and a trailing group (35) for equal-length batches.
        for count in [24usize, 32, 35] {
            for same_key in [true, false] {
                let mut jobs = make_jobs(count, 16, same_key);
                for j in &mut jobs {
                    j.start_pos = 0;
                    j.steps = 5;
                }
                let (got_vals, _) = check_dispatch(&RunSha256Chains {
                    jobs: &jobs,
                    n: 16,
                    compare_tables: true,
                });
                let mut simd_jobs = jobs.clone();
                sha256_run_chains(&mut simd_jobs, 16, Visibility::Public);
                for ((orig, got_api), got_emul) in jobs.iter().zip(&simd_jobs).zip(&got_vals) {
                    let mut cur = orig.val;
                    let mut next = [0u8; MAX_N];
                    for step in 0..orig.steps {
                        sha256_chain_step_scalar(
                            &orig.key,
                            &cur,
                            orig.start_pos + step,
                            16,
                            &mut next,
                        );
                        cur = next;
                    }
                    assert_eq!(&got_api.val[..16], &cur[..16]);
                    assert_eq!(&got_emul[..16], &cur[..16]);
                }
            }
        }

        // Mixed-length tables must agree with scalar through each job's last step. Word-parallel
        // paths repeat the final node in later rows while SHA-NI/NEON stream paths leave them zero.
        struct RunMixedSha256Table<'a>(&'a [ChainJob]);
        impl<S: Simd> Operation<S> for &RunMixedSha256Table<'_> {
            type Output = Vec<[u8; MAX_N]>;
            fn portable(self, simd: S) -> Self::Output {
                let mut jobs = self.0.to_vec();
                let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
                let total = jobs.len();
                let mut tbl = vec![0u32; (max_steps + 1) * 4 * total];
                simd.execute(Sha256ChainsOp {
                    jobs: &mut jobs,
                    n: 16,
                    table: Table {
                        words: &mut tbl,
                        stride: total,
                    },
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
                                sha256_chain_step_scalar(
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
        for (count, same_key) in [(24usize, true), (32, true), (35, false)] {
            let mut jobs = make_jobs(count, 16, same_key);
            for (i, job) in jobs.iter_mut().enumerate() {
                job.steps = (i % 6) as u32;
            }
            // Confirm the batch stays above the AVX-512 density gate so X86V4C uses 32-lane tables.
            let total_steps: u64 = jobs.iter().map(|j| u64::from(j.steps)).sum();
            let wide_steps: u64 = jobs
                .chunks(16)
                .map(|g| g.iter().map(|j| u64::from(j.steps)).max().unwrap_or(0))
                .sum();
            assert!(total_steps * 2 >= wide_steps * 11);
            check_dispatch(&RunMixedSha256Table(&jobs));
        }
    }

    #[test]
    fn sha3_chains_and_grind_match_scalar_and_all_profiles() {
        // Use a fixed key and salt prefix for all SHA3-256 parameter sets.
        let base_key = [0x77u8; 32];
        let salt_prefix = [0x11u8; MAX_N];
        for (n, w, s) in [
            (16, 512, 4900),
            (16, 256, 2040),
            (16, 16, 240),
            (24, 256, 3060),
            (32, 256, 4080),
        ] {
            // Compare chains of unequal lengths with independent scalar steps.
            let init = make_jobs(12, n, false);
            let (got_vals, _) = check_dispatch(&RunSha3Chains {
                jobs: &init,
                n,
                compare_tables: false,
            });
            let mut simd_jobs = init.clone();
            sha3_run_chains(&mut simd_jobs, n, Visibility::Public);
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

            // Equal chain lengths fill every row. An odd stride leaves one unpaired column.
            for stride in [11, 12] {
                let mut tbl_jobs = make_jobs(stride, n, true);
                for j in &mut tbl_jobs {
                    j.start_pos = 0;
                    j.steps = 5;
                }
                let (tips, expected) = check_dispatch(&RunSha3Chains {
                    jobs: &tbl_jobs,
                    n,
                    compare_tables: true,
                });

                // The two schedules must reach the same tip for each chain.
                let mut table = vec![u32::MAX; expected.len()];
                let mut without_table = tbl_jobs.clone();
                sha3_fill_table(&mut tbl_jobs, n, &mut table, stride);
                sha3_run_chains(&mut without_table, n, Visibility::Secret);
                assert_eq!(table, expected);
                for (i, tip) in tips.iter().enumerate() {
                    assert_eq!(&tbl_jobs[i].val, tip);
                    assert_eq!(&without_table[i].val, tip);
                }
            }

            // The first matching salt counter must be independent of the batch width.
            // For W512, prefix 8741 hits counter 71 (lane 7 of 8, lane 3 of 4, lane 2 of 3, lane 1
            // of 2), exercising multiple batches and non-zero lanes across every profile.
            let mut grind_prefix = salt_prefix;
            if w == 512 {
                grind_prefix[..4].copy_from_slice(&8741u32.to_le_bytes());
            }
            let counter = RunGrind {
                base_key: &base_key,
                salt_prefix: &grind_prefix,
                n,
                w,
                target_sum: s,
                kind: 2,
            }
            .check_first_match();
            if w == 512 {
                assert_eq!(counter, 71);
            }
        }

        // Fixed prefixes keep W1024 and W2048 grinds short while reaching past the widest 8-lane
        // batch after an all-miss group. For W2048, the winner has byte 15 == 1 and no lane in its
        // 8-lane or 3-stream prefilter group has byte 15 == 0, so a broken 8-bit prefilter fails.
        for (w, s, prefix_word, expected) in [
            (1024usize, 7200u32, 18248u32, 34u32),
            (2048, 13300, 68282, 38),
        ] {
            let mut grind_prefix = salt_prefix;
            grind_prefix[..4].copy_from_slice(&prefix_word.to_le_bytes());
            let counter = RunGrind {
                base_key: &base_key,
                salt_prefix: &grind_prefix,
                n: 16,
                w,
                target_sum: s,
                kind: 2,
            }
            .check_first_match();
            assert_eq!(counter, expected);
        }
    }

    fn check_gear_schedulers(init: &[ChainJob], n: usize) {
        struct RunBlake3Gear<'a>(&'a [ChainJob], usize);
        impl<S: Simd> Operation<S> for &RunBlake3Gear<'_> {
            type Output = Vec<([u8; MAX_N], u32, u32)>;
            fn portable(self, simd: S) -> Self::Output {
                let mut jobs = self.0.to_vec();
                with_lpt_schedule(&mut jobs, Visibility::Public, |queue| {
                    simd.execute(Blake3GearOp { queue, n: self.1 });
                });
                jobs.into_iter()
                    .map(|j| (j.val, j.start_pos, j.steps))
                    .collect()
            }
        }

        struct RunSha256Gear<'a>(&'a [ChainJob], usize);
        impl<S: Simd> Operation<S> for &RunSha256Gear<'_> {
            type Output = Vec<([u8; MAX_N], u32, u32)>;
            fn portable(self, simd: S) -> Self::Output {
                let mut jobs = self.0.to_vec();
                with_lpt_schedule(&mut jobs, Visibility::Public, |queue| {
                    simd.execute(Sha256WideGearOp { queue, n: self.1 });
                    if queue.n_active > 0 {
                        simd.execute(Sha256NarrowGearOp { queue, n: self.1 });
                    }
                });
                jobs.into_iter()
                    .map(|j| (j.val, j.start_pos, j.steps))
                    .collect()
            }
        }

        struct RunSha3Gear<'a>(&'a [ChainJob], usize);
        impl<S: Simd> Operation<S> for &RunSha3Gear<'_> {
            type Output = Vec<([u8; MAX_N], u32, u32)>;
            fn portable(self, simd: S) -> Self::Output {
                let mut jobs = self.0.to_vec();
                with_lpt_schedule(&mut jobs, Visibility::Public, |queue| {
                    simd.execute(Sha3GearOp { queue, n: self.1 });
                });
                jobs.into_iter()
                    .map(|j| (j.val, j.start_pos, j.steps))
                    .collect()
            }
        }

        // Compare the native and emulated schedules before checking the scalar reference.
        let b3 = check_dispatch(&RunBlake3Gear(init, n));
        let s2 = check_dispatch(&RunSha256Gear(init, n));
        let s3 = check_dispatch(&RunSha3Gear(init, n));

        // Replay the original chains independently, including jobs that start at their tips.
        for (idx, orig) in init.iter().enumerate() {
            let (mut c3, mut c2, mut ck) = (orig.val, orig.val, orig.val);
            let mut next = [0u8; MAX_N];
            for step in 0..orig.steps {
                let pos = orig.start_pos + step;
                blake3_chain_step_scalar(&orig.key, &c3, pos, n, &mut next);
                c3 = next;
                sha256_chain_step_scalar(&orig.key, &c2, pos, n, &mut next);
                c2 = next;
                sha3_chain_step_scalar(&orig.key, &ck, pos, n, &mut next);
                ck = next;
            }
            let exp_pos = orig.start_pos + orig.steps;
            assert_eq!(&b3[idx].0[..n], &c3[..n]);
            assert_eq!((b3[idx].1, b3[idx].2), (exp_pos, 0));
            assert_eq!(&s2[idx].0[..n], &c2[..n]);
            assert_eq!((s2[idx].1, s2[idx].2), (exp_pos, 0));
            assert_eq!(&s3[idx].0[..n], &ck[..n]);
            assert_eq!((s3[idx].1, s3[idx].2), (exp_pos, 0));
        }
    }

    #[test]
    fn gear_schedulers_match_scalar_across_all_backends() {
        // Straddle the eight-lane BLAKE3 crossover, then refill a lane before
        // handing unfinished chains back to the four-lane kernel.
        for count in [5, 6, 8, 11] {
            let mut jobs = make_jobs(count, 16, false);
            for (i, job) in jobs.iter_mut().enumerate() {
                job.steps = 511 - i as u32 * 41;
            }
            check_gear_schedulers(&jobs, 16);
        }

        // Full-length W256 chains finish both groups together.
        let mut jobs = make_jobs(16, 16, true);
        for job in &mut jobs {
            job.steps = 255;
        }
        check_gear_schedulers(&jobs, 16);

        // Vary lane occupancy, key reuse and the size of the schedule.
        for &(count, max_steps, same_key) in &[
            (16usize, 32u32, true),
            (35, 15, true),
            (64, 24, false),
            (132, 12, false),
        ] {
            for n in [16usize, 24, 32] {
                let mut init = make_jobs(count, n, same_key);
                for (i, job) in init.iter_mut().enumerate() {
                    if !same_key {
                        let k = i % 16;
                        for (j, b) in job.key.iter_mut().enumerate() {
                            *b = ((k * 41 + j * 13 + n) & 0xff) as u8;
                        }
                    }
                    job.steps = if i % 9 == 0 {
                        0
                    } else {
                        ((i * 7 + 3) as u32) % (max_steps + 1)
                    };
                }
                check_gear_schedulers(&init, n);
            }
        }
    }

    #[test]
    fn blake3_width_handoffs() {
        // Chain 8 refills chain 7's lane after 100 steps. At step 122 five lanes
        // finish together, leaving the refilled chain with the most work.
        let steps = [180, 152, 122, 122, 122, 122, 122, 100, 90];
        let mut init = make_jobs(steps.len(), 16, false);
        for (i, job) in init.iter_mut().enumerate() {
            job.steps = steps[i];
            job.start_pos = ((i as u32) << 16) | (255 - job.steps);
        }

        let mut jobs = init.clone();
        let mut active = [0; 9];
        let n_active = init_lpt_order(&jobs, &mut active);
        let mut queue = Queue {
            jobs: &mut jobs,
            active: &mut active,
            n_active,
            visibility: Visibility::Public,
        };
        let queue = &mut queue;
        Blake3GearOp { queue, n: 16 }.run_wide_16(EmulatedNeon);
        let remaining = queue.n_active;

        assert_eq!(&active[..remaining], &[8, 0, 1]);
        for (i, left) in [(8, 68), (0, 58), (1, 30)] {
            assert_eq!(jobs[i].steps, left);
            assert_eq!(jobs[i].start_pos, init[i].start_pos + steps[i] - left);
        }

        // Run both widths and compare the completed chains with the scalar reference.
        check_gear_schedulers(&init, 16);
    }

    /// Equal-length jobs run in full groups. Mixed jobs stay together to share lanes.
    #[test]
    fn schedule_groups() {
        let groups = |jobs: &mut [ChainJob]| {
            let mut sizes = Vec::new();
            with_lpt_schedule(jobs, Visibility::Public, |queue| {
                let count = queue.jobs.len();
                assert_eq!((queue.active.len(), queue.n_active), (count, count));
                sizes.push(count);
            });
            sizes
        };

        // The last group holds the remainder.
        let mut jobs = make_jobs(2 * UNIFORM_GROUP_JOBS + 8, 16, false);
        for job in &mut jobs {
            job.steps = 5;
        }
        assert_eq!(
            groups(&mut jobs),
            [UNIFORM_GROUP_JOBS, UNIFORM_GROUP_JOBS, 8]
        );
        check_gear_schedulers(&jobs, 16);

        // One longer job puts the whole list in a single schedule.
        jobs[0].steps = 6;
        assert_eq!(groups(&mut jobs), [jobs.len()]);
        check_gear_schedulers(&jobs, 16);
    }

    #[test]
    fn sha256_width_handoffs() {
        // W256Balanced verification starts at the signed digit of each chain.
        //
        //   [180, 152, 14 x 122]  --16x or 4x-->  [58, 30]  --2x-->  [28]  --1x-->  []
        let mut init = make_jobs(16, 16, true);
        for (i, job) in init.iter_mut().enumerate() {
            job.steps = match i {
                0 => 180,
                1 => 152,
                _ => 122,
            };
            job.start_pos = ((i as u32) << 16) | (255 - job.steps);
        }

        // Inspect each handoff before the next width overwrites the active indices.
        for neon in [false, true] {
            let jobs = &mut init.clone()[..];
            let active = &mut [0; 16];
            let n_active = init_lpt_order(jobs, active);
            let queue = &mut Queue {
                jobs,
                active,
                n_active,
                visibility: Visibility::Public,
            };
            let cache = &mut Sha256MidCache::new([[0; 4]; 2]);
            if neon {
                run_sha256_neon_gear::<_, 4>(queue, EmulatedNeon, 16, cache);
            } else {
                EmulatedX86V4C.execute(Sha256WideGearOp { queue, n: 16 });
            }
            assert_eq!(queue.n_active, 2);
            let left = [queue.active[0], queue.active[1]].map(|i| queue.jobs[i].steps);
            assert_eq!(left, [58, 30]);

            // Two streams finish the shorter chain and leave the difference for one stream.
            if neon {
                run_sha256_neon_gear::<_, 2>(queue, EmulatedNeon, 16, cache);
            } else {
                run_sha256_shani_gear::<_, 2>(queue, EmulatedX86V4C, 16, cache);
            }
            assert_eq!(queue.n_active, 1);
            assert_eq!(queue.jobs[queue.active[0]].steps, 28);
        }

        // Run the complete dispatch paths and compare each final node and position.
        check_gear_schedulers(&init, 16);

        // 24 jobs cross both AVX-512 crossovers (32-lane -> 16-lane -> SHA-NI):
        //   [2x40, 14x24, 8x8] --32x (8 steps)--> [2x32, 14x16] --16x (16 steps)--> [2x16]
        // Skipping the 32-lane gear would let the 16-lane gear run 8+16+8 steps and leave [8, 8].
        let mut init24 = make_jobs(24, 16, false);
        for (i, job) in init24.iter_mut().enumerate() {
            job.steps = if i < 2 {
                40
            } else if i < 16 {
                24
            } else {
                8
            };
            job.start_pos = ((i as u32) << 16) | (255 - job.steps);
        }

        // Drive the 32-lane and 16-lane gears directly to inspect the intermediate handoff.
        {
            let mut jobs = init24.clone();
            let mut active = [0; 24];
            let count = init_lpt_order(&jobs, &mut active);
            let mut mid_cache = Sha256MidCache::new([0; 8]);
            let mut wide = Sha256WordGear::<EmulatedX86V4C, 4, 2, _>::new(
                EmulatedX86V4C,
                &mut mid_cache,
                |mids, blocks| {
                    sha256::compress_many_x86_v4c_groups::<EmulatedX86V4C, 2>(
                        EmulatedX86V4C,
                        mids,
                        blocks,
                    )
                },
            );
            let rem32 = run_gear_lpt(
                Visibility::Public,
                &mut wide,
                &mut jobs,
                &mut active,
                count,
                SHA256_X32_MIN_LIVE,
            );
            assert_eq!(rem32, 16);
            assert_eq!([jobs[active[0]].steps, jobs[active[1]].steps], [32, 32]);
            for &idx in &active[2..rem32] {
                assert_eq!(jobs[idx].steps, 16);
            }

            let mut gear16 = Sha256WordGear::<EmulatedX86V4C, 4, 1, _>::new(
                EmulatedX86V4C,
                &mut mid_cache,
                |mids, blocks| {
                    sha256::compress_many_x86_v4c_groups::<EmulatedX86V4C, 1>(
                        EmulatedX86V4C,
                        mids,
                        blocks,
                    )
                },
            );
            let rem16 = run_gear_lpt(
                Visibility::Public,
                &mut gear16,
                &mut jobs,
                &mut active,
                rem32,
                SHA256_X16_MIN_LIVE,
            );
            assert_eq!(rem16, 2);
            assert_eq!([jobs[active[0]].steps, jobs[active[1]].steps], [16, 16]);
        }

        // Also assert through Sha256WideGearOp to verify production width selection wires 32-lane.
        {
            let mut jobs = init24.clone();
            let mut active = [0; 24];
            let count = init_lpt_order(&jobs, &mut active);
            let queue = &mut Queue {
                jobs: &mut jobs,
                active: &mut active,
                n_active: count,
                visibility: Visibility::Public,
            };
            EmulatedX86V4C.execute(Sha256WideGearOp { queue, n: 16 });
            assert_eq!(queue.n_active, 2);
            assert_eq!([jobs[active[0]].steps, jobs[active[1]].steps], [16, 16]);
        }

        check_gear_schedulers(&init24, 16);
    }

    #[test]
    fn simd_digit_diff_checks_every_bit_for_large_w() {
        // Pack digits from low to high into 16 little-endian bytes with all spare high bits zero.
        fn pack_digits(bits: usize, digits: &[u16]) -> [u8; 16] {
            let mut value = 0u128;
            for (i, &d) in digits.iter().enumerate() {
                assert!(u32::from(d) < (1u32 << bits));
                value |= u128::from(d) << (i * bits);
            }
            value.to_le_bytes()
        }

        struct CheckDiff {
            digest: [u8; 16],
            w: usize,
            target_sum: u32,
        }
        impl<S: Simd> Operation<S> for &CheckDiff {
            type Output = (u32, u8);
            fn portable(self, simd: S) -> Self::Output {
                let words = [
                    simd.u32_splat(u32::from_le_bytes(self.digest[0..4].try_into().unwrap())),
                    simd.u32_splat(u32::from_le_bytes(self.digest[4..8].try_into().unwrap())),
                    simd.u32_splat(u32::from_le_bytes(self.digest[8..12].try_into().unwrap())),
                    simd.u32_splat(u32::from_le_bytes(self.digest[12..16].try_into().unwrap())),
                ];
                let target = simd.u32_splat(self.target_sum);
                let hi_ff = simd.u32_splat(0xFFFF_FF00);
                let zero = simd.u8_splat(0);
                let diff = simd_digit_diff(simd, &words, self.w, target);
                let mask = simd_u16_zero_mask(simd, diff, hi_ff, zero);
                let mut diff_lanes = [0u32; MAX_U32_LANES];
                simd.u32_store(diff, &mut diff_lanes);
                let mut mask_lanes = [0u8; MAX_U32_LANES * 4];
                simd.u8_store(mask, &mut mask_lanes);
                (diff_lanes[0], mask_lanes[0])
            }
        }

        // Exercise word-straddling digits and every spare top bit for W512, W1024, and W2048.
        let cases: [(usize, usize, u32, &[u16]); 3] = [
            (
                512,
                9,
                4900,
                &[511, 511, 511, 511, 511, 511, 511, 511, 511, 301, 0, 0, 0, 0],
            ),
            (
                1024,
                10,
                7200,
                &[1023, 1023, 1023, 1023, 1023, 1023, 1023, 39, 0, 0, 0, 0],
            ),
            (
                2048,
                11,
                13_300,
                &[2047, 2047, 2047, 2047, 2047, 2047, 1018, 0, 0, 0, 0],
            ),
        ];

        for (w, bits, target_sum, expected_digits) in cases {
            let digest = pack_digits(bits, expected_digits);
            let mut decoded = [0u16; MAX_L];
            assert_eq!(
                extract_digits(&digest, 16, w, &mut decoded),
                Some(target_sum)
            );
            assert_eq!(&decoded[..expected_digits.len()], expected_digits);
            assert_eq!(
                check_dispatch(&CheckDiff {
                    digest,
                    w,
                    target_sum,
                }),
                (0, 0xFF)
            );

            // Flipping any bit in the 128-bit digest must reject both in scalar and SIMD checks.
            for bit in 0..128 {
                let mut mutated = digest;
                mutated[bit / 8] ^= 1 << (bit % 8);
                assert_ne!(
                    extract_digits(&mutated, 16, w, &mut decoded),
                    Some(target_sum),
                    "w={w} bit={bit} must not stay admissible"
                );
                let (diff, mask) = check_dispatch(&CheckDiff {
                    digest: mutated,
                    w,
                    target_sum,
                });
                assert_ne!(diff, 0, "w={w} bit={bit} simd_digit_diff must be non-zero");
                assert_eq!(mask, 0, "w={w} bit={bit} simd_u16_zero_mask must reject");
            }
        }
    }

    #[test]
    fn minifuzz_wots_c_chains() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(32)
            .test(|u| {
                // Expand a short fuzz input into a full batch, including the heap schedule.
                let n = *u.choose(&[16usize, 24, 32])?;
                let w = if n == 16 {
                    *u.choose(&[16u32, 256, 512, 1024, 2048])?
                } else {
                    256
                };
                let count = u.int_in_range(0usize..=132)?;
                let same_key: bool = u.arbitrary()?;
                let mut rng = TestRng::new(u.arbitrary()?);
                let mut shared_key = [0u8; 32];
                rng.fill_bytes(&mut shared_key);
                let mut jobs = Vec::with_capacity(count);
                for i in 0..count {
                    let mut key = shared_key;
                    if !same_key {
                        rng.fill_bytes(&mut key);
                    }
                    let mut val = [0u8; MAX_N];
                    rng.fill_bytes(&mut val[..n]);
                    let steps = rng.next_u32() % w.min(33);
                    let pos = rng.next_u32() % (w - steps);
                    jobs.push(ChainJob {
                        key,
                        val,
                        start_pos: (((i % MAX_L) as u32) << 16) | pos,
                        steps,
                    });
                }

                // Use the same scheduler and scalar checks as the fixed cases.
                check_gear_schedulers(&jobs, n);
                Ok(())
            });
    }
}
