//! CRC instructions and polynomial multiplication can run in parallel.
//! Each stripe contributes one chunk to every scalar stream and one vector row.
//!
//! ```text
//!             scalar streams                 vector rows
//! AArch64     [ A0 A1 A2 ][ B0 B1 B2 ]       [ V0 V1 V2 ]
//! x86v4c      [ A0 A1 A2 ] ... [ D0 D1 D2 ]  [ V0 V1 V2 ]
//! iteration i   Ai, Bi, ...                  Vi
//! ```

use super::{TABLE, portable};
use commonware_simd::{ClMul, Neon, Operation, Simd, X86V4C, dispatch};

const CHUNK: usize = 32;
const MAX_STRIPES: usize = 256;
type Chunk = [u8; CHUNK];

#[derive(Clone, Copy)]
struct Update<'a>(u32, &'a [u8]);

impl<S: Simd> Operation<S> for Update<'_> {
    type Output = u32;

    #[inline(always)]
    fn portable(self, simd: S) -> u32 {
        if S::U64_LANES == 1 {
            portable(self.0, self.1)
        } else {
            narrow(simd, self.0, self.1)
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> u32
    where
        S: X86V4C,
    {
        // Whole KiB groups share one reduction. On longer inputs the wider
        // spacing of the streams in the bulk loop amortizes its setup cost.
        let (groups, tail) = self.1.as_chunks::<1024>();
        if tail.is_empty() && (1..=16).contains(&groups.len()) {
            return X86::pages(simd, self.0, groups);
        }
        X86::update(simd, self.0, self.1)
    }

    #[inline(always)]
    fn neon(self, simd: S) -> u32
    where
        S: Neon,
    {
        Arm::update(simd, self.0, self.1)
    }
}

#[inline]
pub(super) fn update(crc: u32, data: &[u8]) -> u32 {
    dispatch(Update(crc, data))
}

// Appending n zero bytes to register 1 gives the multiplier for an n-byte shift.
const fn advance(mut crc: u32, mut bytes: usize) -> u32 {
    while bytes > 0 {
        crc = (crc >> 8) ^ TABLE[crc as u8 as usize];
        bytes -= 1;
    }
    crc
}

// Each stream advances past all later streams and the final block.
// The reduction already advances each product through the word or vector that holds it.
const fn shifts<const N: usize, const ROWS: usize>(
    chunk: usize,
    block: usize,
    reduction: usize,
) -> [[u32; N]; ROWS] {
    let mut shifts = [[0; N]; ROWS];
    let mut i = 0;
    while i < N {
        let stride = (N - 1 - i) * chunk + block;
        let mut factor = advance(1, stride - reduction);
        let mut row = 0;
        while row < ROWS {
            shifts[row][i] = factor;
            factor = advance(factor, stride);
            row += 1;
        }
        i += 1;
    }
    shifts
}

// The high half arrives eight bytes later than the low half.
const fn factors(bytes: usize) -> [u64; 2] {
    [advance(1, bytes) as u64, advance(1, bytes - 8) as u64]
}

#[inline(always)]
fn splat<S: ClMul>(simd: S, [lo, hi]: [u64; 2]) -> S::U64 {
    simd.u64_load(&[lo, hi, lo, hi, lo, hi, lo, hi])
}

#[inline(always)]
fn fold<S: ClMul>(simd: S, a: S::U64, k: S::U64, b: S::U64) -> S::U64 {
    let lo = simd.u64_clmul::<0x00>(a, k);
    let hi = simd.u64_clmul::<0x11>(a, k);
    simd.u64_xor3(b, lo, hi)
}

// Balance independent CRC chains against vector multiply throughput.
struct Layout<const WIDTH: usize, const STREAMS: usize, const VECTORS: usize>;
type X86 = Layout<64, 4, 4>;
type Arm = Layout<16, 2, 8>;

impl X86 {
    // Keep reads close together on a sequential scan. Each group contains four
    // CRC streams followed by two vector rows. Each column folds into the next row.
    //
    //      4 x 128 bytes          4 x 64 bytes      4 x 64 bytes
    //     [ A ][ B ][ C ][ D ]  [ V0 V1 V2 V3 ]   [ V4 V5 V6 V7 ]
    #[inline(always)]
    fn pages<S: X86V4C>(simd: S, mut crc: u32, groups: &[[u8; 1024]]) -> u32 {
        const K: [u32; 4] = shifts::<4, 1>(128, 512, 64)[0];
        const BETWEEN_GROUPS: [u64; 2] = factors(512 + X86::ROW);
        let mut lanes = [simd.u64_splat(0); 4];
        for group in groups {
            // Only the first group starts with the incoming register.
            let (scalar, vector) = group.split_at(512);
            let chunks = scalar.as_chunks::<16>().0;
            let mut sums = [crc, 0, 0, 0];
            for i in 0..8 {
                for j in 0..4 {
                    sums[j] = words(simd, sums[j], &chunks[8 * j + i]);
                }
            }
            crc = 0;

            // The first fold spans the 512 scalar bytes between vector rows.
            let rows = vector.as_chunks::<64>().0.as_chunks::<4>().0;
            Self::fold_row(simd, &mut lanes, &rows[0], BETWEEN_GROUPS);
            Self::fold_row(simd, &mut lanes, &rows[1], Self::ROW_SHIFT);

            // The first word of V7 is 64 bytes from the end of the group.
            let mut carry = 0;
            for i in 0..4 {
                carry ^= simd.clmul_u32(sums[i], K[i]);
            }
            let contribution = simd.u64_insert::<0>(simd.u64_splat(0), carry);
            lanes[3] = simd.u64_xor(lanes[3], contribution);
        }
        Self::finish(simd, lanes, &[], 0)
    }
}

impl<const WIDTH: usize, const STREAMS: usize, const VECTORS: usize>
    Layout<WIDTH, STREAMS, VECTORS>
{
    const ROW: usize = VECTORS * WIDTH;
    const ROW_SHIFT: [u64; 2] = factors(Self::ROW);
    const STRIPE: usize = STREAMS * CHUNK + Self::ROW;

    const SHIFTS: [[u32; STREAMS]; MAX_STRIPES] = shifts(CHUNK, Self::ROW, 8);

    #[inline(always)]
    fn update<S: ClMul>(simd: S, mut crc: u32, mut data: &[u8]) -> u32 {
        const {
            assert!(WIDTH == S::U8_LANES);
            assert!(matches!((WIDTH, STREAMS, VECTORS), (64, 4, 4) | (16, 2, 8)));
        }

        if data.len() < Self::ROW {
            return words(simd, crc, data);
        }

        // Amortize the alignment prefix over the long vector loop.
        let align_at = if WIDTH == 64 { 2048 } else { 1024 };
        if data.len() >= align_at {
            let pad = data.as_ptr().addr().wrapping_neg() & (WIDTH - 1);
            crc = words(simd, crc, &data[..pad]);
            data = &data[pad..];
        }

        // Bound the shift table by reducing long messages one group at a time.
        // Short groups with a long remainder cost more to combine than a single vector fold.
        let min_stripes = if WIDTH == 64 { 4 } else { 2 };
        while data.len() >= min_stripes * Self::STRIPE {
            let count = (data.len() / Self::STRIPE).min(MAX_STRIPES);
            let (group, rest) = data.split_at(count * Self::STRIPE);
            crc = Self::group_crc(simd, crc, group, count);
            data = rest;
        }

        // Fold the remaining complete vectors before consuming the last words.
        if data.len() >= Self::ROW {
            let (blocks, tail) = data.as_chunks::<WIDTH>();
            let (rows, extra) = blocks.as_chunks::<VECTORS>();
            let mut lanes = rows[0].map(
                #[inline(always)]
                |ref b| simd.u8_as_u64(simd.u8_load(b)),
            );
            let initial = simd.u64_insert::<0>(simd.u64_splat(0), u64::from(crc));
            lanes[0] = simd.u64_xor(lanes[0], initial);
            for row in &rows[1..] {
                Self::fold_row(simd, &mut lanes, row, Self::ROW_SHIFT);
            }
            crc = Self::finish(simd, lanes, extra, 0);
            data = tail;
        }
        words(simd, crc, data)
    }

    #[inline(always)]
    fn group_crc<S: ClMul>(simd: S, crc: u32, data: &[u8], count: usize) -> u32 {
        // Split the scalar streams from the vector rows. Each has count entries.
        let (scalar, vectors) = data.split_at(count * STREAMS * CHUNK);
        let mut chunks = scalar.as_chunks::<CHUNK>().0;
        let streams: [&[Chunk]; STREAMS] = core::array::from_fn(
            #[inline(always)]
            |_| {
                let (stream, rest) = chunks.split_at(count);
                chunks = rest;
                stream
            },
        );
        let rows = vectors.as_chunks::<WIDTH>().0.as_chunks::<VECTORS>().0;

        // Only the first stream carries the incoming register.
        let mut lanes = rows[0].map(
            #[inline(always)]
            |ref b| simd.u8_as_u64(simd.u8_load(b)),
        );
        let mut sums = [0; STREAMS];
        sums[0] = crc;

        // Seeding the lanes leaves one scalar chunk per stream for the final reduction.
        for index in 0..count - 1 {
            for i in 0..STREAMS {
                sums[i] = words(simd, sums[i], &streams[i][index]);
            }
            Self::fold_row(simd, &mut lanes, &rows[index + 1], Self::ROW_SHIFT);
        }

        // Linearity lets one final CRC instruction reduce all shifted stream products.
        let mut carry = 0;
        for i in 0..STREAMS {
            let sum = words(simd, sums[i], &streams[i][count - 1]);
            carry ^= simd.clmul_u32(sum, Self::SHIFTS[count - 1][i]);
        }
        Self::finish(simd, lanes, &[], carry)
    }

    #[inline(always)]
    fn fold_row<S: ClMul>(
        simd: S,
        lanes: &mut [S::U64; VECTORS],
        row: &[[u8; WIDTH]; VECTORS],
        shift: [u64; 2],
    ) {
        let k = splat(simd, shift);
        for i in 0..VECTORS {
            lanes[i] = fold(simd, lanes[i], k, simd.u8_as_u64(simd.u8_load(&row[i])));
        }
    }

    // Combine the two halves of a row, then absorb another half-row if it fits.
    // For example, eleven vectors occupy one full row and three extra vectors.
    //
    //     width    columns folded together             extra
    //       8      0   1   2   3   4   5   6   7      8 9 A
    //       4      04  15  26  37                     8 9 A
    //       2      02468   13579                      A
    //       1      0123456789A
    #[inline(always)]
    fn halve<'a, const HALF: usize, S: ClMul>(
        simd: S,
        lanes: &mut [S::U64; VECTORS],
        extra: &'a [[u8; WIDTH]],
    ) -> &'a [[u8; WIDTH]] {
        let k = splat(simd, const { factors(HALF * WIDTH) });
        for i in 0..HALF {
            lanes[i] = fold(simd, lanes[i], k, lanes[i + HALF]);
        }

        // A complete half-row advances each column by the same distance.
        if let Some((row, rest)) = extra.split_first_chunk::<HALF>() {
            for i in 0..HALF {
                lanes[i] = fold(simd, lanes[i], k, simd.u8_as_u64(simd.u8_load(&row[i])));
            }
            rest
        } else {
            extra
        }
    }

    #[inline(always)]
    fn finish<S: ClMul>(
        simd: S,
        mut lanes: [S::U64; VECTORS],
        extra: &[[u8; WIDTH]],
        carry: u64,
    ) -> u32 {
        // Each step consumes one bit of the number of extra vectors.
        let extra = if VECTORS == 8 {
            Self::halve::<4, S>(simd, &mut lanes, extra)
        } else {
            extra
        };
        let extra = Self::halve::<2, S>(simd, &mut lanes, extra);
        let extra = Self::halve::<1, S>(simd, &mut lanes, extra);
        debug_assert!(extra.is_empty());

        // A 512-bit register holds four consecutive 128-bit polynomials.
        // Shift the first three to the position of the fourth before XORing.
        let v = lanes[0];
        let (lo, hi) = if WIDTH == 64 {
            const K: [[u64; 2]; 4] = [factors(48), factors(32), factors(16), [0, 0]];
            let k = simd.u64_load(K.as_flattened());
            let products = simd.u64_xor(simd.u64_clmul::<0>(v, k), simd.u64_clmul::<0x11>(v, k));
            let mut p = [0; 8];
            simd.u64_store(products, &mut p);
            (
                p[0] ^ p[2] ^ p[4] ^ simd.u64_extract::<6>(v),
                p[1] ^ p[3] ^ p[5] ^ simd.u64_extract::<7>(v),
            )
        } else {
            (simd.u64_extract::<0>(v), simd.u64_extract::<1>(v))
        };
        let crc = simd.crc32c_u64(0, lo);
        simd.crc32c_u64(crc, hi ^ carry)
    }
}

// On x86-64-v3, keep the four streams close enough for sequential prefetch.
//
//     3 CRC streams, 16 bytes per step    1 polynomial
//     [ A0 .. A7 ][ B0 .. B7 ][ C0 .. C7 ][ P0 .. P7 ]
#[inline(always)]
fn narrow<S: Simd>(simd: S, mut crc: u32, mut data: &[u8]) -> u32 {
    const STEPS: usize = 8;
    const GROUP: usize = STEPS * 64;
    const K: [u32; 4] = shifts::<4, STEPS>(16, 16, 8)[STEPS - 1];
    const FOLD: [u64; 2] = factors(16);

    while let Some((group, rest)) = data.split_first_chunk::<GROUP>() {
        let blocks = group.as_chunks::<16>().0;
        let (mut a, mut b, mut c) = (0, 0, 0);
        let mut v = u128::from_le_bytes(blocks[3 * STEPS]);

        // Fold the fourth stream alongside the three independent CRC chains.
        for i in 0..STEPS {
            a = words(simd, a, &blocks[i]);
            b = words(simd, b, &blocks[STEPS + i]);
            c = words(simd, c, &blocks[2 * STEPS + i]);
            if i != 0 {
                let lo = simd.clmul_u64(v as u64, FOLD[0]);
                let hi = simd.clmul_u64((v >> 64) as u64, FOLD[1]);
                v = lo ^ hi ^ u128::from_le_bytes(blocks[3 * STEPS + i]);
            }
        }

        // Shift the incoming register independently so the next group can start early.
        let carry = simd.clmul_u32(crc, K[0])
            ^ simd.clmul_u32(a, K[1])
            ^ simd.clmul_u32(b, K[2])
            ^ simd.clmul_u32(c, K[3]);
        crc = simd.crc32c_u64(0, v as u64);
        crc = simd.crc32c_u64(crc, (v >> 64) as u64 ^ carry);
        data = rest;
    }

    // Finish a partial group with four equal word streams and a short tail.
    if data.len() >= 256 {
        const SHIFTS: [[u32; 3]; GROUP / 32] = shifts(8, 8, 8);
        let count = data.len() / 32;
        let (group, rest) = data.split_at(32 * count);
        let (a, tail) = group.as_chunks::<8>().0.split_at(count);
        let (b, tail) = tail.split_at(count);
        let (c, d) = tail.split_at(count);
        let (mut x, mut y, mut z, mut w) = (crc, 0, 0, 0);
        for i in 0..count - 1 {
            x = simd.crc32c_u64(x, u64::from_le_bytes(a[i]));
            y = simd.crc32c_u64(y, u64::from_le_bytes(b[i]));
            z = simd.crc32c_u64(z, u64::from_le_bytes(c[i]));
            w = simd.crc32c_u64(w, u64::from_le_bytes(d[i]));
        }

        // Shift the first three checksums into the last word of the fourth stream.
        let last = count - 1;
        let [kx, ky, kz] = SHIFTS[last];
        let carry = simd.clmul_u32(simd.crc32c_u64(x, u64::from_le_bytes(a[last])), kx)
            ^ simd.clmul_u32(simd.crc32c_u64(y, u64::from_le_bytes(b[last])), ky)
            ^ simd.clmul_u32(simd.crc32c_u64(z, u64::from_le_bytes(c[last])), kz);
        crc = simd.crc32c_u64(w, u64::from_le_bytes(d[last]) ^ carry);
        data = rest;
    }
    words(simd, crc, data)
}

#[inline(always)]
fn words<S: Simd>(simd: S, mut crc: u32, data: &[u8]) -> u32 {
    let (words, mut tail) = data.as_chunks::<8>();
    for &word in words {
        crc = simd.crc32c_u64(crc, u64::from_le_bytes(word));
    }

    // Consume the remaining bytes in at most three instructions.
    if let Some((word, rest)) = tail.split_first_chunk::<4>() {
        crc = simd.crc32c_u32(crc, u32::from_le_bytes(*word));
        tail = rest;
    }
    if let Some((word, rest)) = tail.split_first_chunk::<2>() {
        crc = simd.crc32c_u16(crc, u16::from_le_bytes(*word));
        tail = rest;
    }
    if let Some(&byte) = tail.first() {
        crc = simd.crc32c_u8(crc, byte);
    }
    crc
}

#[cfg(all(test, not(commonware_stability_BETA)))]
mod tests {
    use super::*;
    use commonware_simd::{check_consistent, test_dispatch};

    fn check(seed: u32, data: &[u8]) {
        let op = Update(!seed, data);
        check_consistent(|| op);
        assert_eq!(dispatch(op), test_dispatch(op));
    }

    #[test]
    fn backend_consistency() {
        commonware_invariants::minifuzz::test(|u| {
            let seed = u.arbitrary()?;
            let data: &[u8] = u.arbitrary()?;
            check(seed, data);
            Ok(())
        });
    }

    #[test]
    fn folding_boundaries() {
        // Align both layouts to make each group boundary exact.
        const LEN: usize = (MAX_STRIPES + 2) * X86::STRIPE;
        let data: [u8; LEN + 64] = core::array::from_fn(|i| (i ^ (i >> 7) ^ (i >> 13)) as u8);
        let pad = data.as_ptr().addr().wrapping_neg() & 63;
        let aligned = &data[pad..];

        // Cover initial folds, every partial row, and a carry into the next group.
        for (stripe, row, width) in [(Arm::STRIPE, Arm::ROW, 16), (X86::STRIPE, X86::ROW, 64)] {
            let group = MAX_STRIPES * stripe;
            for len in (row..2 * row).step_by(width) {
                check(0, &aligned[..len + 7]);
            }
            for len in [
                row,
                2 * stripe - 1,
                2 * stripe,
                4 * stripe - 1,
                4 * stripe,
                group - 1,
                group,
                group + 1,
                group + row + width + 1,
                group + 2 * stripe,
            ] {
                check(0x1234_abcd, &aligned[..len]);
            }
        }

        // Exercise every whole KiB group count and the first one above the cutoff.
        for count in 1..=17 {
            let len = count * 1024;
            check(0x1234_abcd, &aligned[1..1 + len]);
        }

        // Exercise the x86-64-v3 group, then both sides of the word-stream cutoff.
        for len in [
            255, 256, 511, 512, 513, 767, 768, 1023, 1024, 1025, 8191, 8192, 8193, 16384,
        ] {
            check(0x1234_abcd, &aligned[..len]);
        }

        // A nonzero prefix must update the register before the first aligned row.
        for offset in [1, 15, 63] {
            check(u32::MAX, &aligned[offset..offset + 8193]);
        }
    }
}
