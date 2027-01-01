//! `group_crc` runs CRC instructions and carry-less multiplies in parallel. Each stripe adds one
//! chunk to each CRC stream and one vector row. The first row seeds the vector accumulators.
//!
//! ```text
//! Three stripes on Arm
//! input       [ A0 A1 A2 ][ B0 B1 B2 ][ V0 V1 V2 ]
//!
//!                start    loop 1    loop 2    finish
//! CRC streams             A0 B0     A1 B1     A2 B2
//! vector rows    V0       V1        V2
//! ```

use super::{POLYNOMIAL, TABLE, portable};
use commonware_simd::{ClMul, Neon, Operation, Simd, X86V4C, dispatch, emulated::EmulatedScalar};

// Bytes per CRC stream in one stripe.
const CHUNK: usize = 32;

// Each additional stripe needs one more row of shift factors.
const MAX_STRIPES: usize = 256;

// Four CRC streams of six words each amortize the cost of combining them.
const NARROW_MIN: usize = 4 * 6 * 8;

type Chunk = [u8; CHUNK];

// A closure that returns the initial CRC captures nothing for a fresh checksum.
// An array reference carries its length in the type. Both keep the arguments
// small enough to pass in registers across the target-feature boundary.
#[derive(Clone, Copy)]
struct Update<F, D>(F, D);

#[inline]
fn seeded<D>(crc: u32, data: D) -> Update<impl FnOnce() -> u32 + Copy, D> {
    Update(move || crc, data)
}

impl<S: Simd, F: FnOnce() -> u32, D: AsRef<[u8]>> Operation<S> for Update<F, D> {
    type Output = u32;

    #[inline(always)]
    fn portable(self, simd: S) -> u32 {
        let crc = (self.0)();
        let data = self.1.as_ref();
        if S::U64_LANES == 1 {
            portable(crc, data)
        } else if data.len() < NARROW_MIN {
            short(simd, crc, data)
        } else {
            narrow(simd, crc, data)
        }
    }

    // Wasm implements both CRC and carry-less multiplication in software.
    #[inline(always)]
    fn wasm(self, _: S) -> Self::Output {
        portable((self.0)(), self.1.as_ref())
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> u32
    where
        S: X86V4C,
    {
        let crc = (self.0)();
        let data = self.1.as_ref();

        if data.len() < X86::ROW {
            return short(simd, crc, data);
        }

        if data.len() >= 1024 {
            if data.len() > 65536 {
                return X86::long(simd, crc, data);
            }

            // Through 16 KiB, whole KiB groups share one final reduction. Through 4 KiB,
            // the last vector can also be short by up to 63 bytes.
            let (groups, tail) = data.as_chunks::<1024>();
            if tail.is_empty() && data.len() <= 16384 {
                return X86::pages(simd, crc, groups, &[]);
            }
            if data.len() <= 4096 && tail.len() > 1024 - 64 {
                return X86::pages(simd, crc, groups, tail);
            }
        }
        X86::update(simd, crc, data)
    }

    #[inline(always)]
    fn neon(self, simd: S) -> u32
    where
        S: Neon,
    {
        let crc = (self.0)();
        let data = self.1.as_ref();
        if data.len() < Arm::ROW {
            return short(simd, crc, data);
        }
        Arm::update(simd, crc, data)
    }
}

#[derive(Clone, Copy)]
struct Parts<'a>(&'a [&'a [u8]]);

impl<S: Simd> Operation<S> for Parts<'_> {
    type Output = u32;

    #[inline(always)]
    fn portable(self, simd: S) -> u32 {
        // Reuse one backend for the whole message. Below the smallest vector row,
        // handle the bytes here to avoid a call for every field.
        let mut crc = u32::MAX;
        for &part in self.0 {
            crc = if S::U64_LANES == 1 {
                portable(crc, part)
            } else if let Ok(word) = part.try_into() {
                simd.crc32c_u64(crc, u64::from_le_bytes(word))
            } else if let Ok(block) = <&[u8; 32]>::try_from(part) {
                words(simd, crc, block)
            } else if part.len() < Arm::ROW {
                words(simd, crc, part)
            } else {
                simd.execute(seeded(crc, part))
            };
        }
        !crc
    }

    #[inline(always)]
    fn wasm(self, _: S) -> Self::Output {
        EmulatedScalar.execute(self)
    }
}

#[inline]
pub(super) fn checksum_parts(parts: &[&[u8]]) -> u32 {
    dispatch(Parts(parts))
}

#[inline]
pub(super) fn update(crc: u32, data: &[u8]) -> u32 {
    // Preserve fixed lengths for integer fields, digests, and 64-byte blocks.
    if let Ok(word) = <&[u8; 8]>::try_from(data) {
        return dispatch(seeded(crc, word));
    }
    if let Ok(block) = <&[u8; 32]>::try_from(data) {
        return dispatch(seeded(crc, block));
    }
    if let Ok(block) = <&[u8; 64]>::try_from(data) {
        return dispatch(seeded(crc, block));
    }
    dispatch(seeded(crc, data))
}

#[inline]
pub(super) fn checksum(data: &[u8]) -> u32 {
    !dispatch(Update(|| u32::MAX, data))
}

// The raw CRC of n zero bytes starting from 1 is the multiplier for an n-byte shift.
const fn advance(mut crc: u32, mut bytes: usize) -> u32 {
    while bytes > 0 {
        crc = (crc >> 8) ^ TABLE[crc as u8 as usize];
        bytes -= 1;
    }
    crc
}

// Entry i reverses the effect of appending (skip + i) zero bytes.
// The top bit of the result identifies the low bit shifted out at each step.
const fn rewind<const N: usize>(mut crc: u32, skip: usize) -> [u32; N] {
    let mut table = [0; N];
    let mut i = 0;
    while i < skip + N {
        if i >= skip {
            table[i - skip] = crc;
        }
        let mut bit = 0;
        while bit < 8 {
            let low = crc >> 31;
            crc = ((crc ^ (low.wrapping_neg() & POLYNOMIAL)) << 1) | low;
            bit += 1;
        }
        i += 1;
    }
    table
}

// The last CRC instruction advances each stream by `reduction` bytes. The multiplier
// accounts for the rest.
//
//     distance for stream i = (row + 1) * stride
//                           = shift + reduction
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

// The high word starts eight bytes closer to the next block.
const fn factors(bytes: usize) -> [u64; 2] {
    [advance(1, bytes) as u64, advance(1, bytes - 8) as u64]
}

#[inline(always)]
fn splat<S: ClMul>(simd: S, [lo, hi]: [u64; 2]) -> S::U64 {
    simd.u64_load(&[lo, hi, lo, hi, lo, hi, lo, hi])
}

// Put each word at the start of its own 128-bit block.
#[inline(always)]
fn spread<S: ClMul>(simd: S, words: [u32; 4]) -> S::U64 {
    let [a, b, c, d] = words.map(u64::from);
    simd.u64_load(&[a, 0, b, 0, c, 0, d, 0])
}

#[inline(always)]
fn fold<S: ClMul>(simd: S, a: S::U64, k: S::U64, b: S::U64) -> S::U64 {
    let lo = simd.u64_clmul::<0, 0>(a, k);
    let hi = simd.u64_clmul::<1, 1>(a, k);
    simd.u64_xor3(b, lo, hi)
}

// Each layout pairs independent CRC streams with a row of vectors.
struct Layout<const WIDTH: usize, const STREAMS: usize, const VECTORS: usize>;
type X86 = Layout<64, 4, 4>;
type Arm = Layout<16, 2, 8>;

impl X86 {
    // Read a long input almost in address order and prefetch ahead of it, because it may not
    // be cached. The streams in `update` are several KiB apart, which hardware prefetch
    // follows less well. Below the cutoff, starting several distant misses at once can
    // matter more.
    //
    // Each CRC stream ends where a vector starts, so its CRC enters that vector unshifted.
    // As in `update`, a third of the bytes go through CRC instructions.
    //
    //     one step, 64 bytes per box
    //     [ A ][ V0 ][ V1 ][ B ][ V2 ][ V3 ]
    //        `-> V0           `-> V2
    //
    // Stay out of line so short calls do not pay for this loop. `execute` enables the target
    // features again inside the outlined function.
    #[inline(never)]
    fn long<S: X86V4C>(simd: S, crc: u32, data: &[u8]) -> u32 {
        // Two CRC streams and four vectors of 64 bytes each.
        const STEP: usize = 6 * 64;

        // Prefetch 3 KiB ahead.
        const AHEAD: usize = 8;

        simd.execute(
            #[inline(always)]
            |simd: S| {
                // Align the vector loads, then leave the last partial step to `update`.
                let pad = data.as_ptr().addr().wrapping_neg() & 63;
                let (head, rest) = data.split_at(pad);
                let (steps, tail) = rest.as_chunks::<STEP>();
                let mut crc = words(simd, crc, head);

                let zero = simd.u64_splat(0);
                let mut lanes = [zero; 4];
                let k = splat(simd, const { factors(STEP) });
                for (index, step) in steps.iter().enumerate() {
                    if let Some(next) = steps.get(index + AHEAD) {
                        for line in next.as_chunks::<64>().0 {
                            simd.prefetch_read(line);
                        }
                    }

                    // The incoming CRC belongs to stream A of the first step only.
                    let halves = step.as_chunks::<64>().0.as_chunks::<3>().0;
                    let mut sums = [crc, 0];
                    crc = 0;
                    for i in 0..4 {
                        for j in 0..2 {
                            sums[j] = words(simd, sums[j], &halves[j][0].as_chunks::<16>().0[i]);
                        }
                    }

                    for j in 0..2 {
                        let [_, first, second] = &halves[j];
                        let sum = simd.u64_insert::<0>(zero, u64::from(sums[j]));
                        let first = simd.u64_xor(simd.u8_as_u64(simd.u8_load(first)), sum);
                        let second = simd.u8_as_u64(simd.u8_load(second));
                        lanes[2 * j] = fold(simd, lanes[2 * j], k, first);
                        lanes[2 * j + 1] = fold(simd, lanes[2 * j + 1], k, second);
                    }
                }

                // V2 and V3 are half a step after V0 and V1. `finish` combines the last two.
                let k = splat(simd, const { factors(STEP / 2) });
                let v2 = fold(simd, lanes[0], k, lanes[2]);
                let v3 = fold(simd, lanes[1], k, lanes[3]);
                let crc = Self::finish(simd, [zero, zero, v2, v3], &[], 0);
                Self::update(simd, crc, tail)
            },
        )
    }

    // Keep reads within one KiB while folding each column across groups.
    //
    //      4 x 128 bytes          4 x 64 bytes      4 x 64 bytes
    //     [ A ][ B ][ C ][ D ]  [ V0 V1 V2 V3 ]   [ V4 V5 V6 V7 ]
    #[inline(always)]
    fn pages<S: X86V4C>(simd: S, mut crc: u32, groups: &[[u8; 1024]], tail: &[u8]) -> u32 {
        // CRC i enters at 128-bit block i of V7. Streams end 128 bytes apart and blocks start
        // 16 bytes apart. The last block starts 16 bytes from the end of the group.
        //
        //     stream              A    B    C    D
        //     bytes after it    896  768  640  512
        //     block to the end   64   48   32   16
        //     shift             832  720  608  496
        const K: [u32; 4] = shifts::<4, 1>(128 - 16, 512 - 16, 0)[0];

        // The next group's first row follows 512 bytes of CRC streams.
        const BETWEEN_GROUPS: [u64; 2] = factors(512 + X86::ROW);

        let mut lanes = [simd.u64_splat(0); 4];
        let last = (!tail.is_empty()).then_some(tail);
        for group in groups.iter().map(<[_; 1024]>::as_slice).chain(last) {
            // The incoming CRC belongs to stream A of the first group only.
            let (scalar, vector) = group.split_at(512);
            let chunks = scalar.as_chunks::<16>().0;
            let mut sums = [crc, 0, 0, 0];
            for i in 0..8 {
                for j in 0..4 {
                    sums[j] = words(simd, sums[j], &chunks[8 * j + i]);
                }
            }
            crc = 0;

            // Each column advances 768 bytes between groups and 256 bytes within a group.
            let rows = vector.as_chunks::<64>().0.as_chunks::<4>().0;
            Self::fold_row(simd, &mut lanes, &rows[0], BETWEEN_GROUPS);

            // Only V7 can end past the input. A partial load supplies the missing zeros.
            let k = splat(simd, Self::ROW_SHIFT);
            for (i, lane) in lanes.iter_mut().enumerate() {
                let bytes = &vector[(4 + i) * 64..];
                let block = if i == 3 {
                    simd.u8_load_partial(bytes)
                } else {
                    simd.u8_load(bytes)
                };
                *lane = fold(simd, *lane, k, simd.u8_as_u64(block));
            }

            // Merge the four streams into V7 so later folds advance their CRCs too.
            // Each CRC gets its own 128-bit block, so one multiply shifts all four.
            let carry = simd.u64_clmul::<0, 0>(spread(simd, sums), spread(simd, K));
            lanes[3] = simd.u64_xor(lanes[3], carry);
        }

        // A masked load appends zeros. Shift back by the padding plus the eight bytes
        // that the final CRC instruction will advance.
        let crc = Self::finish(simd, lanes, &[], 0);
        if tail.is_empty() {
            return crc;
        }
        const UNPAD: [u32; 64] = rewind(1, 8);
        let product = simd.clmul_u32(crc, UNPAD[1024 - tail.len()]);
        simd.crc32c_u64(0, product)
    }
}

impl<const WIDTH: usize, const STREAMS: usize, const VECTORS: usize>
    Layout<WIDTH, STREAMS, VECTORS>
{
    // Bytes between consecutive vectors in the same column.
    const ROW: usize = VECTORS * WIDTH;

    // Multipliers for the two words in each 128-bit lane.
    const ROW_SHIFT: [u64; 2] = factors(Self::ROW);

    // Bytes consumed by one step across all streams and columns.
    const STRIPE: usize = STREAMS * CHUNK + Self::ROW;

    // Row i combines the CRCs of a group with i + 1 stripes.
    const SHIFTS: [[u32; STREAMS]; MAX_STRIPES] = shifts(CHUNK, Self::ROW, 8);

    #[inline(always)]
    fn update<S: ClMul>(simd: S, mut crc: u32, mut data: &[u8]) -> u32 {
        const {
            assert!(WIDTH == S::U8_LANES);
            assert!(matches!((WIDTH, STREAMS, VECTORS), (64, 4, 4) | (16, 2, 8)));
        }

        // Process the prefix with CRC instructions to align the remaining vector loads.
        let align_at = if WIDTH == 64 { 2048 } else { 1024 };
        if data.len() >= align_at {
            let pad = data.as_ptr().addr().wrapping_neg() & (WIDTH - 1);
            crc = words(simd, crc, &data[..pad]);
            data = &data[pad..];
        }

        // Leave short groups for the vector loop to avoid combining separate CRCs.
        let min_stripes = if WIDTH == 64 { 4 } else { 2 };
        while data.len() >= min_stripes * Self::STRIPE {
            let count = (data.len() / Self::STRIPE).min(MAX_STRIPES);
            let (group, rest) = data.split_at(count * Self::STRIPE);
            crc = Self::group_crc(simd, crc, group, count);
            data = rest;
        }

        // With no scalar streams left, the incoming CRC goes into the first vector.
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
        // Each stream occupies `count` consecutive chunks. The vector rows follow.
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

        // Row 0 initializes the lanes, so chunk i pairs with row i + 1.
        for index in 0..count - 1 {
            for i in 0..STREAMS {
                sums[i] = words(simd, sums[i], &streams[i][index]);
            }
            Self::fold_row(simd, &mut lanes, &rows[index + 1], Self::ROW_SHIFT);
        }

        // Finish each stream's last chunk. The shifted CRCs share one final CRC instruction.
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

    // Fold in vectors 8 and 9 when two columns remain, then A when only one remains.
    //
    //     columns   vectors combined in each column          unused
    //        8      [0] [1] [2] [3] [4] [5] [6] [7]         8 9 A
    //        4      [04] [15] [26] [37]                     8 9 A
    //        2      [02468] [13579]                         A
    //        1      [0123456789A]                           none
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

        // A full row at the new width can reuse the same multipliers.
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
        // Take the extra vectors in powers of two, largest first.
        let extra = if VECTORS == 8 {
            Self::halve::<4, S>(simd, &mut lanes, extra)
        } else {
            extra
        };
        let extra = Self::halve::<2, S>(simd, &mut lanes, extra);
        let extra = Self::halve::<1, S>(simd, &mut lanes, extra);
        debug_assert!(extra.is_empty());

        // Shift the first three 128-bit polynomials to the position of the fourth.
        //
        //     polynomial     0    1    2    3
        //     shift (bytes) 48   32   16    0
        let v = lanes[0];
        let (lo, hi) = if WIDTH == 64 {
            // Zero the last product because the fourth polynomial enters the XOR directly.
            const K: [[u64; 2]; 4] = [factors(48), factors(32), factors(16), [0, 0]];

            let k = simd.u64_load(K.as_flattened());
            let products = simd.u64_xor(simd.u64_clmul::<0, 0>(v, k), simd.u64_clmul::<1, 1>(v, k));
            let mut p = [0; 8];
            simd.u64_store(products, &mut p);
            (
                p[0] ^ p[2] ^ p[4] ^ simd.u64_extract::<6>(v),
                p[1] ^ p[3] ^ p[5] ^ simd.u64_extract::<7>(v),
            )
        } else {
            (simd.u64_extract::<0>(v), simd.u64_extract::<1>(v))
        };

        // Any CRCs in `carry` still need the final eight-byte shift.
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
    // Blocks per stream.
    const STEPS: usize = 8;

    // Four streams contribute 64 bytes per step.
    const GROUP: usize = STEPS * 64;

    // Shift the incoming CRC and the CRCs of A, B and C to the last word of P.
    const K: [u32; 4] = shifts::<4, STEPS>(16, 16, 8)[STEPS - 1];

    // Shift P by one 16-byte block.
    const FOLD: [u64; 2] = factors(16);

    while let Some((group, rest)) = data.split_first_chunk::<GROUP>() {
        let blocks = group.as_chunks::<16>().0;
        let (mut a, mut b, mut c) = (0, 0, 0);
        let mut v = u128::from_le_bytes(blocks[3 * STEPS]);

        // P0 seeds the fold, so the first step only advances A, B and C.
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

        // Only this step depends on the previous group's checksum.
        let carry = simd.clmul_u32(crc, K[0])
            ^ simd.clmul_u32(a, K[1])
            ^ simd.clmul_u32(b, K[2])
            ^ simd.clmul_u32(c, K[3]);
        crc = simd.crc32c_u64(0, v as u64);
        crc = simd.crc32c_u64(crc, (v >> 64) as u64 ^ carry);
        data = rest;
    }

    // Split the largest multiple of 32 bytes over four independent streams.
    if data.len() >= NARROW_MIN {
        // Row i gives the shifts for i + 1 words per stream.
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

        // XOR the first three CRCs into the last word of the fourth stream.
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
fn short<S: Simd>(simd: S, mut crc: u32, mut data: &[u8]) -> u32 {
    if data.len() < 8 {
        return words(simd, crc, data);
    }

    // Start with a partial word so the rest needs no tail branches. Rewind a
    // fresh seed at compile time or fold a resumed CRC into the first word.
    //
    //     11 bytes   [ abcdefgh ][ ijk ]
    //     padded     [ 00000abc ][ defghijk ]
    if !data.len().is_multiple_of(8) {
        const SEEDS: [u32; 8] = rewind(u32::MAX, 0);
        const SHIFTS: [u32; 8] = rewind(1, 0);

        let pad = 8 - data.len() % 8;
        let first = u64::from_le_bytes(*data.first_chunk::<8>().unwrap()) << (8 * pad);
        crc = if crc == u32::MAX {
            simd.crc32c_u64(SEEDS[pad], first)
        } else {
            simd.crc32c_u64(0, first ^ simd.clmul_u32(crc, SHIFTS[pad]))
        };
        data = &data[8 - pad..];
    }

    // The remaining bytes form whole words.
    full_words(simd, crc, data.as_chunks::<8>().0)
}

#[inline(always)]
fn full_words<S: Simd>(simd: S, mut crc: u32, words: &[[u8; 8]]) -> u32 {
    for &word in words {
        crc = simd.crc32c_u64(crc, u64::from_le_bytes(word));
    }
    crc
}

#[inline(always)]
fn words<S: Simd>(simd: S, mut crc: u32, data: &[u8]) -> u32 {
    let (words, mut tail) = data.as_chunks::<8>();
    crc = full_words(simd, crc, words);
    if tail.is_empty() {
        return crc;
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
    use commonware_simd::check_consistent;

    fn check(seed: u32, data: &[u8]) {
        let op = seeded(!seed, data);
        let expected = check_consistent(|| op);
        assert_eq!(dispatch(op), expected);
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
    fn shift_tables_match_zero_bytes() {
        // The two halves of a vector start eight bytes apart.
        let zeros = [0; 320];
        let shift = |n| portable(1, &zeros[..n]);
        for distance in [16, 32, 48, 128, 256] {
            let [lo, hi] = factors(distance);
            assert_eq!(lo, u64::from(shift(distance)));
            assert_eq!(hi, u64::from(shift(distance - 8)));
        }

        // After A comes B and then the vector rows. The last CRC step consumes eight bytes.
        //
        //     [ A ][ B ][ 128 bytes ]           A skips 32 + 128, B skips 128
        //     [ AA ][ BB ][ 256 bytes ]         A skips 64 + 256, B skips 256
        let table = shifts::<2, 2>(32, 128, 8);
        assert_eq!(table[0], [shift(160 - 8), shift(128 - 8)]);
        assert_eq!(table[1], [shift(320 - 8), shift(256 - 8)]);

        // Undo the padding on a short word or a masked final vector.
        for (pad, seed) in rewind::<8>(u32::MAX, 0).into_iter().enumerate() {
            assert_eq!(portable(seed, &zeros[..pad]), u32::MAX);
        }
        for (pad, seed) in rewind::<64>(1, 8).into_iter().enumerate() {
            assert_eq!(portable(seed, &zeros[..pad + 8]), 1);
        }
    }

    #[test]
    fn multipart_checksum() {
        // Mix an empty part, short fields, and a page at an unaligned offset.
        let data: [u8; 4304] = core::array::from_fn(|i| (i ^ (i >> 7)) as u8);
        let mut rest = data.as_slice();
        let parts = [8, 0, 32, 64, 1, 96, 4096, 7].map(|len| rest.split_off(..len).unwrap());

        // All backends must agree with a single pass over the concatenated bytes.
        let op = Parts(&parts);
        let expected = check_consistent(|| op);
        assert_eq!(dispatch(op), expected);
        let expected = !portable(u32::MAX, &data);
        assert_eq!(crate::checksum_parts(&parts), expected);
        assert_eq!(crate::checksum_parts(&[&data]), expected);
        assert_eq!(crate::checksum_parts(&[]), 0);

        // Both pair paths must pass the first part's finalized checksum to the second.
        for split in [0, 63, 64, 220, 4084, data.len()] {
            let (a, b) = data.split_at(split);
            assert_eq!(crate::checksum_parts(&[a, b]), expected);
        }
    }

    #[test]
    fn folding_boundaries() {
        // The longest input below is a full group plus four x86 stripes.
        const LEN: usize = (MAX_STRIPES + 4) * X86::STRIPE;

        // Align the buffer so both backends start their first group at byte zero.
        let data: [u8; LEN + 64] = core::array::from_fn(|i| (i ^ (i >> 7) ^ (i >> 13)) as u8);
        let pad = data.as_ptr().addr().wrapping_neg() & 63;
        let aligned = &data[pad..];

        // Each possible partial row must give the same CRC as the scalar backend.
        for (stripe, row, width) in [(Arm::STRIPE, Arm::ROW, 16), (X86::STRIPE, X86::ROW, 64)] {
            let group = MAX_STRIPES * stripe;
            for len in (row..2 * row).step_by(width) {
                check(0, &aligned[..len + 7]);
            }

            // Check when groups start and how a full Arm group seeds the remaining bytes. A full
            // x86 group takes the long loop.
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
                group + 4 * stripe,
            ] {
                check(0x1234_abcd, &aligned[..len]);
            }
        }

        // The page loop accepts unaligned input through 16 KiB. The bulk loop handles 17 KiB.
        for count in 1..=17 {
            let len = count * 1024;
            check(0x1234_abcd, &aligned[1..1 + len]);
        }

        // Past 64 KiB, the long loop starts after the unaligned prefix. The lengths cover both
        // sides of that cutoff, then a tail of each shape after 171 whole steps.
        for offset in [0, 1, 63] {
            for len in [65535, 65536, 65537] {
                check(0x1234_abcd, &aligned[offset..offset + len]);
            }
            let whole = (64 - offset) % 64 + 171 * 384;
            for tail in [0, 1, 63, 64, 255, 256, 383] {
                check(0x1234_abcd, &aligned[offset..offset + whole + tail]);
            }
        }

        // Cover every amount of leading padding with both kinds of seed.
        for len in 8..16 {
            check(0, &aligned[..len]);
            check(0x1234_abcd, &aligned[..len]);
        }

        // Every partial vector must undo exactly the zeros supplied by the masked load.
        for pad in 1..64 {
            check(0x1234_abcd, &aligned[1..1 + 4096 - pad]);
        }

        // Check the six-word threshold with and without a preceding 512-byte group.
        for len in [
            191, 192, 255, 256, 511, 512, 513, 703, 704, 767, 768, 1023, 1024, 1025, 8191, 8192,
            8193, 16384,
        ] {
            check(0x1234_abcd, &aligned[..len]);
        }

        // The CRC of the unaligned prefix must seed the first aligned group.
        for offset in [1, 15, 63] {
            check(u32::MAX, &aligned[offset..offset + 8193]);
        }
    }
}
