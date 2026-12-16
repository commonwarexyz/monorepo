//! Convert between consecutive rows and vectors of corresponding words on x86v4c.

use crate::X86V4C;
use core::array;

// Treat each 128-bit group as one cell in a 4 x 4 transpose.
#[inline(always)]
fn finish4<S: X86V4C>(simd: S, g: [S::U32; 4]) -> [S::U32; 4] {
    let u0 = simd.u32_shuffle_groups::<0x44>(g[0], g[1]);
    let u1 = simd.u32_shuffle_groups::<0xEE>(g[0], g[1]);
    let u2 = simd.u32_shuffle_groups::<0x44>(g[2], g[3]);
    let u3 = simd.u32_shuffle_groups::<0xEE>(g[2], g[3]);
    [
        simd.u32_shuffle_groups::<0x88>(u0, u2),
        simd.u32_shuffle_groups::<0xDD>(u0, u2),
        simd.u32_shuffle_groups::<0x88>(u1, u3),
        simd.u32_shuffle_groups::<0xDD>(u1, u3),
    ]
}

/// Transposes eight vectors of eight 64-bit words.
/// Output vector `j` holds word `j` of every input vector, in order.
#[inline(always)]
pub fn transpose_8x8<S: X86V4C>(simd: S, rows: [S::U64; 8]) -> [S::U64; 8] {
    // Pair adjacent rows within each 128-bit lane, separating even and odd columns.
    let r = rows.map(
        #[inline(always)]
        |v| simd.u64_as_u32(v),
    );
    let even = finish4(
        simd,
        array::from_fn(
            #[inline(always)]
            |i| simd.u32_unpacklo64(r[2 * i], r[2 * i + 1]),
        ),
    );
    let odd = finish4(
        simd,
        array::from_fn(
            #[inline(always)]
            |i| simd.u32_unpackhi64(r[2 * i], r[2 * i + 1]),
        ),
    );

    // Interleave the columns in their original order.
    [
        even[0], odd[0], even[1], odd[1], even[2], odd[2], even[3], odd[3],
    ]
    .map(
        #[inline(always)]
        |v| simd.u32_as_u64(v),
    )
}

/// Transposes a square of 16 rows of 16 words. Output vector `j` holds input word `j` of
/// every row in order.
#[inline(always)]
pub fn transpose_16x16<S: X86V4C>(simd: S, r: [S::U32; 16]) -> [S::U32; 16] {
    // Group rows in pairs and then in fours within each 128-bit lane.
    let a_lo = [
        simd.u32_unpacklo32(r[0], r[1]),
        simd.u32_unpacklo32(r[2], r[3]),
        simd.u32_unpacklo32(r[4], r[5]),
        simd.u32_unpacklo32(r[6], r[7]),
        simd.u32_unpacklo32(r[8], r[9]),
        simd.u32_unpacklo32(r[10], r[11]),
        simd.u32_unpacklo32(r[12], r[13]),
        simd.u32_unpacklo32(r[14], r[15]),
    ];
    let a_hi = [
        simd.u32_unpackhi32(r[0], r[1]),
        simd.u32_unpackhi32(r[2], r[3]),
        simd.u32_unpackhi32(r[4], r[5]),
        simd.u32_unpackhi32(r[6], r[7]),
        simd.u32_unpackhi32(r[8], r[9]),
        simd.u32_unpackhi32(r[10], r[11]),
        simd.u32_unpackhi32(r[12], r[13]),
        simd.u32_unpackhi32(r[14], r[15]),
    ];

    let b0 = [
        simd.u32_unpacklo64(a_lo[0], a_lo[1]),
        simd.u32_unpacklo64(a_lo[2], a_lo[3]),
        simd.u32_unpacklo64(a_lo[4], a_lo[5]),
        simd.u32_unpacklo64(a_lo[6], a_lo[7]),
    ];
    let b1 = [
        simd.u32_unpackhi64(a_lo[0], a_lo[1]),
        simd.u32_unpackhi64(a_lo[2], a_lo[3]),
        simd.u32_unpackhi64(a_lo[4], a_lo[5]),
        simd.u32_unpackhi64(a_lo[6], a_lo[7]),
    ];
    let b2 = [
        simd.u32_unpacklo64(a_hi[0], a_hi[1]),
        simd.u32_unpacklo64(a_hi[2], a_hi[3]),
        simd.u32_unpacklo64(a_hi[4], a_hi[5]),
        simd.u32_unpacklo64(a_hi[6], a_hi[7]),
    ];
    let b3 = [
        simd.u32_unpackhi64(a_hi[0], a_hi[1]),
        simd.u32_unpackhi64(a_hi[2], a_hi[3]),
        simd.u32_unpackhi64(a_hi[4], a_hi[5]),
        simd.u32_unpackhi64(a_hi[6], a_hi[7]),
    ];

    // Collect the four lanes belonging to each output column.
    let c0 = finish4(simd, b0);
    let c1 = finish4(simd, b1);
    let c2 = finish4(simd, b2);
    let c3 = finish4(simd, b3);
    [
        c0[0], c1[0], c2[0], c3[0], c0[1], c1[1], c2[1], c3[1], c0[2], c1[2], c2[2], c3[2], c0[3],
        c1[3], c2[3], c3[3],
    ]
}

/// Transposes eight columns of 16 words into 16 consecutive rows of eight little-endian words.
///
/// # Panics
///
/// Panics if `out` is shorter than 512 bytes.
#[inline(always)]
pub fn store_transpose_16x8<S: X86V4C>(simd: S, cv: &[S::U32; 8], out: &mut [u8]) {
    // Gather four words of each row within each 128-bit lane.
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

    // Each store joins the two halves of two adjacent rows.
    let x0 = simd.u32_shuffle_groups::<0x44>(d0[0], d1[0]);
    let x1 = simd.u32_shuffle_groups::<0x44>(d0[1], d1[1]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0x88>(x0, x1), &mut out[0..64]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0xDD>(x0, x1), &mut out[128..192]);

    let x2 = simd.u32_shuffle_groups::<0x44>(d0[2], d1[2]);
    let x3 = simd.u32_shuffle_groups::<0x44>(d0[3], d1[3]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0x88>(x2, x3), &mut out[64..128]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0xDD>(x2, x3), &mut out[192..256]);

    let y0 = simd.u32_shuffle_groups::<0xEE>(d0[0], d1[0]);
    let y1 = simd.u32_shuffle_groups::<0xEE>(d0[1], d1[1]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0x88>(y0, y1), &mut out[256..320]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0xDD>(y0, y1), &mut out[384..448]);

    let y2 = simd.u32_shuffle_groups::<0xEE>(d0[2], d1[2]);
    let y3 = simd.u32_shuffle_groups::<0xEE>(d0[3], d1[3]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0x88>(y2, y3), &mut out[320..384]);
    simd.u32_store_le(simd.u32_shuffle_groups::<0xDD>(y2, y3), &mut out[448..512]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emulated::EmulatedX86V4C;

    #[commonware_macros::test_group("miri")]
    #[test]
    fn transpose_words() {
        // Label the high and low halves independently to catch a 32-bit shuffle.
        let value = |i: usize, j: usize| ((i as u64) << 32) | j as u64;
        let rows = array::from_fn(|i| array::from_fn(|j| value(i, j)));

        // Column j must contain the original rows in increasing order.
        let columns = transpose_8x8(EmulatedX86V4C, rows);
        for (j, column) in columns.iter().enumerate() {
            assert_eq!(*column, array::from_fn(|i| value(i, j)));
        }
    }
}
