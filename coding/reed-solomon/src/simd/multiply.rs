//! Constant field multiplication. A butterfly reuses each multiplier across a shard.

use crate::{
    field::basis_product,
    plan::{CHUNK_BYTES, Chunk},
};
use commonware_simd::{Simd, X86V4C};

/// One independent group of symbols within a 64-byte chunk.
pub trait Register<S: Simd>: Copy {
    /// Number of groups needed to cover one chunk without a scalar tail.
    const GROUPS: usize;

    fn zero(simd: S) -> Self;
    fn load(simd: S, bytes: &Chunk, group: usize) -> Self;
    fn store(self, simd: S, bytes: &mut Chunk, group: usize);
    fn xor(self, simd: S, other: Self) -> Self;
}

/// A coefficient is the index of its point in the Cantor basis.
pub trait Multiply<S: Simd>: Copy {
    type Value: Register<S>;

    /// Number of FFT layers that can share a single load and store of each value.
    const LAYERS: u32;

    fn new(simd: S, point: usize) -> Self;
    fn mul_add(self, simd: S, acc: Self::Value, value: Self::Value) -> Self::Value;
}

#[derive(Clone, Copy)]
pub struct Packed<S: Simd>(S::U8);

impl<S: Simd> Register<S> for Packed<S> {
    const GROUPS: usize = {
        assert!(CHUNK_BYTES.is_multiple_of(S::U8_LANES));
        CHUNK_BYTES / S::U8_LANES
    };

    #[inline(always)]
    fn zero(simd: S) -> Self {
        Self(simd.u8_splat(0))
    }

    #[inline(always)]
    fn load(simd: S, bytes: &Chunk, group: usize) -> Self {
        Self(simd.u8_load(&bytes[group * S::U8_LANES..]))
    }

    #[inline(always)]
    fn store(self, simd: S, bytes: &mut Chunk, group: usize) {
        simd.u8_store(self.0, &mut bytes[group * S::U8_LANES..]);
    }

    #[inline(always)]
    fn xor(self, simd: S, other: Self) -> Self {
        Self(simd.u8_xor(self.0, other.0))
    }
}

/// Portable 16-bit multiplication keeps the low and high bytes in separate vectors.
#[derive(Clone, Copy)]
pub struct Halves<S: Simd>(S::U8, S::U8);

impl<S: Simd> Register<S> for Halves<S> {
    const GROUPS: usize = {
        assert!((CHUNK_BYTES / 2).is_multiple_of(S::U8_LANES));
        CHUNK_BYTES / 2 / S::U8_LANES
    };

    #[inline(always)]
    fn zero(simd: S) -> Self {
        Self(simd.u8_splat(0), simd.u8_splat(0))
    }

    #[inline(always)]
    fn load(simd: S, bytes: &Chunk, group: usize) -> Self {
        let start = group * S::U8_LANES;
        Self(
            simd.u8_load(&bytes[start..]),
            simd.u8_load(&bytes[CHUNK_BYTES / 2 + start..]),
        )
    }

    #[inline(always)]
    fn store(self, simd: S, bytes: &mut Chunk, group: usize) {
        let start = group * S::U8_LANES;
        simd.u8_store(self.0, &mut bytes[start..]);
        simd.u8_store(self.1, &mut bytes[CHUNK_BYTES / 2 + start..]);
    }

    #[inline(always)]
    fn xor(self, simd: S, other: Self) -> Self {
        Self(simd.u8_xor(self.0, other.0), simd.u8_xor(self.1, other.1))
    }
}

/// The 16 by 16 binary matrix of multiplication splits into four byte maps.
///
/// ```text
/// low'  = A low + B high
/// high' = C low + D high
/// ```
///
/// Store the maps for each coefficient byte separately. Their XOR gives the
/// product matrix for any coefficient in 16 KiB of tables.
static MATRICES: [[[u64; 4]; 256]; 2] = {
    let mut table = [[[0; 4]; 256]; 2];
    let mut i = 0;
    while i < 16 {
        // For coefficient bit i, input bit j contributes column j of the product matrix.
        let mut rows = [[0u8; 8]; 4];
        let mut j = 0;
        while j < 16 {
            let product = basis_product(i, j);
            let mut k = 0;
            while k < 16 {
                let block = 2 * (k / 8) + j / 8;
                rows[block][k % 8] |= (((product >> k) & 1) as u8) << (j % 8);
                k += 1;
            }
            j += 1;
        }

        // Extend every smaller coefficient in this byte by setting bit i.
        let width = 1 << (i % 8);
        let mut j = 0;
        while j < width {
            let mut k = 0;
            while k < 4 {
                table[i / 8][j + width][k] = table[i / 8][j][k] ^ u64::from_be_bytes(rows[k]);
                k += 1;
            }
            j += 1;
        }
        i += 1;
    }
    table
};

/// GFNI applies the diagonal maps to the input and the cross maps to its swapped halves.
#[derive(Clone, Copy)]
pub struct Gfni<S: Simd> {
    diagonal: S::U64,
    cross: S::U64,
}

#[inline(always)]
fn halves<S: X86V4C>(simd: S, low: u64, high: u64) -> S::U64 {
    let a = simd.u64_as_u32(simd.u64_splat(low));
    let b = simd.u64_as_u32(simd.u64_splat(high));
    simd.u32_as_u64(simd.u32_shuffle_groups::<0x44>(a, b))
}

impl<S: X86V4C> Multiply<S> for Gfni<S> {
    type Value = Packed<S>;
    const LAYERS: u32 = 2;

    #[inline(always)]
    fn new(simd: S, point: usize) -> Self {
        let [a, b, c, d] = MATRICES[0][point & 255];
        let [e, f, g, h] = MATRICES[1][point >> 8];
        Self {
            diagonal: halves(simd, a ^ e, d ^ h),
            cross: halves(simd, b ^ f, c ^ g),
        }
    }

    #[inline(always)]
    fn mul_add(self, simd: S, acc: Packed<S>, value: Packed<S>) -> Packed<S> {
        // ```text
        // input    [ low  | high ]    diagonal    [ A low  | D high ]
        // swapped  [ high | low  ]    cross       [ B high | C low  ]
        // ```
        let words = simd.u8_as_u32(value.0);
        let swapped = simd.u32_as_u8(simd.u32_shuffle_groups::<0x4e>(words, words));
        Packed(xor3(
            simd,
            acc.0,
            simd.u8_gf_affine::<0>(value.0, self.diagonal),
            simd.u8_gf_affine::<0>(swapped, self.cross),
        ))
    }
}

/// Each input nibble contributes to both output bytes. Packing 16 entries into
/// a u128 lets one XOR combine the low and high coefficient bytes.
static NIBBLES: [[[u128; 8]; 256]; 2] = {
    let mut table = [[[0; 8]; 256]; 2];
    let mut i = 0;
    while i < 16 {
        // Each new bit of a nibble doubles the entries filled for both output bytes.
        let mut bytes = [[0u8; 16]; 8];
        let mut j = 0;
        while j < 16 {
            let [lo, hi] = basis_product(i, j).to_le_bytes();
            let width = 1 << (j % 4);
            let mut k = 0;
            while k < width {
                bytes[j / 4][k + width] = bytes[j / 4][k] ^ lo;
                bytes[4 + j / 4][k + width] = bytes[4 + j / 4][k] ^ hi;
                k += 1;
            }
            j += 1;
        }

        // Combine coefficient bits independently in each byte, as for the GFNI matrices.
        let width = 1 << (i % 8);
        let mut j = 0;
        while j < width {
            let mut k = 0;
            while k < 8 {
                table[i / 8][j + width][k] = table[i / 8][j][k] ^ u128::from_le_bytes(bytes[k]);
                k += 1;
            }
            j += 1;
        }
        i += 1;
    }
    table
};

/// Tables 0 through 3 produce the low byte and tables 4 through 7 produce the high byte.
#[derive(Clone, Copy)]
pub struct Lookup<S: Simd>([S::U8Table; 8]);

impl<S: Simd> Lookup<S> {
    #[inline(always)]
    fn half(self, simd: S, acc: S::U8, [a, b, c, d]: [S::U8; 4], i: usize) -> S::U8 {
        let sum = xor3(
            simd,
            acc,
            simd.u8_table_lookup(self.0[i], a),
            simd.u8_table_lookup(self.0[i + 1], b),
        );
        xor3(
            simd,
            sum,
            simd.u8_table_lookup(self.0[i + 2], c),
            simd.u8_table_lookup(self.0[i + 3], d),
        )
    }
}

impl<S: Simd> Multiply<S> for Lookup<S> {
    type Value = Halves<S>;

    // A single layer needs eight table vectors. Three such multipliers plus
    // four pairs of input vectors would exhaust the NEON register file.
    const LAYERS: u32 = 1;

    #[inline(always)]
    fn new(simd: S, point: usize) -> Self {
        let low = &NIBBLES[0][point & 255];
        let high = &NIBBLES[1][point >> 8];
        let mut tables = [simd.u8_table_load(&[0; 16]); 8];
        for (i, table) in tables.iter_mut().enumerate() {
            *table = simd.u8_table_load(&(low[i] ^ high[i]).to_le_bytes());
        }
        Self(tables)
    }

    #[inline(always)]
    fn mul_add(self, simd: S, acc: Halves<S>, value: Halves<S>) -> Halves<S> {
        let mask = simd.u8_splat(15);
        let a = simd.u8_and(value.0, mask);
        let b = simd.u8_shr::<4>(value.0);
        let c = simd.u8_and(value.1, mask);
        let d = simd.u8_shr::<4>(value.1);
        let digits = [a, b, c, d];
        Halves(
            self.half(simd, acc.0, digits, 0),
            self.half(simd, acc.1, digits, 4),
        )
    }
}

#[inline(always)]
fn xor3<S: Simd>(simd: S, a: S::U8, b: S::U8, c: S::U8) -> S::U8 {
    simd.u64_as_u8(simd.u64_xor3(simd.u8_as_u64(a), simd.u8_as_u64(b), simd.u8_as_u64(c)))
}
