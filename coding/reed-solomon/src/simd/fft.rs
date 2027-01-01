//! Fused additive FFT layers and the formal derivative.

use super::multiply::{Multiply, Register};
use crate::plan::{CHUNK_BYTES, Chunk};
use commonware_simd::{Operation, Simd};
use core::ops::Range;

// A fixed chunk lets Wasm unroll four XORs. NEON has the same vector
// width and uses the flat loop.
struct UnrollXor;

impl<S: Simd> Operation<S> for UnrollXor {
    type Output = bool;

    #[inline(always)]
    fn portable(self, _: S) -> bool {
        false
    }

    #[inline(always)]
    fn wasm(self, _: S) -> bool {
        true
    }
}

#[inline(always)]
pub fn xor<S: Simd>(simd: S, dest: &mut [Chunk], src: &[Chunk]) {
    if simd.execute(UnrollXor) {
        for (x, y) in dest.iter_mut().zip(src) {
            xor_bytes(simd, x, y);
        }
    } else {
        xor_bytes(simd, dest.as_flattened_mut(), src.as_flattened());
    }
}

#[inline(always)]
fn xor_bytes<S: Simd>(simd: S, dest: &mut [u8], src: &[u8]) {
    for (x, y) in dest
        .chunks_exact_mut(S::U8_LANES)
        .zip(src.chunks_exact(S::U8_LANES))
    {
        simd.u8_store(simd.u8_xor(simd.u8_load(x), simd.u8_load(y)), x);
    }
}

/// Add the formal derivative to the polynomial. The extra copy vanishes at
/// every output we read. Each set bit in a basis index contributes its
/// coefficient to the index with that bit cleared.
///
/// ```text
/// a b c d  ->  (a + b + c) (b + d) (c + d) d
/// ```
#[inline(always)]
pub fn derivative<S: Simd>(simd: S, data: &mut [Chunk], stride: usize) {
    // Two shards need only the contribution from the low bit.
    let n = data.len() / stride;
    if n == 2 {
        let (a, b) = data.split_at_mut(stride);
        xor(simd, a, b);
        return;
    }

    // Handle the low two bits together and the higher bits at group boundaries.
    for start in (0..n).step_by(4) {
        // Read the unmodified right half before applying its inner passes.
        let (left, right) = data.split_at_mut(start * stride);
        if start != 0 {
            let span = stride << start.trailing_zeros();
            let end = left.len();
            xor(simd, &mut left[end - span..], &right[..span]);
        }

        // Fuse the three passes inside each group of four shards.
        let (a, rest) = right.split_at_mut(stride);
        let (b, rest) = rest.split_at_mut(stride);
        let (c, d) = rest.split_at_mut(stride);
        for (((a, b), c), d) in a.iter_mut().zip(b).zip(c).zip(d) {
            for i in (0..CHUNK_BYTES).step_by(S::U8_LANES) {
                let x = simd.u8_load(&a[i..]);
                let y = simd.u8_load(&b[i..]);
                let z = simd.u8_load(&c[i..]);
                let w = simd.u8_load(&d[i..]);
                simd.u8_store(simd.u8_xor(x, simd.u8_xor(y, z)), &mut a[i..]);
                simd.u8_store(simd.u8_xor(y, w), &mut b[i..]);
                simd.u8_store(simd.u8_xor(z, w), &mut c[i..]);
            }
        }
    }
}

/// A forward butterfly adds the weighted right side to the left, then adds
/// the new left to the right. Each addition is its own inverse.
#[inline(always)]
fn butterfly<S: Simd, M: Multiply<S>, const INVERSE: bool>(
    simd: S,
    factor: M,
    zero: bool,
    mut x: M::Value,
    mut y: M::Value,
) -> (M::Value, M::Value) {
    if zero {
        return (x, y.xor(simd, x));
    }
    if INVERSE {
        y = y.xor(simd, x);
    }
    x = factor.mul_add(simd, x, y);
    if !INVERSE {
        y = y.xor(simd, x);
    }
    (x, y)
}

/// Transform one layer. A zero coefficient leaves the left half unchanged.
#[inline(always)]
fn pair<S: Simd, M: Multiply<S>, const INVERSE: bool>(simd: S, data: &mut [Chunk], point: usize) {
    let (a, b) = data.split_at_mut(data.len() / 2);
    if point == 0 {
        xor(simd, b, a);
        return;
    }
    let factor = M::new(simd, point);
    for (a, b) in a.iter_mut().zip(b) {
        for group in 0..M::Value::GROUPS {
            let x = M::Value::load(simd, a, group);
            let y = M::Value::load(simd, b, group);
            let (x, y) = butterfly::<S, M, INVERSE>(simd, factor, false, x, y);
            x.store(simd, a, group);
            y.store(simd, b, group);
        }
    }
}

/// Four equally spaced vectors share three coefficients across two layers.
///
/// ```text
///    distance d     distance 2d
///    x --ab-- y     x --ac-- z
///    z --cd-- w     y --ac-- w
/// ```
#[inline(always)]
fn four<S: Simd, M: Multiply<S>, const INVERSE: bool>(simd: S, data: &mut [Chunk], point: usize) {
    // The two butterflies at distance 2d share a coefficient.
    let ab = M::new(simd, point);
    let cd = M::new(simd, point + 2);
    let ac = M::new(simd, point / 2);
    let zero = point == 0;

    // Keep all four values in registers across both layers.
    let (left, right) = data.split_at_mut(data.len() / 2);
    let (a, b) = left.split_at_mut(left.len() / 2);
    let (c, d) = right.split_at_mut(right.len() / 2);
    for (((a, b), c), d) in a.iter_mut().zip(b).zip(c).zip(d) {
        for group in 0..M::Value::GROUPS {
            let mut x = M::Value::load(simd, a, group);
            let mut y = M::Value::load(simd, b, group);
            let mut z = M::Value::load(simd, c, group);
            let mut w = M::Value::load(simd, d, group);

            // The inverse visits distance d first. The forward transform visits it last.
            if INVERSE {
                (x, y) = butterfly::<S, M, true>(simd, ab, zero, x, y);
                (z, w) = butterfly::<S, M, true>(simd, cd, false, z, w);
            }
            (x, z) = butterfly::<S, M, INVERSE>(simd, ac, zero, x, z);
            (y, w) = butterfly::<S, M, INVERSE>(simd, ac, zero, y, w);
            if !INVERSE {
                (x, y) = butterfly::<S, M, false>(simd, ab, zero, x, y);
                (z, w) = butterfly::<S, M, false>(simd, cd, false, z, w);
            }
            x.store(simd, a, group);
            y.store(simd, b, group);
            z.store(simd, c, group);
            w.store(simd, d, group);
        }
    }
}

/// The butterfly at distance 2^j uses the subspace polynomial obtained by
/// applying x -> x^2 + x exactly j times. Its value at point i is point i >> j.
/// Outside the active range, inverse inputs are zero and forward outputs unused.
#[inline(always)]
pub fn fft<S: Simd, M: Multiply<S>, const INVERSE: bool>(
    simd: S,
    data: &mut [Chunk],
    stride: usize,
    offset: usize,
    active: Range<usize>,
) {
    let levels = (data.len() / stride).trailing_zeros();
    let mut remaining = levels;
    while remaining != 0 {
        // Fuse two layers where the backend has room for all three multipliers.
        let step = remaining.min(M::LAYERS);
        let layer = if INVERSE {
            levels - remaining
        } else {
            remaining - step
        };
        remaining -= step;

        // Include whole butterfly groups at both edges of the active range.
        let span = 1 << (layer + step);
        let groups = active.start / span..active.end.div_ceil(span);
        for (i, part) in data
            .chunks_exact_mut(stride * span)
            .enumerate()
            .take(groups.end)
            .skip(groups.start)
        {
            let point = (offset >> layer) + (i << step);
            if step == 2 {
                four::<S, M, INVERSE>(simd, part, point);
            } else {
                pair::<S, M, INVERSE>(simd, part, point);
            }
        }
    }
}
