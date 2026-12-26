//! Schedules of the FFT, the IFFT and the formal derivative, over shard indices.
//!
//! The functions of this file decide which shards are combined, with which coefficients of the
//! skew table and in which order. They reach the shards only through [`ShardXor`],
//! [`Butterflies`] and [`Quads`], which [`super::elements`] implements on one field element per
//! shard. They are a model of the transforms of the `Scalar` engine and of
//! `utils::formal_derivative`, which do not call them.
use super::super::super::super::engine::{GF_MODULUS, GfElement, tables::Skew};

/// XOR operations on ranges of an array of shards of equal length, addressed by shard index.
///
/// Every method may panic if an index is out of bounds.
pub(crate) trait ShardXor {
    /// Returns the number of shards.
    fn shard_count(&self) -> usize;

    /// `data[x..x + count] ^= data[y..y + count]`, for ranges that do not overlap.
    fn xor_within(&mut self, x: usize, y: usize, count: usize);

    /// With `a`, `b`, `c` and `d` the shards `base..base + 4`: `a ^= b ^ c`, then `b ^= d`
    /// and `c ^= d`.
    fn xor_leaf(&mut self, base: usize);
}

/// Butterflies on an array of shards of equal length, addressed by shard index.
///
/// `log_m` is the logarithm of the multiplier `m`, so `0` and `GF_MODULUS` both multiply by
/// one. The skew table stores a zero coefficient as `GF_MODULUS`: the schedules replace that
/// butterfly by [`Butterflies::xor`] and never pass it to a butterfly.
///
/// Every method may panic if an index is out of bounds.
pub(crate) trait Butterflies {
    /// `data[x] ^= data[y]`, for `x != y`.
    fn xor(&mut self, x: usize, y: usize);

    /// `data[x] ^= data[y] * m`, then `data[y] ^= data[x]`, for `x < y`.
    fn fft_butterfly(&mut self, x: usize, y: usize, log_m: GfElement);

    /// `data[y] ^= data[x]`, then `data[x] ^= data[y] * m`, for `x < y`.
    fn ifft_butterfly(&mut self, x: usize, y: usize, log_m: GfElement);
}

/// Two butterfly layers on four shards of an array, borrowed together.
///
/// An implementation runs [`fft_two_layers`] and [`ifft_two_layers`] either on the whole array
/// with the same arguments, or on a view of the four shards `pos + k * dist` as shards `0..4`
/// at distance `1`. Both combine the same shards in the same order.
pub(crate) trait Quads: Butterflies {
    /// Applies [`fft_two_layers`] to shards `pos`, `pos + dist`, `pos + 2 * dist`, and
    /// `pos + 3 * dist`.
    fn fft_quad(
        &mut self,
        pos: usize,
        dist: usize,
        log_m01: GfElement,
        log_m23: GfElement,
        log_m02: GfElement,
    );

    /// Applies [`ifft_two_layers`] to shards `pos`, `pos + dist`, `pos + 2 * dist`, and
    /// `pos + 3 * dist`.
    fn ifft_quad(
        &mut self,
        pos: usize,
        dist: usize,
        log_m01: GfElement,
        log_m23: GfElement,
        log_m02: GfElement,
    );
}

/// Applies two FFT layers to shards `pos`, `pos + dist`, `pos + 2 * dist`, and
/// `pos + 3 * dist`.
///
/// A `GF_MODULUS` coefficient encodes zero, so its butterfly reduces to an XOR.
#[inline(always)]
pub(crate) fn fft_two_layers<S: Butterflies>(
    shards: &mut S,
    pos: usize,
    dist: usize,
    log_m01: GfElement,
    log_m23: GfElement,
    log_m02: GfElement,
) {
    let s0 = pos;
    let s1 = s0 + dist;
    let s2 = s1 + dist;
    let s3 = s2 + dist;

    // First layer: (s0, s2) and (s1, s3).
    if log_m02 == GF_MODULUS {
        shards.xor(s2, s0);
        shards.xor(s3, s1);
    } else {
        shards.fft_butterfly(s0, s2, log_m02);
        shards.fft_butterfly(s1, s3, log_m02);
    }

    // Second layer: (s0, s1) and (s2, s3).
    if log_m01 == GF_MODULUS {
        shards.xor(s1, s0);
    } else {
        shards.fft_butterfly(s0, s1, log_m01);
    }
    if log_m23 == GF_MODULUS {
        shards.xor(s3, s2);
    } else {
        shards.fft_butterfly(s2, s3, log_m23);
    }
}

/// Applies the FFT layers at distances `size / 2` down to `2` or `1`, two per pass.
///
/// Returns `2` if the layer at distance `1` remains, which happens when `log2(size)` is odd.
#[inline(always)]
fn fft_passes<S: Quads>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    size: usize,
    truncated_size: usize,
    skew_delta: usize,
) -> usize {
    let mut dist4 = size;
    let mut dist = size >> 2;
    while dist != 0 {
        let mut r = 0;
        while r < truncated_size {
            let base = r + dist + skew_delta - 1;

            let log_m01 = skew[base];
            let log_m02 = skew[base + dist];
            let log_m23 = skew[base + dist * 2];

            let mut i = r;
            while i < r + dist {
                shards.fft_quad(pos + i, dist, log_m01, log_m23, log_m02);
                i += 1;
            }

            r += dist4;
        }
        dist4 = dist;
        dist >>= 2;
    }
    dist4
}

/// Applies the FFT layer at distance `1`.
#[inline(always)]
fn fft_last_layer<S: Butterflies>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    truncated_size: usize,
    skew_delta: usize,
) {
    let mut r = 0;
    while r < truncated_size {
        let log_m = skew[r + skew_delta];
        let x = pos + r;

        if log_m == GF_MODULUS {
            shards.xor(x + 1, x);
        } else {
            shards.fft_butterfly(x, x + 1, log_m);
        }

        r += 2;
    }
}

/// In-place FFT of shards `pos..pos + size`, as specified by [`Engine::fft`], with two butterfly
/// layers per pass.
///
/// The caller checks the preconditions of [`Engine::fft`].
///
/// [`Engine::fft`]: crate::reed_solomon::engine::Engine::fft
#[inline(always)]
pub(crate) fn fft<S: Quads>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    size: usize,
    truncated_size: usize,
    skew_delta: usize,
) {
    let dist4 = fft_passes(shards, skew, pos, size, truncated_size, skew_delta);

    // An odd log2(size) leaves one final layer.
    if dist4 == 2 {
        fft_last_layer(shards, skew, pos, truncated_size, skew_delta);
    }
}

/// Applies two IFFT layers to shards `pos`, `pos + dist`, `pos + 2 * dist`, and
/// `pos + 3 * dist`.
///
/// A `GF_MODULUS` coefficient encodes zero, so its butterfly reduces to an XOR.
#[inline(always)]
pub(crate) fn ifft_two_layers<S: Butterflies>(
    shards: &mut S,
    pos: usize,
    dist: usize,
    log_m01: GfElement,
    log_m23: GfElement,
    log_m02: GfElement,
) {
    let s0 = pos;
    let s1 = s0 + dist;
    let s2 = s1 + dist;
    let s3 = s2 + dist;

    // First layer: (s0, s1) and (s2, s3).
    if log_m01 == GF_MODULUS {
        shards.xor(s1, s0);
    } else {
        shards.ifft_butterfly(s0, s1, log_m01);
    }
    if log_m23 == GF_MODULUS {
        shards.xor(s3, s2);
    } else {
        shards.ifft_butterfly(s2, s3, log_m23);
    }

    // Second layer: (s0, s2) and (s1, s3).
    if log_m02 == GF_MODULUS {
        shards.xor(s2, s0);
        shards.xor(s3, s1);
    } else {
        shards.ifft_butterfly(s0, s2, log_m02);
        shards.ifft_butterfly(s1, s3, log_m02);
    }
}

/// Applies the IFFT layers at distances `1` up to `size / 2` or `size / 4`, two per pass.
///
/// Returns the distance of the first layer that was not applied: `size / 2` if `log2(size)`
/// is odd and `size` otherwise.
#[inline(always)]
fn ifft_passes<S: Quads>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    size: usize,
    truncated_size: usize,
    skew_delta: usize,
) -> usize {
    let mut dist = 1;
    let mut dist4 = 4;
    while dist4 <= size {
        let mut r = 0;
        while r < truncated_size {
            let base = r + dist + skew_delta - 1;

            let log_m01 = skew[base];
            let log_m02 = skew[base + dist];
            let log_m23 = skew[base + dist * 2];

            let mut i = r;
            while i < r + dist {
                shards.ifft_quad(pos + i, dist, log_m01, log_m23, log_m02);
                i += 1;
            }

            r += dist4;
        }
        dist = dist4;
        dist4 <<= 2;
    }
    dist
}

/// Applies the IFFT layer at distance `dist` to shards `pos..pos + 2 * dist`.
#[inline(always)]
fn ifft_last_layer<S: Butterflies + ShardXor>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    dist: usize,
    skew_delta: usize,
) {
    let log_m = skew[dist + skew_delta - 1];
    if log_m == GF_MODULUS {
        shards.xor_within(pos + dist, pos, dist);
    } else {
        let mut i = 0;
        while i < dist {
            shards.ifft_butterfly(pos + i, pos + i + dist, log_m);
            i += 1;
        }
    }
}

/// In-place IFFT of shards `pos..pos + size`, as specified by [`Engine::ifft`], with two
/// butterfly layers per pass.
///
/// The caller checks the preconditions of [`Engine::ifft`].
///
/// [`Engine::ifft`]: crate::reed_solomon::engine::Engine::ifft
#[inline(always)]
pub(crate) fn ifft<S: Quads + ShardXor>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    size: usize,
    truncated_size: usize,
    skew_delta: usize,
) {
    let dist = ifft_passes(shards, skew, pos, size, truncated_size, skew_delta);

    // An odd log2(size) leaves one final layer.
    if dist < size {
        ifft_last_layer(shards, skew, pos, dist, skew_delta);
    }
}

/// In-place FFT of shards `pos..pos + size`, as specified by [`Engine::fft`], one butterfly
/// layer at a time.
///
/// The caller checks the preconditions of [`Engine::fft`].
///
/// [`Engine::fft`]: crate::reed_solomon::engine::Engine::fft
#[inline(always)]
#[cfg(test)]
pub(crate) fn fft_radix2<S: Butterflies>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    size: usize,
    truncated_size: usize,
    skew_delta: usize,
) {
    let mut dist = size / 2;
    while dist > 0 {
        let mut r = 0;
        while r < truncated_size {
            let log_m = skew[r + dist + skew_delta - 1];
            let mut i = r;
            while i < r + dist {
                let x = pos + i;
                if log_m == GF_MODULUS {
                    shards.xor(x + dist, x);
                } else {
                    shards.fft_butterfly(x, x + dist, log_m);
                }
                i += 1;
            }
            r += dist * 2;
        }
        dist /= 2;
    }
}

/// In-place IFFT of shards `pos..pos + size`, as specified by [`Engine::ifft`], one butterfly
/// layer at a time.
///
/// The caller checks the preconditions of [`Engine::ifft`].
///
/// [`Engine::ifft`]: crate::reed_solomon::engine::Engine::ifft
#[inline(always)]
#[cfg(test)]
pub(crate) fn ifft_radix2<S: Butterflies>(
    shards: &mut S,
    skew: &Skew,
    pos: usize,
    size: usize,
    truncated_size: usize,
    skew_delta: usize,
) {
    let mut dist = 1;
    while dist < size {
        let mut r = 0;
        while r < truncated_size {
            let log_m = skew[r + dist + skew_delta - 1];
            let mut i = r;
            while i < r + dist {
                let x = pos + i;
                if log_m == GF_MODULUS {
                    shards.xor(x + dist, x);
                } else {
                    shards.ifft_butterfly(x, x + dist, log_m);
                }
                i += 1;
            }
            r += dist * 2;
        }
        dist *= 2;
    }
}

/// Runs pass `i` of the formal derivative: `data[i - w..i] ^= data[i..i + w]`, clamped at the
/// number of shards, where `w` is the lowest set bit of `i`.
///
/// `i` must be in `1..shards.shard_count()`.
#[inline(always)]
fn derivative_pass<S: ShardXor>(shards: &mut S, i: usize) {
    let width = i & !(i - 1);
    let rest = shards.shard_count() - i;
    let count = if width < rest { width } else { rest };
    shards.xor_within(i - width, i, count);
}

/// Runs passes `start.max(1)..end` of the formal derivative, one block of four shards at a
/// time. `start` and `end` must be multiples of four.
#[inline(always)]
fn derivative_blocks<S: ShardXor>(shards: &mut S, start: usize, end: usize) {
    let mut base = start;
    while base < end {
        // The pass at `base` reads the whole block, so it runs before the block's leaf passes.
        if base != 0 {
            derivative_pass(shards, base);
        }

        // Leaf passes `base + 1..base + 4` give `a ^= b ^ c`, `b ^= d`, and `c ^= d`.
        shards.xor_leaf(base);

        base += 4;
    }
}

/// Runs passes `start..shards.shard_count()` of the formal derivative. `start` must not be zero.
#[inline(always)]
fn derivative_passes<S: ShardXor>(shards: &mut S, start: usize) {
    let end = shards.shard_count();
    let mut i = start;
    while i < end {
        derivative_pass(shards, i);
        i += 1;
    }
}

/// Runs passes `start.max(1)..shards.shard_count()` of the formal derivative, in place.
///
/// The reference schedule runs `data[i - w..i] ^= data[i..i + w]` for each `i` in
/// `1..shards.shard_count()` in ascending order, where `w = 1 << i.trailing_zeros()`. Pass `i`
/// reads only shards at or above `i`, which no earlier pass writes. So output `k` is input `k`
/// XOR input `k + 2^b` for each clear bit `b` of `k` with `k + 2^b` below the shard count.
/// Clamping each pass at the shard count matches zero-extending the shards to a power of two,
/// so any shard count is accepted.
///
/// Passes with `w` below four stay inside one aligned block of four shards, so each block
/// computes them together from its loaded inputs. The pass at `i = base` reads the whole
/// block, so it runs before the block's leaf passes. Shards after the last full block of four
/// take the reference passes.
///
/// `start` must be a multiple of four no larger than the shard count. The caller has run the
/// passes below it.
#[inline(always)]
pub(crate) fn formal_derivative<S: ShardXor>(shards: &mut S, start: usize) {
    let fused4_end = shards.shard_count() / 4 * 4;
    derivative_blocks(shards, start, fused4_end);

    // There is no pass at 0.
    derivative_passes(shards, if fused4_end == 0 { 1 } else { fused4_end });
}
