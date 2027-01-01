//! Additive FFTs and interpolation on the backend selected for the plan.
//!
//! Each butterfly reuses one coefficient across all columns of a shard. GFNI holds
//! a chunk in one register. The portable loop keeps low and high bytes in separate
//! registers, so the transform selects the register type before entering the loop.

use crate::{
    Plan,
    plan::{CHUNK_BYTES, Chunk, Interpolation, Layout},
};
use commonware_simd::{Operation, Simd, X86V4C};
use fft::{derivative, fft, xor};
use multiply::{Gfni, Lookup, Multiply, Register};

mod fft;
mod multiply;
#[cfg(test)]
mod tests;

pub(crate) struct Transform<'a> {
    pub plan: &'a Plan,
    pub data: &'a mut [Chunk],
    pub stride: usize,
}

impl<S: Simd> Operation<S> for Transform<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run::<S, Lookup<S>>(simd);
    }

    #[inline(always)]
    fn wasm(self, simd: S) {
        if self.plan.layout.m != 1 {
            return self.portable(simd);
        }

        // With one parity shard, the XOR of the whole codeword is zero.
        // Encoding and recovery both XOR the available shards.
        let Self { plan, data, stride } = self;
        let (dst, rest) = if let Some(interpolation) = &plan.interpolation {
            // Exclude FFT padding and clear the missing point before reusing it.
            let missing = interpolation.missing[0].point;
            let (left, right) = data[..plan.layout.end() * stride].split_at_mut(missing * stride);
            let (dst, right) = right.split_at_mut(stride);
            dst.fill([0; CHUNK_BYTES]);
            xor_blocks(simd, dst, left);
            (dst, right)
        } else {
            // Accumulate parity in the first original shard.
            data.split_at_mut(stride)
        };
        xor_blocks(simd, dst, rest);
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        self.run::<S, Gfni<S>>(simd);
    }
}

impl Transform<'_> {
    #[inline(always)]
    fn run<S: Simd, M: Multiply<S>>(self, simd: S) {
        let Self { plan, data, stride } = self;
        let layout = plan.layout;
        if let Some(interpolation) = &plan.interpolation {
            interpolate::<S, M>(simd, data, stride, layout.end(), interpolation);
        } else {
            encode::<S, M>(simd, data, stride, layout);
        }
    }
}

fn xor_blocks<S: Simd>(simd: S, dst: &mut [Chunk], blocks: &[Chunk]) {
    for block in blocks.chunks_exact(dst.len()) {
        xor(simd, dst, block);
    }
}

/// Interpolate the originals and evaluate the polynomial on the parity blocks.
#[inline(always)]
fn encode<S: Simd, M: Multiply<S>>(simd: S, data: &mut [Chunk], stride: usize, layout: Layout) {
    let Layout { k, m, block, .. } = layout;
    let width = block * stride;
    if layout.high {
        // Multiple original blocks can feed one parity block. Pad the last block with zeros.
        data[k * stride..].fill([0; CHUNK_BYTES]);
        for (i, part) in data.chunks_exact_mut(width).enumerate() {
            fft::<S, M, true>(
                simd,
                part,
                stride,
                (i + 1) * block,
                0..(k - i * block).min(block),
            );
        }

        // All blocks, including parity, sum to zero in coefficient form.
        // XOR the original blocks to obtain the parity coefficients.
        let (first, rest) = data.split_at_mut(width);
        for part in rest.chunks_exact(width) {
            xor(simd, first, part);
        }
        fft::<S, M, false>(simd, first, stride, 0, 0..m);
        return;
    }

    // Interpolate the zero-padded originals once. The other blocks evaluate
    // the same polynomial on disjoint cosets.
    data[k * stride..width].fill([0; CHUNK_BYTES]);
    fft::<S, M, true>(simd, &mut data[..width], stride, 0, 0..k);
    for start in (width..data.len()).step_by(width) {
        data.copy_within(..width, start);
    }

    // Skip unused recovery positions in a partial final block.
    for (i, part) in data.chunks_exact_mut(width).enumerate() {
        let offset = (i + 1) * block;
        fft::<S, M, false>(simd, part, stride, offset, 0..(m - i * block).min(block));
    }
}

/// For a block with vanishing polynomial S, the Lagrange basis at x is
/// S(y) / (y + x). At a missing point in the block its derivative gives
/// 1 / (y + x). Elsewhere the plan divides out S(y) in the output scale.
#[inline(always)]
fn interpolate<S: Simd, M: Multiply<S>>(
    simd: S,
    data: &mut [Chunk],
    stride: usize,
    end: usize,
    plan: &Interpolation,
) {
    // Interpolate once on the block containing the inputs.
    let block = plan.weights.len();
    let width = block * stride;
    let start = plan.start * stride;
    let source = &mut data[start..start + width];
    for (shard, &weight) in source.chunks_exact_mut(stride).zip(&plan.weights) {
        if weight == 0 {
            shard.fill([0; CHUNK_BYTES]);
        } else {
            scale::<S, M>(simd, shard, weight);
        }
    }
    fft::<S, M, true>(simd, source, stride, plan.start, plan.active.clone());

    // Copy the coefficients before the in-place transforms overwrite them.
    for dest in (0..data.len()).step_by(width) {
        if dest != start {
            data.copy_within(start..start + width, dest);
        }
    }

    // Only the input block needs the derivative. Skip it entirely when every point is known.
    for (i, part) in data.chunks_exact_mut(width).enumerate() {
        let offset = i * block;
        if offset == plan.start {
            if plan.inputs.len() == block {
                continue;
            }
            derivative(simd, part, stride);
        }
        fft::<S, M, false>(simd, part, stride, offset, 0..block.min(end - offset));
    }

    // Restore the codeword scale at each missing position.
    for output in &plan.missing {
        scale::<S, M>(
            simd,
            &mut data[output.point * stride..][..stride],
            output.factor,
        );
    }
}

#[inline(always)]
fn scale<S: Simd, M: Multiply<S>>(simd: S, shard: &mut [Chunk], point: u16) {
    if point == 1 {
        return;
    }
    let factor = M::new(simd, usize::from(point));
    for block in shard {
        for group in 0..M::Value::GROUPS {
            let x = M::Value::load(simd, block, group);
            factor
                .mul_add(simd, M::Value::zero(simd), x)
                .store(simd, block, group);
        }
    }
}
