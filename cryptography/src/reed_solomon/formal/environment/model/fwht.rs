//! The Walsh transform's uses, written with loops over indices: the convolution that the erasure
//! locators run and the generation of its kernels. The transform itself is production's.

use super::super::super::super::engine::{
    GF_BITS, GfElement, fwht_for_formal as fwht, tables::Log, utils::add_mod,
};

/// Returns `a * b` modulo `GF_MODULUS`, allowing both 0 and 65535 to represent zero.
fn mul_mod(a: GfElement, b: GfElement) -> GfElement {
    let product = a as u32 * b as u32;
    add_mod(product as GfElement, (product >> GF_BITS) as GfElement)
}

/// Multiplies each entry of `data` by the entry of `kernel` at the same position, modulo
/// `GF_MODULUS`, over the positions both have.
fn scale(data: &mut [GfElement], kernel: &[GfElement]) {
    let count = if data.len() < kernel.len() {
        data.len()
    } else {
        kernel.len()
    };
    let mut i = 0;
    while i < count {
        data[i] = mul_mod(data[i], kernel[i]);
        i += 1;
    }
}

/// Transforms `data`, multiplies it pointwise by `kernel` and transforms it again.
///
/// When `kernel` is the transform of a table `t`, entry `i` of the result is `data.len()` times
/// the sum over `j` of `data[j] * t[i ^ j]`, modulo `GF_MODULUS`. Entries at and after
/// `truncated_size` must be zero.
///
/// # Panics
///
/// If `data.len()` is not a power of two no larger than `GF_ORDER`, or
/// `truncated_size > data.len()`.
pub(crate) fn convolve(data: &mut [GfElement], truncated_size: usize, kernel: &[GfElement]) {
    fwht(data, truncated_size);
    scale(data, kernel);
    fwht(data, data.len());
}

/// Returns `log2(n)` for a power of two `n`.
fn log2(n: usize) -> u32 {
    let mut shift = 0;
    let mut rest = n;
    while rest > 1 {
        rest >>= 1;
        shift += 1;
    }
    shift
}

/// Copies the first `kernel.len()` entries of `log` to `kernel`.
fn copy_logarithms(kernel: &mut [GfElement], log: &Log) {
    let mut i = 0;
    while i < kernel.len() {
        kernel[i] = log[i];
        i += 1;
    }
}

/// Rotates every entry of `kernel` right by `shift` bits.
fn rotate_entries(kernel: &mut [GfElement], shift: u32) {
    let mut i = 0;
    while i < kernel.len() {
        kernel[i] = kernel[i].rotate_right(shift);
        i += 1;
    }
}

/// Writes the kernel with which [`convolve`] sums logarithms over `n = kernel.len()`
/// positions: the transform of `log[..n]` with entry zero replaced by zero, scaled by `n^-1`
/// modulo `GF_MODULUS`.
///
/// The unnormalized transform applied twice multiplies by `n`, so with this kernel entry `i`
/// of [`convolve`] is the sum over `j != i` of `data[j] * log[i ^ j]`. Multiplying by `2^j`
/// modulo `2^16 - 1` rotates left by `j` bits, so the scale is a right rotation by `log2(n)`.
/// `GF_ORDER` is one modulo `GF_MODULUS` and needs none.
///
/// # Panics
///
/// If `kernel.len()` is not a power of two no larger than `GF_ORDER`.
pub(crate) fn fill_log_walsh(kernel: &mut [GfElement], log: &Log) {
    copy_logarithms(kernel, log);
    kernel[0] = 0;
    fwht(kernel, kernel.len());

    let shift = log2(kernel.len());
    if shift < GF_BITS as u32 {
        rotate_entries(kernel, shift);
    }
}

/// Builds the Walsh kernel of the first `n` positions with [`fill_log_walsh`].
///
/// # Panics
///
/// If `n` is not a power of two no larger than `GF_ORDER`.
pub(crate) fn new_log_walsh(n: usize, log: &Log) -> Vec<GfElement> {
    let mut kernel = vec![0; n];
    fill_log_walsh(&mut kernel, log);
    kernel
}
