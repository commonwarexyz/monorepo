//! Generators of production's tables, written with loops over indices, and the multiplication of a
//! chunk by them.
//!
//! `new_exp_log` and `new_skew` build what `tables::get_exp_log` and `tables::get_skew` hold,
//! [`mul16_entry`] one entry of `tables::get_mul16`, and [`mul16_chunk`] and [`mul16_add_chunk`]
//! do to a chunk what the `Scalar` engine does.

use super::super::super::super::engine::{
    CANTOR_BASIS, GF_BITS, GF_MODULUS, GF_ORDER, GF_POLYNOMIAL, GfElement, SHARD_CHUNK_BYTES,
    tables::{Exp, ExpLog, Log, Skew, mul},
    utils,
};

/// Multiplication lookups of one multiplier for the `Scalar` engine.
///
/// Entry `[i][x]` is the product of `x << (4 * i)` and the multiplier.
pub type Mul16Entry = [[GfElement; 16]; 4];

/// Element `i` of a chunk: its low byte is byte `i` and its high byte is byte
/// `i + SHARD_CHUNK_BYTES / 2`.
pub(crate) const fn element(chunk: &[u8; SHARD_CHUNK_BYTES], i: usize) -> GfElement {
    chunk[i] as GfElement | ((chunk[i + SHARD_CHUNK_BYTES / 2] as GfElement) << 8)
}

/// Writes to `exp` the discrete logarithm of every polynomial: `exp[x^i mod GF_POLYNOMIAL] = i`
/// for `i` in `0..GF_MODULUS`, from a linear-feedback shift register, and `GF_MODULUS` for zero.
fn fill_polynomial_logarithms(exp: &mut Exp) {
    let mut state = 1;
    let mut i = 0;
    while i < GF_MODULUS {
        exp[state] = i;
        state <<= 1;
        if state >= GF_ORDER {
            state ^= GF_POLYNOMIAL;
        }
        i += 1;
    }
    exp[0] = GF_MODULUS;
}

/// Writes to `log` the polynomial of every element: the XOR of `CANTOR_BASIS[i]` over the set
/// bits `i` of its index.
fn fill_cantor_polynomials(log: &mut Log) {
    log[0] = 0;
    let mut i = 0;
    while i < GF_BITS {
        let basis = CANTOR_BASIS[i];
        let width = 1usize << i;
        let mut j = 0;
        while j < width {
            log[j + width] = log[j] ^ basis;
            j += 1;
        }
        i += 1;
    }
}

/// Replaces each polynomial in `log` by its logarithm in `exp`.
fn fill_logarithms(exp: &Exp, log: &mut Log) {
    let mut i = 0;
    while i < GF_ORDER {
        let polynomial = log[i];
        log[i] = exp[polynomial as usize];
        i += 1;
    }
}

/// Overwrites `exp` with the inverse of `log`.
fn fill_exponentials(exp: &mut Exp, log: &Log) {
    let mut i = 0;
    while i < GF_ORDER {
        exp[log[i] as usize] = i as GfElement;
        i += 1;
    }
    exp[GF_MODULUS as usize] = exp[0];
}

/// Fills the [`Exp`] and [`Log`] tables for elements expressed in the [`CANTOR_BASIS`].
///
/// Every entry of both tables is overwritten.
pub(crate) fn fill_exp_log(exp: &mut Exp, log: &mut Log) {
    // Generate the LFSR table.
    fill_polynomial_logarithms(exp);

    // Convert to the Cantor basis.
    fill_cantor_polynomials(log);
    fill_logarithms(exp, log);
    fill_exponentials(exp, log);
}

/// Builds the [`Exp`] and [`Log`] tables for elements expressed in the [`CANTOR_BASIS`].
pub(crate) fn new_exp_log() -> ExpLog {
    let mut exp = Box::new([0; GF_ORDER]);
    let mut log = Box::new([0; GF_ORDER]);
    fill_exp_log(&mut exp, &mut log);
    ExpLog { exp, log }
}

/// Builds the [`Mul16Entry`] of the element with logarithm `log_m` from [`Exp`] and [`Log`].
pub(crate) fn mul16_entry(log_m: GfElement, exp: &Exp, log: &Log) -> Mul16Entry {
    let mut lut = [[0; 16]; 4];
    let mut i = 0;
    while i < 16 {
        lut[0][i] = mul(i as GfElement, log_m, exp, log);
        lut[1][i] = mul((i << 4) as GfElement, log_m, exp, log);
        lut[2][i] = mul((i << 8) as GfElement, log_m, exp, log);
        lut[3][i] = mul((i << 12) as GfElement, log_m, exp, log);
        i += 1;
    }
    lut
}

/// Writes to `basis` the elements of the Cantor basis after the first: entry `i` is
/// `1 << (i + 1)`.
fn fill_skew_basis(basis: &mut [GfElement; GF_BITS - 1]) {
    let mut i = 0;
    while i < GF_BITS - 1 {
        basis[i] = 1 << (i + 1);
        i += 1;
    }
}

/// Writes to `skew` the coefficients of layer `m`, as elements: entry `j + 2^m - 1`, for `j` a
/// multiple of `2^(m + 1)`, is the XOR of `basis[i]` over the set bits `i + 1` of `j`.
fn fill_skew_layer(skew: &mut Skew, basis: &[GfElement; GF_BITS - 1], m: usize) {
    let step: usize = 1 << (m + 1);

    skew[(1 << m) - 1] = 0;

    let mut i = m;
    while i < GF_BITS - 1 {
        let s: usize = 1 << (i + 1);
        let mut j = (1 << m) - 1;
        while j < s {
            skew[j + s] = skew[j] ^ basis[i];
            j += step;
        }
        i += 1;
    }
}

/// Replaces each `basis[i]` after entry `m` by `basis[i] * (basis[i] + 1)`, divided by the same
/// product for `basis[m]`. Entry `m` is left holding the logarithm of that divisor's inverse.
fn advance_skew_basis(basis: &mut [GfElement; GF_BITS - 1], m: usize, exp: &Exp, log: &Log) {
    let product = mul(basis[m], log[(basis[m] ^ 1) as usize], exp, log);
    basis[m] = GF_MODULUS - log[product as usize];

    let mut i = m + 1;
    while i < GF_BITS - 1 {
        let sum = utils::add_mod(log[(basis[i] ^ 1) as usize], basis[m]);
        basis[i] = mul(basis[i], sum, exp, log);
        i += 1;
    }
}

/// Replaces each element in `skew` by its logarithm.
fn fill_skew_logarithms(skew: &mut Skew, log: &Log) {
    let mut i = 0;
    while i < GF_MODULUS as usize {
        let element = skew[i];
        skew[i] = log[element as usize];
        i += 1;
    }
}

/// Fills [`Skew`], the logarithms of the FFT butterfly coefficients, from [`Exp`] and [`Log`].
///
/// A zero coefficient is stored as `GF_MODULUS`, the logarithm [`Log`] assigns to zero. Entry
/// `GF_ORDER / 2 - 1` is only read, so `skew` must start zeroed.
pub(crate) fn fill_skew(skew: &mut Skew, exp: &Exp, log: &Log) {
    let mut basis = [0; GF_BITS - 1];
    fill_skew_basis(&mut basis);

    let mut m = 0;
    while m < GF_BITS - 1 {
        fill_skew_layer(skew, &basis, m);
        advance_skew_basis(&mut basis, m, exp, log);
        m += 1;
    }

    fill_skew_logarithms(skew, log);
}

/// Builds [`Skew`] from [`Exp`] and [`Log`].
pub(crate) fn new_skew(exp: &Exp, log: &Log) -> Box<Skew> {
    let mut skew = Box::new([0; GF_MODULUS as usize]);
    fill_skew(&mut skew, exp, log);
    skew
}

/// Multiplies the element with low byte `lo` and high byte `hi` by the multiplier of `lut`,
/// with one lookup per nibble.
pub(crate) fn mul16(lut: &Mul16Entry, lo: u8, hi: u8) -> GfElement {
    lut[0][(lo & 15) as usize]
        ^ lut[1][(lo >> 4) as usize]
        ^ lut[2][(hi & 15) as usize]
        ^ lut[3][(hi >> 4) as usize]
}

/// Multiplies every element of the chunk `x` by the multiplier of `lut`.
pub(crate) fn mul16_chunk(lut: &Mul16Entry, x: &mut [u8; SHARD_CHUNK_BYTES]) {
    let mut i = 0;
    while i < SHARD_CHUNK_BYTES / 2 {
        let prod = mul16(lut, x[i], x[i + SHARD_CHUNK_BYTES / 2]);
        x[i] = prod as u8;
        x[i + SHARD_CHUNK_BYTES / 2] = (prod >> 8) as u8;
        i += 1;
    }
}

/// Adds to every element of the chunk `x` the product of the element of `y` at the same position
/// and the multiplier of `lut`.
pub(crate) fn mul16_add_chunk(
    lut: &Mul16Entry,
    x: &mut [u8; SHARD_CHUNK_BYTES],
    y: &[u8; SHARD_CHUNK_BYTES],
) {
    let mut i = 0;
    while i < SHARD_CHUNK_BYTES / 2 {
        let prod = mul16(lut, y[i], y[i + SHARD_CHUNK_BYTES / 2]);
        x[i] ^= prod as u8;
        x[i + SHARD_CHUNK_BYTES / 2] ^= (prod >> 8) as u8;
        i += 1;
    }
}
