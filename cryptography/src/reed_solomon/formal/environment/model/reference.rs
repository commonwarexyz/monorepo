//! The field `GF(2)[x] / GF_POLYNOMIAL`, defined without tables, and the polynomials over it
//! that the additive FFT evaluates.
//!
//! A polynomial over GF(2) of degree below 16 is a `u16` whose bit `i` is the coefficient of
//! `x^i`. Adding two polynomials is XOR.

use super::{
    super::super::super::engine::{
        CANTOR_BASIS, GF_BITS, GF_ORDER, GF_POLYNOMIAL, GfElement,
        tables::{Exp, Log, mul},
    },
    rate::Flags,
    schedule::Received as _,
};

/// Multiplies the polynomial `a` by `x` modulo `GF_POLYNOMIAL`.
pub const fn times_x(a: GfElement) -> GfElement {
    let shifted = (a as usize) << 1;
    if shifted >= GF_ORDER {
        // The product has degree 16: subtract the polynomial once.
        (shifted ^ GF_POLYNOMIAL) as GfElement
    } else {
        shifted as GfElement
    }
}

/// Multiplies the polynomials `a` and `b` modulo `GF_POLYNOMIAL`: the sum of `a * x^i` over the
/// set bits `i` of `b`.
pub const fn polynomial_mul(a: GfElement, b: GfElement) -> GfElement {
    let mut product = 0;
    // `a * x^i` modulo `GF_POLYNOMIAL`.
    let mut shifted = a;
    let mut i = 0;
    while i < GF_BITS {
        if (b >> i) & 1 == 1 {
            product ^= shifted;
        }
        shifted = times_x(shifted);
        i += 1;
    }
    product
}

/// The polynomial of the element with Cantor-basis coordinates `value`: the sum of
/// `CANTOR_BASIS[i]` over the set bits `i` of `value`.
pub const fn cantor_to_polynomial(value: GfElement) -> GfElement {
    let mut polynomial = 0;
    let mut i = 0;
    while i < GF_BITS {
        if (value >> i) & 1 == 1 {
            polynomial ^= CANTOR_BASIS[i];
        }
        i += 1;
    }
    polynomial
}

/// The product of the elements `a` and `b`, by production's `mul`: zero if `b` is zero, which
/// has no logarithm.
pub fn product(a: GfElement, b: GfElement, exp: &Exp, log: &Log) -> GfElement {
    if b == 0 {
        0
    } else {
        mul(a, log[b as usize], exp, log)
    }
}

/// Term `j` of a polynomial in the novel basis at `x`: `coefficient` times the value at `x` of
/// basis polynomial `j`, which is the product of the subspace polynomials of the set bits `i`
/// of `j`. Their values are `x >> i` (`W_eq_shift` in Lean).
pub fn novel_basis_term(
    coefficient: GfElement,
    j: usize,
    x: GfElement,
    exp: &Exp,
    log: &Log,
) -> GfElement {
    let mut term = coefficient;
    let mut i = 0;
    while i < GF_BITS {
        if (j >> i) & 1 == 1 {
            term = product(term, x >> i, exp, log);
        }
        i += 1;
    }
    term
}

/// The value at `x` of the polynomial with the given coefficients in the novel basis: the sum
/// of its terms. Requires at most `GF_ORDER` coefficients.
pub fn novel_basis_eval(
    coefficients: &[GfElement],
    x: GfElement,
    exp: &Exp,
    log: &Log,
) -> GfElement {
    let mut sum = 0;
    let mut j = 0;
    while j < coefficients.len() {
        sum ^= novel_basis_term(coefficients[j], j, x, exp, log);
        j += 1;
    }
    sum
}

/// Whether `coefficients` are those of the high-rate codeword polynomial of the first
/// `original_count` elements of `originals`, in the novel basis.
///
/// The high-rate codeword of the originals is the list of values of one polynomial: recovery
/// element `i` is its value at the point `i` and original `j` its value at the point
/// `chunk_size + j`. The polynomial has degree below `size - chunk_size`, which is what a list
/// of `size - chunk_size` coefficients in the novel basis says, and it is zero at the points
/// from `chunk_size + original_count` up to `size`. These are `size - chunk_size` values, so
/// there is exactly one such polynomial. `chunk_size` and `size` must be the chunk size and the
/// number of decoding points of counts that the high-rate schedules support.
pub fn is_codeword_polynomial_high(
    coefficients: &[GfElement],
    originals: &[GfElement],
    original_count: usize,
    chunk_size: usize,
    size: usize,
    exp: &Exp,
    log: &Log,
) -> bool {
    let mut holds = coefficients.len() == size - chunk_size;
    let mut x = chunk_size;
    while x < size {
        let j = x - chunk_size;
        let expected = if j < original_count { originals[j] } else { 0 };
        if novel_basis_eval(coefficients, x as GfElement, exp, log) != expected {
            holds = false;
        }
        x += 1;
    }
    holds
}

/// The number of shards the high-rate decoder holds: the positions below `recovery_count`,
/// where the recovery shards go, and from `chunk_size` up to `chunk_size + original_count`,
/// where the originals go, that `received` marks.
pub fn received_count_high(
    received: &Flags,
    original_count: usize,
    recovery_count: usize,
    chunk_size: usize,
) -> usize {
    let end = chunk_size + original_count;
    let mut count = 0;
    let mut i = 0;
    while i < end {
        if (i < recovery_count || i >= chunk_size) && received.received(i) {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Whether `coefficients` are those of the low-rate codeword polynomial of the first
/// `original_count` elements of `originals`, in the novel basis.
///
/// The low-rate codeword of the originals is the list of values of one polynomial: original
/// `j` is its value at the point `j` and recovery element `i` its value at the point
/// `chunk_size + i`. The polynomial has degree below `chunk_size`, which is what a list of
/// `chunk_size` coefficients in the novel basis says, and it is zero at the points from
/// `original_count` up to `chunk_size`. These are `chunk_size` values, so there is exactly one
/// such polynomial. `chunk_size` must be the chunk size of counts that the low-rate schedules
/// support.
pub fn is_codeword_polynomial_low(
    coefficients: &[GfElement],
    originals: &[GfElement],
    original_count: usize,
    chunk_size: usize,
    exp: &Exp,
    log: &Log,
) -> bool {
    let mut holds = coefficients.len() == chunk_size;
    let mut x = 0;
    while x < chunk_size {
        let expected = if x < original_count { originals[x] } else { 0 };
        if novel_basis_eval(coefficients, x as GfElement, exp, log) != expected {
            holds = false;
        }
        x += 1;
    }
    holds
}

/// The number of shards the low-rate decoder holds: the positions below `original_count`,
/// where the originals go, and from `chunk_size` up to `chunk_size + recovery_count`, where
/// the recovery shards go, that `received` marks.
pub fn received_count_low(
    received: &Flags,
    original_count: usize,
    recovery_count: usize,
    chunk_size: usize,
) -> usize {
    let end = chunk_size + recovery_count;
    let mut count = 0;
    let mut i = 0;
    while i < end {
        if (i < original_count || i >= chunk_size) && received.received(i) {
            count += 1;
        }
        i += 1;
    }
    count
}
