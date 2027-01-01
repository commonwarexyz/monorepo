//! Scalar field arithmetic for planning transforms and building SIMD tables.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

/// The Cantor basis satisfies `b[0] = 1` and `b[i + 1]^2 + b[i + 1] = b[i]`.
/// Applying `x^2 + x` therefore shifts the point index right by one bit.
const BASIS: [u16; 16] = [
    0x0001, 0xacca, 0x3c0e, 0x163e, 0xc582, 0xed2e, 0x914c, 0x4012, 0x6c98, 0x10d8, 0x6a72, 0xb900,
    0xfdb8, 0xfb34, 0xff38, 0x991e,
];

/// Number of field points, including zero.
pub const ORDER: usize = 1 << 16;

struct Tables {
    log: [u16; ORDER],
    exp: [u16; ORDER],
}

static TABLES: Tables = {
    // Enumerate the nonzero polynomial elements by powers of a generator.
    let mut powers = [0; ORDER];
    let mut x = 1;
    let mut i = 0;
    while i < ORDER - 1 {
        powers[x] = i as u16;
        x <<= 1;
        if x >= ORDER {
            x ^= 0x1002d;
        }
        i += 1;
    }

    // Consecutive Gray codes differ in one bit, so each step adds just one basis vector.
    // Leaving log[0] at zero omits the self factor from products of point differences.
    let mut log = [0; ORDER];
    let mut exp = [0; ORDER];
    let mut point = 0;
    i = 1;
    while i < ORDER {
        point ^= BASIS[i.trailing_zeros() as usize];
        let index = i ^ (i >> 1);
        let exponent = powers[point as usize];
        log[index] = exponent;
        exp[exponent as usize] = index as u16;
        i += 1;
    }

    // The reciprocal of one uses exponent ORDER - 1, equivalent to zero.
    exp[ORDER - 1] = 1;
    Tables { log, exp }
};

/// Products of basis vectors generate every binary multiplication matrix by linearity.
pub const fn basis_product(i: usize, j: usize) -> u16 {
    let x = TABLES.log[1 << i] as usize;
    let y = TABLES.log[1 << j] as usize;
    TABLES.exp[(x + y) % (ORDER - 1)]
}

/// Walsh-Hadamard transform for convolution under XOR.
fn walsh(values: &mut [i64]) {
    let mut width = 1;
    while width < values.len() {
        for group in values.chunks_exact_mut(2 * width) {
            let (a, b) = group.split_at_mut(width);
            for (x, y) in a.iter_mut().zip(b) {
                (*x, *y) = (*x + *y, *x - *y);
            }
        }
        width *= 2;
    }
}

/// Evaluate the product of point differences at every position, omitting self factors.
/// Inputs and fixed zeros add factors. Negative multiplicities divide them out.
///
/// ```text
/// log(product[i]) = sum_j multiplicity[j] * log[i XOR j]
/// ```
pub fn products(mut multiplicity: Vec<i64>) -> Vec<u16> {
    // The power-of-two domain contains every XOR of two point indices in it.
    let n = multiplicity.len();
    let modulus = (ORDER - 1) as i64;
    let mut kernel: Vec<_> = TABLES.log[..n].iter().copied().map(i64::from).collect();

    // Each transform sums at most 65536 entries. Reduce the pointwise products
    // before the inverse transform so even the largest domain fits in i64.
    walsh(&mut multiplicity);
    walsh(&mut kernel);
    for (value, weight) in multiplicity.iter_mut().zip(kernel) {
        *value = (*value * weight) % modulus;
    }
    walsh(&mut multiplicity);

    // Undo the Walsh scale. Since n divides ORDER, n * (ORDER / n) is 1 modulo ORDER - 1.
    let inverse = (ORDER / n) as i64;
    multiplicity
        .into_iter()
        .map(|v| {
            let exponent = (v * inverse).rem_euclid(modulus);
            TABLES.exp[exponent as usize]
        })
        .collect()
}

pub fn reciprocal(value: u16) -> u16 {
    TABLES.exp[ORDER - 1 - usize::from(TABLES.log[usize::from(value)])]
}
