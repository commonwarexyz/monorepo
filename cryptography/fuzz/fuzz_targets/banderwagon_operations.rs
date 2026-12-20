#![no_main]

//! Runs one operation on the Banderwagon scalar field `F` and group `G`, and on the in-circuit
//! gadgets of `G`. Each operation is checked against what the types promise:
//! - `F` follows the field laws of the shared algebra suite, decodes exactly the canonical
//!   integers below its modulus, and its bits are the bits of its encoding;
//! - `x -> x * generator` maps `F` onto `G` one to one, so the group law, scaling, doubling,
//!   negation and multi-scalar multiplication of points follow the field operations on their
//!   scalars, and equality of points is equality of scalars;
//! - a point decodes only from a canonical field element, re-encodes to the same bytes, and
//!   two representations of one point encode alike;
//! - hashing to the group is deterministic and lands on points that decode back to themselves;
//! - an in-circuit scalar multiplication is satisfied exactly by the product the native group
//!   computes, and its squared abscissa equals the native one.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::{
    banderwagon::{F, G, GVar},
    bls12381::primitives::group::Scalar,
    zk::circuit::{BoolVar, Var, build_with_values},
};
use commonware_math::algebra::{Additive, CryptoGroup, HashToGroup, Ring, Space, test_suites};
use commonware_parallel::Sequential;
use commonware_utils::FuzzRng;
use core::cmp::Ordering;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;

/// Bytes the operation is drawn from: the field suite takes the most, ten scalars of 32 bytes.
/// A longer input is cut to this length.
const STREAM_LEN: usize = 512;

const MAX_HASH_INPUT: usize = 64;

/// Bits of the scalar the many-base gadget selects at a time.
const WINDOW: usize = 2;

/// Bits of `F` that `F::bits` returns: the width of the modulus.
const SCALAR_BITS: usize = 253;

#[derive(Clone, Copy, Debug)]
enum Gadget {
    /// `G::scalar_mul_bits` over the bits of an `F` scalar.
    Bits,
    /// `G::scalar_mul_many_in_circuit` over two bases and the bits of one `F` scalar.
    Many,
    /// `G::scalar_mul_x_squared` over a circuit scalar it decomposes itself.
    XSquared,
}

#[derive(Debug)]
enum Op {
    /// The field laws of `F` on scalars drawn from the rest of the stream.
    Field,
    DecodeScalar([u8; 32]),
    Group {
        a: F,
        b: F,
        c: F,
    },
    DecodePoint([u8; 32]),
    Hash {
        dst: Vec<u8>,
        message: Vec<u8>,
    },
    /// Builds a circuit for one gadget. With `wrong`, a second circuit claims another product.
    Circuit {
        gadget: Gadget,
        base: F,
        other: F,
        scalar: F,
        limbs: [u64; 4],
        wrong: bool,
    },
}

#[derive(Debug)]
struct FuzzInput {
    op: Op,
    /// What the operation leaves of the stream.
    rest: Vec<u8>,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    (0..len).map(|_| u.arbitrary()).collect()
}

// The variant selectors below take one byte, so short inputs reach every variant.

impl<'a> Arbitrary<'a> for Gadget {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=2)? {
            0 => Self::Bits,
            1 => Self::Many,
            _ => Self::XSquared,
        })
    }
}

impl<'a> Arbitrary<'a> for Op {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=5)? {
            0 => Self::Group {
                a: u.arbitrary()?,
                b: u.arbitrary()?,
                c: u.arbitrary()?,
            },
            1 => Self::Field,
            2 => Self::DecodeScalar(u.arbitrary()?),
            3 => Self::DecodePoint(u.arbitrary()?),
            4 => Self::Hash {
                dst: bounded_bytes(u, MAX_HASH_INPUT)?,
                message: bounded_bytes(u, MAX_HASH_INPUT)?,
            },
            _ => Self::Circuit {
                gadget: u.arbitrary()?,
                base: u.arbitrary()?,
                other: u.arbitrary()?,
                scalar: u.arbitrary()?,
                limbs: u.arbitrary()?,
                wrong: u.arbitrary()?,
            },
        })
    }
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The input is the start of the bytes the operation is drawn from. A short input is
        // extended by `FuzzRng` from its own bytes, so it still draws a whole operation.
        let mut stream = u.bytes(u.len().min(STREAM_LEN))?.to_vec();
        if stream.len() < STREAM_LEN {
            let mut tail = vec![0u8; STREAM_LEN - stream.len()];
            FuzzRng::new(stream.clone()).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        let op = u.arbitrary()?;
        let rest = u.take_rest().to_vec();
        Ok(Self { op, rest })
    }
}

/// The little-endian limbs of the integer a scalar stands for, read from its encoding.
fn limbs(x: &F) -> [u64; 4] {
    let bytes = x.encode();
    core::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()))
}

/// Compares two 32-byte little-endian integers.
fn cmp_le(a: &[u8], b: &[u8]) -> Ordering {
    a.iter().rev().cmp(b.iter().rev())
}

fn check_scalar_encoding(x: &F) {
    let encoded = x.encode();
    assert_eq!(
        F::decode(encoded.clone()).expect("an encoded scalar decodes"),
        *x
    );
    let bits = x.bits();
    assert_eq!(bits.len(), SCALAR_BITS);
    for i in 0..encoded.len() * 8 {
        let bit = (encoded[i / 8] >> (i % 8)) & 1 == 1;
        assert_eq!(
            bits.get(i).copied().unwrap_or(false),
            bit,
            "bit {i} of a scalar"
        );
    }
}

fn check_point_encoding(p: &G) {
    let encoded = p.encode();
    let decoded = G::decode(encoded.clone()).expect("an encoded point decodes");
    assert_eq!(decoded, *p);
    assert_eq!(decoded.encode(), encoded);
}

fn check_group(a: F, b: F, c: F) {
    let g = G::generator();
    let p = g.clone() * &a;
    let q = g.clone() * &b;

    assert_eq!(p == q, a == b, "two scalars map to one point");
    assert_eq!(p.clone() + &q, g.clone() * &(a.clone() + &b));
    assert_eq!(p.clone() - &q, g.clone() * &(a.clone() - &b));
    assert_eq!(-p.clone(), g.clone() * &(-a.clone()));
    assert_eq!(p.clone() * &c, g.clone() * &(a.clone() * &c));
    assert_eq!(p.clone() + &G::zero(), p);
    assert_eq!(p.clone() - &p, G::zero());

    let mut doubled = p.clone();
    doubled.double();
    assert_eq!(doubled, p.clone() + &p);

    let mut acc = p.clone();
    acc += &q;
    acc -= &p;
    assert_eq!(acc, q);
    acc *= &c;
    assert_eq!(acc, q.clone() * &c);

    assert_eq!(
        G::msm(
            &[p.clone(), q.clone()],
            &[c.clone(), b.clone()],
            &Sequential
        ),
        p.clone() * &c + &(q.clone() * &b)
    );

    // The same point reached through another representation encodes alike.
    check_point_encoding(&p);
    assert_eq!(((p.clone() + &q) - &q).encode(), p.encode());

    // The squared abscissa of a product does not depend on whether the integer is read as a
    // Banderwagon scalar or as a BLS12-381 scalar below both moduli.
    assert_eq!(
        q.scalar_mul_x_squared_f(&a),
        q.scalar_mul_x_squared_base(&Scalar::from_limbs(limbs(&a)))
    );

    check_scalar_encoding(&a);
}

fn check_decode_scalar(bytes: [u8; 32]) {
    // The largest canonical scalar is `r - 1`.
    let max = (-F::one()).encode();
    let canonical = cmp_le(&bytes, &max) != Ordering::Greater;
    match F::decode(Copying(bytes.as_slice())) {
        Ok(x) => {
            assert!(canonical, "a scalar at or above the modulus decoded");
            assert_eq!(x.encode().as_ref(), bytes);
            check_scalar_encoding(&x);
        }
        Err(_) => assert!(!canonical, "a canonical scalar did not decode"),
    }
}

fn check_decode_point(bytes: [u8; 32]) {
    // The abscissa is a BLS12-381 scalar written big-endian, at most `p - 1`.
    let max = (-Scalar::one()).encode();
    let in_field = bytes.as_slice() <= max.as_ref();
    if let Ok(p) = G::decode(Copying(bytes.as_slice())) {
        assert!(
            in_field,
            "a point decoded from an abscissa outside the field"
        );
        assert_eq!(
            p.encode().as_ref(),
            bytes,
            "a decoded point re-encodes differently"
        );
        let mut doubled = p.clone();
        doubled.double();
        assert_eq!(doubled.clone() - &p, p);
        check_point_encoding(&doubled);
    }
}

fn check_hash(dst: &[u8], message: &[u8], rest: &[u8]) {
    let h = G::hash_to_group(dst, message);
    assert_eq!(h, G::hash_to_group(dst, message));
    check_point_encoding(&h);
    test_suites::fuzz_hash_to_group::<G>(&mut Unstructured::new(rest))
        .expect("the suite draws from a zero-padded stream");
}

/// Builds a circuit that runs `gadget` and claims `claim` as its product with `base`. Returns
/// whether it is satisfied and the squared abscissa of every product it computes.
fn run_gadget(
    gadget: Gadget,
    base: &G,
    other: &G,
    scalar: &F,
    k: &Scalar,
    claim: &G,
) -> (bool, Vec<Scalar>) {
    let bits = scalar.bits();
    let (circuit, outputs) = build_with_values(|ctx| match gadget {
        Gadget::Bits => {
            let witnessed: Vec<_> = bits
                .iter()
                .map(|&bit| BoolVar::witness(ctx, move |_| bit))
                .collect();
            let product = base.scalar_mul_bits(&witnessed);
            product.assert_eq(&GVar::constant(claim));
            vec![product.x_squared()]
        }
        Gadget::Many => {
            let witnessed: Vec<_> = bits
                .iter()
                .map(|&bit| BoolVar::witness(ctx, move |_| bit))
                .collect();
            let products =
                G::scalar_mul_many_in_circuit::<WINDOW>(&[base.clone(), other.clone()], &witnessed);
            products[0].assert_eq(&GVar::constant(claim));
            products.iter().map(GVar::x_squared).collect()
        }
        Gadget::XSquared => {
            let k = Var::witness(ctx, |_| k.clone());
            let x_squared = base.scalar_mul_x_squared(ctx, &k);
            // The claim binds the abscissa only up to sign, as the gadget reads it.
            let claimed = Var::constant(ctx, claim.scalar_mul_x_squared_f(&F::one()));
            x_squared.assert_eq(&claimed);
            vec![x_squared]
        }
    });
    let values = outputs.iter().map(|&idx| circuit[idx].clone()).collect();
    (circuit.is_satisfied(), values)
}

fn check_circuit(gadget: Gadget, base: F, other: F, scalar: F, limbs: [u64; 4], wrong: bool) {
    let g = G::generator();
    let base = g.clone() * &base;
    let other = g * &other;
    let k = Scalar::from_limbs(limbs);
    let product = match gadget {
        Gadget::Bits | Gadget::Many => base.clone() * &scalar,
        Gadget::XSquared => base.clone() * &F::one().scale(&limbs_of_scalar(&k)),
    };

    let (satisfied, values) = run_gadget(gadget, &base, &other, &scalar, &k, &product);
    assert!(satisfied, "the native product does not satisfy the circuit");
    match gadget {
        Gadget::Bits => assert_eq!(values, [base.scalar_mul_x_squared_f(&scalar)]),
        Gadget::Many => assert_eq!(
            values,
            [
                base.scalar_mul_x_squared_f(&scalar),
                other.scalar_mul_x_squared_f(&scalar)
            ]
        ),
        Gadget::XSquared => assert_eq!(values, [base.scalar_mul_x_squared_base(&k)]),
    }

    // Another product must not satisfy the circuit. The squared abscissa names a point only up
    // to negation, so a changed claim with the same square is the same claim for that gadget.
    let changed = product.clone() + &G::generator();
    let indistinct = matches!(gadget, Gadget::XSquared)
        && changed.scalar_mul_x_squared_f(&F::one()) == product.scalar_mul_x_squared_f(&F::one());
    if wrong && !indistinct {
        let (satisfied, _) = run_gadget(gadget, &base, &other, &scalar, &k, &changed);
        assert!(!satisfied, "a wrong product satisfies the circuit");
    }
}

/// The little-endian limbs of the canonical integer a BLS12-381 scalar stands for.
fn limbs_of_scalar(k: &Scalar) -> [u64; 4] {
    let bytes = k.encode();
    core::array::from_fn(|i| u64::from_be_bytes(bytes[24 - i * 8..32 - i * 8].try_into().unwrap()))
}

fn fuzz(input: FuzzInput) {
    let FuzzInput { op, rest } = input;
    match op {
        Op::Field => {
            let mut u = Unstructured::new(&rest);
            test_suites::fuzz_field::<F>(&mut u)
                .expect("the suite draws from a zero-padded stream");
            let x: F = u
                .arbitrary()
                .expect("a scalar draws from a zero-padded stream");
            check_scalar_encoding(&x);
        }
        Op::DecodeScalar(bytes) => check_decode_scalar(bytes),
        Op::Group { a, b, c } => check_group(a, b, c),
        Op::DecodePoint(bytes) => check_decode_point(bytes),
        Op::Hash { dst, message } => check_hash(&dst, &message, &rest),
        Op::Circuit {
            gadget,
            base,
            other,
            scalar,
            limbs,
            wrong,
        } => check_circuit(gadget, base, other, scalar, limbs, wrong),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
