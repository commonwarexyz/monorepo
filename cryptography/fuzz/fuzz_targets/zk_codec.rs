#![no_main]

//! Encodings and constructors of the public zero-knowledge types over BLS12-381 G1: the
//! Pedersen-to-plain setup, claim and proof, and the inner product argument's setup, claim and
//! proof. One input runs one operation:
//! - decoding bytes: an accepted value encodes back to exactly those bytes, and its encoded size
//!   is their length;
//! - drawing a value with `Arbitrary`: it encodes to its encoded size and decodes back to an equal
//!   value if and only if it is within the decoder's length limit;
//! - building inner product witnesses and claims: a witness needs a power-of-two vector length,
//!   a claim also needs as many setup generators, a claim states `log2(len)`, `<a_i, b_i>` and
//!   `<a_i, G_i> + <b_i, y^i H_i>`, and a setup supports exactly the lengths it has generators
//!   for.

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{Decode, Encode, Read};
use commonware_cryptography::{
    bls12381::primitives::group::{G1, Scalar, ScalarReadCfg},
    zk::{bulletproofs::ipa, pedersen_to_plain},
};
use commonware_math::algebra::{Additive, CryptoGroup, Random, Ring};
use commonware_utils::TestRng;
use core::fmt::Debug;
use libfuzzer_sys::fuzz_target;

/// Longest input decoded or drawn from.
const MAX_BYTES: usize = 1024;
/// Most generator pairs, or vector entries proven, that a decoded inner product setup or proof
/// may hold. A drawn setup or proof is decoded under this limit too: a drawn setup stays below
/// it, since each pair takes 129 of the input's bytes, while a drawn proof may have up to 63
/// rounds, past the limit's 4.
const MAX_DECODE_LEN: usize = 16;
/// Most generator pairs in the setup of a witness operation.
const MAX_GENERATORS: usize = 16;
/// Most vector entries in the witness of a witness operation.
const MAX_PAIRS: usize = 16;

/// The operations, in selector order: the empty input builds a witness.
const OPERATIONS: [Operation; 3] = [Operation::Witness, Operation::Decode, Operation::Draw];
/// The encoded types, in selector order.
const KINDS: [Kind; 6] = [
    Kind::PedersenSetup,
    Kind::PedersenClaim,
    Kind::PedersenProof,
    Kind::IpaSetup,
    Kind::IpaClaim,
    Kind::IpaProof,
];

#[derive(Clone, Copy)]
enum Operation {
    Witness,
    Decode,
    Draw,
}

/// A public type with an encoding.
#[derive(Clone, Copy, Debug)]
enum Kind {
    PedersenSetup,
    PedersenClaim,
    PedersenProof,
    IpaSetup,
    IpaClaim,
    IpaProof,
}

#[derive(Debug)]
enum Op {
    /// Decodes `bytes` as `kind`, admitting at most `max_len` setup generators or vector entries,
    /// and zero scalars unless `reject_zero`.
    Decode {
        kind: Kind,
        max_len: usize,
        reject_zero: bool,
        bytes: Vec<u8>,
    },
    /// Draws a `kind` from `bytes` with `Arbitrary`.
    Draw { kind: Kind, bytes: Vec<u8> },
    /// Builds a setup with `generators` pairs and a witness and claim with `pairs` entries, and
    /// asks whether the setup supports claims of length `2^lg_len` (for `lg_len` below
    /// `usize::BITS`).
    Witness {
        generators: usize,
        pairs: usize,
        lg_len: u8,
        seed: u64,
    },
}

#[derive(Debug)]
struct FuzzInput {
    op: Op,
}

impl<'a> Arbitrary<'a> for Kind {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(KINDS[u.int_in_range(0..=KINDS.len() - 1)?])
    }
}

/// A count in `0..=max`, drawn so that the empty input gives one.
fn count(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<usize> {
    Ok((u.int_in_range(0..=max)? + 1) % (max + 1))
}

fn bounded_bytes(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=MAX_BYTES)?;
    Ok(u.bytes(len.min(u.len()))?.to_vec())
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let op = match OPERATIONS[u.int_in_range(0..=OPERATIONS.len() - 1)?] {
            Operation::Witness => Op::Witness {
                generators: count(u, MAX_GENERATORS)?,
                pairs: count(u, MAX_PAIRS)?,
                lg_len: u.arbitrary()?,
                seed: u.arbitrary()?,
            },
            Operation::Decode => Op::Decode {
                kind: u.arbitrary()?,
                max_len: u.int_in_range(0..=MAX_DECODE_LEN)?,
                reject_zero: u.arbitrary()?,
                bytes: bounded_bytes(u)?,
            },
            Operation::Draw => Op::Draw {
                kind: u.arbitrary()?,
                bytes: bounded_bytes(u)?,
            },
        };
        Ok(Self { op })
    }
}

/// An accepted value encodes back to exactly the decoded bytes.
fn check_decode<T: Read + Encode + Debug>(bytes: &[u8], cfg: &T::Cfg) {
    if let Ok(value) = T::decode_cfg(Bytes::copy_from_slice(bytes), cfg) {
        assert_eq!(value.encode_size(), bytes.len(), "{value:?}");
        assert_eq!(value.encode().as_ref(), bytes, "one encoding per value");
    }
}

/// A drawn value encodes to its encoded size, and decodes back to itself if and only if it is
/// `within` the decoder's limits, judged from the value and its encoding.
fn check_draw<T>(bytes: &[u8], cfg: &T::Cfg, within: impl Fn(&T, &[u8]) -> bool)
where
    T: for<'a> Arbitrary<'a> + Read + Encode + PartialEq + Debug,
{
    let Ok(value) = T::arbitrary(&mut Unstructured::new(bytes)) else {
        return;
    };
    let encoded = value.encode();
    assert_eq!(encoded.len(), value.encode_size());
    let expected = within(&value, &encoded);
    match T::decode_cfg(encoded, cfg) {
        Ok(decoded) => {
            assert!(expected, "decoded past the limit: {value:?}");
            assert_eq!(decoded, value);
        }
        Err(err) => assert!(!expected, "a drawn value failed to decode: {err:?}"),
    }
}

/// Every value of a type without a length limit decodes.
const fn unlimited<T>(_: &T, _: &[u8]) -> bool {
    true
}

/// A proof's encoding starts with its round count, one byte for up to 63 rounds, and a decoder
/// admitting `MAX_DECODE_LEN` entries admits `log2` of that many rounds.
fn proof_within(_: &IpaProof, encoded: &[u8]) -> bool {
    usize::from(encoded[0]) <= MAX_DECODE_LEN.ilog2() as usize
}

type PedersenSetup = pedersen_to_plain::Setup<G1>;
type PedersenClaim = pedersen_to_plain::Claim<G1>;
type PedersenProof = pedersen_to_plain::Proof<Scalar, G1>;
type IpaSetup = ipa::Setup<G1>;
type IpaClaim = ipa::Claim<Scalar, G1>;
type IpaProof = ipa::Proof<Scalar, G1>;

fn decode(kind: Kind, max_len: usize, reject_zero: bool, bytes: &[u8]) {
    let scalar = if reject_zero {
        ScalarReadCfg::RejectZero
    } else {
        ScalarReadCfg::AllowZero
    };
    match kind {
        Kind::PedersenSetup => check_decode::<PedersenSetup>(bytes, &()),
        Kind::PedersenClaim => check_decode::<PedersenClaim>(bytes, &()),
        Kind::PedersenProof => check_decode::<PedersenProof>(bytes, &((), scalar)),
        Kind::IpaSetup => check_decode::<IpaSetup>(bytes, &(max_len, ())),
        Kind::IpaClaim => check_decode::<IpaClaim>(bytes, &((), scalar)),
        Kind::IpaProof => check_decode::<IpaProof>(bytes, &(max_len, ((), scalar))),
    }
}

fn draw(kind: Kind, bytes: &[u8]) {
    // A drawn scalar may be zero.
    let scalar = ScalarReadCfg::AllowZero;
    match kind {
        Kind::PedersenSetup => check_draw::<PedersenSetup>(bytes, &(), unlimited),
        Kind::PedersenClaim => check_draw::<PedersenClaim>(bytes, &(), unlimited),
        Kind::PedersenProof => check_draw::<PedersenProof>(bytes, &((), scalar), unlimited),
        Kind::IpaSetup => check_draw::<IpaSetup>(bytes, &(MAX_DECODE_LEN, ()), |setup, _| {
            setup.g().len() <= MAX_DECODE_LEN
        }),
        Kind::IpaClaim => check_draw::<IpaClaim>(bytes, &((), scalar), unlimited),
        Kind::IpaProof => {
            check_draw::<IpaProof>(bytes, &(MAX_DECODE_LEN, ((), scalar)), proof_within)
        }
    }
}

/// Checks the witness and claim constructors and `Setup::supports` against the documented
/// conditions and definitions.
fn witness(generators: usize, pairs: usize, lg_len: u8, seed: u64) {
    let mut rng = TestRng::new(seed);
    let mut point = || G1::generator() * &Scalar::random(&mut rng);
    let product = point();
    let setup = IpaSetup::new(product, (0..generators).map(|_| (point(), point())));
    assert_eq!(setup.g().len(), generators);
    assert_eq!(setup.h().len(), generators);

    // A setup supports claims of length `2^lg_len` when it has that many generator pairs.
    // `Setup::supports` overflows its shift for `lg_len >= usize::BITS`, see
    // https://github.com/commonwarexyz/monorepo/issues/6536, so it is checked only below that.
    // Remove the bound once the issue is fixed.
    if u32::from(lg_len) < usize::BITS {
        assert_eq!(setup.supports(lg_len), (1usize << lg_len) <= generators);
    }

    let elements: Vec<(Scalar, Scalar)> = (0..pairs)
        .map(|_| (Scalar::random(&mut rng), Scalar::random(&mut rng)))
        .collect();
    assert_eq!(
        ipa::Witness::new(elements.clone()).is_some(),
        pairs.is_power_of_two()
    );

    let y = Scalar::random(&mut rng);
    let built = ipa::Witness::new_with_claim(&setup, y.clone(), elements.clone());
    let Some((_, claim)) = built else {
        assert!(!pairs.is_power_of_two() || pairs > generators);
        return;
    };
    assert!(pairs.is_power_of_two() && pairs <= generators);
    assert_eq!(usize::from(claim.log_len), pairs.ilog2() as usize);
    assert!(setup.supports(claim.log_len));
    assert_eq!(claim.y, y);

    let mut expected_product = Scalar::zero();
    let mut expected_commitment = G1::zero();
    let mut y_i = Scalar::one();
    for (i, (a_i, b_i)) in elements.iter().enumerate() {
        expected_product += &(a_i.clone() * b_i);
        expected_commitment += &(setup.g()[i] * a_i);
        expected_commitment += &(setup.h()[i] * &(b_i.clone() * &y_i));
        y_i *= &y;
    }
    assert_eq!(claim.product, expected_product);
    assert_eq!(claim.commitment, expected_commitment);
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Decode {
            kind,
            max_len,
            reject_zero,
            bytes,
        } => decode(kind, max_len, reject_zero, &bytes),
        Op::Draw { kind, bytes } => draw(kind, &bytes),
        Op::Witness {
            generators,
            pairs,
            lg_len,
            seed,
        } => witness(generators, pairs, lg_len, seed),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
