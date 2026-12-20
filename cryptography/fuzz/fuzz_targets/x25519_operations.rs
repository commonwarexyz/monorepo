#![no_main]

//! Runs one key exchange operation on `X25519`. Each operation is checked against what the
//! exchange promises:
//! - encapsulating to a generated key yields a ciphertext that decapsulates to the same secret;
//! - keys and ciphertexts decode from their encoding;
//! - a small-order point is refused by every secret key, both when encapsulating to it and when
//!   decapsulating it;
//! - for any other point, two secret keys agree on whether the exchange is refused, because a
//!   clamped scalar maps a point to the identity exactly when the point has small order.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::{
    Kem,
    x25519::{EphemeralPublicKey, X25519},
};
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;

/// Bytes the operation is drawn from. A longer input is cut to this length.
const STREAM_LEN: usize = 96;

const MAX_SEED: usize = 32;

/// Points of order 1, 2, 4 and 8 on the curve, as little-endian coordinates. The last two are
/// unreduced encodings of 0 and 1.
const SMALL_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    {
        let mut one = [0; 32];
        one[0] = 1;
        one
    },
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1
    {
        let mut p = [0xff; 32];
        p[0] = 0xec;
        p[31] = 0x7f;
        p
    },
    // p
    {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    },
    // p + 1
    {
        let mut p = [0xff; 32];
        p[0] = 0xee;
        p[31] = 0x7f;
        p
    },
];

#[derive(Debug)]
enum Op {
    Exchange {
        seed: Vec<u8>,
    },
    /// Exchanges with a point drawn from the input.
    Decapsulate {
        point: EphemeralPublicKey,
        seed: Vec<u8>,
    },
    /// Exchanges with a small-order point. The exchange ignores the top bit of a coordinate, so
    /// `high_bit` sets it without changing the point.
    SmallOrder {
        index: usize,
        high_bit: bool,
        seed: Vec<u8>,
    },
}

#[derive(Debug)]
struct FuzzInput {
    op: Op,
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

impl<'a> Arbitrary<'a> for Op {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The selector takes one byte, so short inputs reach every variant.
        Ok(match u.int_in_range(0..=2)? {
            0 => Self::Exchange {
                seed: bounded_bytes(u, MAX_SEED)?,
            },
            1 => Self::Decapsulate {
                point: u.arbitrary()?,
                seed: bounded_bytes(u, MAX_SEED)?,
            },
            _ => Self::SmallOrder {
                index: u.int_in_range(0..=SMALL_ORDER.len() - 1)?,
                high_bit: u.arbitrary()?,
                seed: bounded_bytes(u, MAX_SEED)?,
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
        let op = Unstructured::new(&stream).arbitrary()?;
        Ok(Self { op })
    }
}

fn check_codec(point: &EphemeralPublicKey) {
    let encoded = point.encode();
    assert_eq!(encoded.len(), 32);
    assert_eq!(
        EphemeralPublicKey::decode(encoded).expect("an encoded point decodes"),
        *point
    );
}

fn check_exchange(seed: Vec<u8>) {
    let mut rng = FuzzRng::new(seed);
    let (dk, ek) = X25519::generate(&mut rng);
    check_codec(&ek);
    let (ct, shared) =
        X25519::encapsulate(&mut rng, &ek).expect("a generated key accepts encapsulation");
    check_codec(&ct);
    let ct = EphemeralPublicKey::decode(ct.encode()).unwrap();
    let opened = X25519::decapsulate(dk, &ct).expect("an honest ciphertext decapsulates");
    shared.expose(|shared| opened.expose(|opened| assert_eq!(shared, opened)));
}

fn check_point(point: &EphemeralPublicKey, seed: Vec<u8>, small_order: bool) {
    check_codec(point);
    let mut rng = FuzzRng::new(seed);
    let (first, _) = X25519::generate(&mut rng);
    let (second, _) = X25519::generate(&mut rng);
    let first = X25519::decapsulate(first, point);
    let second = X25519::decapsulate(second, point);
    assert_eq!(
        first.is_none(),
        second.is_none(),
        "two keys disagree on a point"
    );
    let encapsulated = X25519::encapsulate(&mut rng, point);
    assert_eq!(encapsulated.is_none(), first.is_none());
    if small_order {
        assert!(first.is_none(), "a small-order point was accepted");
    }
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Exchange { seed } => check_exchange(seed),
        Op::Decapsulate { point, seed } => check_point(&point, seed, false),
        Op::SmallOrder {
            index,
            high_bit,
            seed,
        } => {
            let mut bytes = SMALL_ORDER[index];
            if high_bit {
                bytes[31] |= 0x80;
            }
            let point = EphemeralPublicKey::decode(Copying(bytes.as_slice())).unwrap();
            check_point(&point, seed, true);
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
