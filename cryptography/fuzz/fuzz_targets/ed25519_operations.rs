#![no_main]

//! Runs one operation on the key and signature types of `ed25519`. Each operation is checked
//! against what the types promise:
//! - a private key decodes from any 32 bytes, encodes back to them, and signs and derives its
//!   public key exactly as the key it was encoded from; a private key made from a random stream
//!   is the same for the same stream;
//! - the public key converted from a private key is the one it reports, and verifies its
//!   signatures;
//! - a private key never shows its bytes when formatted;
//! - public keys and signatures decode back to themselves, and their ordering, equality,
//!   hashing, views and formatting follow their encodings;
//! - the `Arbitrary` values decode back to themselves, and an `Arbitrary` private key signs
//!   what its public key verifies.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::{
    Signer, Verifier,
    ed25519::{PrivateKey, PublicKey, Signature},
};
use commonware_math::algebra::Random;
use commonware_utils::{Array, FuzzRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{
    fmt::Write as _,
    hash::{DefaultHasher, Hash, Hasher},
};

/// Bytes the operation is drawn from. A longer input is cut to this length.
const STREAM_LEN: usize = 256;

const MAX_MESSAGE: usize = 64;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ED25519_OPERATIONS_FUZZ";

#[derive(Debug)]
enum Op {
    /// Decodes a private key from `seed`, or makes one from a random stream over `seed`.
    Keygen {
        decode: bool,
        seed: [u8; 32],
        message: Vec<u8>,
    },
    /// Compares the keys and signatures of two seeds.
    Compare {
        a: [u8; 32],
        b: [u8; 32],
        message: Vec<u8>,
    },
    Arbitrary {
        bytes: Vec<u8>,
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
            0 => Self::Keygen {
                decode: u.arbitrary()?,
                seed: u.arbitrary()?,
                message: bounded_bytes(u, MAX_MESSAGE)?,
            },
            1 => Self::Compare {
                a: u.arbitrary()?,
                b: u.arbitrary()?,
                message: bounded_bytes(u, MAX_MESSAGE)?,
            },
            _ => Self::Arbitrary {
                bytes: bounded_bytes(u, STREAM_LEN)?,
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

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// An array type decodes back to itself, and its views and formatting are its encoding.
fn check_array<T: Array>(value: &T) {
    let encoded = value.encode();
    let decoded = T::decode(encoded.clone()).expect("an encoded value decodes");
    assert_eq!(&decoded, value, "a value changed through its encoding");
    assert_eq!(hash_of(&decoded), hash_of(value), "equal values hash apart");
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(value.as_ref(), encoded.as_ref());
    assert_eq!(&value[..], encoded.as_ref());
    assert_eq!(format!("{value}"), hex(&encoded));
    assert_eq!(format!("{value:?}"), hex(&encoded));
}

/// Ordering and equality of two values follow their encodings, and equal values hash equally.
fn check_order<T: Array>(x: &T, y: &T) {
    let order = x.encode().as_ref().cmp(y.encode().as_ref());
    assert_eq!(x.cmp(y), order, "ordering differs from the encoding order");
    assert_eq!(x.partial_cmp(y), Some(order));
    assert_eq!(x == y, order.is_eq());
    if x == y {
        assert_eq!(hash_of(x), hash_of(y), "equal values hash apart");
    }
}

fn check_private_key(key: &PrivateKey, message: &[u8]) {
    let encoded = key.encode();
    assert_eq!(encoded.len(), 32);
    let decoded = PrivateKey::decode(encoded.clone()).expect("an encoded private key decodes");
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(decoded.public_key(), key.public_key());

    // Formatting a private key never shows its bytes.
    let secret_hex = hex(&encoded);
    let secret_bytes = format!("{:?}", encoded.as_ref());
    for shown in [format!("{key}"), format!("{key:?}")] {
        assert!(
            !shown.contains(&secret_hex) && !shown.contains(&secret_bytes),
            "formatting a private key shows its bytes"
        );
    }

    let signature = key.sign(NAMESPACE, message);
    assert_eq!(decoded.sign(NAMESPACE, message), signature);
    let public = key.public_key();
    assert!(public.verify(NAMESPACE, message, &signature));
    check_array(&public);
    check_array(&signature);
    let converted = PublicKey::from(decoded);
    assert_eq!(converted, public);
    assert!(converted.verify(NAMESPACE, message, &signature));
}

fn keygen(decode: bool, seed: [u8; 32], message: &[u8]) {
    let key = if decode {
        let key = PrivateKey::decode(Copying(seed.as_slice())).expect("any 32 bytes decode");
        assert_eq!(key.encode().as_ref(), seed.as_slice());
        key
    } else {
        let key = PrivateKey::random(FuzzRng::new(seed.to_vec()));
        let again = PrivateKey::random(FuzzRng::new(seed.to_vec()));
        assert_eq!(
            again.encode(),
            key.encode(),
            "one random stream made two keys"
        );
        key
    };
    check_private_key(&key, message);
}

fn compare(a: [u8; 32], b: [u8; 32], message: &[u8]) {
    let a = PrivateKey::decode(Copying(a.as_slice())).expect("any 32 bytes decode");
    let b = PrivateKey::decode(Copying(b.as_slice())).expect("any 32 bytes decode");
    check_order(&a.public_key(), &b.public_key());
    check_order(&a.sign(NAMESPACE, message), &b.sign(NAMESPACE, message));
}

fn arbitrary_values(bytes: &[u8]) {
    let public =
        PublicKey::arbitrary(&mut Unstructured::new(bytes)).expect("any bytes make a public key");
    check_array(&public);
    let signature =
        Signature::arbitrary(&mut Unstructured::new(bytes)).expect("any bytes make a signature");
    check_array(&signature);
    let key =
        PrivateKey::arbitrary(&mut Unstructured::new(bytes)).expect("any bytes make a private key");
    check_private_key(&key, bytes);
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Keygen {
            decode,
            seed,
            message,
        } => keygen(decode, seed, &message),
        Op::Compare { a, b, message } => compare(a, b, &message),
        Op::Arbitrary { bytes } => arbitrary_values(&bytes),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
