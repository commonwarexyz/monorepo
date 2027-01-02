//! Checks the operations of ML-KEM and ML-DSA on both of their implementations.
//!
//! The working values of an operation live on the stack, where these cases do not see them. The
//! unit tests of the two crates check those. RustCrypto implements ML-DSA on targets without
//! aws-lc, which are not the targets of this crate, so its blocks are not checked.

use crate::{
    owners::{assert_clean, case},
    recorder::freed,
    residue::{Public, Residue, Seed, bytes, nothing, residue, residue_beside},
};
use commonware_codec::{Copying, DecodeExt, Encode, FixedSize as _, Write as _};
use commonware_cryptography::{
    Kem, Signer as _, Verifier as _,
    transcript::{Transcript, Version},
};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_keccak::shake256;
use commonware_cryptography_ml_dsa::{self as ml_dsa, PrivateKey, PublicKey, Signature, Variant};
use commonware_cryptography_ml_kem::{self as ml_kem};
use commonware_math::algebra::Random as _;
use commonware_utils::{TestRng, union_unique};
use std::hint::black_box;
use zeroize::Zeroizing;

/// Decodes the bytes that `change` makes of the encoding of a value.
fn changed<T: Encode + DecodeExt<()>>(value: &T, change: impl FnOnce(&mut [u8])) -> T {
    let mut encoded = value.encode().to_vec();
    change(&mut encoded);
    T::decode(Copying(&encoded)).unwrap()
}

/// Returns the encapsulation key, the ciphertext and the ciphertext with one bit flipped.
fn exchanged<K>(mut seed: Seed) -> Vec<Vec<u8>>
where
    K: Kem<Ciphertext: DecodeExt<()>>,
{
    let (_, ek) = K::generate(&mut seed);
    let (ct, _) = K::encapsulate(&mut seed, &ek).unwrap();
    let flipped = changed(&ct, |bytes| bytes[0] ^= 1);
    vec![
        ek.encode().to_vec(),
        ct.encode().to_vec(),
        flipped.encode().to_vec(),
    ]
}

/// Makes the first coefficient of an encapsulation key 4095, which is not below q.
fn invalid<T: Encode + DecodeExt<()>>(ek: &T) -> T {
    changed(ek, |bytes| {
        bytes[0] = 0xff;
        bytes[1] |= 0x0f;
    })
}

/// Returns an encapsulation key and the invalid key made from it. No ciphertext is public.
fn rejected<K>(seed: Seed) -> Vec<Vec<u8>>
where
    K: Kem<EncapsulationKey: DecodeExt<()>>,
{
    let (_, ek) = K::generate(seed);
    vec![ek.encode().to_vec(), invalid(&ek).encode().to_vec()]
}

/// Checks a key pair, an exchange, a ciphertext that no one encapsulated and an invalid
/// encapsulation key.
fn kem<K>(name: &'static str)
where
    K: Kem<EncapsulationKey: DecodeExt<()>, Ciphertext: DecodeExt<()>>,
{
    assert_clean([
        case(name, exchanged::<K>, |mut seed| {
            let (dk, ek) = K::generate(&mut seed);
            let (ct, sent) = K::encapsulate(&mut seed, &ek).unwrap();
            [sent, K::decapsulate(dk, &ct).unwrap()]
        }),
        case(name, exchanged::<K>, |mut seed| {
            let (dk, ek) = K::generate(&mut seed);
            let (ct, _) = K::encapsulate(&mut seed, &ek).unwrap();
            let flipped = changed(&ct, |bytes| bytes[0] ^= 1);
            K::decapsulate(dk, &flipped).unwrap()
        }),
        case(name, rejected::<K>, |mut seed| {
            let (_, ek) = K::generate(&mut seed);
            assert!(K::encapsulate(&mut seed, &invalid(&ek)).is_none());
        }),
    ]);
}

/// The check of an invalid key must not excuse a ciphertext for the valid one.
#[test]
fn check_of_an_invalid_key_finds_a_ciphertext() {
    type K = ml_kem::native::MlKem768;
    let size = <K as Kem>::Ciphertext::SIZE;
    let found = residue(rejected::<K>, |mut seed| {
        let (_, ek) = K::generate(&mut seed);
        black_box(K::encapsulate(&mut seed, &ek).unwrap().0.encode().to_vec());
    });
    assert!(found.unwrap().contains(&Residue { size, bytes: size }));
}

#[test]
fn ml_kem_operations() {
    kem::<ml_kem::MlKem512>("MlKem512");
    kem::<ml_kem::MlKem768>("MlKem768");
    kem::<ml_kem::MlKem1024>("MlKem1024");
    kem::<ml_kem::native::MlKem512>("native::MlKem512");
    kem::<ml_kem::native::MlKem768>("native::MlKem768");
    kem::<ml_kem::native::MlKem1024>("native::MlKem1024");
}

/// Size of the seed that an ML-DSA private key encodes as.
const SEED: usize = PrivateKey::<ml_dsa::MlDsa44>::SIZE;

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";

/// Signs with a secret key.
fn secret_key<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(seed).sign(NAMESPACE, MESSAGE)
}

/// Signs a secret message.
fn secret_message<V: Variant>(seed: Seed) -> Signature<V> {
    PrivateKey::<V>::random(TestRng::new(0)).sign(NAMESPACE, &bytes(seed)[..])
}

/// Checks a key with its encoding and a clone, and signatures.
///
/// A signature is published, but some bytes of its hint take too few values for a list of public
/// values to excuse them. The check therefore takes out one block that equals the signature.
fn dsa<V: Variant>(name: &'static str) {
    /// Returns the public key, its hash, and the blocks that a verifier frees. One of them holds
    /// the matrix that the public key expands to.
    fn public<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
        let key = PrivateKey::<V>::random(seed);
        let (public_key, signature) = (key.public_key(), key.sign(NAMESPACE, MESSAGE));
        let mut public = freed(|| {
            assert!(public_key.verify(NAMESPACE, MESSAGE, &signature));
        });
        let encoded = public_key.encode().to_vec();
        let mut hash = vec![0; 64];
        shake256(&[&encoded], &mut hash);
        public.extend([encoded, hash]);
        public
    }

    assert_clean([
        case(name, public::<V>, |seed| {
            let key = PrivateKey::<V>::random(seed);
            let mut encoded = Zeroizing::new([0u8; SEED]);
            key.write(&mut &mut encoded[..]);
            let decoded = PrivateKey::<V>::decode(Copying(&encoded[..])).unwrap();
            [key.clone(), key, decoded]
        }),
        (
            name,
            residue_beside(
                |seed| vec![secret_key::<V>(seed).to_vec()],
                public::<V>,
                |seed| {
                    black_box(secret_key::<V>(seed));
                },
            ),
        ),
        (
            name,
            residue_beside(
                |seed| vec![secret_message::<V>(seed).to_vec()],
                nothing,
                |seed| {
                    black_box(secret_message::<V>(seed));
                },
            ),
        ),
    ]);
}

/// Returns a transcript that commits to a secret and its signature under a fixed key.
fn transcript<V: Variant>(seed: Seed) -> (Transcript<Blake3>, PublicKey<V>, Signature<V>) {
    let key = PrivateKey::<V>::random(TestRng::new(0));
    let mut transcript = Transcript::new(NAMESPACE, Version::V1);
    transcript.commit(&bytes(seed)[..]);
    let signature = transcript.sign(&key);
    (transcript, key.public_key(), signature)
}

/// Checks that signing and verifying a transcript leaves the `beside` blocks and the signature, and
/// nothing else that depends on what the transcript commits to.
fn verify_transcript<V: Variant>(name: &'static str, beside: Public) {
    let found = residue_beside(beside, nothing, |seed| {
        let (transcript, public_key, signature) = transcript::<V>(seed);
        assert!(transcript.verify(&public_key, &signature));
    });
    assert_clean([(name, found)]);
}

/// Returns the signature of a transcript.
fn transcript_signature<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
    vec![transcript::<V>(seed).2.to_vec()]
}

/// aws-lc verifies one slice, and verification treats the message as public. It therefore frees the
/// joined message with the summary of the transcript as it is.
fn transcript_signature_and_message<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
    let (transcript, _, signature) = transcript::<V>(seed);
    let summary = transcript.summarize();
    vec![signature.to_vec(), union_unique(&[], &summary)]
}

#[test]
fn ml_dsa_transcripts() {
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, native};
    verify_transcript::<MlDsa44>("MlDsa44", transcript_signature_and_message::<MlDsa44>);
    verify_transcript::<MlDsa65>("MlDsa65", transcript_signature_and_message::<MlDsa65>);
    verify_transcript::<MlDsa87>("MlDsa87", transcript_signature_and_message::<MlDsa87>);
    verify_transcript::<native::MlDsa44>(
        "native::MlDsa44",
        transcript_signature::<native::MlDsa44>,
    );
    verify_transcript::<native::MlDsa65>(
        "native::MlDsa65",
        transcript_signature::<native::MlDsa65>,
    );
    verify_transcript::<native::MlDsa87>(
        "native::MlDsa87",
        transcript_signature::<native::MlDsa87>,
    );
}

/// Verification allocates the matrix in the native implementation and the joined message for
/// aws-lc, and nothing else.
#[test]
fn ml_dsa_verification_allocates_one_block() {
    fn blocks<V: Variant>() -> Vec<Vec<u8>> {
        let key = PrivateKey::<V>::random(TestRng::new(0));
        let (public_key, signature) = (key.public_key(), key.sign(NAMESPACE, MESSAGE));
        freed(|| assert!(public_key.verify(NAMESPACE, MESSAGE, &signature)))
    }

    let message = union_unique(NAMESPACE, MESSAGE);
    assert_eq!(blocks::<ml_dsa::MlDsa44>(), [&message[..]]);
    assert_eq!(blocks::<ml_dsa::MlDsa65>(), [&message[..]]);
    assert_eq!(blocks::<ml_dsa::MlDsa87>(), [&message[..]]);

    // The matrix has four bytes per coefficient.
    let sizes = |blocks: Vec<Vec<u8>>| blocks.iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(sizes(blocks::<ml_dsa::native::MlDsa44>()), [4 * 4 * 4 * N]);
    assert_eq!(sizes(blocks::<ml_dsa::native::MlDsa65>()), [6 * 5 * 4 * N]);
    assert_eq!(sizes(blocks::<ml_dsa::native::MlDsa87>()), [8 * 7 * 4 * N]);
}

#[test]
fn ml_dsa_operations() {
    dsa::<ml_dsa::MlDsa44>("MlDsa44");
    dsa::<ml_dsa::MlDsa65>("MlDsa65");
    dsa::<ml_dsa::MlDsa87>("MlDsa87");
    dsa::<ml_dsa::native::MlDsa44>("native::MlDsa44");
    dsa::<ml_dsa::native::MlDsa65>("native::MlDsa65");
    dsa::<ml_dsa::native::MlDsa87>("native::MlDsa87");
}

/// Number of coefficients of a polynomial.
const N: usize = 256;

/// The cases above do not see a block that leaks, so check that a native key frees its secrets once
/// and full of zeros.
#[test]
fn native_keys_free_wiped_blocks() {
    // The matrix, t, s and its twist have 9, 3, 3 and 3 polynomials of two bytes per coefficient.
    // The hash of the public key and the rejection seed have 32 bytes each.
    let (key, _) = ml_kem::native::MlKem768::generate(TestRng::new(0));
    assert_eq!(freed(|| drop(key)), [vec![0; 18 * 2 * N + 64]]);

    // The private vectors s1, s2 and t0 have 5, 6 and 6 polynomials of four bytes per coefficient.
    // The key and the seed of the masks have 32 bytes each.
    let key = PrivateKey::<ml_dsa::native::MlDsa65>::random(TestRng::new(0));
    let blocks = freed(|| drop(key));
    let count = |size| {
        let blocks = blocks.iter().filter(|block| **block == vec![0; size]);
        blocks.count()
    };
    assert_eq!(count(17 * 4 * N), 1);
    assert_eq!(count(SEED), 2);
}
