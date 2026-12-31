//! Creates, moves and drops types that keep a secret in a [Secret].
//!
//! To cover a type, return it from a function of the [Seed] and add a [case]. If a freed block
//! holds an encoding that the protocol publishes, such as a public key, list the encoding.

use crate::residue::{
    Inconclusive, Public, Residue, Seed, bytes, leak_behind_a_shifted_free, nothing, residue,
};
use commonware_codec::Encode as _;
use commonware_cryptography::{
    ChaCha20Poly1305, Kem, Secret, Sha3_256, Signer, X25519,
    bls12381::{
        self,
        dkg::{feldman_desmedt::DealerPrivMsg, golden},
        primitives::group::{Private, Scalar, Share},
    },
    ed25519, secp256r1,
    transcript::{Transcript, Version},
};
use commonware_cryptography_aes as aes;
use commonware_cryptography_curve25519 as curve25519;
use commonware_cryptography_ml_kem as ml_kem;
use commonware_cryptography_wots_c::{PreparedKey, WotsCBlake3W16};
use commonware_math::algebra::Random;
use commonware_utils::{Participant, TestRng};
use rand_core::{CryptoRng, Rng as _};
use std::{hint::black_box, mem::needs_drop, sync::atomic::AtomicUsize};
use zeroize::ZeroizeOnDrop;

/// The name of a type and what the check of it found.
type Case = (&'static str, Result<Vec<Residue>, Inconclusive>);

/// Returns the name of a type and what it leaves in freed blocks from its creation to its drop.
///
/// The value sits in a vector that grows in between. This frees the block where the value was, so a
/// type that keeps a secret inline fails.
pub fn case<T>(name: &'static str, public: Public, make: fn(Seed) -> T) -> Case {
    let found = residue(public, |seed| {
        let mut values = Vec::with_capacity(1);
        values.push(make(seed));
        values.reserve_exact(1);
        black_box(&values);
    });
    (name, found)
}

/// Fails with the name of every case that leaves part of a secret or is inconclusive.
pub fn assert_clean<const N: usize>(cases: [Case; N]) {
    let failures: Vec<_> = cases
        .into_iter()
        .filter(|(_, found)| *found != Ok(Vec::new()))
        .collect();
    assert!(failures.is_empty(), "not clean: {failures:#?}");
}

/// Returns a key and a clone of it.
fn cloned<T: Random + Clone>(seed: Seed) -> [T; 2] {
    let key = T::random(seed);
    [key.clone(), key]
}

/// Returns the encoded public key.
fn public_key<S: Signer>(seed: Seed) -> Vec<Vec<u8>> {
    vec![S::random(seed).public_key().encode().to_vec()]
}

#[test]
#[should_panic(expected = "shifted")]
fn inconclusive_case_fails_with_its_name() {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    assert_clean([case("shifted", nothing, |seed| {
        leak_behind_a_shifted_free(&RUNS, seed);
    })]);
}

#[test]
fn secret() {
    assert_clean([case("Secret", nothing, |seed| Secret::new(*bytes(seed)))]);
}

#[test]
fn curves() {
    assert_clean([
        case(
            "ed25519::PrivateKey",
            nothing,
            cloned::<ed25519::PrivateKey>,
        ),
        case(
            "secp256r1::standard::PrivateKey",
            nothing,
            cloned::<secp256r1::standard::PrivateKey>,
        ),
        case(
            "secp256r1::recoverable::PrivateKey",
            nothing,
            cloned::<secp256r1::recoverable::PrivateKey>,
        ),
        case(
            "bls12381::PrivateKey",
            nothing,
            cloned::<bls12381::PrivateKey>,
        ),
        case("Private", nothing, cloned::<Private>),
        case("Share", nothing, |seed| {
            Share::new(Participant::new(0), Private::random(seed))
        }),
        case("DealerPrivMsg", nothing, |seed| {
            DealerPrivMsg::new(Scalar::random(seed))
        }),
        case("golden::PrivateKey", nothing, cloned::<golden::PrivateKey>),
    ]);
}

/// Returns the shared secrets that both sides of an exchange hold.
fn shared<K: Kem>(mut seed: Seed) -> [Secret<K::SharedSecret>; 2] {
    let (dk, ek) = K::generate(TestRng::new(0));
    let (ct, sent) = K::encapsulate(&mut seed, &ek).unwrap();
    [sent, K::decapsulate(dk, &ct).unwrap()]
}

/// Returns the ciphertext of [shared].
fn ciphertext<K: Kem>(seed: Seed) -> Vec<Vec<u8>> {
    let (_, ek) = K::generate(TestRng::new(0));
    vec![K::encapsulate(seed, &ek).unwrap().0.encode().to_vec()]
}

#[test]
fn key_exchange() {
    assert_clean([
        case(
            "x25519::SecretKey",
            |seed| vec![X25519::generate(seed).1.encode().to_vec()],
            X25519::generate,
        ),
        case("X25519", ciphertext::<X25519>, shared::<X25519>),
        case(
            "MlKem768",
            ciphertext::<ml_kem::MlKem768>,
            shared::<ml_kem::MlKem768>,
        ),
        case(
            "native::MlKem768",
            ciphertext::<ml_kem::native::MlKem768>,
            shared::<ml_kem::native::MlKem768>,
        ),
    ]);
}

#[test]
fn symmetric() {
    fn noise(seed: Seed) -> impl CryptoRng {
        let mut transcript = Transcript::<Sha3_256>::new(b"wiping", Version::V1);
        transcript.commit(&bytes(seed)[..]);
        let mut noise = transcript.noise(b"label");
        // A short read leaves part of a block in the stream.
        noise.fill_bytes(&mut [0; 24]);
        noise
    }

    assert_clean([
        case("ChaCha20Poly1305", nothing, ChaCha20Poly1305::random),
        case("Sha3_256 noise", nothing, noise),
    ]);
}

#[test]
fn ml_dsa() {
    use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey};

    assert_clean([case(
        "MlDsa65",
        public_key::<PrivateKey<MlDsa65>>,
        cloned::<PrivateKey<MlDsa65>>,
    )]);
}

#[test]
fn faest() {
    use commonware_cryptography_faest::{Faest128f, PrivateKey};

    assert_clean([case(
        "Faest128f",
        public_key::<PrivateKey<Faest128f>>,
        cloned::<PrivateKey<Faest128f>>,
    )]);
}

/// A secret type that loses its wipe on drop stops compiling here.
#[test]
fn types_wipe_on_drop() {
    const fn wipes<T: ZeroizeOnDrop>() {}

    wipes::<Secret<[u8; 32]>>();
    wipes::<Scalar>();
    wipes::<Transcript<commonware_cryptography::Blake3>>();
    wipes::<Transcript<Sha3_256>>();
    wipes::<PreparedKey<WotsCBlake3W16>>();
    wipes::<curve25519::signing::SigningKey>();
    wipes::<curve25519::key_exchange::SecretKey>();
    wipes::<curve25519::key_exchange::SharedSecret>();
    wipes::<aes::Aes128>();
    wipes::<aes::Aes192>();
    wipes::<aes::Aes256>();
}

/// Checks the hashers that the workspace implements. Public hashing shares these types, so a wipe on
/// drop would slow it down.
///
/// The hashers of `commonware-cryptography` are not checked. They hold the state of external crates,
/// which brings a destructor of its own.
#[test]
fn hashers_have_no_destructor() {
    const { assert!(!needs_drop::<commonware_cryptography_blake3::Blake3>()) }
    const { assert!(!needs_drop::<commonware_cryptography_sha2::Sha256>()) }
    const { assert!(!needs_drop::<commonware_cryptography_sha2::Sha512>()) }
    const { assert!(!needs_drop::<commonware_cryptography_keccak::Sha3_256>()) }
    const { assert!(!needs_drop::<commonware_cryptography_keccak::Keccak256>()) }
    const { assert!(!needs_drop::<commonware_cryptography_keccak::Hasher>()) }
}
