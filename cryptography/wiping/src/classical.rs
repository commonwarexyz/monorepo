//! Runs the operations of the classical signature, key exchange and cipher types.

use crate::{
    recorder::{FILL, freed},
    residue::{Public, Residue, Seed, nothing, residue},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, ReadExt as _};
use commonware_cryptography::{
    ChaCha20Poly1305, Cipher, Kem, PrivateKey, Secret, Signer, X25519,
    bls12381::{
        self,
        primitives::{
            ops,
            variant::{MinPk, MinSig, Variant},
        },
    },
    ed25519, secp256r1,
    transcript::{Transcript, Version},
};
use commonware_cryptography_aes::{
    Aes128, Aes192, Aes256, TweakedCtr, ctr_le32_tweaked_batch_256,
    rijndael::{Rijndael192, Rijndael256},
};
use commonware_cryptography_curve25519::{key_exchange, signing};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use rand_core::Rng as _;
use std::hint::black_box;
use zeroize::Zeroizing;

/// Fails if `run` frees a block that holds part of the secret.
fn assert_clean(public: Public, run: impl Fn(Seed) + Sync) {
    assert_eq!(residue(public, run), Ok(vec![]));
}

/// Moves a value from one heap block to another and drops it.
fn relocate<T>(value: T) {
    let mut values = Vec::with_capacity(1);
    values.push(value);
    values.reserve_exact(1);
    black_box(&values);
}

/// Returns `N` secret bytes.
fn draw<const N: usize>(seed: &mut Seed) -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0; N]);
    seed.fill_bytes(&mut bytes[..]);
    bytes
}

/// Signs a secret message with a secret key.
fn sign<S: Signer>(mut seed: Seed) -> S::Signature {
    let message = draw::<64>(&mut seed);
    S::random(seed).sign(b"wiping", &message[..])
}

/// Signing leaves neither the message nor the key in a block that it frees.
fn signing<S: Signer>() {
    fn signature<S: Signer>(seed: Seed) -> Vec<Vec<u8>> {
        vec![sign::<S>(seed).to_vec()]
    }
    assert_clean(signature::<S>, |seed| {
        black_box(sign::<S>(seed));
    });
}

/// Signs a secret transcript with a fixed key, and accepts and rejects a signature of one.
///
/// Verification is public and wipes nothing. The arguments list the size and the number of secret
/// bytes of each block that it leaves.
fn transcripts<S: Signer>(accepted: &[(usize, usize)], rejected: &[(usize, usize)]) {
    fn left(blocks: &[(usize, usize)]) -> Vec<Residue> {
        let blocks = blocks.iter();
        blocks
            .map(|&(size, bytes)| Residue { size, bytes })
            .collect()
    }
    fn transcript(mut seed: Seed) -> Transcript {
        let mut transcript = Transcript::new(b"wiping", Version::V1);
        transcript.commit(&draw::<64>(&mut seed)[..]);
        transcript
    }
    fn key<S: Signer>() -> S {
        S::random(TestRng::new(0))
    }
    fn signature<S: Signer>(seed: Seed) -> Vec<Vec<u8>> {
        vec![transcript(seed).sign(&key::<S>()).to_vec()]
    }

    assert_clean(signature::<S>, |seed| {
        black_box(transcript(seed).sign(&key::<S>()));
    });
    let found = residue(signature::<S>, |seed| {
        let (key, transcript) = (key::<S>(), transcript(seed));
        let signature = transcript.sign(&key);
        assert!(transcript.verify(&key.public_key(), &signature));
    });
    assert_eq!(found, Ok(left(accepted)));
    let found = residue(nothing, |seed| {
        let key = key::<S>();
        let signature = key.sign(b"", b"another message");
        assert!(!transcript(seed).verify(&key.public_key(), &signature));
    });
    assert_eq!(found, Ok(left(rejected)));
}

#[test]
fn transcript_signatures() {
    transcripts::<ed25519::PrivateKey>(&[], &[]);
    transcripts::<signing::SigningKey>(&[], &[]);
    transcripts::<secp256r1::standard::PrivateKey>(&[], &[]);
    transcripts::<secp256r1::recoverable::PrivateKey>(&[], &[]);

    // The hash of the message to the curve, and the state of the pairing.
    transcripts::<bls12381::PrivateKey>(&[(192, 192), (3192, 960)], &[(192, 192), (3192, 768)]);
}

/// Exports a key, imports it, and imports `invalid` bytes that start like the key.
fn import<S: PrivateKey>(invalid: fn(&mut [u8; 32]) -> &[u8]) {
    assert_clean(nothing, |seed| {
        let key = S::random(seed);
        let mut encoded = Zeroizing::new([0; 32]);
        key.write(&mut &mut encoded[..]);
        black_box(S::read(&mut Copying(&encoded[..])).unwrap());
        assert!(S::read(&mut Copying(invalid(&mut encoded))).is_err());
    });
}

/// Returns the bytes of a value in memory.
fn memory<T: Send>(value: T) -> Vec<u8> {
    let block = Box::new(value);
    freed(|| drop(black_box(block))).pop().unwrap()
}

/// Returns the bytes in memory of the public key that anyone can decode from its encoding.
fn decoded<S: Signer>(seed: Seed) -> Vec<u8> {
    let encoded = S::random(seed).public_key();
    memory(S::PublicKey::read(&mut Copying(encoded.as_ref())).unwrap())
}

/// A public key from a private key has the bytes of one from its encoding. It is copied freely and
/// never wiped, so it must not hold more than the encoding gives.
fn public_key<S: Signer>() {
    for index in 0..8 {
        let derived = memory(S::random(TestRng::new(index)).public_key());
        assert_eq!(derived, decoded::<S>(TestRng::new(index)));
    }
}

/// The bytes end too early.
fn short(encoded: &mut [u8; 32]) -> &[u8] {
    &encoded[..31]
}

/// The number is larger than the order of the group.
fn too_large(encoded: &mut [u8; 32]) -> &[u8] {
    encoded[..8].fill(0xff);
    encoded
}

#[test]
fn ed25519_key() {
    signing::<ed25519::PrivateKey>();
    import::<ed25519::PrivateKey>(short);
    public_key::<ed25519::PrivateKey>();
}

#[test]
fn native_ed25519_key() {
    signing::<signing::SigningKey>();
    import::<signing::SigningKey>(short);
    public_key::<signing::SigningKey>();

    // The key itself holds a pointer to the secret part and the verifying key, in either order.
    let key = memory(signing::SigningKey::random(TestRng::new(0)));
    let pointer = [FILL; size_of::<usize>()];
    let rest = key
        .strip_prefix(&pointer)
        .or_else(|| key.strip_suffix(&pointer));
    let expected = decoded::<signing::SigningKey>(TestRng::new(0));
    assert_eq!(rest, Some(&expected[..]));
}

#[test]
fn secp256r1_keys() {
    signing::<secp256r1::standard::PrivateKey>();
    import::<secp256r1::standard::PrivateKey>(short);
    import::<secp256r1::standard::PrivateKey>(too_large);

    signing::<secp256r1::recoverable::PrivateKey>();
    import::<secp256r1::recoverable::PrivateKey>(short);
    import::<secp256r1::recoverable::PrivateKey>(too_large);
}

/// Signs a secret message with a fixed key. Signing hashes it without a copy in a block.
fn bls_signing<V: Variant>() {
    fn sign<V: Variant>(mut seed: Seed) -> V::Signature {
        let message = draw::<32>(&mut seed);
        let (private, _) = ops::keypair::<_, V>(&mut TestRng::new(0));
        ops::sign_message::<V>(&private, b"", &message[..])
    }
    fn signature<V: Variant>(seed: Seed) -> Vec<Vec<u8>> {
        vec![sign::<V>(seed).encode().to_vec()]
    }
    assert_clean(signature::<V>, |seed| {
        black_box(sign::<V>(seed));
    });
}

#[test]
fn bls12381_signatures() {
    bls_signing::<MinPk>();
    bls_signing::<MinSig>();
}

/// Both exchanges reject a public key of low order after they computed with the secret key.
#[test]
fn x25519_exchanges() {
    let low_order = [0u8; 32];
    assert_clean(nothing, |mut seed| {
        let ek = <X25519 as Kem>::EncapsulationKey::decode(Copying(&low_order[..])).unwrap();
        let (dk, _) = X25519::generate(&mut seed);
        assert!(X25519::decapsulate(dk, &ek).is_none());
        assert!(X25519::encapsulate(seed, &ek).is_none());
    });

    assert_clean(nothing, |mut seed| {
        let other = key_exchange::SecretKey::random(TestRng::new(100)).public_key();
        let key = key_exchange::SecretKey::random(&mut seed);
        black_box(key.public_key());
        relocate(key.exchange(&other).unwrap());

        let other = key_exchange::PublicKey::decode(Copying(&low_order[..])).unwrap();
        relocate(key_exchange::SecretKey::random(&mut seed));
        let key = key_exchange::SecretKey::random(seed);
        assert!(key.exchange(&other).is_none());
    });
}

/// Seals and opens a message, and fails to open a changed one.
#[test]
fn chacha20_poly1305() {
    assert_clean(nothing, |mut seed| {
        let key = seed.next_u64();
        let cipher = || ChaCha20Poly1305::random(TestRng::new(key));
        let mut data = draw::<64>(&mut seed);

        let (sender, tag) = cipher().seal(b"", &mut data[..]).unwrap();
        relocate(sender);
        let mut changed = data.clone();
        relocate(cipher().open(b"", &mut data[..], &tag).unwrap());
        changed[0] ^= 1;
        assert!(cipher().open(b"", &mut changed[..], &tag).is_none());
    });
}

/// A block cipher wipes its schedule where it is, and a [Secret] keeps it there.
#[test]
fn block_ciphers() {
    macro_rules! check {
        ($cipher:ty, $size:literal) => {
            assert_clean(nothing, |mut seed| {
                let cipher = Box::new(<$cipher>::new(&draw::<$size>(&mut seed)));
                drop(black_box(cipher));

                let cipher = Secret::new(<$cipher>::new(&draw::<$size>(&mut seed)));
                cipher.expose(|cipher| black_box(cipher.encrypt_block(&[0; _])));
                relocate(cipher.clone());
            });
        };
    }
    check!(Aes128, 16);
    check!(Aes192, 24);
    check!(Aes256, 32);
    check!(Rijndael192, 24);
    check!(Rijndael256, 32);

    // Five streams fill one group and leave a rest. The two lengths use different kernels.
    assert_clean(nothing, |mut seed| {
        let keys = draw::<160>(&mut seed);
        let counter = TweakedCtr {
            iv: [0; 16],
            base_tweak: 0,
            tweak_step: 1,
        };
        for length in [32, 72] {
            let mut outs = Zeroizing::new([0; 5 * 72]);
            ctr_le32_tweaked_batch_256(&keys[..], 32, counter, &mut outs[..], length, 5);
            black_box(&outs);
        }
    });
}
