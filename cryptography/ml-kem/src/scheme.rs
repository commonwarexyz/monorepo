#[cfg(not(feature = "std"))]
use alloc::vec;
use commonware_codec::{DecodeExt as _, FixedSize};
use commonware_cryptography::{
    Kem, Secret,
    secret::{GENERATOR_STACK, Scrub, scrubbed},
};
use commonware_utils::{Array, sequence::FixedBytes};
use core::hash::Hash;
use private::Backend;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// Length of a shared secret.
pub(super) const SHARED_SECRET_LENGTH: usize = 32;

/// Length of the key generation seed `d || z`.
pub(super) const KEY_SEED_LENGTH: usize = 64;

/// Length of the encapsulation seed `m`.
pub(super) const ENCAPSULATION_SEED_LENGTH: usize = 32;

/// A FIPS 203 parameter set.
///
/// The trait is sealed, so the variants of this crate are its only implementations. Each of them
/// is the [Kem] of its parameter set on one implementation of FIPS 203.
pub trait Variant:
    Kem<
        DecapsulationKey = DecapsulationKey<Self>,
        EncapsulationKey = <Self as Variant>::EncapsulationKey,
        Ciphertext = <Self as Variant>::Ciphertext,
        SharedSecret = [u8; SHARED_SECRET_LENGTH],
    > + Hash
    + Eq
    + private::Sealed
{
    /// Encapsulation key `ek`.
    type EncapsulationKey: Array;

    /// Ciphertext `c`.
    type Ciphertext: Array;
}

pub(super) mod private {
    use super::{ENCAPSULATION_SEED_LENGTH, KEY_SEED_LENGTH, SHARED_SECRET_LENGTH};
    use commonware_cryptography::{
        Secret,
        secret::{Scrub, Stack},
    };
    use zeroize::ZeroizeOnDrop;

    /// An implementation of FIPS 203 for the parameter set `V`.
    ///
    /// The methods take encapsulation keys and ciphertexts as encodings of the sizes of `V`. The
    /// scrub must clear the stack that the constant of the operation gives.
    pub trait Backend<V> {
        /// Decapsulation key as the implementation holds it.
        type DecapsulationKey: ZeroizeOnDrop + Send + Sync + 'static;

        /// Stack that key generation may use, from the draw of the seed on.
        const GENERATE: Stack;

        /// Stack that encapsulation may use, from the draw of the seed on.
        const ENCAPSULATE: Stack;

        /// Stack that decapsulation may use.
        const DECAPSULATE: Stack;

        /// Derives a key pair from the seed `d || z` with `ML-KEM.KeyGen_internal`. Writes the
        /// encapsulation key to `ek` and returns the decapsulation key.
        fn generate(
            scrub: Scrub<'_>,
            seed: &[u8; KEY_SEED_LENGTH],
            ek: &mut [u8],
        ) -> Self::DecapsulationKey;

        /// Encapsulates a shared secret to `ek` from the seed `m` with `ML-KEM.Encaps_internal`
        /// and writes the ciphertext to `ct`. Returns `None` if `ek` fails the modulus check of
        /// FIPS 203.
        fn encapsulate(
            scrub: Scrub<'_>,
            ek: &[u8],
            seed: &[u8; ENCAPSULATION_SEED_LENGTH],
            ct: &mut [u8],
        ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>>;

        /// Decapsulates `ct` with `ML-KEM.Decaps_internal`. Returns `None` if the implementation
        /// rejects the key or the ciphertext.
        fn decapsulate(
            scrub: Scrub<'_>,
            dk: Self::DecapsulationKey,
            ct: &[u8],
        ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>>;

        /// Returns the bytes of the public values that a decapsulation key holds and does not wipe.
        #[cfg(feature = "fuzz")]
        fn public(dk: &Self::DecapsulationKey) -> Vec<Vec<u8>>;

        /// Decodes the FIPS 203 decapsulation key `dk`, without the hash check of FIPS 203
        /// (Section 7.3).
        #[cfg(test)]
        fn decode(dk: &[u8]) -> Self::DecapsulationKey;

        /// Encodes a decapsulation key as the FIPS 203 decapsulation key `dk`.
        #[cfg(test)]
        fn encode(dk: &Self::DecapsulationKey) -> Vec<u8>;
    }

    /// Seals [super::Variant], so that only this crate implements it.
    pub trait Sealed: Sized {
        /// Implementation of FIPS 203 that the variant runs.
        type Backend: Backend<Self>;
    }
}

/// Implementation of FIPS 203 that the variant `V` runs.
type Implementation<V> = <V as private::Sealed>::Backend;

/// Encapsulation key of the parameter set `V`.
pub type EncapsulationKey<V> = <V as Variant>::EncapsulationKey;

/// Ciphertext of the parameter set `V`.
pub type Ciphertext<V> = <V as Variant>::Ciphertext;

/// Decapsulation key of the parameter set `V`, zeroized on drop.
///
/// The key has no encoding, so it cannot be stored or loaded. It holds the form of the key that
/// the implementation of `V` decapsulates with, whose size the crate documentation gives.
/// [Kem::decapsulate] consumes the key, so a key decapsulates one ciphertext.
pub struct DecapsulationKey<V: Variant>(<V::Backend as Backend<V>>::DecapsulationKey);

/// Draws a seed and derives a key pair.
pub fn generate_in<V: Variant>(
    scrub: Scrub<'_>,
    rng: &mut impl CryptoRng,
) -> (DecapsulationKey<V>, EncapsulationKey<V>) {
    let mut seed = Zeroizing::new([0u8; KEY_SEED_LENGTH]);
    scrub.reserve(GENERATOR_STACK);
    rng.fill_bytes(&mut *seed);
    generate_from_seed::<V>(scrub, &seed)
}

/// Draws a seed and encapsulates a shared secret to `ek`.
pub fn encapsulate_in<V: Variant>(
    scrub: Scrub<'_>,
    rng: &mut impl CryptoRng,
    ek: &EncapsulationKey<V>,
) -> Option<(Ciphertext<V>, Secret<[u8; SHARED_SECRET_LENGTH]>)> {
    let mut seed = Zeroizing::new([0u8; ENCAPSULATION_SEED_LENGTH]);
    scrub.reserve(GENERATOR_STACK);
    rng.fill_bytes(&mut *seed);
    encapsulate_from_seed::<V>(scrub, ek, &seed)
}

/// Decapsulates `ct`.
pub fn decapsulate_in<V: Variant>(
    scrub: Scrub<'_>,
    dk: DecapsulationKey<V>,
    ct: &Ciphertext<V>,
) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
    V::Backend::decapsulate(scrub, dk.0, ct.as_ref())
}

/// Derives the key pair of the parameter set `V` from the FIPS 203 seed `d || z`.
fn generate_from_seed<V: Variant>(
    scrub: Scrub<'_>,
    seed: &[u8; KEY_SEED_LENGTH],
) -> (DecapsulationKey<V>, EncapsulationKey<V>) {
    let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
    let dk = V::Backend::generate(scrub, seed, &mut ek);
    let ek = EncapsulationKey::<V>::decode(ek)
        .expect("an encapsulation key of the parameter set's size must decode");
    (DecapsulationKey(dk), ek)
}

/// Encapsulates a shared secret to `ek` with the FIPS 203 seed `m`, or returns `None` if `ek`
/// fails the modulus check.
fn encapsulate_from_seed<V: Variant>(
    scrub: Scrub<'_>,
    ek: &EncapsulationKey<V>,
    seed: &[u8; ENCAPSULATION_SEED_LENGTH],
) -> Option<(Ciphertext<V>, Secret<[u8; SHARED_SECRET_LENGTH]>)> {
    let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
    let shared = V::Backend::encapsulate(scrub, ek.as_ref(), seed, &mut ct)?;
    let ct =
        Ciphertext::<V>::decode(ct).expect("a ciphertext of the parameter set's size must decode");
    Some((ct, shared))
}

/// Returns the bytes of the public values that `dk` holds and does not wipe when it drops.
#[cfg(feature = "fuzz")]
#[commonware_macros::stability(ALPHA)]
pub fn public<V: Variant>(dk: &DecapsulationKey<V>) -> Vec<Vec<u8>> {
    V::Backend::public(&dk.0)
}

/// Returns the stack that key generation, encapsulation, and decapsulation clear.
#[cfg(feature = "fuzz")]
#[commonware_macros::stability(ALPHA)]
pub const fn stacks<V: Variant>() -> [commonware_cryptography::secret::Stack; 3] {
    [
        V::Backend::GENERATE,
        V::Backend::ENCAPSULATE,
        V::Backend::DECAPSULATE,
    ]
}

macro_rules! impl_kem {
    ($variant:ty) => {
        impl Kem for $variant {
            type DecapsulationKey = DecapsulationKey<$variant>;
            type EncapsulationKey = EncapsulationKey<$variant>;
            type Ciphertext = Ciphertext<$variant>;
            type SharedSecret = [u8; SHARED_SECRET_LENGTH];

            /// Generates a key pair and clears the stack that this used, with the first
            /// [GENERATOR_STACK](commonware_cryptography::secret::GENERATOR_STACK) bytes that
            /// `rng` used. The caller owns the returned key, which holds its secrets on the heap.
            fn generate(
                rng: &mut impl CryptoRng,
            ) -> (DecapsulationKey<$variant>, EncapsulationKey<$variant>) {
                scrubbed(
                    <Implementation<$variant> as Backend<$variant>>::GENERATE,
                    |scrub| generate_in::<$variant>(scrub, rng),
                )
            }

            /// Encapsulates a shared secret and clears the stack that this used, with the first
            /// [GENERATOR_STACK](commonware_cryptography::secret::GENERATOR_STACK) bytes that
            /// `rng` used. The caller owns the returned secret.
            fn encapsulate(
                rng: &mut impl CryptoRng,
                ek: &EncapsulationKey<$variant>,
            ) -> Option<(Ciphertext<$variant>, Secret<Self::SharedSecret>)> {
                scrubbed(
                    <Implementation<$variant> as Backend<$variant>>::ENCAPSULATE,
                    |scrub| encapsulate_in::<$variant>(scrub, rng, ek),
                )
            }

            /// Decapsulates a shared secret, wipes `dk` and clears the stack that this used. The
            /// caller owns the returned secret.
            fn decapsulate(
                dk: DecapsulationKey<$variant>,
                ct: &Ciphertext<$variant>,
            ) -> Option<Secret<Self::SharedSecret>> {
                scrubbed(
                    <Implementation<$variant> as Backend<$variant>>::DECAPSULATE,
                    |scrub| decapsulate_in::<$variant>(scrub, dk, ct),
                )
            }
        }
    };
}

/// Defines the variant `$name`: the parameter set whose encapsulation key and ciphertext take
/// `$ek` and `$ct` bytes, on the implementation `$backend`.
macro_rules! variant {
    ($(#[$doc:meta])* $name:ident, $backend:ty, $ek:literal, $ct:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
        pub struct $name;

        impl Variant for $name {
            type EncapsulationKey = FixedBytes<$ek>;
            type Ciphertext = FixedBytes<$ct>;
        }

        impl private::Sealed for $name {
            type Backend = $backend;
        }

        impl_kem!($name);
    };
}

#[cfg(all(
    any(feature = "std", test),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
variant!(
    /// ML-KEM-512 on aws-lc, NIST security category 1.
    MlKem512,
    crate::aws_lc::AwsLc,
    800,
    768
);

#[cfg(all(
    any(feature = "std", test),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
variant!(
    /// ML-KEM-768 on aws-lc, NIST security category 3.
    MlKem768,
    crate::aws_lc::AwsLc,
    1184,
    1088
);

#[cfg(all(
    any(feature = "std", test),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
variant!(
    /// ML-KEM-1024 on aws-lc, NIST security category 5.
    MlKem1024,
    crate::aws_lc::AwsLc,
    1568,
    1568
);

// The variants on the implementation of this crate, which `native` exports.
commonware_macros::stability_scope!(ALPHA {
    pub(crate) mod native {
        use super::*;

        variant!(
            /// ML-KEM-512 on the implementation of this crate, NIST security category 1.
            MlKem512,
            crate::native::Native,
            800,
            768
        );

        variant!(
            /// ML-KEM-768 on the implementation of this crate, NIST security category 3.
            MlKem768,
            crate::native::Native,
            1184,
            1088
        );

        variant!(
            /// ML-KEM-1024 on the implementation of this crate, NIST security category 5.
            MlKem1024,
            crate::native::Native,
            1568,
            1568
        );
    }
});

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::DecodeExt;
    use commonware_cryptography::secret::Stack;
    use commonware_formatting::{from_hex, hex};
    use commonware_utils::{TestRng, test_rng};
    use rand_core::Rng as _;
    use rstest::rstest;
    use sha3::{
        Digest as _, Sha3_256, Shake128,
        digest::{ExtendableOutput as _, Update as _, XofReader},
    };

    /// Test vectors of a parameter set, which every variant of it must pass.
    struct Answers {
        /// NIST ACVP key generation cases as `d:z:ek:dk`.
        key_gen: &'static str,

        /// NIST ACVP encapsulation cases as `ek:dk:m:c:k`.
        encapsulate: &'static str,

        /// NIST ACVP decapsulation cases as `dk:c:k`, one valid and one with a modified
        /// ciphertext.
        decapsulate: &'static str,

        /// SHA3-256 of the outputs of [known_answers], recorded from aws-lc.
        known_answers: &'static str,
    }

    const ML_KEM_512: Answers = Answers {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // ML-KEM-512 group (tgId 1), tcId 1 and 2.
        key_gen: include_str!("test_vectors/512/key_gen.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-512 encapsulation group (tgId 1), tcId 1 and 2.
        encapsulate: include_str!("test_vectors/512/encapsulate.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-512 decapsulation group (tgId 4), tcId 76 (modified ciphertext) and 77 (valid).
        decapsulate: include_str!("test_vectors/512/decapsulate.txt"),

        known_answers: "31139db9d66b7af5c2528404997306ac66474e51efbf38679d9373b5ec7a9868",
    };

    const ML_KEM_768: Answers = Answers {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // ML-KEM-768 group (tgId 2), tcId 26 and 27.
        key_gen: include_str!("test_vectors/768/key_gen.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-768 encapsulation group (tgId 2), tcId 26 and 27.
        encapsulate: include_str!("test_vectors/768/encapsulate.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-768 decapsulation group (tgId 5), tcId 86 (valid) and 87 (modified ciphertext).
        decapsulate: include_str!("test_vectors/768/decapsulate.txt"),

        known_answers: "9b895d31e7e01f2ea77c50d461edec7537e6bbdf5c6ceb08ac3248392c30b5e2",
    };

    const ML_KEM_1024: Answers = Answers {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // ML-KEM-1024 group (tgId 3), tcId 51 and 52.
        key_gen: include_str!("test_vectors/1024/key_gen.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-1024 encapsulation group (tgId 3), tcId 51 and 52.
        encapsulate: include_str!("test_vectors/1024/encapsulate.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-1024 decapsulation group (tgId 6), tcId 96 (valid) and 97 (modified ciphertext).
        decapsulate: include_str!("test_vectors/1024/decapsulate.txt"),

        known_answers: "388f7a1e8fbc4b4ca93cf795d03453a0cff6d510a6df3b82ae22d4b928f1f57a",
    };

    /// A variant and the test vectors of its parameter set.
    trait Vectors: Variant {
        const ANSWERS: &'static Answers;
    }

    /// Decodes the colon-separated hex fields of a vector line.
    fn fields<const N: usize>(line: &str) -> [Vec<u8>; N] {
        let fields: Vec<_> = line
            .split(':')
            .map(|field| from_hex(field).unwrap())
            .collect();
        fields.try_into().unwrap()
    }

    /// Runs key generation of the implementation.
    fn derive<V: Variant>(
        seed: &[u8; KEY_SEED_LENGTH],
        ek: &mut [u8],
    ) -> <V::Backend as Backend<V>>::DecapsulationKey {
        scrubbed(V::Backend::GENERATE, |scrub| {
            V::Backend::generate(scrub, seed, ek)
        })
    }

    /// Runs encapsulation of the implementation.
    fn send<V: Variant>(
        ek: &[u8],
        seed: &[u8; ENCAPSULATION_SEED_LENGTH],
        ct: &mut [u8],
    ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
        scrubbed(V::Backend::ENCAPSULATE, |scrub| {
            V::Backend::encapsulate(scrub, ek, seed, ct)
        })
    }

    /// Runs decapsulation of the implementation.
    fn receive<V: Variant>(
        dk: <V::Backend as Backend<V>>::DecapsulationKey,
        ct: &[u8],
    ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
        scrubbed(V::Backend::DECAPSULATE, |scrub| {
            V::Backend::decapsulate(scrub, dk, ct)
        })
    }

    /// Returns the bytes of a secret.
    fn exposed(secret: Secret<[u8; SHARED_SECRET_LENGTH]>) -> [u8; SHARED_SECRET_LENGTH] {
        scrubbed(Stack::bytes::<4096>(), |scrub| {
            secret.expose(scrub, |secret| *secret)
        })
    }

    /// Returns a number below `bound` read from `draws`.
    fn index(draws: &mut impl XofReader, bound: usize) -> usize {
        let mut bytes = [0u8; 8];
        draws.read(&mut bytes);
        (u64::from_le_bytes(bytes) % bound as u64) as usize
    }

    /// Runs one exchange of the variant `V` from the RNG stream `seed` and returns every
    /// output.
    fn exchange<V: Variant>(
        seed: u64,
    ) -> (
        Vec<u8>,
        EncapsulationKey<V>,
        Ciphertext<V>,
        [u8; SHARED_SECRET_LENGTH],
    ) {
        let mut rng = TestRng::new(seed);
        let (dk, ek) = V::generate(&mut rng);
        let (ct, shared) = V::encapsulate(&mut rng, &ek).unwrap();
        (V::Backend::encode(&dk.0), ek, ct, exposed(shared))
    }

    /// Checks that decapsulation recovers the encapsulated secret.
    fn roundtrip<V: Variant>() {
        let mut rng = test_rng();
        let (dk, ek) = V::generate(&mut rng);
        let (ct, sent) = V::encapsulate(&mut rng, &ek).unwrap();
        let received = V::decapsulate(dk, &ct).unwrap();
        assert_eq!(exposed(sent), exposed(received));
    }

    /// Checks that every output comes from the RNG alone. The same stream reproduces every
    /// byte, another stream changes every output, and the bytes drawn are `d || z` followed by
    /// `m`.
    fn deterministic<V: Variant>() {
        // The same stream reproduces the exchange.
        let first = exchange::<V>(1);
        assert_eq!(first, exchange::<V>(1));

        // Another stream changes every output.
        let other = exchange::<V>(2);
        assert_ne!(first.0, other.0);
        assert_ne!(first.1, other.1);
        assert_ne!(first.2, other.2);
        assert_ne!(first.3, other.3);

        // The stream supplies the FIPS 203 seeds in order: the implementation derives the same
        // outputs from the bytes drawn.
        let mut rng = TestRng::new(1);
        let mut key_seed = [0u8; KEY_SEED_LENGTH];
        rng.fill_bytes(&mut key_seed);
        let mut m = [0u8; ENCAPSULATION_SEED_LENGTH];
        rng.fill_bytes(&mut m);
        let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
        let dk = derive::<V>(&key_seed, &mut ek);
        let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
        let shared = send::<V>(&ek, &m, &mut ct).unwrap();
        assert_eq!(first.0, V::Backend::encode(&dk));
        assert_eq!(first.1.as_ref(), ek);
        assert_eq!(first.2.as_ref(), ct);
        assert_eq!(first.3, exposed(shared));
    }

    /// Checks that encapsulation rejects a key whose coefficients are not reduced modulo q, as
    /// the FIPS 203 modulus check requires. Every 12 bit coefficient of an all-ones key is 4095.
    fn rejects_unreduced_key<V: Variant>() {
        let bytes = vec![u8::MAX; EncapsulationKey::<V>::SIZE];
        let ek = EncapsulationKey::<V>::decode(bytes).unwrap();
        assert!(V::encapsulate(&mut test_rng(), &ek).is_none());
    }

    /// Checks key generation from `d || z` against NIST ACVP vectors.
    fn acvp_key_gen<V: Vectors>() {
        assert_eq!(V::ANSWERS.key_gen.lines().count(), 2);
        for line in V::ANSWERS.key_gen.lines() {
            let [d, z, ek, dk] = fields(line);
            let seed: [u8; KEY_SEED_LENGTH] = [d, z].concat().try_into().unwrap();
            let mut derived_ek = vec![0u8; ek.len()];
            let derived_dk = derive::<V>(&seed, &mut derived_ek);
            assert_eq!(derived_ek, ek);
            assert_eq!(V::Backend::encode(&derived_dk), dk);
        }
    }

    /// Checks encapsulation with `m` against NIST ACVP vectors, and that decapsulation
    /// recovers each secret.
    fn acvp_encapsulate<V: Vectors>() {
        assert_eq!(V::ANSWERS.encapsulate.lines().count(), 2);
        for line in V::ANSWERS.encapsulate.lines() {
            let [ek, dk, m, c, k] = fields(line);

            // Encapsulation yields the expected ciphertext and secret.
            let m = m.try_into().unwrap();
            let mut ct = vec![0u8; c.len()];
            let sent = send::<V>(&ek, &m, &mut ct);
            assert_eq!(ct, c);
            assert_eq!(exposed(sent.unwrap()).as_slice(), k);

            // Decapsulation recovers the secret.
            let dk = V::Backend::decode(&dk);
            let received = receive::<V>(dk, &ct);
            assert_eq!(exposed(received.unwrap()).as_slice(), k);
        }
    }

    /// Checks decapsulation against NIST ACVP vectors, including the implicit rejection secret
    /// of a modified ciphertext.
    fn acvp_decapsulate<V: Vectors>() {
        assert_eq!(V::ANSWERS.decapsulate.lines().count(), 2);
        for line in V::ANSWERS.decapsulate.lines() {
            let [dk, c, k] = fields(line);
            let dk = V::Backend::decode(&dk);
            let shared = receive::<V>(dk, &c);
            assert_eq!(exposed(shared.unwrap()).as_slice(), k);
        }
    }

    /// Checks 64 exchanges against the digest of their outputs that aws-lc gives, so that every
    /// implementation of the crate gives the same keys, ciphertexts, and secrets.
    ///
    /// Each exchange draws its seeds from SHAKE128 and records the keys, the ciphertext, and the
    /// secrets that decapsulation returns for the ciphertext, for the ciphertext with one bit
    /// flipped, and for random bytes in place of a ciphertext. It also places the modulus check
    /// at one coefficient: encapsulation must reject the encapsulation key with that coefficient
    /// equal to `q` and accept it with `q - 1` there, and the exchange records the ciphertext
    /// and secret of the second.
    fn known_answers<V: Vectors>() {
        let mut draws = Shake128::default();
        draws.update(b"known answers");
        let mut draws = draws.finalize_xof();
        let mut transcript = Vec::new();
        for _ in 0..64 {
            let mut key_seed = [0u8; KEY_SEED_LENGTH];
            draws.read(&mut key_seed);
            let mut m = [0u8; ENCAPSULATION_SEED_LENGTH];
            draws.read(&mut m);

            // Key generation.
            let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
            let dk = V::Backend::encode(&derive::<V>(&key_seed, &mut ek));
            transcript.extend_from_slice(&ek);
            transcript.extend_from_slice(&dk);

            // Encapsulation.
            let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
            let sent = exposed(send::<V>(&ek, &m, &mut ct).unwrap());
            transcript.extend_from_slice(&ct);
            transcript.extend_from_slice(&sent);

            // Decapsulation of the ciphertext, of the ciphertext with one bit flipped, and of
            // random bytes.
            let mut flipped = ct.clone();
            let bit = index(&mut draws, 8 * ct.len());
            flipped[bit / 8] ^= 1 << (bit % 8);
            let mut random = vec![0u8; ct.len()];
            draws.read(&mut random);
            for (ct, valid) in [(&ct, true), (&flipped, false), (&random, false)] {
                let key = V::Backend::decode(&dk);
                let received = exposed(receive::<V>(key, ct).unwrap());
                assert_eq!(received == sent, valid);
                transcript.extend_from_slice(&received);
            }

            // The modulus check. Coefficient `i` takes the 12 bits from bit `12 * i` on.
            let coefficient = index(&mut draws, (ek.len() - 32) * 8 / 12);
            for (value, accepted) in [(3329u16, false), (3328, true)] {
                let mut ek = ek.clone();
                for bit in 0..12 {
                    let position = 12 * coefficient + bit;
                    ek[position / 8] &= !(1 << (position % 8));
                    ek[position / 8] |= ((value >> bit) as u8 & 1) << (position % 8);
                }
                let outcome = send::<V>(&ek, &m, &mut ct);
                assert_eq!(outcome.is_some(), accepted);
                if let Some(shared) = outcome {
                    transcript.extend_from_slice(&ct);
                    transcript.extend_from_slice(&exposed(shared));
                }
            }
        }
        assert_eq!(
            hex(&Sha3_256::digest(&transcript)),
            V::ANSWERS.known_answers
        );
    }

    /// Runs every test of this module on the variants `$v512`, `$v768`, and `$v1024`, of
    /// ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
    macro_rules! variant_tests {
        ($name:ident, $v512:path, $v768:path, $v1024:path) => {
            mod $name {
                use super::*;

                impl Vectors for $v512 {
                    const ANSWERS: &'static Answers = &ML_KEM_512;
                }

                impl Vectors for $v768 {
                    const ANSWERS: &'static Answers = &ML_KEM_768;
                }

                impl Vectors for $v1024 {
                    const ANSWERS: &'static Answers = &ML_KEM_1024;
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn roundtrip<V: Variant>(#[case] _kem: V) {
                    super::roundtrip::<V>();
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn deterministic<V: Variant>(#[case] _kem: V) {
                    super::deterministic::<V>();
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn rejects_unreduced_key<V: Variant>(#[case] _kem: V) {
                    super::rejects_unreduced_key::<V>();
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn acvp_key_gen<V: Vectors>(#[case] _kem: V) {
                    super::acvp_key_gen::<V>();
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn acvp_encapsulate<V: Vectors>(#[case] _kem: V) {
                    super::acvp_encapsulate::<V>();
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn acvp_decapsulate<V: Vectors>(#[case] _kem: V) {
                    super::acvp_decapsulate::<V>();
                }

                #[rstest]
                #[case::ml_kem_512($v512)]
                #[case::ml_kem_768($v768)]
                #[case::ml_kem_1024($v1024)]
                fn known_answers<V: Vectors>(#[case] _kem: V) {
                    super::known_answers::<V>();
                }
            }
        };
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    variant_tests!(aws_lc, MlKem512, MlKem768, MlKem1024);
    commonware_macros::stability_scope!(ALPHA {
        variant_tests!(
            native,
            crate::native::MlKem512,
            crate::native::MlKem768,
            crate::native::MlKem1024
        );
    });

    /// Checks that aws-lc does not decapsulate with a key whose stored hash of the encapsulation
    /// key is wrong, as the FIPS 203 hash check requires.
    ///
    /// aws-lc keeps a decapsulation key as the FIPS 203 `dk` and checks the hash each time it
    /// decapsulates. The implementation of this crate keeps the key decoded, and only tests
    /// decode a `dk`, without the check.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn rejects_corrupt_decapsulation_key<V: Variant>(#[case] _kem: V) {
        let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
        let dk = derive::<V>(&[1; KEY_SEED_LENGTH], &mut ek);
        let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
        send::<V>(&ek, &[2; ENCAPSULATION_SEED_LENGTH], &mut ct).unwrap();
        let mut bytes = V::Backend::encode(&dk);
        assert!(receive::<V>(dk, &ct).is_some());
        let hash = bytes.len() - 64;
        bytes[hash] ^= 1;
        let dk = V::Backend::decode(&bytes);
        assert!(receive::<V>(dk, &ct).is_none());
    }
}
