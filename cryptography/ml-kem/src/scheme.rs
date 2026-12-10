use super::Selected;
#[cfg(not(feature = "std"))]
use alloc::vec;
use commonware_codec::{DecodeExt as _, FixedSize};
use commonware_cryptography::{Kem, Secret};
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
/// The trait is sealed, so [MlKem512], [MlKem768], and [MlKem1024] are its only
/// implementations. Each of them is the [Kem] of its parameter set.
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
    use commonware_cryptography::Secret;

    /// An implementation of FIPS 203 for the parameter set `V`.
    ///
    /// The methods take encapsulation keys and ciphertexts as encodings of the sizes of `V`.
    pub trait Backend<V> {
        /// Decapsulation key as the implementation holds it, zeroized on drop.
        type DecapsulationKey: Send + 'static;

        /// Derives a key pair from the seed `d || z` with `ML-KEM.KeyGen_internal`. Writes the
        /// encapsulation key to `ek` and returns the decapsulation key.
        fn generate(seed: &[u8; KEY_SEED_LENGTH], ek: &mut [u8]) -> Self::DecapsulationKey;

        /// Encapsulates a shared secret to `ek` from the seed `m` with `ML-KEM.Encaps_internal`
        /// and writes the ciphertext to `ct`. Returns `None` if `ek` fails the modulus check of
        /// FIPS 203.
        fn encapsulate(
            ek: &[u8],
            seed: &[u8; ENCAPSULATION_SEED_LENGTH],
            ct: &mut [u8],
        ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>>;

        /// Decapsulates `ct` with `ML-KEM.Decaps_internal`. Returns `None` if the implementation
        /// rejects the key or the ciphertext.
        fn decapsulate(
            dk: Self::DecapsulationKey,
            ct: &[u8],
        ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>>;

        /// Decodes the FIPS 203 decapsulation key `dk`, without the hash check of FIPS 203
        /// (Section 7.3).
        #[cfg(test)]
        fn decode(dk: &[u8]) -> Self::DecapsulationKey;

        /// Encodes a decapsulation key as the FIPS 203 decapsulation key `dk`.
        #[cfg(test)]
        fn encode(dk: &Self::DecapsulationKey) -> Vec<u8>;
    }

    /// The implementation of FIPS 203 that a [super::Variant] runs. The trait is sealed, so only
    /// this crate implements [super::Variant].
    pub trait Sealed: Sized {
        /// Implementation of FIPS 203 that this target runs.
        type Backend: Backend<Self>;
    }
}

/// Encapsulation key of the parameter set `V`.
pub type EncapsulationKey<V> = <V as Variant>::EncapsulationKey;

/// Ciphertext of the parameter set `V`.
pub type Ciphertext<V> = <V as Variant>::Ciphertext;

/// Decapsulation key of the parameter set `V`, zeroized on drop.
///
/// The key has no encoding, so it cannot be stored or loaded. It holds the form of the key that
/// the implementation of the build decapsulates with, whose size the crate documentation gives.
/// [Kem::decapsulate] consumes the key, so a key decapsulates one ciphertext.
pub struct DecapsulationKey<V: Variant>(<V::Backend as Backend<V>>::DecapsulationKey);

/// ML-KEM-512 as a key encapsulation mechanism, NIST security category 1.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct MlKem512;

impl Variant for MlKem512 {
    type EncapsulationKey = FixedBytes<800>;
    type Ciphertext = FixedBytes<768>;
}

impl private::Sealed for MlKem512 {
    type Backend = Selected;
}

/// ML-KEM-768 as a key encapsulation mechanism, NIST security category 3.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct MlKem768;

impl Variant for MlKem768 {
    type EncapsulationKey = FixedBytes<1184>;
    type Ciphertext = FixedBytes<1088>;
}

impl private::Sealed for MlKem768 {
    type Backend = Selected;
}

/// ML-KEM-1024 as a key encapsulation mechanism, NIST security category 5.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct MlKem1024;

impl Variant for MlKem1024 {
    type EncapsulationKey = FixedBytes<1568>;
    type Ciphertext = FixedBytes<1568>;
}

impl private::Sealed for MlKem1024 {
    type Backend = Selected;
}

/// Derives the key pair of the parameter set `V` from the FIPS 203 seed `d || z`.
fn generate_from_seed<V: Variant>(
    seed: &[u8; KEY_SEED_LENGTH],
) -> (DecapsulationKey<V>, EncapsulationKey<V>) {
    let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
    let dk = V::Backend::generate(seed, &mut ek);
    let ek = EncapsulationKey::<V>::decode(ek)
        .expect("an encapsulation key of the parameter set's size must decode");
    (DecapsulationKey(dk), ek)
}

/// Encapsulates a shared secret to `ek` with the FIPS 203 seed `m`, or returns `None` if `ek`
/// fails the modulus check.
fn encapsulate_from_seed<V: Variant>(
    ek: &EncapsulationKey<V>,
    seed: &[u8; ENCAPSULATION_SEED_LENGTH],
) -> Option<(Ciphertext<V>, Secret<[u8; SHARED_SECRET_LENGTH]>)> {
    let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
    let shared = V::Backend::encapsulate(ek.as_ref(), seed, &mut ct)?;
    let ct =
        Ciphertext::<V>::decode(ct).expect("a ciphertext of the parameter set's size must decode");
    Some((ct, shared))
}

macro_rules! impl_kem {
    ($variant:ty) => {
        impl Kem for $variant {
            type DecapsulationKey = DecapsulationKey<$variant>;
            type EncapsulationKey = EncapsulationKey<$variant>;
            type Ciphertext = Ciphertext<$variant>;
            type SharedSecret = [u8; SHARED_SECRET_LENGTH];

            fn generate(
                mut rng: impl CryptoRng,
            ) -> (DecapsulationKey<$variant>, EncapsulationKey<$variant>) {
                let mut seed = Zeroizing::new([0u8; KEY_SEED_LENGTH]);
                rng.fill_bytes(&mut *seed);
                generate_from_seed::<$variant>(&seed)
            }

            fn encapsulate(
                mut rng: impl CryptoRng,
                ek: &EncapsulationKey<$variant>,
            ) -> Option<(Ciphertext<$variant>, Secret<Self::SharedSecret>)> {
                let mut seed = Zeroizing::new([0u8; ENCAPSULATION_SEED_LENGTH]);
                rng.fill_bytes(&mut *seed);
                encapsulate_from_seed::<$variant>(ek, &seed)
            }

            fn decapsulate(
                dk: DecapsulationKey<$variant>,
                ct: &Ciphertext<$variant>,
            ) -> Option<Secret<Self::SharedSecret>> {
                <<$variant as private::Sealed>::Backend as Backend<$variant>>::decapsulate(
                    dk.0,
                    ct.as_ref(),
                )
            }
        }
    };
}

impl_kem!(MlKem512);
impl_kem!(MlKem768);
impl_kem!(MlKem1024);

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use crate::aws_lc::AwsLc;
    use commonware_codec::DecodeExt;
    use commonware_formatting::from_hex;
    use commonware_utils::{TestRng, test_rng};
    use rand_core::Rng as _;
    use rstest::rstest;

    /// NIST ACVP vectors of a parameter set.
    trait Vectors: Variant {
        /// Key generation cases as `d:z:ek:dk`.
        const KEY_GEN: &'static str;

        /// Encapsulation cases as `ek:dk:m:c:k`.
        const ENCAPSULATE: &'static str;

        /// Decapsulation cases as `dk:c:k`, one valid and one with a modified ciphertext.
        const DECAPSULATE: &'static str;
    }

    impl Vectors for MlKem512 {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // ML-KEM-512 group (tgId 1), tcId 1 and 2.
        const KEY_GEN: &'static str = include_str!("test_vectors/512/key_gen.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-512 encapsulation group (tgId 1), tcId 1 and 2.
        const ENCAPSULATE: &'static str = include_str!("test_vectors/512/encapsulate.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-512 decapsulation group (tgId 4), tcId 76 (modified ciphertext) and 77 (valid).
        const DECAPSULATE: &'static str = include_str!("test_vectors/512/decapsulate.txt");
    }

    impl Vectors for MlKem768 {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // ML-KEM-768 group (tgId 2), tcId 26 and 27.
        const KEY_GEN: &'static str = include_str!("test_vectors/768/key_gen.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-768 encapsulation group (tgId 2), tcId 26 and 27.
        const ENCAPSULATE: &'static str = include_str!("test_vectors/768/encapsulate.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-768 decapsulation group (tgId 5), tcId 86 (valid) and 87 (modified ciphertext).
        const DECAPSULATE: &'static str = include_str!("test_vectors/768/decapsulate.txt");
    }

    impl Vectors for MlKem1024 {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // ML-KEM-1024 group (tgId 3), tcId 51 and 52.
        const KEY_GEN: &'static str = include_str!("test_vectors/1024/key_gen.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-1024 encapsulation group (tgId 3), tcId 51 and 52.
        const ENCAPSULATE: &'static str = include_str!("test_vectors/1024/encapsulate.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
        // ML-KEM-1024 decapsulation group (tgId 6), tcId 96 (valid) and 97 (modified ciphertext).
        const DECAPSULATE: &'static str = include_str!("test_vectors/1024/decapsulate.txt");
    }

    /// Decodes the colon-separated hex fields of a vector line.
    fn fields<const N: usize>(line: &str) -> [Vec<u8>; N] {
        let fields: Vec<_> = line
            .split(':')
            .map(|field| from_hex(field).unwrap())
            .collect();
        fields.try_into().unwrap()
    }

    /// Returns the bytes of a secret.
    fn exposed(secret: Secret<[u8; SHARED_SECRET_LENGTH]>) -> [u8; SHARED_SECRET_LENGTH] {
        secret.expose(|secret| *secret)
    }

    /// Runs one exchange of the parameter set `V` from the RNG stream `seed` and returns every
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
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn roundtrip<V: Variant>(#[case] _kem: V) {
        let mut rng = test_rng();
        let (dk, ek) = V::generate(&mut rng);
        let (ct, sent) = V::encapsulate(&mut rng, &ek).unwrap();
        let received = V::decapsulate(dk, &ct).unwrap();
        assert_eq!(exposed(sent), exposed(received));
    }

    /// Checks that every output comes from the RNG alone. The same stream reproduces every
    /// byte, another stream changes every output, and the bytes drawn are `d || z` followed by
    /// `m`.
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn deterministic<V: Variant>(#[case] _kem: V) {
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
        let dk = V::Backend::generate(&key_seed, &mut ek);
        let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
        let shared = V::Backend::encapsulate(&ek, &m, &mut ct).unwrap();
        assert_eq!(first.0, V::Backend::encode(&dk));
        assert_eq!(first.1.as_ref(), ek);
        assert_eq!(first.2.as_ref(), ct);
        assert_eq!(first.3, exposed(shared));
    }

    /// Checks that encapsulation rejects a key whose coefficients are not reduced modulo q, as
    /// the FIPS 203 modulus check requires. Every 12 bit coefficient of an all-ones key is 4095.
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn rejects_unreduced_key<V: Variant>(#[case] _kem: V) {
        let bytes = vec![u8::MAX; EncapsulationKey::<V>::SIZE];
        let ek = EncapsulationKey::<V>::decode(bytes).unwrap();
        assert!(V::encapsulate(test_rng(), &ek).is_none());
    }

    /// Checks the implementation `$backend` against the NIST ACVP vectors of every parameter
    /// set.
    macro_rules! backend_tests {
        ($name:ident, $backend:ty) => {
            mod $name {
                use super::*;

                /// Checks key generation from `d || z` against NIST ACVP vectors.
                #[rstest]
                #[case::ml_kem_512(MlKem512)]
                #[case::ml_kem_768(MlKem768)]
                #[case::ml_kem_1024(MlKem1024)]
                fn acvp_key_gen<V: Vectors>(#[case] _kem: V)
                where
                    $backend: Backend<V>,
                {
                    assert_eq!(V::KEY_GEN.lines().count(), 2);
                    for line in V::KEY_GEN.lines() {
                        let [d, z, ek, dk] = fields(line);
                        let seed: [u8; KEY_SEED_LENGTH] = [d, z].concat().try_into().unwrap();
                        let mut derived_ek = vec![0u8; ek.len()];
                        let derived_dk = <$backend as Backend<V>>::generate(&seed, &mut derived_ek);
                        assert_eq!(derived_ek, ek);
                        assert_eq!(<$backend as Backend<V>>::encode(&derived_dk), dk);
                    }
                }

                /// Checks encapsulation with `m` against NIST ACVP vectors, and that
                /// decapsulation recovers each secret.
                #[rstest]
                #[case::ml_kem_512(MlKem512)]
                #[case::ml_kem_768(MlKem768)]
                #[case::ml_kem_1024(MlKem1024)]
                fn acvp_encapsulate<V: Vectors>(#[case] _kem: V)
                where
                    $backend: Backend<V>,
                {
                    assert_eq!(V::ENCAPSULATE.lines().count(), 2);
                    for line in V::ENCAPSULATE.lines() {
                        let [ek, dk, m, c, k] = fields(line);

                        // Encapsulation yields the expected ciphertext and secret.
                        let m = m.try_into().unwrap();
                        let mut ct = vec![0u8; c.len()];
                        let sent = <$backend as Backend<V>>::encapsulate(&ek, &m, &mut ct);
                        assert_eq!(ct, c);
                        assert_eq!(exposed(sent.unwrap()).as_slice(), k);

                        // Decapsulation recovers the secret.
                        let dk = <$backend as Backend<V>>::decode(&dk);
                        let received = <$backend as Backend<V>>::decapsulate(dk, &ct);
                        assert_eq!(exposed(received.unwrap()).as_slice(), k);
                    }
                }

                /// Checks decapsulation against NIST ACVP vectors, including the implicit
                /// rejection secret of a modified ciphertext.
                #[rstest]
                #[case::ml_kem_512(MlKem512)]
                #[case::ml_kem_768(MlKem768)]
                #[case::ml_kem_1024(MlKem1024)]
                fn acvp_decapsulate<V: Vectors>(#[case] _kem: V)
                where
                    $backend: Backend<V>,
                {
                    assert_eq!(V::DECAPSULATE.lines().count(), 2);
                    for line in V::DECAPSULATE.lines() {
                        let [dk, c, k] = fields(line);
                        let dk = <$backend as Backend<V>>::decode(&dk);
                        let shared = <$backend as Backend<V>>::decapsulate(dk, &c);
                        assert_eq!(exposed(shared.unwrap()).as_slice(), k);
                    }
                }
            }
        };
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    backend_tests!(on_aws_lc, AwsLc);
    commonware_macros::stability_scope!(WIP {
        backend_tests!(on_native, crate::native::Native);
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
    fn rejects_corrupt_decapsulation_key<V: Variant>(#[case] _kem: V)
    where
        AwsLc: Backend<V>,
    {
        let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
        let dk = <AwsLc as Backend<V>>::generate(&[1; KEY_SEED_LENGTH], &mut ek);
        let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
        <AwsLc as Backend<V>>::encapsulate(&ek, &[2; ENCAPSULATION_SEED_LENGTH], &mut ct).unwrap();
        let mut bytes = <AwsLc as Backend<V>>::encode(&dk);
        assert!(<AwsLc as Backend<V>>::decapsulate(dk, &ct).is_some());
        let hash = bytes.len() - 64;
        bytes[hash] ^= 1;
        let dk = <AwsLc as Backend<V>>::decode(&bytes);
        assert!(<AwsLc as Backend<V>>::decapsulate(dk, &ct).is_none());
    }

    commonware_macros::stability_scope!(WIP, cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64"
    )) {
        use crate::native::Native;

        /// Checks that aws-lc and the implementation of this crate agree on every output: keys,
        /// ciphertexts, and the secrets of a ciphertext, of the ciphertext with one bit flipped,
        /// and of random bytes in place of a ciphertext. Both must also apply the modulus check
        /// at the same coefficient: they reject an encapsulation key with one coefficient equal
        /// to `q` and accept it with `q - 1` there.
        #[rstest]
        #[case::ml_kem_512(MlKem512)]
        #[case::ml_kem_768(MlKem768)]
        #[case::ml_kem_1024(MlKem1024)]
        fn backends_agree<V: Variant>(#[case] _kem: V)
        where
            AwsLc: Backend<V>,
            Native: Backend<V>,
        {
            let mut rng = test_rng();
            for _ in 0..64 {
                let mut key_seed = [0u8; KEY_SEED_LENGTH];
                rng.fill_bytes(&mut key_seed);
                let mut m = [0u8; ENCAPSULATION_SEED_LENGTH];
                rng.fill_bytes(&mut m);

                // Key generation.
                let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
                let dk = <AwsLc as Backend<V>>::generate(&key_seed, &mut ek);
                let dk = <AwsLc as Backend<V>>::encode(&dk);
                let mut native_ek = vec![0u8; ek.len()];
                let native_dk = <Native as Backend<V>>::generate(&key_seed, &mut native_ek);
                assert_eq!(native_ek, ek);
                assert_eq!(<Native as Backend<V>>::encode(&native_dk), dk);

                // Encapsulation.
                let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
                let sent = exposed(<AwsLc as Backend<V>>::encapsulate(&ek, &m, &mut ct).unwrap());
                let mut native_ct = vec![0u8; ct.len()];
                let native = <Native as Backend<V>>::encapsulate(&ek, &m, &mut native_ct);
                assert_eq!(native_ct, ct);
                assert_eq!(exposed(native.unwrap()), sent);

                // Decapsulation of the ciphertext, of the ciphertext with one bit flipped, and of
                // random bytes.
                let mut flipped = ct.clone();
                let bit = rng.next_u64() as usize % (8 * ct.len());
                flipped[bit / 8] ^= 1 << (bit % 8);
                let mut random = vec![0u8; ct.len()];
                rng.fill_bytes(&mut random);
                for (ct, valid) in [(&ct, true), (&flipped, false), (&random, false)] {
                    let key = <AwsLc as Backend<V>>::decode(&dk);
                    let received = exposed(<AwsLc as Backend<V>>::decapsulate(key, ct).unwrap());
                    let key = <Native as Backend<V>>::decode(&dk);
                    let native = <Native as Backend<V>>::decapsulate(key, ct).unwrap();
                    assert_eq!(exposed(native), received);
                    assert_eq!(received == sent, valid);
                }

                // The modulus check. Coefficient `i` takes the 12 bits from bit `12 * i` on.
                let coefficient = rng.next_u64() as usize % ((ek.len() - 32) * 8 / 12);
                for (value, accepted) in [(3329u16, false), (3328, true)] {
                    let mut ek = ek.clone();
                    for bit in 0..12 {
                        let position = 12 * coefficient + bit;
                        ek[position / 8] &= !(1 << (position % 8));
                        ek[position / 8] |= ((value >> bit) as u8 & 1) << (position % 8);
                    }
                    let outcome = <AwsLc as Backend<V>>::encapsulate(&ek, &m, &mut ct);
                    let native = <Native as Backend<V>>::encapsulate(&ek, &m, &mut native_ct);
                    assert_eq!(outcome.is_some(), accepted);
                    assert_eq!(native.map(exposed), outcome.map(exposed));
                    if accepted {
                        assert_eq!(native_ct, ct);
                    }
                }
            }
        }
    });
}
