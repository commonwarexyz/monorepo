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

        /// Decodes the FIPS 203 decapsulation key `dk`. An implementation that checks the key
        /// while it decodes returns `None` for a key that fails the hash check of FIPS 203
        /// (Section 7.3).
        #[cfg(test)]
        fn decode(dk: &[u8]) -> Option<Self::DecapsulationKey>;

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

    /// Returns the decapsulation key that the FIPS 203 `dk` in `bytes` encodes, or `None` if the
    /// implementation rejects it.
    fn decapsulation_key<V: Variant>(bytes: &[u8]) -> Option<DecapsulationKey<V>> {
        V::Backend::decode(bytes).map(DecapsulationKey)
    }

    /// Returns the FIPS 203 `dk` that encodes `dk`.
    fn encoded<V: Variant>(dk: &DecapsulationKey<V>) -> Vec<u8> {
        V::Backend::encode(&dk.0)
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
        (encoded(&dk), ek, ct, shared.expose(|shared| *shared))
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
        sent.expose(|sent| received.expose(|received| assert_eq!(sent, received)));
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

        // The stream supplies the FIPS 203 seeds in order.
        let mut rng = TestRng::new(1);
        let mut key_seed = [0u8; KEY_SEED_LENGTH];
        rng.fill_bytes(&mut key_seed);
        let mut encapsulation_seed = [0u8; ENCAPSULATION_SEED_LENGTH];
        rng.fill_bytes(&mut encapsulation_seed);
        let (dk, ek) = generate_from_seed::<V>(&key_seed);
        let (ct, shared) = encapsulate_from_seed::<V>(&ek, &encapsulation_seed).unwrap();
        assert_eq!(
            (encoded(&dk), ek, ct, shared.expose(|shared| *shared)),
            first
        );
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

    /// Checks that a decapsulation key whose stored hash of the encapsulation key is wrong does
    /// not decapsulate, as the FIPS 203 hash check requires.
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn rejects_corrupt_decapsulation_key<V: Variant>(#[case] _kem: V) {
        let mut rng = test_rng();
        let (dk, ek) = V::generate(&mut rng);
        let (ct, _) = V::encapsulate(&mut rng, &ek).unwrap();
        let mut bytes = encoded(&dk);
        let hash = bytes.len() - 64;
        bytes[hash] ^= 1;
        assert!(
            decapsulation_key::<V>(&bytes)
                .and_then(|dk| V::decapsulate(dk, &ct))
                .is_none()
        );
    }

    /// Returns the bytes of a secret.
    fn exposed(secret: Secret<[u8; SHARED_SECRET_LENGTH]>) -> [u8; SHARED_SECRET_LENGTH] {
        secret.expose(|secret| *secret)
    }

    /// Checks that aws-lc and the implementation that this build selects agree on every output:
    /// keys, ciphertexts, the secret of a ciphertext, and the secret of a ciphertext with one bit
    /// flipped. Both must also apply the modulus check at the same coefficient: they reject an
    /// encapsulation key with one coefficient equal to `q` and accept it with `q - 1` there.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn backends_agree<V: Variant>(#[case] _kem: V)
    where
        crate::aws_lc::AwsLc: Backend<V>,
    {
        type AwsLc = crate::aws_lc::AwsLc;
        let mut rng = test_rng();
        for _ in 0..64 {
            let mut key_seed = [0u8; KEY_SEED_LENGTH];
            rng.fill_bytes(&mut key_seed);
            let mut m = [0u8; ENCAPSULATION_SEED_LENGTH];
            rng.fill_bytes(&mut m);

            // Key generation.
            let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
            let dk =
                <AwsLc as Backend<V>>::encode(&<AwsLc as Backend<V>>::generate(&key_seed, &mut ek));
            let mut selected_ek = vec![0u8; ek.len()];
            let selected_dk = V::Backend::generate(&key_seed, &mut selected_ek);
            assert_eq!(selected_ek, ek);
            assert_eq!(V::Backend::encode(&selected_dk), dk);

            // Encapsulation.
            let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
            let sent = exposed(<AwsLc as Backend<V>>::encapsulate(&ek, &m, &mut ct).unwrap());
            let mut selected_ct = vec![0u8; ct.len()];
            let selected_sent = V::Backend::encapsulate(&ek, &m, &mut selected_ct).unwrap();
            assert_eq!(selected_ct, ct);
            assert_eq!(exposed(selected_sent), sent);

            // Decapsulation of the ciphertext, and of the ciphertext with one bit flipped.
            let mut modified = ct.clone();
            let bit = rng.next_u64() as usize % (8 * ct.len());
            modified[bit / 8] ^= 1 << (bit % 8);
            for (ct, valid) in [(&ct, true), (&modified, false)] {
                let received = exposed(
                    <AwsLc as Backend<V>>::decapsulate(
                        <AwsLc as Backend<V>>::decode(&dk).unwrap(),
                        ct,
                    )
                    .unwrap(),
                );
                let selected =
                    V::Backend::decapsulate(V::Backend::decode(&dk).unwrap(), ct).unwrap();
                assert_eq!(exposed(selected), received);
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
                let outcome = <AwsLc as Backend<V>>::encapsulate(&ek, &m, &mut ct).map(exposed);
                let selected = V::Backend::encapsulate(&ek, &m, &mut selected_ct).map(exposed);
                assert_eq!(outcome.is_some(), accepted);
                assert_eq!(selected, outcome);
                if accepted {
                    assert_eq!(selected_ct, ct);
                }
            }
        }
    }

    /// Checks key generation from `d || z` against NIST ACVP vectors.
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn acvp_key_gen<V: Vectors>(#[case] _kem: V) {
        for line in V::KEY_GEN.lines() {
            let [d, z, ek, dk] = fields(line);
            let seed: [u8; KEY_SEED_LENGTH] = [d, z].concat().try_into().unwrap();
            let (computed_dk, computed_ek) = generate_from_seed::<V>(&seed);
            assert_eq!(computed_ek.as_ref(), ek.as_slice());
            assert_eq!(encoded(&computed_dk), dk);
        }
    }

    /// Checks encapsulation with `m` against NIST ACVP vectors, and that decapsulation recovers
    /// each secret.
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn acvp_encapsulate<V: Vectors>(#[case] _kem: V) {
        for line in V::ENCAPSULATE.lines() {
            let [ek, dk, m, c, k] = fields(line);

            // Encapsulation yields the expected ciphertext and secret.
            let ek = EncapsulationKey::<V>::decode(ek).unwrap();
            let m = m.try_into().unwrap();
            let (ct, shared) = encapsulate_from_seed::<V>(&ek, &m).unwrap();
            assert_eq!(ct.as_ref(), c.as_slice());
            shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));

            // Decapsulation recovers the secret.
            let shared = V::decapsulate(decapsulation_key(&dk).unwrap(), &ct).unwrap();
            shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));
        }
    }

    /// Checks decapsulation against NIST ACVP vectors, including the implicit rejection secret
    /// of a modified ciphertext.
    #[rstest]
    #[case::ml_kem_512(MlKem512)]
    #[case::ml_kem_768(MlKem768)]
    #[case::ml_kem_1024(MlKem1024)]
    fn acvp_decapsulate<V: Vectors>(#[case] _kem: V) {
        for line in V::DECAPSULATE.lines() {
            let [dk, c, k] = fields(line);
            let ct = Ciphertext::<V>::decode(c).unwrap();
            let shared = V::decapsulate(decapsulation_key(&dk).unwrap(), &ct).unwrap();
            shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));
        }
    }
}
