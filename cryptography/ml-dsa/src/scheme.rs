use super::Selected;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::Secret;
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, sequence::FixedBytes, union_unique};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    ops::Deref,
};
use private::Backend;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::sync::Arc;
use zeroize::Zeroizing;

pub(super) const SEED_LENGTH: usize = 32;

/// A FIPS 204 parameter set.
///
/// The trait is sealed, so [MlDsa44], [MlDsa65], and [MlDsa87] are its only implementations.
pub trait Variant: Clone + Send + Sync + Hash + Ord + Debug + 'static + private::Sealed {
    /// Encoded public key `rho || t1`.
    type PublicKey: Array;

    /// Encoded signature `c~ || z || h`.
    type Signature: Array;
}

pub(super) mod private {
    use super::SEED_LENGTH;
    #[cfg(not(feature = "std"))]
    use alloc::vec::Vec;
    use zeroize::ZeroizeOnDrop;

    /// An implementation of FIPS 204 for the parameter set `V`.
    pub trait Backend<V> {
        /// Private key expanded from a seed.
        type SigningKey: ZeroizeOnDrop + Send + Sync + 'static;

        /// Expands `seed` with `ML-DSA.KeyGen_internal` and returns the private key and the
        /// encoded public key.
        fn expand(seed: &[u8; SEED_LENGTH]) -> (Self::SigningKey, Vec<u8>);

        /// Signs `message` under `context`, of at most 255 bytes, with the deterministic variant
        /// of pure `ML-DSA.Sign` and returns the encoded signature.
        fn sign(key: &Self::SigningKey, context: &[u8], message: &[u8]) -> Vec<u8>;

        /// Verifies `signature` over `message` under `context`, of at most 255 bytes, with pure
        /// `ML-DSA.Verify`. `public_key` and `signature` are encodings of the sizes of `V`.
        fn verify(public_key: &[u8], context: &[u8], message: &[u8], signature: &[u8]) -> bool;

        /// Decodes the FIPS 204 private key `sk`.
        #[cfg(test)]
        fn decode(signing_key: &[u8]) -> Self::SigningKey;

        /// Encodes a private key as the FIPS 204 private key `sk`.
        #[cfg(test)]
        fn encode(key: &Self::SigningKey) -> Vec<u8>;
    }

    /// Parameters of a [super::Variant] that only this crate uses.
    pub trait Sealed: Sized {
        /// Implementation of FIPS 204 that signs and verifies.
        type Backend: Backend<Self>;
    }
}

/// ML-DSA-44, NIST security category 2.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MlDsa44 {}

impl Variant for MlDsa44 {
    type PublicKey = FixedBytes<1312>;
    type Signature = FixedBytes<2420>;
}

impl private::Sealed for MlDsa44 {
    type Backend = Selected;
}

/// ML-DSA-65, NIST security category 3.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MlDsa65 {}

impl Variant for MlDsa65 {
    type PublicKey = FixedBytes<1952>;
    type Signature = FixedBytes<3309>;
}

impl private::Sealed for MlDsa65 {
    type Backend = Selected;
}

/// ML-DSA-87, NIST security category 5.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MlDsa87 {}

impl Variant for MlDsa87 {
    type PublicKey = FixedBytes<2592>;
    type Signature = FixedBytes<4627>;
}

impl private::Sealed for MlDsa87 {
    type Backend = Selected;
}

/// ML-DSA private key of the parameter set `V`.
///
/// The encoding is the 32 byte seed. Decoding expands it once, and clones share the expansion.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    keys: Arc<Keys<V>>,
}

/// Keys expanded from one seed.
struct Keys<V: Variant> {
    seed: Secret<[u8; SEED_LENGTH]>,
    /// FIPS 204 private key `sk` as the backend holds it, zeroized on drop.
    signing_key: <V::Backend as Backend<V>>::SigningKey,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Expands `seed` with FIPS 204 `ML-DSA.KeyGen_internal`.
    fn expand(seed: &[u8; SEED_LENGTH]) -> Self {
        let (signing_key, public_key) = V::Backend::expand(seed);
        let public_key = PublicKey::decode(public_key)
            .expect("the backend must derive a public key of the size of its parameter set");
        Self {
            keys: Arc::new(Keys {
                seed: Secret::new(*seed),
                signing_key,
                public_key,
            }),
        }
    }
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

impl<V: Variant> commonware_cryptography::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        // FIPS 204 caps the context string at 255 bytes and permits an empty default (`0x00 ||
        // 0x00` still separates pure ML-DSA from HashML-DSA). Because `namespace` is unbounded,
        // domain separation lives in `union_unique(namespace, msg)` under an empty context.
        let message = union_unique(namespace, msg);
        let signature = V::Backend::sign(&self.keys.signing_key, &[], &message);
        Signature::decode(signature)
            .expect("the backend must write a signature of the size of its parameter set")
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.public_key.clone()
    }
}

impl<V: Variant> Random for PrivateKey<V> {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
        rng.fill_bytes(&mut *seed);
        Self::expand(&seed)
    }
}

impl<V: Variant> Write for PrivateKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.keys.seed.expose(|seed| seed.write(buf));
    }
}

impl<V: Variant> Read for PrivateKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let seed = Zeroizing::new(<[u8; SEED_LENGTH]>::read(buf)?);
        Ok(Self::expand(&seed))
    }
}

impl<V: Variant> FixedSize for PrivateKey<V> {
    const SIZE: usize = SEED_LENGTH;
}

impl<V: Variant> PartialEq for PrivateKey<V> {
    fn eq(&self, other: &Self) -> bool {
        self.keys.seed == other.keys.seed
    }
}

impl<V: Variant> Eq for PrivateKey<V> {}

impl<V: Variant> Debug for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PrivateKey").field(&self.keys.seed).finish()
    }
}

impl<V: Variant> Display for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for PrivateKey<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let seed = Zeroizing::new(u.arbitrary::<[u8; SEED_LENGTH]>()?);
        Ok(Self::expand(&seed))
    }
}

/// ML-DSA public key of the parameter set `V`.
///
/// The encoding is `rho` followed by the coefficients of `t1` packed in 10 bits each. Every value
/// of either is in range, so any bytes of the size of the parameter set's public key decode.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::PublicKey,
}

impl<V: Variant> From<PrivateKey<V>> for PublicKey<V> {
    fn from(value: PrivateKey<V>) -> Self {
        value.keys.public_key.clone()
    }
}

impl<V: Variant> commonware_cryptography::PublicKey for PublicKey<V> {}

impl<V: Variant> commonware_cryptography::Verifier for PublicKey<V> {
    type Signature = Signature<V>;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        // Match `Signer::sign`: domain-separate unbounded `namespace` via `union_unique` under an
        // empty FIPS 204 context.
        V::Backend::verify(
            self.raw.as_ref(),
            &[],
            &union_unique(namespace, msg),
            sig.raw.as_ref(),
        )
    }
}

impl<V: Variant> Write for PublicKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for PublicKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::PublicKey::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for PublicKey<V> {
    const SIZE: usize = V::PublicKey::SIZE;
}

impl<V: Variant> Span for PublicKey<V> {}

impl<V: Variant> Array for PublicKey<V> {}

impl<V: Variant> AsRef<[u8]> for PublicKey<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for PublicKey<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for PublicKey<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::from(u.arbitrary::<PrivateKey<V>>()?))
    }
}

/// ML-DSA signature of the parameter set `V`.
///
/// Any bytes of the size of the parameter set's signature decode. Verification checks the
/// encoding.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::Signature,
}

impl<V: Variant> commonware_cryptography::Signature for Signature<V> {}

impl<V: Variant> Write for Signature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for Signature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::Signature::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for Signature<V> {
    const SIZE: usize = V::Signature::SIZE;
}

impl<V: Variant> Span for Signature<V> {}

impl<V: Variant> Array for Signature<V> {}

impl<V: Variant> AsRef<[u8]> for Signature<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for Signature<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for Signature<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let private_key = u.arbitrary::<PrivateKey<V>>()?;
        let len = u.arbitrary::<usize>()? % 256;
        let message = u
            .arbitrary_iter()?
            .take(len)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(commonware_cryptography::Signer::sign(
            &private_key,
            &[],
            &message,
        ))
    }
}

/// Implements for `$ty` the byte array conversions that `#[derive(FixedArray)]` with
/// `#[fixed_array(infallible)]` gives a type without generic parameters.
macro_rules! impl_fixed_array {
    ($($ty:ty),+ $(,)?) => {$(
        impl From<[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: [u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode_fixed(bytes).expect("any bytes of the encoded size must decode")
            }
        }

        impl From<&[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: &[u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::from(*bytes)
            }
        }

        impl TryFrom<&[u8]> for $ty {
            type Error = CodecError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Self::decode(Copying(bytes))
            }
        }

        impl From<$ty> for [u8; <$ty as FixedSize>::SIZE] {
            fn from(value: $ty) -> Self {
                value.encode_fixed()
            }
        }

        impl From<&$ty> for [u8; <$ty as FixedSize>::SIZE] {
            fn from(value: &$ty) -> Self {
                value.encode_fixed()
            }
        }
    )+};
}

impl_fixed_array!(
    PublicKey<MlDsa44>,
    Signature<MlDsa44>,
    PublicKey<MlDsa65>,
    Signature<MlDsa65>,
    PublicKey<MlDsa87>,
    Signature<MlDsa87>,
);

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    use crate::aws_lc;
    use crate::rustcrypto;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_formatting::{from_hex, hex};
    use commonware_utils::TestRng;
    use core::marker::PhantomData;
    use rand_core::Rng as _;
    use rstest::rstest;
    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    use sha3::{
        Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader as _},
    };

    /// Implementation of FIPS 204 that the crate signs and verifies with for `V`.
    type Selected<V> = <V as private::Sealed>::Backend;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    /// NIST ACVP vectors of a parameter set.
    trait Vectors: Variant {
        /// Key generation cases as `seed:pk:sk`.
        const KEY_GEN: &'static str;

        /// Deterministic, external, pure signing cases as `sk:pk:context:message:signature`, one
        /// of them with an empty context.
        const SIGN: &'static str;
    }

    impl Vectors for MlDsa44 {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        // ML-DSA-44 group (tgId 1), tcId 1 and 2.
        const KEY_GEN: &'static str = include_str!("test_vectors/44/key_gen.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        // ML-DSA-44 deterministic, external, pure group (tgId 1), tcId 6 and 8 (empty context).
        const SIGN: &'static str = include_str!("test_vectors/44/sign.txt");
    }

    impl Vectors for MlDsa65 {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        // ML-DSA-65 group (tgId 2), tcId 26 and 27.
        const KEY_GEN: &'static str = include_str!("test_vectors/65/key_gen.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        // ML-DSA-65 deterministic, external, pure group (tgId 3), tcId 32 and 45 (empty context).
        const SIGN: &'static str = include_str!("test_vectors/65/sign.txt");
    }

    impl Vectors for MlDsa87 {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        // ML-DSA-87 group (tgId 3), tcId 51 and 52.
        const KEY_GEN: &'static str = include_str!("test_vectors/87/key_gen.txt");

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        // ML-DSA-87 deterministic, external, pure group (tgId 5), tcId 65 and 66 (empty context).
        const SIGN: &'static str = include_str!("test_vectors/87/sign.txt");
    }

    /// FIPS 204 parameters that fix the layout of a private key and of a signature's hint.
    trait Layout: Variant {
        /// Most hint indices a signature holds (`omega`).
        #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
        const OMEGA: usize;

        /// Polynomials of the private vectors `s2` and `t0`, which a hint covers (`k`).
        const K: usize;

        /// Polynomials of the private vector `s1` (`l`).
        const L: usize;

        /// Largest coefficient of the private vectors `s1` and `s2` (`eta`).
        const ETA: u32;
    }

    impl Layout for MlDsa44 {
        #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
        const OMEGA: usize = 80;
        const K: usize = 4;
        const L: usize = 4;
        const ETA: u32 = 2;
    }

    impl Layout for MlDsa65 {
        #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
        const OMEGA: usize = 55;
        const K: usize = 6;
        const L: usize = 5;
        const ETA: u32 = 4;
    }

    impl Layout for MlDsa87 {
        #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
        const OMEGA: usize = 75;
        const K: usize = 8;
        const L: usize = 7;
        const ETA: u32 = 2;
    }

    /// Decodes the colon-separated hex fields of a vector line.
    fn fields<const N: usize>(line: &str) -> [Vec<u8>; N] {
        let fields: Vec<_> = line
            .split(':')
            .map(|field| from_hex(field).unwrap())
            .collect();
        fields.try_into().unwrap()
    }

    /// Checks that `value` round trips through its fixed-size encoding and that one byte fewer or
    /// more fails to decode.
    fn check_codec<T: Encode + DecodeExt<()> + FixedSize + PartialEq + Debug>(value: &T) {
        // The encoding has the fixed size and decodes to the same value
        let encoded = value.encode();
        assert_eq!(encoded.len(), T::SIZE);
        assert_eq!(&T::decode(encoded).unwrap(), value);

        // Other lengths fail to decode
        assert!(matches!(
            T::decode(vec![0u8; T::SIZE - 1]),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            T::decode(vec![0u8; T::SIZE + 1]),
            Err(CodecError::ExtraData(1))
        ));
    }

    /// Checks that a signature verifies under the signer's key, namespace, and message.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn sign_verify<V: Variant>(#[case] _variant: PhantomData<V>) {
        let signer = PrivateKey::<V>::from_seed(0);
        let signature = signer.sign(NAMESPACE, MESSAGE);
        assert!(signer.public_key().verify(NAMESPACE, MESSAGE, &signature));
    }

    /// Checks that verification fails when the namespace, message, signature, or key differs from
    /// the ones used to sign, under every parameter set.
    #[rstest]
    // Another namespace
    #[case::namespace(b"other-namespace", MESSAGE, false, 0)]
    // Another message
    #[case::message(NAMESPACE, b"other-message", false, 0)]
    // One flipped bit in the signature
    #[case::signature(NAMESPACE, MESSAGE, true, 0)]
    // Another signer's key
    #[case::key(NAMESPACE, MESSAGE, false, 1)]
    fn rejects_mismatch<V: Variant>(
        #[case] namespace: &[u8],
        #[case] message: &[u8],
        #[case] flip: bool,
        #[case] verifier: u64,
        #[values(PhantomData::<MlDsa44>, PhantomData::<MlDsa65>, PhantomData::<MlDsa87>)]
        _variant: PhantomData<V>,
    ) {
        let mut signature = PrivateKey::<V>::from_seed(0).sign(NAMESPACE, MESSAGE);
        if flip {
            let mut raw = signature.to_vec();
            raw[Signature::<V>::SIZE / 2] ^= 1;
            signature = Signature::decode(raw).unwrap();
        }
        let public_key = PrivateKey::<V>::from_seed(verifier).public_key();
        assert!(!public_key.verify(namespace, message, &signature));
    }

    /// Checks that every output comes from the RNG alone. The same stream reproduces the key and
    /// its signatures, another stream changes both, and the key encodes the 32 bytes drawn.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn deterministic<V: Variant>(#[case] _variant: PhantomData<V>) {
        // The same stream reproduces the key and another stream changes it
        let key = PrivateKey::<V>::random(TestRng::new(1));
        let same = PrivateKey::<V>::random(TestRng::new(1));
        let other = PrivateKey::<V>::random(TestRng::new(2));
        assert_eq!(key, same);
        assert_eq!(key.public_key(), same.public_key());
        assert_ne!(key, other);
        assert_ne!(key.public_key(), other.public_key());

        // The key is the seed drawn from the stream
        let mut seed = [0u8; SEED_LENGTH];
        TestRng::new(1).fill_bytes(&mut seed);
        assert_eq!(key.encode().as_ref(), seed.as_slice());

        // Signing is deterministic per key and message
        let signature = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(signature, key.sign(NAMESPACE, MESSAGE));
        assert_eq!(signature, same.sign(NAMESPACE, MESSAGE));
        assert_ne!(signature, other.sign(NAMESPACE, MESSAGE));
        assert_ne!(signature, key.sign(NAMESPACE, b"other-message"));
    }

    /// Checks that every type round trips through its encoding and rejects other lengths.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn codec<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        check_codec(&key);
        check_codec(&key.public_key());
        check_codec(&key.sign(NAMESPACE, MESSAGE));
    }

    /// Checks the byte array conversions of a public key and a signature. Any bytes of the
    /// encoded size convert to either.
    #[test]
    fn fixed_array() {
        let key = PrivateKey::<MlDsa44>::from_seed(0);

        // A public key converts to its encoding and back
        let public_key = key.public_key();
        let raw: [u8; 1312] = (&public_key).into();
        assert_eq!(raw[..], *public_key.as_ref());
        assert_eq!(PublicKey::<MlDsa44>::from(&raw), public_key);
        assert_eq!(
            PublicKey::<MlDsa44>::try_from(&raw[..]).unwrap(),
            public_key
        );
        assert!(PublicKey::<MlDsa44>::try_from(&raw[1..]).is_err());
        assert_eq!(<[u8; 1312]>::from(public_key), raw);

        // A signature converts to its encoding and back
        let signature = key.sign(NAMESPACE, MESSAGE);
        let raw: [u8; 2420] = (&signature).into();
        assert_eq!(raw[..], *signature.as_ref());
        assert_eq!(Signature::<MlDsa44>::from(&raw), signature);
        assert_eq!(Signature::<MlDsa44>::try_from(&raw[..]).unwrap(), signature);
        assert!(Signature::<MlDsa44>::try_from(&raw[1..]).is_err());
        assert_eq!(<[u8; 2420]>::from(signature), raw);
    }

    /// Checks that formatting a private key reveals nothing and that a public key and a signature
    /// format as the hex of their encodings.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn formatting<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        assert_eq!(format!("{:?}", key), "PrivateKey(Secret([REDACTED]))");
        assert_eq!(format!("{}", key), "PrivateKey(Secret([REDACTED]))");

        let public_key = key.public_key();
        assert_eq!(format!("{:?}", public_key), hex(&public_key));
        assert_eq!(format!("{}", public_key), hex(&public_key));

        let signature = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(format!("{:?}", signature), hex(&signature));
        assert_eq!(format!("{}", signature), hex(&signature));
    }

    /// Checks that a private key converts to its public key.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn from_private_key_to_public_key<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        assert_eq!(key.public_key(), PublicKey::<V>::from(key));
    }

    /// Tests the backend `$backend` against the NIST ACVP vectors of every parameter set.
    macro_rules! backend_tests {
        ($name:ident, $backend:ty) => {
            mod $name {
                use super::*;

                /// Checks key generation from the seed against NIST ACVP vectors.
                #[rstest]
                // NIST security category 2
                #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
                // NIST security category 3
                #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
                // NIST security category 5
                #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
                fn acvp_key_gen<V: Vectors>(#[case] _variant: PhantomData<V>)
                where
                    $backend: Backend<V>,
                {
                    assert_eq!(V::KEY_GEN.lines().count(), 2);
                    for line in V::KEY_GEN.lines() {
                        let [seed, public_key, signing_key] = fields(line);
                        let seed: [u8; SEED_LENGTH] = seed.try_into().unwrap();
                        let (key, derived) = <$backend as Backend<V>>::expand(&seed);
                        assert_eq!(derived, public_key);
                        assert_eq!(<$backend as Backend<V>>::encode(&key), signing_key);
                    }
                }

                /// Checks deterministic pure ML-DSA signing and verification against NIST ACVP
                /// vectors, covering both empty and non-empty contexts.
                #[rstest]
                // NIST security category 2
                #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
                // NIST security category 3
                #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
                // NIST security category 5
                #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
                fn acvp_sign<V: Vectors>(#[case] _variant: PhantomData<V>)
                where
                    $backend: Backend<V>,
                {
                    let mut empty_contexts = 0;
                    for line in V::SIGN.lines() {
                        let [signing_key, public_key, context, message, expected] = fields(line);
                        let key = <$backend as Backend<V>>::decode(&signing_key);
                        let signature = <$backend as Backend<V>>::sign(&key, &context, &message);
                        assert_eq!(signature, expected);
                        assert!(<$backend as Backend<V>>::verify(
                            &public_key,
                            &context,
                            &message,
                            &signature
                        ));
                        if context.is_empty() {
                            empty_contexts += 1;
                        }
                    }
                    assert_eq!(empty_contexts, 1);
                }
            }
        };
    }

    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    backend_tests!(on_aws_lc, aws_lc::AwsLc);
    backend_tests!(on_rustcrypto, rustcrypto::RustCrypto);
    commonware_macros::stability_scope!(WIP {
        backend_tests!(on_native, crate::native::Native);
    });

    /// Checks that aws-lc, the `ml-dsa` crate, and the backend that the crate selects derive the
    /// same keys, make the same signatures, and accept and reject the same signatures and public
    /// keys.
    ///
    /// A signature ends with its hint, the one part FIPS 204 must restrict to a single encoding:
    ///
    /// ```text
    ///   | c~ | z | index bytes (omega)                   | counts (k)        |
    ///              ^ indices of polynomial 0, 1, ...       ^ indices used after
    ///                in increasing order, then zeros         each polynomial
    /// ```
    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn backends_agree<V: Layout>(#[case] _variant: PhantomData<V>)
    where
        aws_lc::AwsLc: Backend<V>,
        rustcrypto::RustCrypto: Backend<V>,
    {
        let mut rng = TestRng::new(0);
        let mut swaps = 0;
        for _ in 0..8 {
            // The same seed yields the same key pair
            let mut seed = [0u8; SEED_LENGTH];
            rng.fill_bytes(&mut seed);
            let (aws_key, public_key) = <aws_lc::AwsLc as Backend<V>>::expand(&seed);
            let (rust_key, rust_public_key) = <rustcrypto::RustCrypto as Backend<V>>::expand(&seed);
            let (selected_key, selected_public_key) = <Selected<V> as Backend<V>>::expand(&seed);
            assert_eq!(public_key, rust_public_key);
            assert_eq!(public_key, selected_public_key);
            assert_eq!(
                <aws_lc::AwsLc as Backend<V>>::encode(&aws_key),
                <rustcrypto::RustCrypto as Backend<V>>::encode(&rust_key)
            );
            assert_eq!(
                <aws_lc::AwsLc as Backend<V>>::encode(&aws_key),
                <Selected<V> as Backend<V>>::encode(&selected_key)
            );

            // The same key, context, and message yield the same signature and verify identically
            // across empty and custom contexts.
            let mut message = vec![0u8; (rng.next_u32() % 256) as usize];
            rng.fill_bytes(&mut message);
            for context in [&[][..], b"context", &[7u8; 255]] {
                let sig = <aws_lc::AwsLc as Backend<V>>::sign(&aws_key, context, &message);
                assert_eq!(
                    sig,
                    <rustcrypto::RustCrypto as Backend<V>>::sign(&rust_key, context, &message)
                );
                assert_eq!(
                    sig,
                    <Selected<V> as Backend<V>>::sign(&selected_key, context, &message)
                );
                assert!(<aws_lc::AwsLc as Backend<V>>::verify(
                    &public_key,
                    context,
                    &message,
                    &sig
                ));
                assert!(<rustcrypto::RustCrypto as Backend<V>>::verify(
                    &public_key,
                    context,
                    &message,
                    &sig
                ));
                assert!(<Selected<V> as Backend<V>>::verify(
                    &public_key,
                    context,
                    &message,
                    &sig
                ));

                // Reject verifying under a different context.
                let wrong_context = if context.is_empty() {
                    &b"x"[..]
                } else {
                    &[][..]
                };
                assert!(!<aws_lc::AwsLc as Backend<V>>::verify(
                    &public_key,
                    wrong_context,
                    &message,
                    &sig
                ));
                assert!(!<rustcrypto::RustCrypto as Backend<V>>::verify(
                    &public_key,
                    wrong_context,
                    &message,
                    &sig
                ));
                assert!(!<Selected<V> as Backend<V>>::verify(
                    &public_key,
                    wrong_context,
                    &message,
                    &sig
                ));
            }

            // All accept the signature under an empty context
            let signature = <aws_lc::AwsLc as Backend<V>>::sign(&aws_key, &[], &message);
            let agree = |public_key: &[u8], signature: &[u8]| {
                let accepted =
                    <aws_lc::AwsLc as Backend<V>>::verify(public_key, &[], &message, signature);
                assert_eq!(
                    accepted,
                    <rustcrypto::RustCrypto as Backend<V>>::verify(
                        public_key,
                        &[],
                        &message,
                        signature
                    )
                );
                assert_eq!(
                    accepted,
                    <Selected<V> as Backend<V>>::verify(public_key, &[], &message, signature)
                );
                accepted
            };
            assert!(agree(&public_key, &signature));

            // All reject one flipped bit anywhere in the signature or the public key
            for _ in 0..64 {
                let mut flipped = signature.clone();
                let bit = rng.next_u32() as usize % (flipped.len() * 8);
                flipped[bit / 8] ^= 1 << (bit % 8);
                assert!(!agree(&public_key, &flipped));

                let mut flipped = public_key.clone();
                let bit = rng.next_u32() as usize % (flipped.len() * 8);
                flipped[bit / 8] ^= 1 << (bit % 8);
                assert!(!agree(&flipped, &signature));
            }

            // All reject the same hint with two indices of one polynomial out of order
            let indices = signature.len() - V::OMEGA - V::K;
            let counts = signature.len() - V::K;
            let mut start = 0;
            for polynomial in 0..V::K {
                let end = usize::from(signature[counts + polynomial]);
                if end - start >= 2 {
                    let mut swapped = signature.clone();
                    swapped.swap(indices + start, indices + start + 1);
                    assert!(!agree(&public_key, &swapped));
                    swaps += 1;
                }
                start = end;
            }

            // All decide alike on every small change to the hint: a byte raised by one, set to
            // zero, or set to the byte before it
            for offset in indices..signature.len() {
                for change in 0..3 {
                    let mut changed = signature.clone();
                    changed[offset] = match change {
                        0 => changed[offset].wrapping_add(1),
                        1 => 0,
                        _ => changed[offset - 1],
                    };
                    if changed != signature {
                        agree(&public_key, &changed);
                    }
                }
            }
        }
        assert!(
            swaps > 0,
            "a signature must hold two hints in one polynomial"
        );
    }

    /// Packs `count` copies of `value` in `bits` bits each, least significant bit first.
    fn pack(value: u32, bits: usize, count: usize) -> Vec<u8> {
        let mut packed = vec![0u8; count * bits / 8];
        for bit in (0..count * bits).filter(|bit| value >> (bit % bits) & 1 == 1) {
            packed[bit / 8] |= 1 << (bit % 8);
        }
        packed
    }

    /// Checks that every backend reads a public key as `rho || t1` when its first bytes are also
    /// the DER encoding of a public key of a smaller parameter set (a SubjectPublicKeyInfo), and
    /// so accept a signature under it.
    ///
    /// The key has a zero `t1`. The private key with zero `s1`, `s2`, and `t0` signs under it
    /// for any `rho`:
    ///
    /// ```text
    ///   public key    | header (22) | zeros                                  |
    ///                 |<------ rho (32) ------>|<----------- t1 ------------>|
    ///   also reads as | header (22) | key of the smaller set | trailing bytes |
    /// ```
    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[rstest]
    // An ML-DSA-65 key that starts as the encoding of an ML-DSA-44 key
    #[case::ml_dsa_65(PhantomData::<MlDsa65>, 0x11, 1312)]
    // An ML-DSA-87 key that starts as the encoding of an ML-DSA-65 key
    #[case::ml_dsa_87(PhantomData::<MlDsa87>, 0x12, 1952)]
    fn public_key_is_raw<V: Layout>(
        #[case] _variant: PhantomData<V>,
        #[case] smaller_oid: u8,
        #[case] smaller_size: u16,
    ) where
        aws_lc::AwsLc: Backend<V>,
        rustcrypto::RustCrypto: Backend<V>,
    {
        // A SubjectPublicKeyInfo holds the algorithm's object identifier and the key as a bit
        // string with no unused bits
        let [outer_high, outer_low] = (smaller_size + 18).to_be_bytes();
        let [key_high, key_low] = (smaller_size + 1).to_be_bytes();
        let header = [
            0x30,
            0x82,
            outer_high,
            outer_low,
            0x30,
            0x0b,
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x03,
            smaller_oid,
            0x03,
            0x82,
            key_high,
            key_low,
            0x00,
        ];
        let mut public_key = vec![0u8; PublicKey::<V>::SIZE];
        public_key[..header.len()].copy_from_slice(&header);

        // The private key is rho, K, the hash of the public key, and the zero polynomials. A
        // zero coefficient of s1 and s2 encodes as eta and one of t0 as 2^12.
        let mut tr = [0u8; 64];
        let mut hasher = Shake256::default();
        hasher.update(&public_key);
        hasher.finalize_xof().read(&mut tr);
        let eta_bits = if V::ETA == 2 { 3 } else { 4 };
        let mut signing_key = public_key[..32].to_vec();
        signing_key.extend_from_slice(&[0u8; 32]);
        signing_key.extend_from_slice(&tr);
        signing_key.extend(pack(V::ETA, eta_bits, (V::L + V::K) * 256));
        signing_key.extend(pack(1 << 12, 13, V::K * 256));

        // Every backend makes the same signature and accepts it
        let signature = <rustcrypto::RustCrypto as Backend<V>>::sign(
            &<rustcrypto::RustCrypto as Backend<V>>::decode(&signing_key),
            &[],
            MESSAGE,
        );
        assert_eq!(
            signature,
            <aws_lc::AwsLc as Backend<V>>::sign(
                &<aws_lc::AwsLc as Backend<V>>::decode(&signing_key),
                &[],
                MESSAGE,
            )
        );
        assert!(<rustcrypto::RustCrypto as Backend<V>>::verify(
            &public_key,
            &[],
            MESSAGE,
            &signature
        ));
        assert!(<aws_lc::AwsLc as Backend<V>>::verify(
            &public_key,
            &[],
            MESSAGE,
            &signature
        ));
        assert_eq!(
            signature,
            <Selected<V> as Backend<V>>::sign(
                &<Selected<V> as Backend<V>>::decode(&signing_key),
                &[],
                MESSAGE,
            )
        );
        assert!(<Selected<V> as Backend<V>>::verify(
            &public_key,
            &[],
            MESSAGE,
            &signature
        ));
    }

    /// Returns the private key `sk` whose seeds and hash of the public key are zero, whose `s1`
    /// and `s2` are zero, and whose `t0` holds `value` in every coefficient of its first
    /// polynomial and zero in the others.
    fn key_with_t0<V: Layout>(value: u32) -> Vec<u8> {
        // A zero coefficient of s1 and s2 encodes as eta, and a coefficient of t0 encodes as
        // its distance below 2^12.
        let eta_bits = if V::ETA == 2 { 3 } else { 4 };
        let mut signing_key = vec![0u8; 128];
        signing_key.extend(pack(V::ETA, eta_bits, (V::L + V::K) * 256));
        signing_key.extend(pack((1 << 12) - value, 13, 256));
        signing_key.extend(pack(1 << 12, 13, (V::K - 1) * 256));
        signing_key
    }

    /// Checks that this crate signs as the `ml-dsa` crate does when a mask meets one of the
    /// bounds that reject it.
    ///
    /// Signing rejects a mask when `z` or the low bits reach their bound, or when the hint marks
    /// more than `omega` coefficients. A signer that is off by one at a bound signs with a mask
    /// that others reject, and writes another signature. Random messages rarely meet a bound,
    /// so a search over messages found four per parameter set, in this order: a mask whose
    /// `z` is at its bound, one whose low bits are at their bound, one whose hint marks
    /// `omega + 1` coefficients, and one whose hint marks `omega` and is accepted.
    ///
    /// The private key expands from 32 bytes of 7, the context is empty, and a message is the
    /// eight bytes of its number. [signs_at_t0_bound] covers the fourth rejection, of
    /// `c * t0`.
    #[rstest]
    #[case::ml_dsa_44(PhantomData::<MlDsa44>, [72, 18, 79, 332])]
    #[case::ml_dsa_65(PhantomData::<MlDsa65>, [82, 91, 1039, 375])]
    #[case::ml_dsa_87(PhantomData::<MlDsa87>, [37, 411, 780, 117])]
    fn signs_at_bounds<V: Variant>(#[case] _variant: PhantomData<V>, #[case] messages: [u64; 4])
    where
        rustcrypto::RustCrypto: Backend<V>,
    {
        let seed = [7u8; SEED_LENGTH];
        let (reference_key, _) = <rustcrypto::RustCrypto as Backend<V>>::expand(&seed);
        let (key, _) = <Selected<V> as Backend<V>>::expand(&seed);
        for message in messages.map(u64::to_le_bytes) {
            assert_eq!(
                <Selected<V> as Backend<V>>::sign(&key, &[], &message),
                <rustcrypto::RustCrypto as Backend<V>>::sign(&reference_key, &[], &message)
            );
        }
    }

    /// Checks that this crate signs as the `ml-dsa` crate does when `c * t0` reaches `gamma2`.
    ///
    /// No honest key meets this bound in practice, and ML-DSA-65 and ML-DSA-87 cannot meet it
    /// at all, since `tau * 2^12` is below their `gamma2`. The key of [key_with_t0] can: a
    /// challenge of ML-DSA-44 has 39 coefficients of 1 or -1, so a coefficient of `c * t0` is
    /// an odd multiple of the constant in `t0`. With 3072 it can equal
    /// `gamma2 = 95232 = 31 * 3072`, and with 3968 its first multiple that reaches `gamma2` is
    /// `25 * 3968`, which is past it. A search found a message for each.
    #[rstest]
    #[case::at(3072, 14979)]
    #[case::past(3968, 341)]
    fn signs_at_t0_bound(#[case] t0: u32, #[case] message: u64) {
        let signing_key = key_with_t0::<MlDsa44>(t0);
        let message = message.to_le_bytes();
        assert_eq!(
            <Selected<MlDsa44> as Backend<MlDsa44>>::sign(
                &<Selected<MlDsa44> as Backend<MlDsa44>>::decode(&signing_key),
                &[],
                &message,
            ),
            <rustcrypto::RustCrypto as Backend<MlDsa44>>::sign(
                &<rustcrypto::RustCrypto as Backend<MlDsa44>>::decode(&signing_key),
                &[],
                &message,
            )
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PrivateKey<MlDsa44>> => 1024,
            CodecConformance<PublicKey<MlDsa44>> => 1024,
            CodecConformance<Signature<MlDsa44>> => 1024,
            CodecConformance<PrivateKey<MlDsa65>> => 1024,
            CodecConformance<PublicKey<MlDsa65>> => 1024,
            CodecConformance<Signature<MlDsa65>> => 1024,
            CodecConformance<PrivateKey<MlDsa87>> => 1024,
            CodecConformance<PublicKey<MlDsa87>> => 1024,
            CodecConformance<Signature<MlDsa87>> => 1024,
        }
    }
}
