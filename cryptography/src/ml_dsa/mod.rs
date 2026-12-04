//! ML-DSA (FIPS 204) implementation of the [crate::Verifier] and [crate::Signer] traits,
//! backed by aws-lc.
//!
//! Every type takes its parameter set as a [Variant]. Sizes are in bytes:
//!
//! ```text
//!   variant   NIST category   private key   public key   signature
//!   -------   -------------   -----------   ----------   ---------
//!   MlDsa44               2            32         1312        2420
//!   MlDsa65               3            32         1952        3309
//!   MlDsa87               5            32         2592        4627
//! ```
//!
//! A private key encodes as the FIPS 204 seed `xi` and is expanded when decoded. A public key
//! encodes as `rho || t1`, and any bytes of its size decode. A signature encodes as
//! `c~ || z || h` and is checked when verified.
//!
//! A private key draws its seed from the supplied RNG. Signing uses the deterministic variant of
//! FIPS 204 (`rnd` is 32 zero bytes), so it draws no randomness and a key always produces the same
//! signature for a message. Signatures are pure ML-DSA with an empty context string over
//! [commonware_utils::union_unique] of the namespace and message, so any FIPS 204 verifier accepts
//! them.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{ml_dsa::{self, MlDsa65}, Signer as _, Verifier as _};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = ml_dsa::PrivateKey::<MlDsa65>::random(&mut rng);
//!
//! // Create a message to sign
//! let namespace = b"demo";
//! let msg = b"hello, world!";
//!
//! // Sign the message
//! let signature = signer.sign(namespace, msg);
//!
//! // Verify the signature
//! assert!(signer.public_key().verify(namespace, msg, &signature));
//! ```

pub mod certificate;

use crate::{
    Secret,
    aws_lc::{
        SignInternal, ml_dsa_44_sign_internal, ml_dsa_65_sign_internal, ml_dsa_87_sign_internal,
    },
};
use aws_lc_rs::{
    encoding::AsRawBytes as _,
    signature::{
        KeyPair as _, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
        ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
        UnparsedPublicKey,
    },
};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, sequence::FixedBytes, union_unique};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    ops::Deref,
};
use rand_core::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

const SEED_LENGTH: usize = 32;

/// Length of the signing randomness `rnd`.
const RND_LENGTH: usize = 32;

/// Prefix of the signed message in pure ML-DSA with an empty context string: a zero byte and the
/// context length (FIPS 204, Algorithm 2).
const PURE_EMPTY_CONTEXT: [u8; 2] = [0, 0];

/// A FIPS 204 parameter set.
///
/// The trait is sealed, so [MlDsa44], [MlDsa65], and [MlDsa87] are its only implementations.
pub trait Variant:
    Clone + Send + Sync + Hash + Eq + Ord + Debug + 'static + private::Sealed
{
    /// Encoded public key `rho || t1`.
    type PublicKey: Array;

    /// Encoded signature `c~ || z || h`.
    type Signature: Array;
}

mod private {
    use super::{PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, SignInternal};

    /// Parameters of a [super::Variant] that only this crate uses.
    pub trait Sealed {
        /// Length of the FIPS 204 private key `sk` expanded from a seed.
        const SIGNING_KEY_LENGTH: usize;

        /// Algorithm that expands a seed into a key pair.
        const SIGNING: &'static PqdsaSigningAlgorithm;

        /// Algorithm that verifies a signature.
        const VERIFICATION: &'static PqdsaVerificationAlgorithm;

        /// Signer that reads a private key of [Self::SIGNING_KEY_LENGTH] bytes and writes a
        /// signature of the size of [super::Variant::Signature].
        const SIGN_INTERNAL: SignInternal;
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
    const SIGNING_KEY_LENGTH: usize = 2560;
    const SIGNING: &'static PqdsaSigningAlgorithm = &ML_DSA_44_SIGNING;
    const VERIFICATION: &'static PqdsaVerificationAlgorithm = &ML_DSA_44;
    const SIGN_INTERNAL: SignInternal = ml_dsa_44_sign_internal;
}

/// ML-DSA-65, NIST security category 3.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MlDsa65 {}

impl Variant for MlDsa65 {
    type PublicKey = FixedBytes<1952>;
    type Signature = FixedBytes<3309>;
}

impl private::Sealed for MlDsa65 {
    const SIGNING_KEY_LENGTH: usize = 4032;
    const SIGNING: &'static PqdsaSigningAlgorithm = &ML_DSA_65_SIGNING;
    const VERIFICATION: &'static PqdsaVerificationAlgorithm = &ML_DSA_65;
    const SIGN_INTERNAL: SignInternal = ml_dsa_65_sign_internal;
}

/// ML-DSA-87, NIST security category 5.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MlDsa87 {}

impl Variant for MlDsa87 {
    type PublicKey = FixedBytes<2592>;
    type Signature = FixedBytes<4627>;
}

impl private::Sealed for MlDsa87 {
    const SIGNING_KEY_LENGTH: usize = 4896;
    const SIGNING: &'static PqdsaSigningAlgorithm = &ML_DSA_87_SIGNING;
    const VERIFICATION: &'static PqdsaVerificationAlgorithm = &ML_DSA_87;
    const SIGN_INTERNAL: SignInternal = ml_dsa_87_sign_internal;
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
    /// FIPS 204 private key `sk`, zeroized on drop.
    signing_key: Zeroizing<Box<[u8]>>,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Expands `seed` with FIPS 204 `ML-DSA.KeyGen_internal`.
    fn expand(seed: &[u8; SEED_LENGTH]) -> Self {
        // aws-lc cleanses its copies of the seed and the expanded key when `pair` drops, and
        // aws-lc-rs zeroizes `exported` when it drops.
        let pair = PqdsaKeyPair::from_seed(V::SIGNING, seed)
            .expect("aws-lc must expand any 32 byte ML-DSA seed");
        let exported = pair
            .private_key()
            .as_raw_bytes()
            .expect("aws-lc must export the expanded ML-DSA private key");
        let exported: &[u8] = exported.as_ref();
        assert_eq!(
            exported.len(),
            V::SIGNING_KEY_LENGTH,
            "the expanded private key must have the length of its parameter set"
        );
        let public_key = PublicKey::decode(Copying(pair.public_key().as_ref()))
            .expect("aws-lc must derive a public key of the size of its parameter set");
        Self {
            keys: Arc::new(Keys {
                seed: Secret::new(*seed),
                signing_key: Zeroizing::new(exported.into()),
                public_key,
            }),
        }
    }
}

impl<V: Variant> crate::PrivateKey for PrivateKey<V> {}

impl<V: Variant> crate::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let message = union_unique(namespace, msg);
        sign_internal(&self.keys.signing_key, &PURE_EMPTY_CONTEXT, &message)
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.public_key.clone()
    }
}

/// Signs `pre || message` with the FIPS 204 private key `signing_key` of the parameter set `V` and
/// the deterministic variant of `ML-DSA.Sign_internal`.
fn sign_internal<V: Variant>(signing_key: &[u8], pre: &[u8], message: &[u8]) -> Signature<V> {
    assert_eq!(
        signing_key.len(),
        V::SIGNING_KEY_LENGTH,
        "the private key must have the length of its parameter set"
    );

    // The deterministic variant signs with 32 zero bytes of randomness
    let rnd = [0u8; RND_LENGTH];
    let mut signature = vec![0u8; Signature::<V>::SIZE];
    let mut signature_len = 0;
    // SAFETY: `V::SIGN_INTERNAL` reads a private key of `V::SIGNING_KEY_LENGTH` bytes, which
    // `signing_key` holds, and writes a signature of `Signature::<V>::SIZE` bytes, which
    // `signature` holds. `message`, `pre`, and `rnd` each hold as many readable bytes as their
    // lengths. aws-lc keeps no pointer to any buffer.
    let ok = unsafe {
        (V::SIGN_INTERNAL)(
            signing_key.as_ptr(),
            signature.as_mut_ptr(),
            &mut signature_len,
            message.as_ptr(),
            message.len(),
            pre.as_ptr(),
            pre.len(),
            rnd.as_ptr(),
        )
    };
    assert!(
        ok == 1 && signature_len == Signature::<V>::SIZE,
        "aws-lc must sign with any expanded ML-DSA private key"
    );
    Signature::decode(signature).expect("a signature of the parameter set's size must decode")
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

impl<V: Variant> crate::PublicKey for PublicKey<V> {}

impl<V: Variant> crate::Verifier for PublicKey<V> {
    type Signature = Signature<V>;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        UnparsedPublicKey::new(V::VERIFICATION, self.raw.as_ref())
            .verify(&union_unique(namespace, msg), sig.raw.as_ref())
            .is_ok()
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

impl<V: Variant> crate::Signature for Signature<V> {}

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

        Ok(crate::Signer::sign(&private_key, &[], &message))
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
    use crate::{Signer as _, Verifier as _};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_formatting::from_hex;
    use commonware_utils::TestRng;
    use core::marker::PhantomData;
    use rand_core::Rng as _;
    use rstest::rstest;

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

    /// Checks that formatting a private key reveals nothing.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn private_key_redacted<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        assert!(format!("{:?}", key).contains("REDACTED"));
        assert!(format!("{}", key).contains("REDACTED"));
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

    /// Checks that aws-lc's own ML-DSA agrees with this module on keys and accepts signatures in
    /// both directions. Each case names the aws-lc algorithms of its parameter set.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>, &ML_DSA_44_SIGNING, &ML_DSA_44)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>, &ML_DSA_65_SIGNING, &ML_DSA_65)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>, &ML_DSA_87_SIGNING, &ML_DSA_87)]
    fn interop_with_aws_lc<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] signing: &'static PqdsaSigningAlgorithm,
        #[case] verification: &'static PqdsaVerificationAlgorithm,
    ) {
        // The same seed yields the same public key
        let seed = [7u8; SEED_LENGTH];
        let key = PrivateKey::<V>::decode(seed.to_vec()).unwrap();
        let pair = PqdsaKeyPair::from_seed(signing, &seed).unwrap();
        assert_eq!(key.public_key().as_ref(), pair.public_key().as_ref());

        // aws-lc verifies a signature from this module
        let payload = union_unique(NAMESPACE, MESSAGE);
        let signature = key.sign(NAMESPACE, MESSAGE);
        UnparsedPublicKey::new(verification, pair.public_key().as_ref())
            .verify(&payload, &signature)
            .unwrap();

        // This module verifies a hedged signature from aws-lc
        let mut hedged = vec![0u8; Signature::<V>::SIZE];
        assert_eq!(
            pair.sign(&payload, &mut hedged).unwrap(),
            Signature::<V>::SIZE
        );
        let hedged = Signature::<V>::decode(hedged).unwrap();
        assert!(key.public_key().verify(NAMESPACE, MESSAGE, &hedged));
    }

    /// Checks key generation from the seed against NIST ACVP vectors.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn acvp_key_gen<V: Vectors>(#[case] _variant: PhantomData<V>) {
        for line in V::KEY_GEN.lines() {
            let [seed, public_key, signing_key] = fields(line);
            let key = PrivateKey::<V>::decode(seed).unwrap();
            assert_eq!(key.public_key().as_ref(), public_key.as_slice());
            assert_eq!(&key.keys.signing_key[..], signing_key.as_slice());
        }
    }

    /// Checks deterministic pure ML-DSA signing against NIST ACVP vectors, one of them with the
    /// empty context this module signs under.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>)]
    fn acvp_sign<V: Vectors>(#[case] _variant: PhantomData<V>) {
        for line in V::SIGN.lines() {
            let [signing_key, public_key, context, message, expected] = fields(line);

            // Pure ML-DSA prefixes a zero byte, the context length, and the context
            let mut pre = vec![0, u8::try_from(context.len()).unwrap()];
            pre.extend_from_slice(&context);
            let signature = sign_internal::<V>(&signing_key, &pre, &message);
            assert_eq!(signature.as_ref(), expected.as_slice());

            // With an empty context the prefix is the one this module signs with, and aws-lc's
            // verifier accepts the signature
            if context.is_empty() {
                assert_eq!(pre, PURE_EMPTY_CONTEXT);
                UnparsedPublicKey::new(V::VERIFICATION, &public_key)
                    .verify(&message, &signature)
                    .unwrap();
            }
        }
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
