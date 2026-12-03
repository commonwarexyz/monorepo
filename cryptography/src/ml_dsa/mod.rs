//! ML-DSA-65 (FIPS 204) implementation of the [crate::Verifier] and [crate::Signer] traits,
//! backed by aws-lc.
//!
//! ```text
//!   value         bytes   encoding
//!   -----------   -----   ---------------------------------------------
//!   private key      32   FIPS 204 seed xi, expanded when decoded
//!   public key     1952   rho || t1, any 1952 bytes decode
//!   signature      3309   c~ || z || h, checked when verified
//! ```
//!
//! A private key draws its seed from the supplied RNG. Signing uses the deterministic variant of
//! FIPS 204 (`rnd` is 32 zero bytes), so it draws no randomness and a key always produces the same
//! signature for a message. Signatures are pure ML-DSA with an empty context string over
//! [commonware_utils::union_unique] of the namespace and message, so any FIPS 204 verifier accepts
//! them.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{ml_dsa, Signer as _, Verifier as _};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = ml_dsa::PrivateKey::random(&mut rng);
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

use crate::{Secret, aws_lc::ml_dsa_65_sign_internal};
use aws_lc_rs::{
    encoding::AsRawBytes as _,
    signature::{KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey},
};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, union_unique};
use core::{
    fmt::{Debug, Display},
    ops::Deref,
};
use rand_core::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

const SEED_LENGTH: usize = 32;
const SIGNING_KEY_LENGTH: usize = 4032;
const PUBLIC_KEY_LENGTH: usize = 1952;
const SIGNATURE_LENGTH: usize = 3309;

/// Length of the signing randomness `rnd`.
const RND_LENGTH: usize = 32;

/// Prefix of the signed message in pure ML-DSA with an empty context string: a zero byte and the
/// context length (FIPS 204, Algorithm 2).
const PURE_EMPTY_CONTEXT: [u8; 2] = [0, 0];

/// ML-DSA-65 private key.
///
/// The encoding is the 32 byte seed. Decoding expands it once, and clones share the expansion.
#[derive(Clone)]
pub struct PrivateKey {
    keys: Arc<Keys>,
}

/// Keys expanded from one seed.
struct Keys {
    seed: Secret<[u8; SEED_LENGTH]>,
    /// FIPS 204 private key `sk`, zeroized on drop.
    signing_key: Zeroizing<Box<[u8]>>,
    public_key: PublicKey,
}

impl PrivateKey {
    /// Expands `seed` with FIPS 204 `ML-DSA.KeyGen_internal`.
    fn expand(seed: &[u8; SEED_LENGTH]) -> Self {
        // aws-lc cleanses its copies of the seed and the expanded key when `pair` drops, and
        // aws-lc-rs zeroizes `exported` when it drops.
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .expect("aws-lc should expand any 32 byte ML-DSA-65 seed");
        let exported = pair
            .private_key()
            .as_raw_bytes()
            .expect("aws-lc should export the expanded ML-DSA-65 private key");
        let exported: &[u8] = exported.as_ref();
        assert_eq!(exported.len(), SIGNING_KEY_LENGTH);
        let public_key = pair
            .public_key()
            .as_ref()
            .try_into()
            .expect("aws-lc should derive a 1952 byte ML-DSA-65 public key");
        Self {
            keys: Arc::new(Keys {
                seed: Secret::new(*seed),
                signing_key: Zeroizing::new(exported.into()),
                public_key: PublicKey { raw: public_key },
            }),
        }
    }
}

impl crate::PrivateKey for PrivateKey {}

impl crate::Signer for PrivateKey {
    type Signature = Signature;
    type PublicKey = PublicKey;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let message = union_unique(namespace, msg);
        Signature {
            raw: sign_internal(&self.keys.signing_key, &PURE_EMPTY_CONTEXT, &message),
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.public_key.clone()
    }
}

/// Signs `pre || message` with the FIPS 204 private key `signing_key` and the deterministic variant
/// of `ML-DSA.Sign_internal`.
fn sign_internal(signing_key: &[u8], pre: &[u8], message: &[u8]) -> [u8; SIGNATURE_LENGTH] {
    assert_eq!(signing_key.len(), SIGNING_KEY_LENGTH);

    // The deterministic variant signs with 32 zero bytes of randomness
    let rnd = [0u8; RND_LENGTH];
    let mut signature = [0u8; SIGNATURE_LENGTH];
    let mut signature_len = 0;
    // SAFETY: `signing_key` holds the 4032 readable bytes aws-lc reads as a private key, and
    // `signature` the 3309 writable bytes it writes. `message`, `pre`, and `rnd` each hold as many
    // readable bytes as their lengths. aws-lc keeps no pointer to any buffer.
    let ok = unsafe {
        ml_dsa_65_sign_internal(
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
        ok == 1 && signature_len == SIGNATURE_LENGTH,
        "aws-lc should sign with ML-DSA-65"
    );
    signature
}

impl Random for PrivateKey {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
        rng.fill_bytes(&mut *seed);
        Self::expand(&seed)
    }
}

impl Write for PrivateKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.keys.seed.expose(|seed| seed.write(buf));
    }
}

impl Read for PrivateKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let seed = Zeroizing::new(<[u8; SEED_LENGTH]>::read(buf)?);
        Ok(Self::expand(&seed))
    }
}

impl FixedSize for PrivateKey {
    const SIZE: usize = SEED_LENGTH;
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.keys.seed == other.keys.seed
    }
}

impl Eq for PrivateKey {}

impl Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PrivateKey").field(&self.keys.seed).finish()
    }
}

impl Display for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for PrivateKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let seed = Zeroizing::new(u.arbitrary::<[u8; SEED_LENGTH]>()?);
        Ok(Self::expand(&seed))
    }
}

/// ML-DSA-65 public key.
///
/// The encoding is `rho` followed by the coefficients of `t1` packed in 10 bits each. Every value
/// of either is in range, so any 1952 bytes decode.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, FixedArray)]
#[fixed_array(infallible)]
pub struct PublicKey {
    raw: [u8; PUBLIC_KEY_LENGTH],
}

impl From<PrivateKey> for PublicKey {
    fn from(value: PrivateKey) -> Self {
        value.keys.public_key.clone()
    }
}

impl crate::PublicKey for PublicKey {}

impl crate::Verifier for PublicKey {
    type Signature = Signature;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        UnparsedPublicKey::new(&ML_DSA_65, &self.raw)
            .verify(&union_unique(namespace, msg), &sig.raw)
            .is_ok()
    }
}

impl Write for PublicKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl Read for PublicKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = <[u8; Self::SIZE]>::read(buf)?;
        Ok(Self { raw })
    }
}

impl FixedSize for PublicKey {
    const SIZE: usize = PUBLIC_KEY_LENGTH;
}

impl Span for PublicKey {}

impl Array for PublicKey {}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

impl Deref for PublicKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.raw
    }
}

impl Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl Display for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for PublicKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::from(u.arbitrary::<PrivateKey>()?))
    }
}

/// ML-DSA-65 signature.
///
/// Any 3309 bytes decode. Verification checks the encoding.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, FixedArray)]
#[fixed_array(infallible)]
pub struct Signature {
    raw: [u8; SIGNATURE_LENGTH],
}

impl crate::Signature for Signature {}

impl Write for Signature {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl Read for Signature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = <[u8; Self::SIZE]>::read(buf)?;
        Ok(Self { raw })
    }
}

impl FixedSize for Signature {
    const SIZE: usize = SIGNATURE_LENGTH;
}

impl Span for Signature {}

impl Array for Signature {}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

impl Deref for Signature {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.raw
    }
}

impl Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl Display for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Signature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let private_key = u.arbitrary::<PrivateKey>()?;
        let len = u.arbitrary::<usize>()? % 256;
        let message = u
            .arbitrary_iter()?
            .take(len)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(crate::Signer::sign(&private_key, &[], &message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Signer as _, Verifier as _};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_formatting::from_hex;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
    // ML-DSA-65 group (tgId 2), tcId 26 and 27, as `seed:pk:sk`.
    const KEY_GEN_VECTORS: &str = include_str!("test_vectors/key_gen.txt");

    // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
    // ML-DSA-65 deterministic, external, pure group (tgId 3), tcId 32 and 45 (empty context), as
    // `sk:pk:context:message:signature`.
    const SIGN_VECTORS: &str = include_str!("test_vectors/sign.txt");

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
    #[test]
    fn sign_verify() {
        let signer = PrivateKey::from_seed(0);
        let signature = signer.sign(NAMESPACE, MESSAGE);
        assert!(signer.public_key().verify(NAMESPACE, MESSAGE, &signature));
    }

    /// Checks that verification fails when the namespace, message, signature, or key differs from
    /// the ones used to sign.
    #[rstest]
    // Another namespace
    #[case::namespace(b"other-namespace", MESSAGE, None, 0)]
    // Another message
    #[case::message(NAMESPACE, b"other-message", None, 0)]
    // One flipped bit in the signature
    #[case::signature(NAMESPACE, MESSAGE, Some(SIGNATURE_LENGTH / 2), 0)]
    // Another signer's key
    #[case::key(NAMESPACE, MESSAGE, None, 1)]
    fn rejects_mismatch(
        #[case] namespace: &[u8],
        #[case] message: &[u8],
        #[case] flip: Option<usize>,
        #[case] verifier: u64,
    ) {
        let mut signature = PrivateKey::from_seed(0).sign(NAMESPACE, MESSAGE);
        if let Some(index) = flip {
            signature.raw[index] ^= 1;
        }
        let public_key = PrivateKey::from_seed(verifier).public_key();
        assert!(!public_key.verify(namespace, message, &signature));
    }

    /// Checks that every output comes from the RNG alone: the same stream reproduces the key and
    /// its signatures, another stream changes both, and the key encodes the 32 bytes drawn.
    #[test]
    fn deterministic() {
        // The same stream reproduces the key and another stream changes it
        let key = PrivateKey::random(TestRng::new(1));
        let same = PrivateKey::random(TestRng::new(1));
        let other = PrivateKey::random(TestRng::new(2));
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
    #[test]
    fn codec() {
        let key = PrivateKey::from_seed(0);
        check_codec(&key);
        check_codec(&key.public_key());
        check_codec(&key.sign(NAMESPACE, MESSAGE));
    }

    /// Checks that formatting a private key reveals nothing.
    #[test]
    fn private_key_redacted() {
        let key = PrivateKey::from_seed(0);
        assert!(format!("{:?}", key).contains("REDACTED"));
        assert!(format!("{}", key).contains("REDACTED"));
    }

    /// Checks that a private key converts to its public key.
    #[test]
    fn from_private_key_to_public_key() {
        let key = PrivateKey::from_seed(0);
        assert_eq!(key.public_key(), PublicKey::from(key));
    }

    /// Checks that aws-lc's own ML-DSA-65 agrees with this module on keys and accepts signatures in
    /// both directions.
    #[test]
    fn interop_with_aws_lc() {
        // The same seed yields the same public key
        let seed = [7u8; SEED_LENGTH];
        let key = PrivateKey::decode(seed.to_vec()).unwrap();
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        assert_eq!(key.public_key().as_ref(), pair.public_key().as_ref());

        // aws-lc verifies a signature from this module
        let payload = union_unique(NAMESPACE, MESSAGE);
        let signature = key.sign(NAMESPACE, MESSAGE);
        UnparsedPublicKey::new(&ML_DSA_65, pair.public_key().as_ref())
            .verify(&payload, &signature)
            .unwrap();

        // This module verifies a hedged signature from aws-lc
        let mut hedged = [0u8; SIGNATURE_LENGTH];
        assert_eq!(pair.sign(&payload, &mut hedged).unwrap(), SIGNATURE_LENGTH);
        assert!(
            key.public_key()
                .verify(NAMESPACE, MESSAGE, &Signature::from(hedged))
        );
    }

    /// Checks key generation from the seed against NIST ACVP vectors.
    #[test]
    fn acvp_key_gen() {
        for line in KEY_GEN_VECTORS.lines() {
            let [seed, public_key, signing_key] = fields(line);
            let key = PrivateKey::decode(seed).unwrap();
            assert_eq!(key.public_key().as_ref(), public_key.as_slice());
            assert_eq!(&key.keys.signing_key[..], signing_key.as_slice());
        }
    }

    /// Checks deterministic pure ML-DSA-65 signing against NIST ACVP vectors, one of them with the
    /// empty context this module signs under.
    #[test]
    fn acvp_sign() {
        for line in SIGN_VECTORS.lines() {
            let [signing_key, public_key, context, message, expected] = fields(line);

            // Pure ML-DSA prefixes a zero byte, the context length, and the context
            let mut pre = vec![0, u8::try_from(context.len()).unwrap()];
            pre.extend_from_slice(&context);
            let signature = sign_internal(&signing_key, &pre, &message);
            assert_eq!(signature.as_slice(), expected.as_slice());

            // With an empty context the prefix is the one this module signs with, and aws-lc's
            // verifier accepts the signature
            if context.is_empty() {
                assert_eq!(pre, PURE_EMPTY_CONTEXT);
                UnparsedPublicKey::new(&ML_DSA_65, &public_key)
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
            CodecConformance<PrivateKey> => 1024,
            CodecConformance<PublicKey> => 1024,
            CodecConformance<Signature> => 1024,
        }
    }
}
