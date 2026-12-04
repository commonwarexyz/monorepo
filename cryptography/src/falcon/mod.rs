//! Falcon implementation of the [crate::Verifier] and [crate::Signer] traits, backed by a
//! vendored [fn-dsa](https://crates.io/crates/fn-dsa) 0.4.0.
//!
//! Every type takes its parameter set as a [Variant]. Sizes are in bytes:
//!
//! ```text
//!   variant      NIST category   private key   public key   signature
//!   ----------   -------------   -----------   ----------   ---------
//!   Falcon512                1            32          897         666
//!   Falcon1024               5            32         1793        1280
//! ```
//!
//! Falcon is not yet a NIST standard. Keys and signatures are the ones fn-dsa 0.4.0 defines and
//! may not interoperate with the final FN-DSA (FIPS 206).
//!
//! A private key encodes as a 32 byte seed and is expanded by fn-dsa's key generation when
//! decoded. A public key encodes as a header byte and the coefficients of `h` packed in 14 bits
//! each, and is checked when decoded. A signature encodes as a header byte, a 40 byte salt, and
//! the compressed `s2` padded with zeros to a fixed size. It is checked when verified, and the
//! verifier accepts one encoding of a signature only.
//!
//! Signatures are over [commonware_utils::union_unique] of the namespace and message, with
//! fn-dsa's empty domain context and no pre-hashing.
//!
//! # Determinism
//!
//! A private key draws its seed from the supplied RNG. Signing draws no randomness. fn-dsa
//! derives the salt and the sampler's coins from the private key, the message, and 40 bytes
//! `rnd`:
//!
//! ```text
//!   mu   = SHAKE256(hashed public key || 0x00 || 0x00 || message)    no pre-hash, empty context
//!   seed = SHAKE256(hashed signing key || mu || rnd)
//!   attempt k = 0, 1, ...: PRNG(seed || k) -> salt, then the sampler's coins
//! ```
//!
//! This module passes 40 zero bytes as `rnd`, as `ml_dsa` passes 32, so a key always produces
//! the same signature for a message.
//!
//! Falcon signs with floating-point arithmetic. If one key ever signs the same message with two
//! signers that do not compute identical results, the two signatures can reveal the private key
//! (see [Do Not Disturb a Sleeping Falcon](https://eprint.iacr.org/2024/1709)). The vendored
//! signer therefore computes floating-point values with integer operations only, which give
//! the same result on every target. No hardware floating point or rounding mode takes part, at
//! the cost of slower signing.
//!
//! # Warning
//!
//! Two versions of this module must also sign alike. The conformance tests of this module pin
//! the keys and signatures it produces. A change that changes signatures must not sign under
//! existing keys with the same `rnd`. Change the `rnd` constant in the same commit, so that the
//! new signer signs other hash targets than the old one. A validator that signs a vote again
//! across that upgrade then sends other bytes for it, which a peer that holds the first ones
//! treats as a conflicting vote. A change that alters key generation changes public keys, and
//! every key it changes must be registered again.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{falcon::{self, Falcon512}, Signer as _, Verifier as _};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = falcon::PrivateKey::<Falcon512>::random(&mut rng);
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
mod fn_dsa;

use crate::Secret;
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, sync::Arc, vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, sequence::FixedBytes, union_unique};
use core::{
    cmp::Ordering,
    fmt::{Debug, Display},
    hash::{Hash, Hasher as CoreHasher},
    ops::Deref,
};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW,
    kgen::{KeyPairGenerator, KeyPairGenerator512, KeyPairGenerator1024},
    sign::{SigningKey, SigningKey512, SigningKey1024},
    sign_key_size, signature_size,
    vrfy::{VerifyingKey, VerifyingKey512, VerifyingKey1024},
    vrfy_key_size,
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::sync::Arc;
use zeroize::Zeroizing;

const SEED_LENGTH: usize = 32;

/// Length of the signing randomness `rnd`.
const RND_LENGTH: usize = 40;

/// Signing randomness `rnd` that fn-dsa hashes with the private key and the message.
///
/// With a constant, signing is deterministic. Change the constant when a change to the signer
/// changes signatures (see the module warning).
const RND: [u8; RND_LENGTH] = [0; RND_LENGTH];

// The encodings must have the sizes fn-dsa reads and writes
const _: () = {
    assert!(<Falcon512 as Variant>::PublicKey::SIZE == vrfy_key_size(FN_DSA_LOGN_512));
    assert!(<Falcon512 as Variant>::Signature::SIZE == signature_size(FN_DSA_LOGN_512));
    assert!(<Falcon1024 as Variant>::PublicKey::SIZE == vrfy_key_size(FN_DSA_LOGN_1024));
    assert!(<Falcon1024 as Variant>::Signature::SIZE == signature_size(FN_DSA_LOGN_1024));
};

/// A Falcon parameter set.
///
/// The trait is sealed, so [Falcon512] and [Falcon1024] are its only implementations.
pub trait Variant: Clone + Send + Sync + Hash + Ord + Debug + 'static + private::Sealed {
    /// Encoded public key.
    type PublicKey: Array;

    /// Encoded signature, padded to a fixed size.
    type Signature: Array;
}

mod private {
    use super::{KeyPairGenerator, SigningKey, VerifyingKey};

    /// Parameters of a [super::Variant] that only this crate uses.
    pub trait Sealed {
        /// Base 2 logarithm of the degree.
        const LOGN: u32;

        /// fn-dsa key pair generator for this degree.
        type Generator: KeyPairGenerator;

        /// fn-dsa signer for this degree.
        type SigningKey: SigningKey + Clone + Send + Sync;

        /// fn-dsa verifier for this degree.
        type VerifyingKey: VerifyingKey + Send + Sync;
    }
}

/// Falcon-512, NIST security category 1.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Falcon512 {}

impl Variant for Falcon512 {
    type PublicKey = FixedBytes<897>;
    type Signature = FixedBytes<666>;
}

impl private::Sealed for Falcon512 {
    const LOGN: u32 = FN_DSA_LOGN_512;
    type Generator = KeyPairGenerator512;
    type SigningKey = SigningKey512;
    type VerifyingKey = VerifyingKey512;
}

/// Falcon-1024, NIST security category 5.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Falcon1024 {}

impl Variant for Falcon1024 {
    type PublicKey = FixedBytes<1793>;
    type Signature = FixedBytes<1280>;
}

impl private::Sealed for Falcon1024 {
    const LOGN: u32 = FN_DSA_LOGN_1024;
    type Generator = KeyPairGenerator1024;
    type SigningKey = SigningKey1024;
    type VerifyingKey = VerifyingKey1024;
}

/// Falcon private key of the parameter set `V`.
///
/// The encoding is the 32 byte seed. Decoding expands it once, and clones share the expansion.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    keys: Arc<Keys<V>>,
}

/// Keys expanded from one seed.
struct Keys<V: Variant> {
    seed: Secret<[u8; SEED_LENGTH]>,
    /// fn-dsa signer with the basis it precomputes from the key, zeroized on drop.
    signer: Box<V::SigningKey>,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Expands `seed` with fn-dsa's key generation.
    fn expand(seed: &[u8; SEED_LENGTH]) -> Self {
        // The generator zeroizes its buffers when it drops
        let mut signing_key = Zeroizing::new(vec![0u8; sign_key_size(V::LOGN)]);
        let mut public_key = vec![0u8; vrfy_key_size(V::LOGN)];
        V::Generator::default().keygen(V::LOGN, seed, &mut signing_key, &mut public_key);

        // Moving the signer out of `decode` can leave a copy on the stack
        let signer = Box::new(
            V::SigningKey::decode(&signing_key)
                .expect("fn-dsa must decode a signing key it generated"),
        );
        let public_key = PublicKey::decode(public_key)
            .expect("fn-dsa must generate a well formed public key of its degree");
        Self {
            keys: Arc::new(Keys {
                seed: Secret::new(*seed),
                signer,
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

        // Signing writes to the signer's scratch buffers, so each call works on its own copy. The
        // copy zeroizes when it drops. Making it and fn-dsa's derived seeds can leave traces on
        // the stack.
        let mut signer = self.keys.signer.clone();
        let mut signature = vec![0u8; Signature::<V>::SIZE];
        signer
            .sign(&RND, &DOMAIN_NONE, &HASH_ID_RAW, &message, &mut signature)
            .expect("fn-dsa must sign with a key it generated");
        Signature::decode(signature).expect("a signature of the parameter set's size must decode")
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

/// Falcon public key of the parameter set `V`.
///
/// The encoding is a header byte that names the degree and the coefficients of `h` packed in
/// 14 bits each. Decoding rejects another header and any coefficient that is not below the
/// modulus 12289, so a public key has one encoding.
pub struct PublicKey<V: Variant> {
    raw: V::PublicKey,
    /// Pre-decoded fn-dsa verifying key (unpacked NTT `h` and SHAKE256(`pk`)).
    /// Shared via `Arc` so cloning is O(1) and `verify()` never re-decodes `raw`.
    verifier: Arc<V::VerifyingKey>,
}

impl<V: Variant> Clone for PublicKey<V> {
    fn clone(&self) -> Self {
        Self {
            raw: self.raw.clone(),
            verifier: Arc::clone(&self.verifier),
        }
    }
}

impl<V: Variant> PartialEq for PublicKey<V> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<V: Variant> Eq for PublicKey<V> {}

impl<V: Variant> PartialOrd for PublicKey<V> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<V: Variant> Ord for PublicKey<V> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl<V: Variant> Hash for PublicKey<V> {
    fn hash<H: CoreHasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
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
        const STACK_CAP: usize = 256;
        let ns_len = namespace.len();
        let total = 1 + ns_len + msg.len();
        if ns_len < 128 && total <= STACK_CAP {
            let mut buf = [0u8; STACK_CAP];
            buf[0] = ns_len as u8;
            buf[1..1 + ns_len].copy_from_slice(namespace);
            buf[1 + ns_len..total].copy_from_slice(msg);
            self.verifier
                .verify(sig.raw.as_ref(), &DOMAIN_NONE, &HASH_ID_RAW, &buf[..total])
        } else {
            self.verifier.verify(
                sig.raw.as_ref(),
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                &union_unique(namespace, msg),
            )
        }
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
        let Some(verifier) = V::VerifyingKey::decode(raw.as_ref()) else {
            return Err(CodecError::Invalid("falcon::PublicKey", "malformed"));
        };
        Ok(Self {
            raw,
            verifier: Arc::new(verifier),
        })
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

/// Falcon signature of the parameter set `V`.
///
/// Any bytes of the size of the parameter set's signature decode. Verification checks the
/// encoding and accepts one encoding of a signature only.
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

/// Implements for `$ty` the byte array conversions that `#[derive(FixedArray)]` gives a type
/// without generic parameters. With `infallible`, any bytes of the encoded size convert.
macro_rules! impl_fixed_array {
    (infallible: $($ty:ty),+ $(,)?) => {$(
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

        impl_fixed_array!(common: $ty);
    )+};
    (fallible: $($ty:ty),+ $(,)?) => {$(
        impl TryFrom<[u8; <$ty as FixedSize>::SIZE]> for $ty {
            type Error = CodecError;

            fn try_from(bytes: [u8; <$ty as FixedSize>::SIZE]) -> Result<Self, Self::Error> {
                Self::decode_fixed(bytes)
            }
        }

        impl TryFrom<&[u8; <$ty as FixedSize>::SIZE]> for $ty {
            type Error = CodecError;

            fn try_from(bytes: &[u8; <$ty as FixedSize>::SIZE]) -> Result<Self, Self::Error> {
                Self::try_from(*bytes)
            }
        }

        impl_fixed_array!(common: $ty);
    )+};
    (common: $ty:ty) => {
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
    };
}

impl_fixed_array!(fallible: PublicKey<Falcon512>, PublicKey<Falcon1024>);
impl_fixed_array!(infallible: Signature<Falcon512>, Signature<Falcon1024>);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Signer as _, Verifier as _};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_formatting::{from_hex, hex};
    use commonware_utils::TestRng;
    use core::marker::PhantomData;
    use rand_core::Rng as _;
    use rstest::rstest;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    /// Length of the header byte and the salt that precede the compressed `s2` in a signature.
    const S2_OFFSET: usize = 41;

    /// Known answers of a parameter set. fn-dsa 0.4.0 produced the signatures with hardware
    /// floating point, and this module must reproduce them on every target.
    trait Vectors: Variant {
        /// Degree of the parameter set.
        const DEGREE: usize;

        /// Header byte of a public key of this parameter set.
        const PUBLIC_KEY_HEADER: u8;

        /// Key generation cases as `seed:public_key`.
        const KEY_GEN: &'static str;

        /// Signing cases as `seed:message:signature`, signed under [NAMESPACE].
        const SIGN: &'static str;
    }

    impl Vectors for Falcon512 {
        const DEGREE: usize = 512;
        const PUBLIC_KEY_HEADER: u8 = 0x09;
        const KEY_GEN: &'static str = include_str!("test_vectors/512/key_gen.txt");
        const SIGN: &'static str = include_str!("test_vectors/512/sign.txt");
    }

    impl Vectors for Falcon1024 {
        const DEGREE: usize = 1024;
        const PUBLIC_KEY_HEADER: u8 = 0x0A;
        const KEY_GEN: &'static str = include_str!("test_vectors/1024/key_gen.txt");
        const SIGN: &'static str = include_str!("test_vectors/1024/sign.txt");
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
        assert_eq!(&T::decode(encoded.clone()).unwrap(), value);

        // Other lengths fail to decode
        assert!(matches!(
            T::decode(encoded.slice(..T::SIZE - 1)),
            Err(CodecError::EndOfBuffer)
        ));
        let mut long = encoded.to_vec();
        long.push(0);
        assert!(matches!(T::decode(long), Err(CodecError::ExtraData(1))));
    }

    /// Returns the bit offset of the sign of the first zero coefficient in the compressed `s2`
    /// of `signature`, if it has one.
    ///
    /// A coefficient is a sign bit, the low 7 bits of its magnitude, and the high bits in unary
    /// (that many zeros, then a one), least significant bit of each byte first:
    ///
    /// ```text
    ///   sign | low 7 bits | 0 ... 0 1
    /// ```
    fn zero_coefficient(signature: &[u8], degree: usize) -> Option<usize> {
        let bit = |at: usize| (signature[at / 8] >> (at % 8)) & 1;
        let mut at = S2_OFFSET * 8;
        for _ in 0..degree {
            let sign = at;
            let low = (1..8).fold(0, |low, i| low | bit(at + i));
            at += 8;
            let mut high = 0;
            while bit(at) == 0 {
                high += 1;
                at += 1;
            }
            at += 1;
            if low == 0 && high == 0 {
                return Some(sign);
            }
        }
        None
    }

    /// Checks that a signature verifies under the signer's key, namespace, and message.
    #[rstest]
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn sign_verify<V: Variant>(#[case] _variant: PhantomData<V>) {
        let signer = PrivateKey::<V>::from_seed(0);
        let signature = signer.sign(NAMESPACE, MESSAGE);
        assert!(signer.public_key().verify(NAMESPACE, MESSAGE, &signature));
    }

    /// Checks that verification fails when the namespace, message, signature, or key differs from
    /// the ones used to sign, under every parameter set. `flip` is the offset of the signature
    /// byte that gets one bit flipped, counted from the end if negative.
    #[rstest]
    // Another namespace
    #[case::namespace(b"other-namespace", MESSAGE, None, 0)]
    // Another message
    #[case::message(NAMESPACE, b"other-message", None, 0)]
    // One flipped bit in the header
    #[case::header(NAMESPACE, MESSAGE, Some(0), 0)]
    // One flipped bit in the salt
    #[case::salt(NAMESPACE, MESSAGE, Some(1), 0)]
    // One flipped bit in the compressed s2
    #[case::s2(NAMESPACE, MESSAGE, Some(S2_OFFSET as isize), 0)]
    // One flipped bit in the zero padding
    #[case::padding(NAMESPACE, MESSAGE, Some(-1), 0)]
    // Another signer's key
    #[case::key(NAMESPACE, MESSAGE, None, 1)]
    fn rejects_mismatch<V: Variant>(
        #[case] namespace: &[u8],
        #[case] message: &[u8],
        #[case] flip: Option<isize>,
        #[case] verifier: u64,
        #[values(PhantomData::<Falcon512>, PhantomData::<Falcon1024>)] _variant: PhantomData<V>,
    ) {
        let mut signature = PrivateKey::<V>::from_seed(0).sign(NAMESPACE, MESSAGE);
        if let Some(flip) = flip {
            let mut raw = signature.to_vec();
            let at = flip.rem_euclid(Signature::<V>::SIZE as isize) as usize;
            raw[at] ^= 1;
            signature = Signature::decode(raw).unwrap();
        }
        let public_key = PrivateKey::<V>::from_seed(verifier).public_key();
        assert!(!public_key.verify(namespace, message, &signature));
    }

    /// Checks the layout the mismatch cases rely on. The first byte is the header of the parameter
    /// set and the last byte is zero padding.
    #[rstest]
    #[case::falcon_512(PhantomData::<Falcon512>, 0x39)]
    #[case::falcon_1024(PhantomData::<Falcon1024>, 0x3A)]
    fn signature_layout<V: Variant>(#[case] _variant: PhantomData<V>, #[case] header: u8) {
        let signature = PrivateKey::<V>::from_seed(0).sign(NAMESPACE, MESSAGE);
        assert_eq!(signature[0], header);
        assert_eq!(signature[Signature::<V>::SIZE - 1], 0);
    }

    /// Checks that the verifier rejects a second encoding of a signature: a zero coefficient of
    /// `s2` written with a negative sign.
    #[rstest]
    #[case::falcon_512(PhantomData::<Falcon512>)]
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn rejects_negative_zero<V: Vectors>(#[case] _variant: PhantomData<V>) {
        // Find a signature with a zero coefficient
        let key = PrivateKey::<V>::from_seed(0);
        let (message, signature, sign) = (0u64..)
            .find_map(|i| {
                let message = i.to_be_bytes();
                let signature = key.sign(NAMESPACE, &message);
                zero_coefficient(&signature, V::DEGREE).map(|sign| (message, signature, sign))
            })
            .unwrap();
        assert!(key.public_key().verify(NAMESPACE, &message, &signature));

        // Negate the zero
        let mut raw = signature.to_vec();
        raw[sign / 8] |= 1 << (sign % 8);
        let negated = Signature::<V>::decode(raw).unwrap();
        assert!(!key.public_key().verify(NAMESPACE, &message, &negated));
    }

    /// Checks that a public key decodes only when it is well formed.
    #[rstest]
    #[case::falcon_512(PhantomData::<Falcon512>)]
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn rejects_malformed_public_key<V: Vectors>(#[case] _variant: PhantomData<V>) {
        let malformed = |raw: Vec<u8>| {
            matches!(
                PublicKey::<V>::decode(raw),
                Err(CodecError::Invalid("falcon::PublicKey", "malformed"))
            )
        };
        let valid = PrivateKey::<V>::from_seed(0).public_key().to_vec();
        assert_eq!(valid[0], V::PUBLIC_KEY_HEADER);

        // The header of the other parameter set
        let mut raw = valid.clone();
        raw[0] ^= 0x09 ^ 0x0A;
        assert!(malformed(raw));

        // A first coefficient of 2^14 - 1 is not below the modulus. A coefficient is 14 bits,
        // least significant first, so the first is byte 1 and the low 6 bits of byte 2.
        let mut raw = valid.clone();
        raw[1] = 0xFF;
        raw[2] |= 0x3F;
        assert!(malformed(raw));

        // A first coefficient equal to the modulus 12289 = 0x3001 is rejected, and one below it
        // decodes
        let mut raw = valid;
        raw[1] = 0x01;
        raw[2] = (raw[2] & 0xC0) | 0x30;
        assert!(malformed(raw.clone()));
        raw[1] = 0x00;
        assert!(PublicKey::<V>::decode(raw).is_ok());

        // All zeros have no valid header
        assert!(malformed(vec![0u8; PublicKey::<V>::SIZE]));
    }

    /// Checks the byte array conversions of a public key and a signature.
    #[test]
    fn fixed_array() {
        let key = PrivateKey::<Falcon512>::from_seed(0);

        // A public key converts back only if it is well formed
        let public_key = key.public_key();
        let raw: [u8; 897] = (&public_key).into();
        assert_eq!(PublicKey::<Falcon512>::try_from(&raw).unwrap(), public_key);
        assert_eq!(
            PublicKey::<Falcon512>::try_from(&raw[..]).unwrap(),
            public_key
        );
        assert_eq!(<[u8; 897]>::from(public_key), raw);
        assert!(PublicKey::<Falcon512>::try_from([0u8; 897]).is_err());

        // Any bytes of its size convert to a signature
        let signature = key.sign(NAMESPACE, MESSAGE);
        let raw: [u8; 666] = (&signature).into();
        assert_eq!(Signature::<Falcon512>::from(&raw), signature);
        assert_eq!(
            Signature::<Falcon512>::try_from(&raw[..]).unwrap(),
            signature
        );
        assert_eq!(<[u8; 666]>::from(signature), raw);
        let _ = Signature::<Falcon512>::from([0u8; 666]);
    }

    /// Checks that every output comes from the RNG alone. The same stream reproduces the key and
    /// its signatures, another stream changes both, and the key encodes the 32 bytes drawn.
    #[rstest]
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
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
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn codec<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        check_codec(&key);
        check_codec(&key.public_key());
        check_codec(&key.sign(NAMESPACE, MESSAGE));
    }

    /// Checks that formatting a private key reveals nothing and that a public key and a signature
    /// format as the hex of their encodings.
    #[rstest]
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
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
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn from_private_key_to_public_key<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        assert_eq!(key.public_key(), PublicKey::<V>::from(key));
    }

    /// Checks key generation from the seed against known answers.
    #[rstest]
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn known_key_gen<V: Vectors>(#[case] _variant: PhantomData<V>) {
        assert_eq!(V::KEY_GEN.lines().count(), 2);
        for line in V::KEY_GEN.lines() {
            let [seed, public_key] = fields(line);
            let key = PrivateKey::<V>::decode(seed).unwrap();
            assert_eq!(key.public_key().as_ref(), public_key.as_slice());
        }
    }

    /// Checks signing against known answers.
    #[rstest]
    // NIST security category 1
    #[case::falcon_512(PhantomData::<Falcon512>)]
    // NIST security category 5
    #[case::falcon_1024(PhantomData::<Falcon1024>)]
    fn known_sign<V: Vectors>(#[case] _variant: PhantomData<V>) {
        assert_eq!(V::SIGN.lines().count(), 2);
        for line in V::SIGN.lines() {
            let [seed, message, expected] = fields(line);
            let key = PrivateKey::<V>::decode(seed).unwrap();
            let signature = key.sign(NAMESPACE, &message);
            assert_eq!(signature.as_ref(), expected.as_slice());
            assert!(key.public_key().verify(NAMESPACE, &message, &signature));
        }
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::{Conformance, conformance_tests};
        use std::sync::OnceLock;

        /// Number of keys the signing conformance signs with.
        const KEYS: usize = 4;

        /// Keys of a parameter set, generated once.
        trait Signers: Variant {
            fn signers() -> &'static [PrivateKey<Self>; KEYS];
        }

        /// Returns the keys with the seeds of 32 bytes equal to 1, 2, and so on.
        fn signers<V: Variant>() -> [PrivateKey<V>; KEYS] {
            core::array::from_fn(|i| PrivateKey::decode(vec![i as u8 + 1; SEED_LENGTH]).unwrap())
        }

        impl Signers for Falcon512 {
            fn signers() -> &'static [PrivateKey<Self>; KEYS] {
                static SIGNERS: OnceLock<[PrivateKey<Falcon512>; KEYS]> = OnceLock::new();
                SIGNERS.get_or_init(signers)
            }
        }

        impl Signers for Falcon1024 {
            fn signers() -> &'static [PrivateKey<Self>; KEYS] {
                static SIGNERS: OnceLock<[PrivateKey<Falcon1024>; KEYS]> = OnceLock::new();
                SIGNERS.get_or_init(signers)
            }
        }

        /// Signs the case number under one of a few keys and logs the signature.
        ///
        /// Its digest must be the same on every target. Its inputs are fixed bytes, so only a
        /// change of key generation or signing can change it. If it changes, see the warning in
        /// the module documentation before recording the new one.
        struct Sign<V>(PhantomData<V>);

        impl<V: Signers> Conformance for Sign<V> {
            async fn commit(seed: u64) -> Vec<u8> {
                let signer = &V::signers()[(seed % KEYS as u64) as usize];
                signer.sign(NAMESPACE, &seed.to_be_bytes()).to_vec()
            }
        }

        conformance_tests! {
            CodecConformance<PrivateKey<Falcon512>> => 1024,
            CodecConformance<PublicKey<Falcon512>> => 1024,
            CodecConformance<Signature<Falcon512>> => 1024,
            CodecConformance<PrivateKey<Falcon1024>> => 1024,
            CodecConformance<PublicKey<Falcon1024>> => 1024,
            CodecConformance<Signature<Falcon1024>> => 1024,
            Sign<Falcon512> => 4096,
            Sign<Falcon1024> => 4096,
        }
    }
}
