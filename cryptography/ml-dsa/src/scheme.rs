#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{
    Secret,
    secret::{BUFFER_STACK, GENERATOR_STACK, Scrub, Stack, scrubbed},
};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, sequence::FixedBytes, union_unique};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};
use private::Backend;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::sync::Arc;
use zeroize::Zeroizing;

pub(super) const SEED_LENGTH: usize = 32;

/// Stack that comparing two seeds may use.
const COMPARE: Stack = Stack::bytes::<{ 1 << 10 }>();

/// Stack that encoding a seed may use, with the buffer of the caller.
const ENCODE: Stack = Stack::bytes::<{ BUFFER_STACK + (1 << 10) }>();

/// A FIPS 204 parameter set, on one implementation of FIPS 204.
///
/// The trait is sealed, so the variants of this crate are its only implementations.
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
    use commonware_cryptography::secret::{Scrub, Stack};
    use zeroize::ZeroizeOnDrop;

    /// An implementation of FIPS 204 for the parameter set `V`.
    pub trait Backend<V> {
        /// Private key expanded from a seed.
        type SigningKey: ZeroizeOnDrop + Send + Sync + 'static;

        /// Stack that key generation may use, from the draw of the seed on.
        const EXPAND: Stack;

        /// Stack that signing may use for a message of any length.
        const SIGN: Stack;

        /// Expands `seed` with `ML-DSA.KeyGen_internal` and returns the private key and the
        /// encoded public key.
        ///
        /// The scrub must clear [Self::EXPAND].
        fn expand(scrub: Scrub<'_>, seed: &[u8; SEED_LENGTH]) -> (Self::SigningKey, Vec<u8>);

        /// Signs `message` under `context`, of at most 255 bytes, with the deterministic variant
        /// of pure `ML-DSA.Sign` and returns the encoded signature.
        ///
        /// The scrub must clear [Self::SIGN].
        fn sign(
            scrub: Scrub<'_>,
            key: &Self::SigningKey,
            context: &[u8],
            message: &[u8],
        ) -> Vec<u8>;

        /// Verifies `signature` over `message` under `context`, of at most 255 bytes, with pure
        /// `ML-DSA.Verify`. `public_key` and `signature` are encodings of the sizes of `V`.
        fn verify(public_key: &[u8], context: &[u8], message: &[u8], signature: &[u8]) -> bool;

        /// Returns the bytes of the public values that a private key holds and does not wipe.
        #[cfg(feature = "fuzz")]
        fn public(key: &Self::SigningKey) -> Vec<Vec<u8>>;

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
    fn expand(scrub: Scrub<'_>, seed: &[u8; SEED_LENGTH]) -> Self {
        let (signing_key, public_key) = V::Backend::expand(scrub, seed);
        let public_key = PublicKey::decode(public_key)
            .expect("the backend must derive a public key of the size of its parameter set");
        Self {
            keys: Arc::new(Keys {
                seed: Secret::new(scrub, *seed),
                signing_key,
                public_key,
            }),
        }
    }

    /// Draws a seed and expands it.
    fn random_in(scrub: Scrub<'_>, rng: &mut impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
        scrub.reserve(GENERATOR_STACK);
        rng.fill_bytes(&mut *seed);
        Self::expand(scrub, &seed)
    }

    /// Decodes a seed and expands it.
    fn read_in(scrub: Scrub<'_>, buf: &mut impl Buf) -> Result<Self, CodecError> {
        scrub.reserve(BUFFER_STACK);
        let seed = Zeroizing::new(<[u8; SEED_LENGTH]>::read(buf)?);
        Ok(Self::expand(scrub, &seed))
    }

    /// Encodes the seed.
    fn write_in(&self, scrub: Scrub<'_>, buf: &mut impl BufMut) {
        self.keys.seed.expose(scrub, |seed| {
            scrub.reserve(BUFFER_STACK);
            seed.write(buf);
        });
    }

    /// Signs `msg` under `namespace`.
    fn sign_in(&self, scrub: Scrub<'_>, namespace: &[u8], msg: &[u8]) -> Signature<V> {
        // FIPS 204 caps the context string at 255 bytes and permits an empty default (`0x00 ||
        // 0x00` still separates pure ML-DSA from HashML-DSA). Because `namespace` is unbounded,
        // domain separation lives in `union_unique(namespace, msg)` under an empty context.
        let message = union_unique(namespace, msg);
        let signature = V::Backend::sign(scrub, &self.keys.signing_key, &[], &message);
        assert_eq!(signature.len(), Signature::<V>::SIZE);
        Signature {
            raw: signature.into(),
            _variant: PhantomData,
        }
    }
}

/// The secret operations of [PrivateKey] without their scrub.
#[cfg(feature = "fuzz")]
#[commonware_macros::stability(ALPHA)]
pub mod bare {
    use super::*;

    /// Runs [Random::random].
    pub fn random<V: Variant>(rng: &mut impl CryptoRng) -> PrivateKey<V> {
        scrubbed(Stack::none(), |scrub| PrivateKey::random_in(scrub, rng))
    }

    /// Runs [Read::read_cfg].
    pub fn read<V: Variant>(buf: &mut impl Buf) -> Result<PrivateKey<V>, CodecError> {
        scrubbed(Stack::none(), |scrub| PrivateKey::read_in(scrub, buf))
    }

    /// Runs [Write::write].
    pub fn write<V: Variant>(key: &PrivateKey<V>, buf: &mut impl BufMut) {
        scrubbed(Stack::none(), |scrub| key.write_in(scrub, buf));
    }

    /// Runs [PartialEq::eq].
    pub fn eq<V: Variant>(a: &PrivateKey<V>, b: &PrivateKey<V>) -> bool {
        scrubbed(Stack::none(), |scrub| {
            a.keys.seed.eq_in(scrub, &b.keys.seed)
        })
    }

    /// Runs [commonware_cryptography::Signer::sign].
    pub fn sign<V: Variant>(key: &PrivateKey<V>, namespace: &[u8], msg: &[u8]) -> Signature<V> {
        scrubbed(Stack::none(), |scrub| key.sign_in(scrub, namespace, msg))
    }

    /// Returns the bytes of the public values that `key` holds and does not wipe when it drops.
    pub fn public<V: Variant>(key: &PrivateKey<V>) -> Vec<Vec<u8>> {
        V::Backend::public(&key.keys.signing_key)
    }

    /// Returns the stack that generation or decoding, signing, encoding, and comparison clear.
    pub const fn stacks<V: Variant>() -> [Stack; 4] {
        [V::Backend::EXPAND, V::Backend::SIGN, ENCODE, COMPARE]
    }
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

impl<V: Variant> commonware_cryptography::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    /// Signs `msg` under `namespace` and clears the stack that this used.
    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        scrubbed(V::Backend::SIGN, |scrub| {
            self.sign_in(scrub, namespace, msg)
        })
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.public_key.clone()
    }
}

impl<V: Variant> Random for PrivateKey<V> {
    /// Generates a key and clears the stack that this used, with the first
    /// [GENERATOR_STACK](commonware_cryptography::secret::GENERATOR_STACK) bytes that `rng` used.
    /// The key holds its secrets on the heap.
    fn random(rng: &mut impl CryptoRng) -> Self {
        scrubbed(V::Backend::EXPAND, |scrub| Self::random_in(scrub, rng))
    }
}

impl<V: Variant> Write for PrivateKey<V> {
    /// Writes the seed and clears the stack that this used, with the first [BUFFER_STACK] bytes
    /// that `buf` used. The caller owns the bytes in `buf`.
    fn write(&self, buf: &mut impl BufMut) {
        scrubbed(ENCODE, |scrub| self.write_in(scrub, buf));
    }
}

impl<V: Variant> Read for PrivateKey<V> {
    type Cfg = ();

    /// Reads and expands a seed and clears the stack that this used, with the first [BUFFER_STACK]
    /// bytes that `buf` used. The caller owns the bytes in `buf`.
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        scrubbed(V::Backend::EXPAND, |scrub| Self::read_in(scrub, buf))
    }
}

impl<V: Variant> FixedSize for PrivateKey<V> {
    const SIZE: usize = SEED_LENGTH;
}

impl<V: Variant> PartialEq for PrivateKey<V> {
    /// Compares two seeds in constant time and clears the stack that this used.
    fn eq(&self, other: &Self) -> bool {
        scrubbed(COMPARE, |scrub| {
            self.keys.seed.eq_in(scrub, &other.keys.seed)
        })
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
        scrubbed(V::Backend::EXPAND, |scrub| {
            let seed = Zeroizing::new(u.arbitrary::<[u8; SEED_LENGTH]>()?);
            Ok(Self::expand(scrub, &seed))
        })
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
/// encoding. Clones share the signature bytes.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: Bytes,
    _variant: PhantomData<V>,
}

impl<V: Variant> commonware_cryptography::Signature for Signature<V> {}

impl<V: Variant> Write for Signature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.raw);
    }
}

impl<V: Variant> Read for Signature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        // A certificate should retain only the signature bytes from each vote.
        Ok(Self {
            raw: u8::read_vec(buf, Self::SIZE, &())?.into(),
            _variant: PhantomData,
        })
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

/// Defines the variant `$name`: the parameter set whose public key and signature take `$pk` and
/// `$sig` bytes, on the implementation `$backend`.
macro_rules! variant {
    ($(#[$doc:meta])* $name:ident, $backend:ty, $pk:literal, $sig:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name {}

        impl Variant for $name {
            type PublicKey = FixedBytes<$pk>;
            type Signature = FixedBytes<$sig>;
        }

        impl private::Sealed for $name {
            type Backend = $backend;
        }

        impl_fixed_array!(PublicKey<$name>, Signature<$name>);
    };
}

/// Implementation of FIPS 204 that [MlDsa44], [MlDsa65], and [MlDsa87] run.
#[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
type Platform = crate::aws_lc::AwsLc;

/// Implementation of FIPS 204 that [MlDsa44], [MlDsa65], and [MlDsa87] run.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
type Platform = crate::rustcrypto::RustCrypto;

#[cfg(any(
    feature = "std",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
variant!(
    /// ML-DSA-44, NIST security category 2, on aws-lc on x86_64 and aarch64 and on the `ml-dsa`
    /// crate on other targets.
    MlDsa44,
    Platform,
    1312,
    2420
);

#[cfg(any(
    feature = "std",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
variant!(
    /// ML-DSA-65, NIST security category 3, on aws-lc on x86_64 and aarch64 and on the `ml-dsa`
    /// crate on other targets.
    MlDsa65,
    Platform,
    1952,
    3309
);

#[cfg(any(
    feature = "std",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
variant!(
    /// ML-DSA-87, NIST security category 5, on aws-lc on x86_64 and aarch64 and on the `ml-dsa`
    /// crate on other targets.
    MlDsa87,
    Platform,
    2592,
    4627
);

// The variants on the implementation of this crate, which `native` exports.
commonware_macros::stability_scope!(ALPHA {
    pub(crate) mod native {
        use super::*;

        variant!(
            /// ML-DSA-44, NIST security category 2, on the implementation of this crate.
            MlDsa44,
            crate::native::Native,
            1312,
            2420
        );

        variant!(
            /// ML-DSA-65, NIST security category 3, on the implementation of this crate.
            MlDsa65,
            crate::native::Native,
            1952,
            3309
        );

        variant!(
            /// ML-DSA-87, NIST security category 5, on the implementation of this crate.
            MlDsa87,
            crate::native::Native,
            2592,
            4627
        );
    }
});

// The tests run the `ml-dsa` crate through these variants on targets where the variants of the
// crate run aws-lc.
#[cfg(all(
    any(test, feature = "fuzz"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
variant!(
    /// ML-DSA-44 on the `ml-dsa` crate.
    MlDsa44RustCrypto,
    crate::rustcrypto::RustCrypto,
    1312,
    2420
);

#[cfg(all(
    any(test, feature = "fuzz"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
variant!(
    /// ML-DSA-65 on the `ml-dsa` crate.
    MlDsa65RustCrypto,
    crate::rustcrypto::RustCrypto,
    1952,
    3309
);

#[cfg(all(
    any(test, feature = "fuzz"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
variant!(
    /// ML-DSA-87 on the `ml-dsa` crate.
    MlDsa87RustCrypto,
    crate::rustcrypto::RustCrypto,
    2592,
    4627
);

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_formatting::{from_hex, hex};
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;
    use sha3::{
        Digest as _, Sha3_256, Shake128, Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader},
    };

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    /// Runs key generation of the implementation.
    fn expand<V: Variant>(
        seed: &[u8; SEED_LENGTH],
    ) -> (<V::Backend as Backend<V>>::SigningKey, Vec<u8>) {
        scrubbed(V::Backend::EXPAND, |scrub| V::Backend::expand(scrub, seed))
    }

    /// Runs signing of the implementation.
    fn sign<V: Variant>(
        key: &<V::Backend as Backend<V>>::SigningKey,
        context: &[u8],
        message: &[u8],
    ) -> Vec<u8> {
        scrubbed(V::Backend::SIGN, |scrub| {
            V::Backend::sign(scrub, key, context, message)
        })
    }

    /// Test vectors and layout of a parameter set. Every variant of the parameter set must pass
    /// the vectors.
    struct Set {
        /// NIST ACVP key generation cases as `seed:pk:sk`.
        key_gen: &'static str,

        /// NIST ACVP deterministic, external, pure signing cases as
        /// `sk:pk:context:message:signature`, one of them with an empty context.
        sign: &'static str,

        /// SHA3-256 of the full eight-key [known_answers] transcript, recorded from aws-lc and the
        /// `ml-dsa` crate.
        known_answers: &'static str,

        /// SHA3-256 of [known_answers] when the bit-flip and hint-mutation sweeps run on the first
        /// two keys while still drawing and signing all eight keys from the same stream.
        known_answers_fast: &'static str,

        /// Most hint indices a signature holds (`omega`).
        omega: usize,

        /// Polynomials of the private vectors `s2` and `t0`, which a hint covers (`k`).
        k: usize,

        /// Polynomials of the private vector `s1` (`l`).
        l: usize,

        /// Largest coefficient of the private vectors `s1` and `s2` (`eta`).
        eta: u32,
    }

    const ML_DSA_44: Set = Set {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        // ML-DSA-44 group (tgId 1), tcId 1 and 2.
        key_gen: include_str!("test_vectors/44/key_gen.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        // ML-DSA-44 deterministic, external, pure group (tgId 1), tcId 6 and 8 (empty context).
        sign: include_str!("test_vectors/44/sign.txt"),

        known_answers: "fa4b332f903c14d4c9b99345785c348889e8b6a4616fe5d6e3b9da8824709ca6",
        known_answers_fast: "dc312faabb98f392169b027d0c932b1dfdfd75bdf0052d34de4f2035e996dac2",
        omega: 80,
        k: 4,
        l: 4,
        eta: 2,
    };

    const ML_DSA_65: Set = Set {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        // ML-DSA-65 group (tgId 2), tcId 26 and 27.
        key_gen: include_str!("test_vectors/65/key_gen.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        // ML-DSA-65 deterministic, external, pure group (tgId 3), tcId 32 and 45 (empty context).
        sign: include_str!("test_vectors/65/sign.txt"),

        known_answers: "584d07d42b7bb61966e5e3aad1530801031115a7d7039b3572c9afd89ab3377a",
        known_answers_fast: "4806be9e29f4d3cb35d487e6f4121baa3e1c301e074ee6e7e599859365353a64",
        omega: 55,
        k: 6,
        l: 5,
        eta: 4,
    };

    const ML_DSA_87: Set = Set {
        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
        // ML-DSA-87 group (tgId 3), tcId 51 and 52.
        key_gen: include_str!("test_vectors/87/key_gen.txt"),

        // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
        // ML-DSA-87 deterministic, external, pure group (tgId 5), tcId 65 and 66 (empty context).
        sign: include_str!("test_vectors/87/sign.txt"),

        known_answers: "c7bb76d5127cffc23a390668ff8dac2d7e41afa8924322b800756b8cb4e661e5",
        known_answers_fast: "5cb988946fd990c07468799be7abeef991d5fe9c6b6a913b7a9960ab11aee54e",
        omega: 75,
        k: 8,
        l: 7,
        eta: 2,
    };

    /// A variant and the test vectors and layout of its parameter set.
    trait Vectors: Variant {
        const SET: &'static Set;
    }

    /// Decodes the colon-separated hex fields of a vector line.
    fn fields<const N: usize>(line: &str) -> [Vec<u8>; N] {
        let fields: Vec<_> = line
            .split(':')
            .map(|field| from_hex(field).unwrap())
            .collect();
        fields.try_into().unwrap()
    }

    /// Returns the hex of the SHA3-256 of `bytes`.
    fn digest(bytes: &[u8]) -> String {
        hex(&Sha3_256::digest(bytes))
    }

    /// Returns a number below `bound` read from `draws`.
    fn index(draws: &mut impl XofReader, bound: usize) -> usize {
        let mut bytes = [0u8; 8];
        draws.read(&mut bytes);
        (u64::from_le_bytes(bytes) % bound as u64) as usize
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
    fn sign_verify<V: Variant>() {
        let signer = PrivateKey::<V>::from_seed(0);
        let signature = signer.sign(NAMESPACE, MESSAGE);
        assert!(signer.public_key().verify(NAMESPACE, MESSAGE, &signature));
    }

    /// Checks that verification fails when the namespace, message, signature, or key differs from
    /// the ones used to sign.
    fn rejects_mismatch<V: Variant>(namespace: &[u8], message: &[u8], flip: bool, verifier: u64) {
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
    fn deterministic<V: Variant>() {
        // The same stream reproduces the key and another stream changes it
        let key = PrivateKey::<V>::random(&mut TestRng::new(1));
        let same = PrivateKey::<V>::random(&mut TestRng::new(1));
        let other = PrivateKey::<V>::random(&mut TestRng::new(2));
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
    fn codec<V: Variant>() {
        let key = PrivateKey::<V>::from_seed(0);
        check_codec(&key);
        check_codec(&key.public_key());

        // Decoding releases the input buffer. Clones share the signature bytes.
        let signature = key.sign(NAMESPACE, MESSAGE);
        check_codec(&signature);
        let encoded = signature.encode();
        let decoded = Signature::<V>::decode(encoded.clone()).unwrap();
        assert!(encoded.is_unique());
        for sig in [signature, decoded] {
            assert!(core::ptr::eq(sig.as_ref(), sig.clone().as_ref()));
        }
    }

    /// Checks that formatting a private key reveals nothing and that a public key and a signature
    /// format as the hex of their encodings.
    fn formatting<V: Variant>() {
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
    fn from_private_key_to_public_key<V: Variant>() {
        let key = PrivateKey::<V>::from_seed(0);
        assert_eq!(key.public_key(), PublicKey::<V>::from(key));
    }

    /// Checks key generation from the seed against NIST ACVP vectors.
    fn acvp_key_gen<V: Vectors>() {
        assert_eq!(V::SET.key_gen.lines().count(), 2);
        for line in V::SET.key_gen.lines() {
            let [seed, public_key, signing_key] = fields(line);
            let seed: [u8; SEED_LENGTH] = seed.try_into().unwrap();
            let (key, derived) = expand::<V>(&seed);
            assert_eq!(derived, public_key);
            assert_eq!(V::Backend::encode(&key), signing_key);
        }
    }

    /// Checks deterministic pure ML-DSA signing and verification against NIST ACVP vectors,
    /// covering both empty and non-empty contexts.
    fn acvp_sign<V: Vectors>() {
        let mut empty_contexts = 0;
        for line in V::SET.sign.lines() {
            let [signing_key, public_key, context, message, expected] = fields(line);
            let key = V::Backend::decode(&signing_key);
            let signature = sign::<V>(&key, &context, &message);
            assert_eq!(signature, expected);
            assert!(V::Backend::verify(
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

    /// Checks eight key pairs and their signatures against the digest of the outputs that aws-lc
    /// and the `ml-dsa` crate give, so that every implementation of the crate derives the same
    /// keys, makes the same signatures, and accepts and rejects the same signatures and public
    /// keys.
    ///
    /// Each case draws a seed and a message from SHAKE128 and records the key pair and its
    /// signatures under three contexts, checking that verification rejects another context. For
    /// the first `mutated_keys` cases it also records whether verification accepts each small
    /// change to the hint of the signature under the empty context, and checks that verification
    /// rejects one flipped bit or two out-of-order hint indices. Later cases still advance the
    /// SHAKE128 draw stream past the 64 bit-flip pairs so all eight keys and messages stay
    /// identical to the full eight-key run.
    ///
    /// A signature ends with its hint, the one part FIPS 204 must restrict to a single encoding:
    ///
    /// ```text
    ///   | c~ | z | index bytes (omega)                   | counts (k)        |
    ///              ^ indices of polynomial 0, 1, ...       ^ indices used after
    ///                in increasing order, then zeros         each polynomial
    /// ```
    fn known_answers<V: Vectors>(mutated_keys: usize, expected: &str) {
        let mut draws = Shake128::default();
        draws.update(b"known answers");
        let mut draws = draws.finalize_xof();
        let mut transcript = Vec::new();
        let mut swaps = 0;
        for iter in 0..8 {
            // Key generation
            let mut seed = [0u8; SEED_LENGTH];
            draws.read(&mut seed);
            let (key, public_key) = expand::<V>(&seed);
            transcript.extend_from_slice(&public_key);
            transcript.extend_from_slice(&V::Backend::encode(&key));

            // Signatures under empty and custom contexts, which verify only under their context
            let mut message = vec![0u8; index(&mut draws, 256)];
            draws.read(&mut message);
            let mut empty_signature = Vec::new();
            for context in [&[][..], b"context", &[7u8; 255]] {
                let signature = sign::<V>(&key, context, &message);
                assert!(V::Backend::verify(
                    &public_key,
                    context,
                    &message,
                    &signature
                ));
                let wrong_context = if context.is_empty() {
                    &b"x"[..]
                } else {
                    &[][..]
                };
                assert!(!V::Backend::verify(
                    &public_key,
                    wrong_context,
                    &message,
                    &signature
                ));
                if context.is_empty() {
                    empty_signature = signature.clone();
                }
                transcript.extend_from_slice(&signature);
            }

            // Keep the SHAKE128 stream aligned when skipping the mutation sweeps so keys 2..8
            // remain identical to the full slow-group transcript.
            if iter >= mutated_keys {
                let mut skip = [0u8; 64 * 2 * 8];
                draws.read(&mut skip);
                continue;
            }
            let signature = empty_signature;
            let verify = |public_key: &[u8], signature: &[u8]| {
                V::Backend::verify(public_key, &[], &message, signature)
            };

            // One flipped bit anywhere in the signature or the public key
            for _ in 0..64 {
                let mut flipped = signature.clone();
                let bit = index(&mut draws, flipped.len() * 8);
                flipped[bit / 8] ^= 1 << (bit % 8);
                assert!(!verify(&public_key, &flipped));

                let mut flipped = public_key.clone();
                let bit = index(&mut draws, flipped.len() * 8);
                flipped[bit / 8] ^= 1 << (bit % 8);
                assert!(!verify(&flipped, &signature));
            }

            // Two indices of one polynomial out of order
            let indices = signature.len() - V::SET.omega - V::SET.k;
            let counts = signature.len() - V::SET.k;
            let mut start = 0;
            for polynomial in 0..V::SET.k {
                let end = usize::from(signature[counts + polynomial]);
                if end - start >= 2 {
                    let mut swapped = signature.clone();
                    swapped.swap(indices + start, indices + start + 1);
                    assert!(!verify(&public_key, &swapped));
                    swaps += 1;
                }
                start = end;
            }

            // Every small change to the hint: a byte raised by one, set to zero, or set to the
            // byte before it
            for offset in indices..signature.len() {
                for change in 0..3 {
                    let mut changed = signature.clone();
                    changed[offset] = match change {
                        0 => changed[offset].wrapping_add(1),
                        1 => 0,
                        _ => changed[offset - 1],
                    };
                    if changed != signature {
                        transcript.push(u8::from(verify(&public_key, &changed)));
                    }
                }
            }
        }
        assert!(
            swaps > 0,
            "a signature must hold two hints in one polynomial"
        );
        assert_eq!(digest(&transcript), expected);
    }

    /// Packs `count` copies of `value` in `bits` bits each, least significant bit first.
    fn pack(value: u32, bits: usize, count: usize) -> Vec<u8> {
        let mut packed = vec![0u8; count * bits / 8];
        for bit in (0..count * bits).filter(|bit| value >> (bit % bits) & 1 == 1) {
            packed[bit / 8] |= 1 << (bit % 8);
        }
        packed
    }

    /// Checks that a variant reads a public key as `rho || t1` when its first bytes are also the
    /// DER encoding of a public key of a smaller parameter set (a SubjectPublicKeyInfo), and so
    /// accepts a signature under it, and that it makes the signature with the SHA3-256
    /// `expected` that aws-lc and the `ml-dsa` crate make.
    ///
    /// The key has a zero `t1`. The private key with zero `s1`, `s2`, and `t0` signs under it
    /// for any `rho`:
    ///
    /// ```text
    ///   public key    | header (22) | zeros                                  |
    ///                 |<------ rho (32) ------>|<----------- t1 ------------>|
    ///   also reads as | header (22) | key of the smaller set | trailing bytes |
    /// ```
    fn public_key_is_raw<V: Vectors>(smaller_oid: u8, smaller_size: u16, expected: &str) {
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
        let eta_bits = if V::SET.eta == 2 { 3 } else { 4 };
        let mut signing_key = public_key[..32].to_vec();
        signing_key.extend_from_slice(&[0u8; 32]);
        signing_key.extend_from_slice(&tr);
        signing_key.extend(pack(V::SET.eta, eta_bits, (V::SET.l + V::SET.k) * 256));
        signing_key.extend(pack(1 << 12, 13, V::SET.k * 256));

        // The variant makes the known signature and accepts it
        let signature = sign::<V>(&V::Backend::decode(&signing_key), &[], MESSAGE);
        assert_eq!(digest(&signature), expected);
        assert!(V::Backend::verify(&public_key, &[], MESSAGE, &signature));
    }

    /// Returns the private key `sk` whose seeds and hash of the public key are zero, whose `s1`
    /// and `s2` are zero, and whose `t0` holds `value` in every coefficient of its first
    /// polynomial and zero in the others.
    fn key_with_t0<V: Vectors>(value: u32) -> Vec<u8> {
        // A zero coefficient of s1 and s2 encodes as eta, and a coefficient of t0 encodes as
        // its distance below 2^12.
        let eta_bits = if V::SET.eta == 2 { 3 } else { 4 };
        let mut signing_key = vec![0u8; 128];
        signing_key.extend(pack(V::SET.eta, eta_bits, (V::SET.l + V::SET.k) * 256));
        signing_key.extend(pack((1 << 12) - value, 13, 256));
        signing_key.extend(pack(1 << 12, 13, (V::SET.k - 1) * 256));
        signing_key
    }

    /// Checks that a variant signs as aws-lc and the `ml-dsa` crate do when a mask meets one of
    /// the bounds that reject it: the SHA3-256 of the four signatures must be `expected`.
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
    fn signs_at_bounds<V: Vectors>(messages: [u64; 4], expected: &str) {
        let (key, _) = expand::<V>(&[7u8; SEED_LENGTH]);
        let mut signatures = Vec::new();
        for message in messages.map(u64::to_le_bytes) {
            signatures.extend(sign::<V>(&key, &[], &message));
        }
        assert_eq!(digest(&signatures), expected);
    }

    /// Checks that a variant of ML-DSA-44 signs as aws-lc and the `ml-dsa` crate do when
    /// `c * t0` reaches `gamma2`: the SHA3-256 of the signature must be `expected`.
    ///
    /// No honest key meets this bound in practice, and ML-DSA-65 and ML-DSA-87 cannot meet it
    /// at all, since `tau * 2^12` is below their `gamma2`. The key of [key_with_t0] can: a
    /// challenge of ML-DSA-44 has 39 coefficients of 1 or -1, so a coefficient of `c * t0` is
    /// an odd multiple of the constant in `t0`. With 3072 it can equal
    /// `gamma2 = 95232 = 31 * 3072`, and with 3968 its first multiple that reaches `gamma2` is
    /// `25 * 3968`, which is past it. A search found a message for each.
    fn signs_at_t0_bound<V: Vectors>(t0: u32, message: u64, expected: &str) {
        let signing_key = key_with_t0::<V>(t0);
        let signature = sign::<V>(
            &V::Backend::decode(&signing_key),
            &[],
            &message.to_le_bytes(),
        );
        assert_eq!(digest(&signature), expected);
    }

    /// Runs every test of this module on the variants `$v44`, `$v65`, and `$v87`, of ML-DSA-44,
    /// ML-DSA-65, and ML-DSA-87.
    macro_rules! variant_tests {
        ($name:ident, $v44:path, $v65:path, $v87:path) => {
            mod $name {
                use super::*;

                impl Vectors for $v44 {
                    const SET: &'static Set = &ML_DSA_44;
                }

                impl Vectors for $v65 {
                    const SET: &'static Set = &ML_DSA_65;
                }

                impl Vectors for $v87 {
                    const SET: &'static Set = &ML_DSA_87;
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn sign_verify<V: Variant>(#[case] _variant: PhantomData<V>) {
                    super::sign_verify::<V>();
                }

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
                    #[values(PhantomData::<$v44>, PhantomData::<$v65>, PhantomData::<$v87>)]
                    _variant: PhantomData<V>,
                ) {
                    super::rejects_mismatch::<V>(namespace, message, flip, verifier);
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn deterministic<V: Variant>(#[case] _variant: PhantomData<V>) {
                    super::deterministic::<V>();
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn codec<V: Variant>(#[case] _variant: PhantomData<V>) {
                    super::codec::<V>();
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn formatting<V: Variant>(#[case] _variant: PhantomData<V>) {
                    super::formatting::<V>();
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn from_private_key_to_public_key<V: Variant>(#[case] _variant: PhantomData<V>) {
                    super::from_private_key_to_public_key::<V>();
                }

                /// Checks the byte array conversions of a public key and a signature. Any bytes
                /// of the encoded size convert to either.
                #[test]
                fn fixed_array() {
                    let key = PrivateKey::<$v44>::from_seed(0);

                    // A public key converts to its encoding and back
                    let public_key = key.public_key();
                    let raw: [u8; 1312] = (&public_key).into();
                    assert_eq!(raw[..], *public_key.as_ref());
                    assert_eq!(PublicKey::<$v44>::from(&raw), public_key);
                    assert_eq!(
                        PublicKey::<$v44>::try_from(&raw[..]).unwrap(),
                        public_key
                    );
                    assert!(PublicKey::<$v44>::try_from(&raw[1..]).is_err());
                    assert_eq!(<[u8; 1312]>::from(public_key), raw);

                    // A signature converts to its encoding and back
                    let signature = key.sign(NAMESPACE, MESSAGE);
                    let raw: [u8; 2420] = (&signature).into();
                    assert_eq!(raw[..], *signature.as_ref());
                    assert_eq!(Signature::<$v44>::from(&raw), signature);
                    assert_eq!(Signature::<$v44>::try_from(&raw[..]).unwrap(), signature);
                    assert!(Signature::<$v44>::try_from(&raw[1..]).is_err());
                    assert_eq!(<[u8; 2420]>::from(signature), raw);
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn acvp_key_gen<V: Vectors>(#[case] _variant: PhantomData<V>) {
                    super::acvp_key_gen::<V>();
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn acvp_sign<V: Vectors>(#[case] _variant: PhantomData<V>) {
                    super::acvp_sign::<V>();
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn known_answers<V: Vectors>(#[case] _variant: PhantomData<V>) {
                    super::known_answers::<V>(2, V::SET.known_answers_fast);
                }

                #[commonware_macros::test_group("slow")]
                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>)]
                #[case::ml_dsa_65(PhantomData::<$v65>)]
                #[case::ml_dsa_87(PhantomData::<$v87>)]
                fn known_answers_full<V: Vectors>(#[case] _variant: PhantomData<V>) {
                    super::known_answers::<V>(8, V::SET.known_answers);
                }

                #[rstest]
                // An ML-DSA-65 key that starts as the encoding of an ML-DSA-44 key
                #[case::ml_dsa_65(PhantomData::<$v65>, 0x11, 1312, "6148330bbca4983a8661f0b631d71ffdccb42aaaaafd168df065fba24024ba67")]
                // An ML-DSA-87 key that starts as the encoding of an ML-DSA-65 key
                #[case::ml_dsa_87(PhantomData::<$v87>, 0x12, 1952, "8cbc7bbf649e86d821661c67f13b2056e2d5ffdbf8a7e2525f323f58c3ffa4b7")]
                fn public_key_is_raw<V: Vectors>(
                    #[case] _variant: PhantomData<V>,
                    #[case] smaller_oid: u8,
                    #[case] smaller_size: u16,
                    #[case] expected: &str,
                ) {
                    super::public_key_is_raw::<V>(smaller_oid, smaller_size, expected);
                }

                #[rstest]
                #[case::ml_dsa_44(PhantomData::<$v44>, [72, 18, 79, 332], "37a85f046c85354c74482b28f880505c15f09b169af6ab1a0db8793caf906825")]
                #[case::ml_dsa_65(PhantomData::<$v65>, [82, 91, 1039, 375], "e4da473ad8e3d1d1a234410b74177fb308f82a9ace28ec7473f495531f15075d")]
                #[case::ml_dsa_87(PhantomData::<$v87>, [37, 411, 780, 117], "62956da61ec873cc5f33732409c2dd8a63d1031fbc23ee3354219d5b1bed6347")]
                fn signs_at_bounds<V: Vectors>(
                    #[case] _variant: PhantomData<V>,
                    #[case] messages: [u64; 4],
                    #[case] expected: &str,
                ) {
                    super::signs_at_bounds::<V>(messages, expected);
                }

                #[rstest]
                #[case::at(3072, 14979, "52dd440acb6b9f7140f505506b32ef8055c23bd3174b9bdd65f2da4ee9c767a6")]
                #[case::past(3968, 341, "d02f9fd008411fa5f149d6b5be89b0999fe8c8f7e4950e06129e0c02098681c9")]
                fn signs_at_t0_bound(
                    #[case] t0: u32,
                    #[case] message: u64,
                    #[case] expected: &str,
                ) {
                    super::signs_at_t0_bound::<$v44>(t0, message, expected);
                }
            }
        };
    }

    #[cfg(any(
        feature = "std",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    variant_tests!(platform, MlDsa44, MlDsa65, MlDsa87);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    variant_tests!(
        rustcrypto,
        MlDsa44RustCrypto,
        MlDsa65RustCrypto,
        MlDsa87RustCrypto
    );
    commonware_macros::stability_scope!(ALPHA {
        variant_tests!(
            native,
            crate::native::MlDsa44,
            crate::native::MlDsa65,
            crate::native::MlDsa87
        );
    });

    #[cfg(all(
        feature = "arbitrary",
        any(
            feature = "std",
            not(any(target_arch = "x86_64", target_arch = "aarch64"))
        )
    ))]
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
