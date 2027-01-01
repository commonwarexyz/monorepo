//! FN-DSA keys and signatures of both parameter sets.

use crate::{
    fn_dsa::{
        DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_EXTMU, compute_mu_start,
        kgen::KeyPairGenerator, shake::SHAKE256, sign::SigningKey, sign_key_size, signature_size,
        vrfy::VerifyingKey, vrfy_key_size,
    },
    simd::{
        kgen::{KeyPairGenerator512, KeyPairGenerator1024},
        sign::{SigningKey512, SigningKey1024},
        vrfy::{VerifyingKey512, VerifyingKey1024},
    },
};
#[cfg(not(feature = "std"))]
use alloc::{sync::Arc, vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write, varint::MAX_U64_VARINT_SIZE,
};
use commonware_cryptography::{Secret, Signer, Verifier, secret::WipeOnDrop};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    cmp::Ordering,
    fmt::{Debug, Display},
    hash::{Hash, Hasher as CoreHasher},
    marker::PhantomData,
    ops::Deref,
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing, optimization_barrier};

const SEED_LENGTH: usize = 32;

/// Length of the signing randomness `rnd`.
const RND_LENGTH: usize = 40;

/// Signing randomness `rnd` that fn-dsa hashes with the private key and the message.
///
/// With a constant, signing is deterministic. Change the constant when a change to the signer
/// changes signatures (see the crate warning).
const RND: [u8; RND_LENGTH] = [0; RND_LENGTH];

// The encodings must have the sizes fn-dsa reads and writes
const _: () = {
    assert!(<FnDsa512 as Variant>::PublicKey::SIZE == vrfy_key_size(FN_DSA_LOGN_512));
    assert!(<FnDsa512 as Variant>::Signature::SIZE == signature_size(FN_DSA_LOGN_512));
    assert!(<FnDsa1024 as Variant>::PublicKey::SIZE == vrfy_key_size(FN_DSA_LOGN_1024));
    assert!(<FnDsa1024 as Variant>::Signature::SIZE == signature_size(FN_DSA_LOGN_1024));
};

/// An FN-DSA parameter set.
///
/// The trait is sealed and implemented only by this crate's FN-DSA parameter sets.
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
        type SigningKey: SigningKey + Send + Sync;

        /// fn-dsa verifier for this degree.
        type VerifyingKey: VerifyingKey + Send + Sync;
    }
}

/// FN-DSA-512, NIST security category 1.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FnDsa512 {}

impl Variant for FnDsa512 {
    type PublicKey = FixedBytes<897>;
    type Signature = FixedBytes<666>;
}

impl private::Sealed for FnDsa512 {
    const LOGN: u32 = FN_DSA_LOGN_512;
    type Generator = KeyPairGenerator512;
    type SigningKey = SigningKey512;
    type VerifyingKey = VerifyingKey512;
}

/// FN-DSA-1024, NIST security category 5.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FnDsa1024 {}

impl Variant for FnDsa1024 {
    type PublicKey = FixedBytes<1793>;
    type Signature = FixedBytes<1280>;
}

impl private::Sealed for FnDsa1024 {
    const LOGN: u32 = FN_DSA_LOGN_1024;
    type Generator = KeyPairGenerator1024;
    type SigningKey = SigningKey1024;
    type VerifyingKey = VerifyingKey1024;
}

/// FN-DSA private key of the parameter set `V`.
///
/// The encoding is the 32 byte seed. Decoding expands it once, and clones share the expansion.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    keys: Arc<Secret<Keys<V>>>,
}

/// Keys expanded from one seed.
///
/// They stay in the block of one [Secret], which wipes all of it, also the bytes between the
/// fields. Two pointers lead out of the block:
///
/// ```text
///     [ seed ptr | signer: basis, lattice, tree | public key ptr, bytes ]     wiped
///         |                                         |
///       [ seed ]  wiped by its own Secret         [ decoded public key ]      public
/// ```
struct Keys<V: Variant> {
    /// Seed retained for private key encoding.
    seed: Secret<[u8; SEED_LENGTH]>,

    /// Expanded signing state.
    signer: V::SigningKey,

    /// Derived public key shared by all clones.
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Expands `seed` with fn-dsa's key generation.
    fn expand(seed: Secret<[u8; SEED_LENGTH]>) -> Self {
        let mut signing_key = Zeroizing::new(vec![0u8; sign_key_size(V::LOGN)]);
        let mut public_key = vec![0u8; vrfy_key_size(V::LOGN)];
        seed.expose(|seed| {
            V::Generator::default().keygen(V::LOGN, seed, &mut signing_key, &mut public_key);
        });
        let public_key = PublicKey::decode(public_key)
            .expect("fn-dsa must generate a well formed public key of its degree");

        // Expand the key where it stays, because a move would leave a copy behind.
        let mut keys = Secret::new(Keys {
            seed,
            signer: V::SigningKey::blank(),
            public_key,
        });
        keys.expose_mut(|keys: &mut Keys<V>| keys.signer.load(&signing_key))
            .expect("fn-dsa must decode a signing key it generated");
        Self {
            keys: Arc::new(keys),
        }
    }

    /// Signs with blank working values, and wipes them on return and unwind.
    fn sign_with(&self, scratch: &mut MuScratch, namespace: &[u8], msg: &[u8]) -> Signature<V> {
        let mut scratch = WipeOnDrop::new(scratch);
        let mut signature = vec![0u8; Signature::<V>::SIZE];
        self.keys.expose(|keys| {
            compute_union_mu(
                &mut scratch,
                keys.public_key.verifier.hashed_key(),
                namespace,
                msg,
            );
            keys.signer
                .sign_shared(
                    &RND,
                    &DOMAIN_NONE,
                    &HASH_ID_EXTMU,
                    &scratch.mu,
                    &mut signature,
                )
                .expect("fn-dsa must sign with a key it generated");
        });
        Signature {
            raw: signature.into(),
            _variant: PhantomData,
        }
    }
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

impl<V: Variant> Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        self.sign_with(&mut MuScratch::blank(), namespace, msg)
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.expose(|keys| keys.public_key.clone())
    }
}

impl<V: Variant> Random for PrivateKey<V> {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Secret::new([0u8; SEED_LENGTH]);
        seed.expose_mut(|seed| rng.fill_bytes(seed));
        Self::expand(seed)
    }
}

impl<V: Variant> Write for PrivateKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.keys
            .expose(|keys| keys.seed.expose(|seed| seed.write(buf)));
    }
}

impl<V: Variant> Read for PrivateKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let mut seed = Secret::new([0u8; SEED_LENGTH]);
        seed.expose_mut(|seed| buf.try_copy_to_slice(seed))
            .map_err(|_| CodecError::EndOfBuffer)?;
        Ok(Self::expand(seed))
    }
}

impl<V: Variant> FixedSize for PrivateKey<V> {
    const SIZE: usize = SEED_LENGTH;
}

impl<V: Variant> PartialEq for PrivateKey<V> {
    fn eq(&self, other: &Self) -> bool {
        self.keys
            .expose(|keys| other.keys.expose(|other| keys.seed == other.seed))
    }
}

impl<V: Variant> Eq for PrivateKey<V> {}

impl<V: Variant> Debug for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PrivateKey").field(&*self.keys).finish()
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
        let mut seed = Secret::new([0u8; SEED_LENGTH]);
        seed.expose_mut(|seed| u.fill_buffer(seed))?;
        Ok(Self::expand(seed))
    }
}

/// The hash of a message and its state. A message can be secret, so a signer wipes them.
#[cfg_attr(test, derive(PartialEq))]
struct MuScratch {
    hash: SHAKE256,
    mu: [u8; 64],
}

impl MuScratch {
    /// The values before a hash.
    const fn blank() -> Self {
        Self {
            hash: SHAKE256::new(),
            mu: [0; 64],
        }
    }
}

impl Zeroize for MuScratch {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// Streams `union_unique(namespace, msg)` directly into FN-DSA's `mu` SHAKE256 digest without
/// allocating an intermediate message buffer. `scratch` must be blank and receives the digest.
fn compute_union_mu(scratch: &mut MuScratch, hashed_key: &[u8; 64], namespace: &[u8], msg: &[u8]) {
    let mut len_buf = [0u8; MAX_U64_VARINT_SIZE];
    let mut cursor = &mut len_buf[..];
    namespace.len().write(&mut cursor);
    let len_bytes = MAX_U64_VARINT_SIZE - cursor.len();

    let MuScratch { hash, mu } = scratch;
    compute_mu_start(hash, hashed_key, &DOMAIN_NONE);
    hash.inject(&len_buf[..len_bytes]);
    hash.inject(namespace);
    hash.inject(msg);
    hash.flip();
    hash.extract(mu);
}

/// FN-DSA public key of the parameter set `V`.
///
/// The encoding is a header byte that names the degree and the number-theoretic transform of
/// `h`, packed in 14 bits per value. Decoding rejects another header and any value that is not
/// below the modulus 12289, so a public key has one encoding.
pub struct PublicKey<V: Variant> {
    /// Encoded public key bytes (header byte and packed NTT `h`).
    raw: V::PublicKey,
    /// Pre-decoded fn-dsa verifying key (Montgomery NTT `h` and `SHAKE256(pk)`).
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
        value.public_key()
    }
}

impl<V: Variant> commonware_cryptography::PublicKey for PublicKey<V> {}

impl<V: Variant> Verifier for PublicKey<V> {
    type Signature = Signature<V>;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        let mut hash = MuScratch::blank();
        compute_union_mu(&mut hash, self.verifier.hashed_key(), namespace, msg);
        self.verifier
            .verify(sig.raw.as_ref(), &DOMAIN_NONE, &HASH_ID_EXTMU, &hash.mu)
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
            return Err(CodecError::Invalid("fn_dsa::PublicKey", "malformed"));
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

/// FN-DSA signature of the parameter set `V`.
///
/// Any bytes of the size of the parameter set's signature decode. Verification checks the
/// encoding and accepts one encoding of a signature only. Clones share the signature bytes.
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

        Ok(private_key.sign(&[], &message))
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

impl_fixed_array!(fallible: PublicKey<FnDsa512>, PublicKey<FnDsa1024>);
impl_fixed_array!(infallible: Signature<FnDsa512>, Signature<FnDsa1024>);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fn_dsa::{HASH_ID_RAW, compute_mu};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_formatting::{from_hex, hex};
    use commonware_utils::{TestRng, union_unique};
    use rand_core::Rng as _;
    use rstest::rstest;
    use std::collections::HashSet;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    /// Length of the header byte and the salt that precede the compressed `s2` in a signature.
    const S2_OFFSET: usize = 41;

    /// Known answers of a parameter set. fn-dsa 0.4.0 produced the signatures with hardware
    /// floating point, and this crate must reproduce them on every target.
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

    impl Vectors for FnDsa512 {
        const DEGREE: usize = 512;
        const PUBLIC_KEY_HEADER: u8 = 0x09;
        const KEY_GEN: &'static str = include_str!("test_vectors/512/key_gen.txt");
        const SIGN: &'static str = include_str!("test_vectors/512/sign.txt");
    }

    impl Vectors for FnDsa1024 {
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

    /// Walks the compressed `s2` of `signature` and returns `(end_bit, first_zero_sign)`: the bit
    /// offset immediately after the last coefficient's stop bit, and the sign-bit offset of the
    /// first zero coefficient if one appears.
    ///
    /// A coefficient is a sign bit, the low 7 bits of its magnitude, and the high bits in unary
    /// (that many zeros, then a one), least significant bit of each byte first:
    ///
    /// ```text
    ///   sign | low 7 bits | 0 ... 0 1
    /// ```
    fn scan_s2(signature: &[u8], degree: usize) -> (usize, Option<usize>) {
        let bit = |at: usize| (signature[at / 8] >> (at % 8)) & 1;
        let mut at = S2_OFFSET * 8;
        let mut zero_sign = None;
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
            if zero_sign.is_none() && low == 0 && high == 0 {
                zero_sign = Some(sign);
            }
        }
        (at, zero_sign)
    }

    /// Checks that a signature verifies under the signer's key, namespace, and message, also with
    /// an empty namespace.
    #[rstest]
    // NIST security category 1
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
    fn sign_verify<V: Variant>(#[case] _variant: PhantomData<V>) {
        let signer = PrivateKey::<V>::from_seed(0);
        let signature = signer.sign(NAMESPACE, MESSAGE);
        assert!(signer.public_key().verify(NAMESPACE, MESSAGE, &signature));

        let signature = signer.sign(b"", MESSAGE);
        assert!(signer.public_key().verify(b"", MESSAGE, &signature));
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
        #[values(PhantomData::<FnDsa512>, PhantomData::<FnDsa1024>)] _variant: PhantomData<V>,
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
    #[case::fn_dsa_512(PhantomData::<FnDsa512>, 0x39)]
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>, 0x3A)]
    fn signature_layout<V: Variant>(#[case] _variant: PhantomData<V>, #[case] header: u8) {
        let signature = PrivateKey::<V>::from_seed(0).sign(NAMESPACE, MESSAGE);
        assert_eq!(signature[0], header);
        assert_eq!(signature[Signature::<V>::SIZE - 1], 0);
    }

    /// Checks that the verifier rejects a second encoding of a signature: a zero coefficient of
    /// `s2` written with a negative sign.
    #[rstest]
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
    fn rejects_negative_zero<V: Vectors>(#[case] _variant: PhantomData<V>) {
        // Find a signature with a zero coefficient
        let key = PrivateKey::<V>::from_seed(0);
        let (message, signature, sign) = (0u64..)
            .find_map(|i| {
                let message = i.to_be_bytes();
                let signature = key.sign(NAMESPACE, &message);
                scan_s2(&signature, V::DEGREE)
                    .1
                    .map(|sign| (message, signature, sign))
            })
            .unwrap();
        assert!(key.public_key().verify(NAMESPACE, &message, &signature));

        // Negate the zero
        let mut raw = signature.to_vec();
        raw[sign / 8] |= 1 << (sign % 8);
        let negated = Signature::<V>::decode(raw).unwrap();
        assert!(!key.public_key().verify(NAMESPACE, &message, &negated));
    }

    /// Checks that the verifier rejects a non-zero padding bit immediately after the last
    /// coefficient of `s2` (both inside the partial final byte and in the following zero byte).
    #[rstest]
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
    fn rejects_nonzero_padding_bit<V: Vectors>(#[case] _variant: PhantomData<V>) {
        // Find a signature whose compressed s2 ends mid-byte so the first unused padding bit
        // sits in the same byte as the final stop bit
        let key = PrivateKey::<V>::from_seed(0);
        let (message, signature, end_bit) = (0u64..)
            .find_map(|i| {
                let message = i.to_be_bytes();
                let signature = key.sign(NAMESPACE, &message);
                let (end_bit, _) = scan_s2(&signature, V::DEGREE);
                (end_bit % 8 != 0 && end_bit / 8 + 1 < Signature::<V>::SIZE)
                    .then_some((message, signature, end_bit))
            })
            .unwrap();
        assert!(key.public_key().verify(NAMESPACE, &message, &signature));

        // Set the first unused bit inside the partial final byte
        let mut raw = signature.to_vec();
        raw[end_bit / 8] |= 1 << (end_bit % 8);
        let padded = Signature::<V>::decode(raw).unwrap();
        assert!(!key.public_key().verify(NAMESPACE, &message, &padded));

        // Set the first bit of the next trailing zero byte
        let mut raw = signature.to_vec();
        raw[end_bit / 8 + 1] |= 1;
        let padded = Signature::<V>::decode(raw).unwrap();
        assert!(!key.public_key().verify(NAMESPACE, &message, &padded));
    }

    /// Checks that a public key decodes only when it is well formed.
    #[rstest]
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
    fn rejects_malformed_public_key<V: Vectors>(#[case] _variant: PhantomData<V>) {
        let malformed = |raw: Vec<u8>| {
            matches!(
                PublicKey::<V>::decode(raw),
                Err(CodecError::Invalid("fn_dsa::PublicKey", "malformed"))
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
        let key = PrivateKey::<FnDsa512>::from_seed(0);

        // A public key converts back only if it is well formed
        let public_key = key.public_key();
        let raw: [u8; 897] = (&public_key).into();
        assert_eq!(PublicKey::<FnDsa512>::try_from(&raw).unwrap(), public_key);
        assert_eq!(
            PublicKey::<FnDsa512>::try_from(&raw[..]).unwrap(),
            public_key
        );
        assert_eq!(<[u8; 897]>::from(public_key), raw);
        assert!(PublicKey::<FnDsa512>::try_from([0u8; 897]).is_err());

        // Any bytes of its size convert to a signature
        let signature = key.sign(NAMESPACE, MESSAGE);
        let raw: [u8; 666] = (&signature).into();
        assert_eq!(Signature::<FnDsa512>::from(&raw), signature);
        assert_eq!(
            Signature::<FnDsa512>::try_from(&raw[..]).unwrap(),
            signature
        );
        assert_eq!(<[u8; 666]>::from(signature), raw);
        let _ = Signature::<FnDsa512>::from([0u8; 666]);
    }

    /// Checks that every output comes from the RNG alone. The same stream reproduces the key and
    /// its signatures, another stream changes both, and the key encodes the 32 bytes drawn.
    #[rstest]
    // NIST security category 1
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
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

    /// Checks that every type round trips through its encoding and rejects other lengths, and that
    /// a decoded public key is a duplicate of the original in a set.
    #[rstest]
    // NIST security category 1
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
    fn codec<V: Variant>(#[case] _variant: PhantomData<V>) {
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

        // A decoded key must still match the original in a set.
        let public_key = key.public_key();
        let decoded = PublicKey::<V>::decode(public_key.encode()).unwrap();
        assert_eq!(public_key, decoded);
        let mut keys = HashSet::from([public_key]);
        assert!(!keys.insert(decoded));
    }

    /// Checks that formatting a private key reveals nothing and that a public key and a signature
    /// format as the hex of their encodings.
    #[rstest]
    // NIST security category 1
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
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
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
    fn from_private_key_to_public_key<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::from_seed(0);
        assert_eq!(key.public_key(), PublicKey::<V>::from(key));
    }

    /// Checks key generation from the seed against known answers.
    #[rstest]
    // NIST security category 1
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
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
    #[case::fn_dsa_512(PhantomData::<FnDsa512>)]
    // NIST security category 5
    #[case::fn_dsa_1024(PhantomData::<FnDsa1024>)]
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

        impl Signers for FnDsa512 {
            fn signers() -> &'static [PrivateKey<Self>; KEYS] {
                static SIGNERS: OnceLock<[PrivateKey<FnDsa512>; KEYS]> = OnceLock::new();
                SIGNERS.get_or_init(signers)
            }
        }

        impl Signers for FnDsa1024 {
            fn signers() -> &'static [PrivateKey<Self>; KEYS] {
                static SIGNERS: OnceLock<[PrivateKey<FnDsa1024>; KEYS]> = OnceLock::new();
                SIGNERS.get_or_init(signers)
            }
        }

        /// Signs the case number under one of a few keys and logs the signature.
        ///
        /// Its digest must be the same on every target. Its inputs are fixed bytes, so only a
        /// change of key generation or signing can change it. If it changes, see the warning in
        /// the crate documentation before recording the new one.
        struct Sign<V>(PhantomData<V>);

        impl<V: Signers> Conformance for Sign<V> {
            async fn commit(seed: u64) -> Vec<u8> {
                let signer = &V::signers()[(seed % KEYS as u64) as usize];
                signer.sign(NAMESPACE, &seed.to_be_bytes()).to_vec()
            }
        }

        conformance_tests! {
            CodecConformance<PrivateKey<FnDsa512>> => 1024,
            CodecConformance<PublicKey<FnDsa512>> => 1024,
            CodecConformance<Signature<FnDsa512>> => 1024,
            CodecConformance<PrivateKey<FnDsa1024>> => 1024,
            CodecConformance<PublicKey<FnDsa1024>> => 1024,
            CodecConformance<Signature<FnDsa1024>> => 1024,
            Sign<FnDsa512> => 4096,
            Sign<FnDsa1024> => 4096,
        }
    }

    #[test]
    fn streaming_union_mu_matches_union_unique() {
        let hashed_key = [0x5Au8; 64];
        let long_ns = vec![0xABu8; 300];
        let long_msg = vec![0xCDu8; 1024];
        for (ns, msg) in [
            (&b""[..], &b""[..]),
            (NAMESPACE, MESSAGE),
            (&long_ns[..], MESSAGE),
            (NAMESPACE, &long_msg[..]),
            (&long_ns[..], &long_msg[..]),
        ] {
            let expected = compute_mu(
                &hashed_key,
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                &union_unique(ns, msg),
            );
            let mut scratch = MuScratch::blank();
            compute_union_mu(&mut scratch, &hashed_key, ns, msg);
            assert_eq!(scratch.mu, expected);
        }
    }

    /// The hash of a message that was signed must not stay.
    #[test]
    fn signing_wipes_the_message_hash() {
        let key = PrivateKey::<FnDsa512>::random(TestRng::new(0));
        let mut scratch = MuScratch::blank();
        let signature = key.sign_with(&mut scratch, NAMESPACE, MESSAGE);
        assert!(scratch == MuScratch::blank());
        assert_eq!(signature, key.sign(NAMESPACE, MESSAGE));
    }

    #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    struct PortableFnDsa512 {}

    impl Variant for PortableFnDsa512 {
        type PublicKey = FixedBytes<897>;
        type Signature = FixedBytes<666>;
    }

    impl private::Sealed for PortableFnDsa512 {
        const LOGN: u32 = FN_DSA_LOGN_512;
        type Generator = crate::fn_dsa::kgen::KeyPairGenerator512;
        type SigningKey = crate::fn_dsa::sign::SigningKey512;
        type VerifyingKey = crate::fn_dsa::vrfy::VerifyingKey512;
    }

    #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    struct PortableFnDsa1024 {}

    impl Variant for PortableFnDsa1024 {
        type PublicKey = FixedBytes<1793>;
        type Signature = FixedBytes<1280>;
    }

    impl private::Sealed for PortableFnDsa1024 {
        const LOGN: u32 = FN_DSA_LOGN_1024;
        type Generator = crate::fn_dsa::kgen::KeyPairGenerator1024;
        type SigningKey = crate::fn_dsa::sign::SigningKey1024;
        type VerifyingKey = crate::fn_dsa::vrfy::VerifyingKey1024;
    }

    fn assert_backends_bit_identical<Ref: Variant, SimdVar: Variant>() {
        for seed_idx in 0u8..4 {
            // Expand the same seed with both implementations and compare the encoded public keys.
            let seed = [seed_idx.wrapping_mul(37).wrapping_add(1); SEED_LENGTH];
            let ref_sk = PrivateKey::<Ref>::decode(Copying(seed.as_slice())).unwrap();
            let simd_sk = PrivateKey::<SimdVar>::decode(Copying(seed.as_slice())).unwrap();

            let ref_pk = ref_sk.public_key();
            let simd_pk = simd_sk.public_key();
            assert_eq!(
                ref_pk.as_ref(),
                simd_pk.as_ref(),
                "public keys must agree for seed {seed_idx}"
            );

            // Check exact signature bytes before testing verification.
            for msg_idx in 0u8..3 {
                let msg = [msg_idx.wrapping_mul(19).wrapping_add(seed_idx); 48];
                let ref_sig = ref_sk.sign(NAMESPACE, &msg);
                let simd_sig = simd_sk.sign(NAMESPACE, &msg);
                assert_eq!(
                    ref_sig.as_ref(),
                    simd_sig.as_ref(),
                    "signatures must agree for seed {seed_idx} and message {msg_idx}"
                );
                assert!(ref_pk.verify(NAMESPACE, &msg, &ref_sig));
                assert!(simd_pk.verify(NAMESPACE, &msg, &simd_sig));

                // Verify the scalar key and signature after decoding both through the SIMD variant.
                let simd_pk_from_ref = PublicKey::<SimdVar>::decode(ref_pk.encode()).unwrap();
                let simd_sig_from_ref = Signature::<SimdVar>::decode(ref_sig.encode()).unwrap();
                assert!(simd_pk_from_ref.verify(NAMESPACE, &msg, &simd_sig_from_ref));

                // A bit flip in the compressed second component must invalidate the signature.
                let mut bad = simd_sig.to_vec();
                bad[S2_OFFSET] ^= 1;
                let bad_sig = Signature::<SimdVar>::decode(bad).unwrap();
                assert!(!simd_pk.verify(NAMESPACE, &msg, &bad_sig));
            }
        }
    }

    /// FN-DSA-512 must match the scalar public keys and deterministic signatures.
    #[test]
    fn fn_dsa_512_bit_identical_to_portable() {
        assert_backends_bit_identical::<PortableFnDsa512, FnDsa512>();
    }

    /// FN-DSA-1024 must match the scalar public keys and deterministic signatures.
    #[test]
    fn fn_dsa_1024_bit_identical_to_portable() {
        assert_backends_bit_identical::<PortableFnDsa1024, FnDsa1024>();
    }
}
