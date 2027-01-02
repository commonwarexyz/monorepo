use crate::slh_dsa::{
    self, MAX_N, ParamSpec, SPEC_128F, SPEC_128S, SPEC_192F, SPEC_192S, SPEC_256F, SPEC_256S,
    hashes,
};
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, EncodeSize as _,
    Error as CodecError, FixedSize, Read, ReadExt, Write, varint::MAX_U32_VARINT_SIZE,
};
use commonware_cryptography::Secret;
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::sync::Arc;

/// Hash family for an SLH-DSA parameter set.
///
/// The trait is sealed to [Sha2] (FIPS 205 Section 11.2), [Shake] (FIPS 205 Section 11.1),
/// and [Blake3] (PQC Suite B `SLH-DSA-B`).
pub trait HashFamily:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedHash
{
}

/// Security and speed parameter profile of SLH-DSA.
///
/// The trait is sealed to [L128s], [L128f], [L192s], [L192f], [L256s], and [L256f].
pub trait Parameters:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Encoded private key seed `SK.seed || SK.prf || PK.seed` (`3 * n` bytes).
    type Seed: Array;

    /// Encoded public key `PK.seed || PK.root` (`2 * n` bytes).
    type PublicKey: Array;

    /// Encoded signature (`R || SIG_FORS || SIG_HT`).
    type Signature: Array;
}

/// A full SLH-DSA variant combining a [HashFamily] and a [Parameters] level.
///
/// The trait is sealed to [SlhDsa].
pub trait Variant:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedVariant
{
    /// Underlying hash family ([Sha2], [Shake], or [Blake3]).
    type Hash: HashFamily;

    /// Security and speed profile ([L128s]..[L256f]).
    type Params: Parameters;

    /// Encoded private key seed (`3 * n` bytes).
    type Seed: Array;

    /// Encoded public key (`2 * n` bytes).
    type PublicKey: Array;

    /// Encoded signature.
    type Signature: Array;
}

mod private {
    use super::{ParamSpec, hashes::HashSuite};

    pub trait SealedHash {
        type Suite: HashSuite;
    }

    pub trait SealedParams {
        /// Tree dimensions and hash lengths for this profile.
        const SPEC: ParamSpec;
    }

    pub trait SealedVariant {
        type Suite: HashSuite;

        /// Parameters used by the selected hash suite.
        const SPEC: ParamSpec;
    }
}

/// FIPS 205 SHA-2 family. The 128-bit profiles use SHA-256. The larger profiles use both SHA-256
/// and SHA-512.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha2;

impl private::SealedHash for Sha2 {
    type Suite = hashes::Sha2;
}
impl HashFamily for Sha2 {}

/// FIPS 205 SHAKE256 family.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Shake;

impl private::SealedHash for Shake {
    type Suite = hashes::Shake;
}
impl HashFamily for Shake {}

/// PQC Suite B BLAKE3 hash family (`SLH-DSA-B`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

impl private::SealedHash for Blake3 {
    type Suite = hashes::Blake3;
}
impl HashFamily for Blake3 {}

/// NIST Category 1 small-signature profile (`n = 16`, 7,856-byte signatures).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct L128s;

impl private::SealedParams for L128s {
    const SPEC: ParamSpec = SPEC_128S;
}
impl Parameters for L128s {
    type Seed = FixedBytes<48>;
    type PublicKey = FixedBytes<32>;
    type Signature = FixedBytes<7856>;
}

/// NIST Category 1 fast-signing profile (`n = 16`, 17,088-byte signatures).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct L128f;

impl private::SealedParams for L128f {
    const SPEC: ParamSpec = SPEC_128F;
}
impl Parameters for L128f {
    type Seed = FixedBytes<48>;
    type PublicKey = FixedBytes<32>;
    type Signature = FixedBytes<17088>;
}

/// NIST Category 3 small-signature profile (`n = 24`, 16,224-byte signatures).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct L192s;

impl private::SealedParams for L192s {
    const SPEC: ParamSpec = SPEC_192S;
}
impl Parameters for L192s {
    type Seed = FixedBytes<72>;
    type PublicKey = FixedBytes<48>;
    type Signature = FixedBytes<16224>;
}

/// NIST Category 3 fast-signing profile (`n = 24`, 35,664-byte signatures).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct L192f;

impl private::SealedParams for L192f {
    const SPEC: ParamSpec = SPEC_192F;
}
impl Parameters for L192f {
    type Seed = FixedBytes<72>;
    type PublicKey = FixedBytes<48>;
    type Signature = FixedBytes<35664>;
}

/// NIST Category 5 small-signature profile (`n = 32`, 29,792-byte signatures).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct L256s;

impl private::SealedParams for L256s {
    const SPEC: ParamSpec = SPEC_256S;
}
impl Parameters for L256s {
    type Seed = FixedBytes<96>;
    type PublicKey = FixedBytes<64>;
    type Signature = FixedBytes<29792>;
}

/// NIST Category 5 fast-signing profile (`n = 32`, 49,856-byte signatures).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct L256f;

impl private::SealedParams for L256f {
    const SPEC: ParamSpec = SPEC_256F;
}
impl Parameters for L256f {
    type Seed = FixedBytes<96>;
    type PublicKey = FixedBytes<64>;
    type Signature = FixedBytes<49856>;
}

const fn assert_param_sizes<P: Parameters>() {
    assert!(P::Seed::SIZE == 3 * P::SPEC.n);
    assert!(P::PublicKey::SIZE == 2 * P::SPEC.n);
    assert!(P::Signature::SIZE == P::SPEC.sig_len());
}

const _: () = {
    assert_param_sizes::<L128s>();
    assert_param_sizes::<L128f>();
    assert_param_sizes::<L192s>();
    assert_param_sizes::<L192f>();
    assert_param_sizes::<L256s>();
    assert_param_sizes::<L256f>();
};

/// Generic SLH-DSA variant parameterized over hash family `H` and parameter profile `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SlhDsa<H: HashFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: HashFamily, P: Parameters> private::SealedVariant for SlhDsa<H, P> {
    type Suite = H::Suite;
    const SPEC: ParamSpec = P::SPEC;
}

impl<H: HashFamily, P: Parameters> Variant for SlhDsa<H, P> {
    type Hash = H;
    type Params = P;
    type Seed = P::Seed;
    type PublicKey = P::PublicKey;
    type Signature = P::Signature;
}

/// SLH-DSA-SHA2-128s (FIPS 205).
pub type SlhDsaSha2_128s = SlhDsa<Sha2, L128s>;

/// SLH-DSA-SHA2-128f (FIPS 205).
pub type SlhDsaSha2_128f = SlhDsa<Sha2, L128f>;

/// SLH-DSA-SHA2-192s (FIPS 205).
pub type SlhDsaSha2_192s = SlhDsa<Sha2, L192s>;

/// SLH-DSA-SHA2-192f (FIPS 205).
pub type SlhDsaSha2_192f = SlhDsa<Sha2, L192f>;

/// SLH-DSA-SHA2-256s (FIPS 205).
pub type SlhDsaSha2_256s = SlhDsa<Sha2, L256s>;

/// SLH-DSA-SHA2-256f (FIPS 205).
pub type SlhDsaSha2_256f = SlhDsa<Sha2, L256f>;

/// SLH-DSA-SHAKE-128s (FIPS 205).
pub type SlhDsaShake128s = SlhDsa<Shake, L128s>;

/// SLH-DSA-SHAKE-128f (FIPS 205).
pub type SlhDsaShake128f = SlhDsa<Shake, L128f>;

/// SLH-DSA-SHAKE-192s (FIPS 205).
pub type SlhDsaShake192s = SlhDsa<Shake, L192s>;

/// SLH-DSA-SHAKE-192f (FIPS 205).
pub type SlhDsaShake192f = SlhDsa<Shake, L192f>;

/// SLH-DSA-SHAKE-256s (FIPS 205).
pub type SlhDsaShake256s = SlhDsa<Shake, L256s>;

/// SLH-DSA-SHAKE-256f (FIPS 205).
pub type SlhDsaShake256f = SlhDsa<Shake, L256f>;

/// SLH-DSA-BLAKE3-128s (PQC Suite B `SLH-DSA-B`).
pub type SlhDsaBlake3_128s = SlhDsa<Blake3, L128s>;

/// SLH-DSA-BLAKE3-128f (PQC Suite B `SLH-DSA-B`).
pub type SlhDsaBlake3_128f = SlhDsa<Blake3, L128f>;

/// SLH-DSA-BLAKE3-192s (PQC Suite B `SLH-DSA-B`).
pub type SlhDsaBlake3_192s = SlhDsa<Blake3, L192s>;

/// SLH-DSA-BLAKE3-192f (PQC Suite B `SLH-DSA-B`).
pub type SlhDsaBlake3_192f = SlhDsa<Blake3, L192f>;

/// SLH-DSA-BLAKE3-256s (PQC Suite B `SLH-DSA-B`).
pub type SlhDsaBlake3_256s = SlhDsa<Blake3, L256s>;

/// SLH-DSA-BLAKE3-256f (PQC Suite B `SLH-DSA-B`).
pub type SlhDsaBlake3_256f = SlhDsa<Blake3, L256f>;

/// SLH-DSA private key for variant `V`.
///
/// The `3 * n` bytes encode `SK.seed || SK.prf || PK.seed`. Clones share the expanded key.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    keys: Arc<Keys<V>>,
}

struct Keys<V: Variant> {
    /// Padded `3 * n`-byte seed (`SK.seed || SK.prf || PK.seed`, trailing bytes zero).
    seed: Secret<[u8; 3 * MAX_N]>,

    /// Public seed and root derived once when expanding the key.
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Returns an empty seed for [Self::expand].
    fn blank() -> Secret<[u8; 3 * MAX_N]> {
        Secret::new([0; 3 * MAX_N])
    }

    /// Derives the public key from a padded seed.
    fn expand(seed: Secret<[u8; 3 * MAX_N]>) -> Self {
        let n = V::SPEC.n;
        let mut pk_bytes = [0u8; 2 * MAX_N];
        seed.expose(|seed| {
            // The public encoding contains the public seed followed by the derived root.
            let sk_seed = &seed[..n];
            let pk_seed = &seed[2 * n..3 * n];
            let pk_root = slh_dsa::keygen_internal::<V::Suite>(sk_seed, pk_seed, &V::SPEC);
            pk_bytes[..n].copy_from_slice(pk_seed);
            pk_bytes[n..2 * n].copy_from_slice(&pk_root[..n]);
        });
        let public_key = PublicKey::decode(Copying(&pk_bytes[..2 * n]))
            .expect("derived public key must match variant public key size");

        Self {
            keys: Arc::new(Keys { seed, public_key }),
        }
    }
}

/// Writes the length of a namespace to `buf` as [commonware_utils::union_unique] does, and returns
/// the written part.
fn length_prefix<'a>(namespace: &[u8], buf: &'a mut [u8; MAX_U32_VARINT_SIZE]) -> &'a [u8] {
    let size = namespace.len().encode_size();
    namespace.len().write(&mut &mut buf[..size]);
    &buf[..size]
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

impl<V: Variant> commonware_cryptography::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        // FIPS 205 limits the context to 255 bytes. Frame the namespace with the message so it can
        // be longer. Pure SLH-DSA still prepends `0x00 || 0x00` for the empty context. The hashes
        // take the parts, so no copy of the message is made here.
        let mut length = [0; MAX_U32_VARINT_SIZE];
        let message = [length_prefix(namespace, &mut length), namespace, msg];
        let n = V::SPEC.n;
        let pk_raw = self.keys.public_key.as_ref();
        let pk_seed = &pk_raw[..n];
        let pk_root = &pk_raw[n..2 * n];
        let sig = self.keys.seed.expose(|seed| {
            let sk_seed = &seed[..n];
            let sk_prf = &seed[n..2 * n];
            slh_dsa::sign_pure::<V::Suite>(
                sk_seed,
                sk_prf,
                pk_seed,
                pk_root,
                &[],
                message,
                &V::SPEC,
            )
        });
        debug_assert_eq!(sig.len(), V::Signature::SIZE);
        Signature {
            raw: sig.into(),
            _variant: PhantomData,
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.public_key.clone()
    }
}

impl<V: Variant> Random for PrivateKey<V> {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Self::blank();
        seed.expose_mut(|seed| rng.fill_bytes(&mut seed[..V::Seed::SIZE]));
        Self::expand(seed)
    }
}

impl<V: Variant> Write for PrivateKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.keys
            .seed
            .expose(|seed| buf.put_slice(&seed[..V::Seed::SIZE]));
    }
}

impl<V: Variant> Read for PrivateKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let len = V::Seed::SIZE;
        if buf.remaining() < len {
            return Err(CodecError::EndOfBuffer);
        }
        let mut seed = Self::blank();
        seed.expose_mut(|seed| buf.copy_to_slice(&mut seed[..len]));
        Ok(Self::expand(seed))
    }
}

impl<V: Variant> FixedSize for PrivateKey<V> {
    const SIZE: usize = V::Seed::SIZE;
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
        let mut seed = Self::blank();
        seed.expose_mut(|seed| u.fill_buffer(&mut seed[..V::Seed::SIZE]))?;
        Ok(Self::expand(seed))
    }
}

/// SLH-DSA public key for variant `V`.
///
/// The encoding is `PK.seed || PK.root` (`2 * n` bytes). Every byte string of that length
/// decodes.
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
        let n = V::SPEC.n;
        let raw = self.raw.as_ref();
        let mut length = [0; MAX_U32_VARINT_SIZE];
        let message = [length_prefix(namespace, &mut length), namespace, msg];
        slh_dsa::verify_pure::<V::Suite>(
            &raw[..n],
            &raw[n..2 * n],
            &[],
            message,
            sig.as_ref(),
            &V::SPEC,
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
        let mut bytes = [0u8; 2 * MAX_N];
        let len = V::PublicKey::SIZE;
        u.fill_buffer(&mut bytes[..len])?;
        Ok(Self::decode(Copying(&bytes[..len]))
            .expect("every byte string of the public key size must decode"))
    }
}

/// SLH-DSA signature for variant `V`.
///
/// Decoding copies the fixed-size signature out of the input. Clones share those bytes.
/// Verification checks the contents.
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
        &self.raw
    }
}

impl<V: Variant> Deref for Signature<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.raw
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
        let mut raw = vec![0u8; V::Signature::SIZE];
        u.fill_buffer(&mut raw)?;
        Ok(Self {
            raw: raw.into(),
            _variant: PhantomData,
        })
    }
}

/// Provides infallible fixed-array conversions for the generic key and signature types.
macro_rules! impl_fixed_array {
    ($($ty:ty),+ $(,)?) => {$(
        impl From<[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: [u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode_fixed(bytes).expect("any bytes of the encoded size must decode")
            }
        }

        impl From<&[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: &[u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode(Copying(bytes.as_slice()))
                    .expect("any bytes of the encoded size must decode")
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
    PublicKey<SlhDsaSha2_128s>,
    Signature<SlhDsaSha2_128s>,
    PublicKey<SlhDsaSha2_128f>,
    Signature<SlhDsaSha2_128f>,
    PublicKey<SlhDsaSha2_192s>,
    Signature<SlhDsaSha2_192s>,
    PublicKey<SlhDsaSha2_192f>,
    Signature<SlhDsaSha2_192f>,
    PublicKey<SlhDsaSha2_256s>,
    Signature<SlhDsaSha2_256s>,
    PublicKey<SlhDsaSha2_256f>,
    Signature<SlhDsaSha2_256f>,
    PublicKey<SlhDsaShake128s>,
    Signature<SlhDsaShake128s>,
    PublicKey<SlhDsaShake128f>,
    Signature<SlhDsaShake128f>,
    PublicKey<SlhDsaShake192s>,
    Signature<SlhDsaShake192s>,
    PublicKey<SlhDsaShake192f>,
    Signature<SlhDsaShake192f>,
    PublicKey<SlhDsaShake256s>,
    Signature<SlhDsaShake256s>,
    PublicKey<SlhDsaShake256f>,
    Signature<SlhDsaShake256f>,
    PublicKey<SlhDsaBlake3_128s>,
    Signature<SlhDsaBlake3_128s>,
    PublicKey<SlhDsaBlake3_128f>,
    Signature<SlhDsaBlake3_128f>,
    PublicKey<SlhDsaBlake3_192s>,
    Signature<SlhDsaBlake3_192s>,
    PublicKey<SlhDsaBlake3_192f>,
    Signature<SlhDsaBlake3_192f>,
    PublicKey<SlhDsaBlake3_256s>,
    Signature<SlhDsaBlake3_256s>,
    PublicKey<SlhDsaBlake3_256f>,
    Signature<SlhDsaBlake3_256f>,
);

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_formatting::{from_hex, hex};
    use commonware_macros::test_group;
    use commonware_utils::{TestRng, union_unique};
    use rand_core::Rng as _;
    use rstest::rstest;

    /// Namespace bound to the signed test messages.
    const NAMESPACE: &[u8] = b"test-namespace";

    /// Fixed input for the signing and codec checks.
    const MESSAGE: &[u8] = b"test-message";

    /// Official test vectors for an SLH-DSA variant.
    trait Vectors: Variant {
        /// Key generation cases as `sk_seed:sk_prf:pk_seed:pk:sk`.
        const KEY_GEN: &'static str;

        /// Deterministic signing cases as `mode:sk:pk:context:message:signature`.
        /// `mode` is `ext` (FIPS 205 pure external) or `int` (FIPS 205 internal).
        const SIGN: &'static str;
    }

    macro_rules! impl_vectors {
        ($($ty:ty => $dir:literal),+ $(,)?) => {$(
            impl Vectors for $ty {
                const KEY_GEN: &'static str = include_str!(concat!("test_vectors/", $dir, "/key_gen.txt"));
                const SIGN: &'static str = include_str!(concat!("test_vectors/", $dir, "/sign.txt"));
            }
        )+};
    }

    // The SHA-2 and SHAKE vectors come from the NIST ACVP FIPS 205 keyGen and sigGen sets. The
    // BLAKE3 vectors come from the PQC-Suite-B/signatures SLH-DSA-B reference implementation.
    impl_vectors!(
        SlhDsaSha2_128s => "sha2_128s",
        SlhDsaSha2_128f => "sha2_128f",
        SlhDsaSha2_192s => "sha2_192s",
        SlhDsaSha2_192f => "sha2_192f",
        SlhDsaSha2_256s => "sha2_256s",
        SlhDsaSha2_256f => "sha2_256f",
        SlhDsaShake128s => "shake_128s",
        SlhDsaShake128f => "shake_128f",
        SlhDsaShake192s => "shake_192s",
        SlhDsaShake192f => "shake_192f",
        SlhDsaShake256s => "shake_256s",
        SlhDsaShake256f => "shake_256f",
        SlhDsaBlake3_128s => "blake3_128s",
        SlhDsaBlake3_128f => "blake3_128f",
        SlhDsaBlake3_192s => "blake3_192s",
        SlhDsaBlake3_192f => "blake3_192f",
        SlhDsaBlake3_256s => "blake3_256s",
        SlhDsaBlake3_256f => "blake3_256f",
    );

    fn check_codec<T: Encode + DecodeExt<()> + FixedSize + PartialEq + Debug>(value: &T) {
        // The encoded value must occupy exactly the advertised width.
        let encoded = value.encode();
        assert_eq!(encoded.len(), T::SIZE);
        assert_eq!(&T::decode(encoded).unwrap(), value);

        // Check the distinct errors for one byte missing and one byte left over.
        assert!(matches!(
            T::decode(vec![0u8; T::SIZE - 1]),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            T::decode(vec![0u8; T::SIZE + 1]),
            Err(CodecError::ExtraData(1))
        ));
    }

    /// Returns a message in three parts.
    fn split(message: &[u8]) -> [&[u8]; 3] {
        let (left, right) = message.split_at(message.len() / 3);
        [left, &[], right]
    }

    /// The parts that are hashed are those of the framing in the documentation.
    #[test]
    fn framing_matches_union_unique() {
        for len in [0, 1, 127, 128, 300] {
            let namespace = vec![7; len];
            let mut length = [0; MAX_U32_VARINT_SIZE];
            let parts = [length_prefix(&namespace, &mut length), &namespace, MESSAGE];
            assert_eq!(parts.concat(), union_unique(&namespace, MESSAGE));
        }
    }

    /// Verify a vector signature and check that a single flipped bit invalidates it.
    fn check_verify_vector_sig<V: Vectors>(
        mode: &str,
        pk_seed: &[u8],
        pk_root: &[u8],
        context: &[u8],
        message: &[u8],
        sig: &[u8],
    ) {
        // Verify with the same mode and context. The boundaries of the parts do not matter.
        let split = split(message);
        let [m0, m1, m2] = split;
        let internal = [&[], &[], m0, m1, m2];
        let valid = match mode {
            "ext" => {
                slh_dsa::verify_pure::<V::Suite>(pk_seed, pk_root, context, split, sig, &V::SPEC)
            }
            "int" => {
                slh_dsa::verify_internal::<V::Suite>(pk_seed, pk_root, &internal, sig, &V::SPEC)
            }
            other => panic!("the vector mode must be ext or int, got {other}"),
        };
        assert!(valid);

        // A single bit flip must invalidate the signature.
        let mut tampered = sig.to_vec();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        let tampered_valid = match mode {
            "ext" => slh_dsa::verify_pure::<V::Suite>(
                pk_seed,
                pk_root,
                context,
                split,
                &tampered,
                &V::SPEC,
            ),
            "int" => slh_dsa::verify_internal::<V::Suite>(
                pk_seed,
                pk_root,
                &internal,
                &tampered,
                &V::SPEC,
            ),
            _ => unreachable!(),
        };
        assert!(!tampered_valid);
    }

    /// Check one signing vector line from `V::SIGN` for exact signature bytes and verification.
    fn check_sign_vector<V: Vectors>(index: usize, expected_lines: usize, verify_only: bool) {
        let n = V::SPEC.n;
        let lines: Vec<&str> = V::SIGN.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), expected_lines);
        let parts: Vec<&str> = lines[index].split(':').collect();
        assert_eq!(parts.len(), 6);
        let mode = parts[0];
        let sk = from_hex(parts[1]).unwrap();
        let pk = from_hex(parts[2]).unwrap();
        let context = from_hex(parts[3]).unwrap();
        let message = from_hex(parts[4]).unwrap();
        let expected_sig = from_hex(parts[5]).unwrap();

        // Check the public half of the expanded key before using its components.
        let sk_seed = &sk[..n];
        let sk_prf = &sk[n..2 * n];
        let pk_seed = &sk[2 * n..3 * n];
        let pk_root = &sk[3 * n..4 * n];
        assert_eq!(&pk[..n], pk_seed);
        assert_eq!(&pk[n..2 * n], pk_root);

        if verify_only {
            check_verify_vector_sig::<V>(mode, pk_seed, pk_root, &context, &message, &expected_sig);
            return;
        }

        // Use the framing selected by the vector before comparing the exact signature bytes.
        let sig = match mode {
            "ext" => slh_dsa::sign_pure::<V::Suite>(
                sk_seed,
                sk_prf,
                pk_seed,
                pk_root,
                &context,
                split(&message),
                &V::SPEC,
            ),
            "int" => slh_dsa::sign_internal::<V::Suite>(
                sk_seed,
                sk_prf,
                pk_seed,
                pk_root,
                &[&[], &[], &message, &[], &[]],
                &V::SPEC,
            ),
            other => panic!("the vector mode must be ext or int, got {other}"),
        };
        assert_eq!(sig, expected_sig);
        check_verify_vector_sig::<V>(mode, pk_seed, pk_root, &context, &message, &sig);
    }

    /// Check seed expansion against the published key generation vectors for every variant.
    /// The heavier SHA-2 and SHAKE small variants are split by vector line and adjacent in
    /// order so round-robin slice partitioning splits them evenly across shards.
    #[rstest]
    #[case::shake_128s_0(PhantomData::<SlhDsaShake128s>, Some(0))]
    #[case::shake_128s_1(PhantomData::<SlhDsaShake128s>, Some(1))]
    #[case::shake_192s_0(PhantomData::<SlhDsaShake192s>, Some(0))]
    #[case::shake_192s_1(PhantomData::<SlhDsaShake192s>, Some(1))]
    #[case::shake_256s_0(PhantomData::<SlhDsaShake256s>, Some(0))]
    #[case::shake_256s_1(PhantomData::<SlhDsaShake256s>, Some(1))]
    #[case::sha2_128s_0(PhantomData::<SlhDsaSha2_128s>, Some(0))]
    #[case::sha2_128s_1(PhantomData::<SlhDsaSha2_128s>, Some(1))]
    #[case::sha2_192s_0(PhantomData::<SlhDsaSha2_192s>, Some(0))]
    #[case::sha2_192s_1(PhantomData::<SlhDsaSha2_192s>, Some(1))]
    #[case::sha2_256s_0(PhantomData::<SlhDsaSha2_256s>, Some(0))]
    #[case::sha2_256s_1(PhantomData::<SlhDsaSha2_256s>, Some(1))]
    #[case::blake3_128s(PhantomData::<SlhDsaBlake3_128s>, None)]
    #[case::blake3_192s(PhantomData::<SlhDsaBlake3_192s>, None)]
    #[case::blake3_256s(PhantomData::<SlhDsaBlake3_256s>, None)]
    #[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>, None)]
    #[case::sha2_192f(PhantomData::<SlhDsaSha2_192f>, None)]
    #[case::sha2_256f(PhantomData::<SlhDsaSha2_256f>, None)]
    #[case::shake_128f(PhantomData::<SlhDsaShake128f>, None)]
    #[case::shake_192f(PhantomData::<SlhDsaShake192f>, None)]
    #[case::shake_256f(PhantomData::<SlhDsaShake256f>, None)]
    #[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>, None)]
    #[case::blake3_192f(PhantomData::<SlhDsaBlake3_192f>, None)]
    #[case::blake3_256f(PhantomData::<SlhDsaBlake3_256f>, None)]
    fn test_key_gen_vectors<V: Vectors>(
        #[case] _variant: PhantomData<V>,
        #[case] index: Option<usize>,
    ) {
        let n = V::SPEC.n;
        let lines: Vec<&str> = V::KEY_GEN.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2);
        let selected = index.map_or(lines.as_slice(), |i| &lines[i..=i]);

        // The first three seeds of the reference private key must reproduce its public root.
        for line in selected {
            let parts: Vec<&str> = line.split(':').collect();
            assert_eq!(parts.len(), 5);
            let sk_seed = from_hex(parts[0]).unwrap();
            let sk_prf = from_hex(parts[1]).unwrap();
            let pk_seed = from_hex(parts[2]).unwrap();
            let expected_pk = from_hex(parts[3]).unwrap();
            let expected_sk = from_hex(parts[4]).unwrap();

            // Rebuild the key from just the seeds so the decoder must derive the public root.
            let mut seed = Vec::with_capacity(3 * n);
            seed.extend_from_slice(&sk_seed);
            seed.extend_from_slice(&sk_prf);
            seed.extend_from_slice(&pk_seed);
            let key = PrivateKey::<V>::decode(Copying(seed.as_slice())).unwrap();
            assert_eq!(key.public_key().as_ref(), expected_pk.as_slice());
            assert_eq!(&expected_sk[..3 * n], seed.as_slice());
            assert_eq!(&expected_sk[2 * n..4 * n], expected_pk.as_slice());
        }
    }

    /// Check exact signature bytes and verification for fast variants and BLAKE3 small variants.
    /// BLAKE3 small variants are grouped together so round-robin slicing splits them across shards.
    #[rstest]
    #[case::sha2_128f_0(PhantomData::<SlhDsaSha2_128f>, 0, 2)]
    #[case::sha2_128f_1(PhantomData::<SlhDsaSha2_128f>, 1, 2)]
    #[case::sha2_192f_0(PhantomData::<SlhDsaSha2_192f>, 0, 2)]
    #[case::sha2_192f_1(PhantomData::<SlhDsaSha2_192f>, 1, 2)]
    #[case::sha2_256f_0(PhantomData::<SlhDsaSha2_256f>, 0, 2)]
    #[case::sha2_256f_1(PhantomData::<SlhDsaSha2_256f>, 1, 2)]
    #[case::shake_128f_0(PhantomData::<SlhDsaShake128f>, 0, 2)]
    #[case::shake_128f_1(PhantomData::<SlhDsaShake128f>, 1, 2)]
    #[case::shake_192f_0(PhantomData::<SlhDsaShake192f>, 0, 2)]
    #[case::shake_192f_1(PhantomData::<SlhDsaShake192f>, 1, 2)]
    #[case::shake_256f_0(PhantomData::<SlhDsaShake256f>, 0, 2)]
    #[case::shake_256f_1(PhantomData::<SlhDsaShake256f>, 1, 2)]
    #[case::blake3_128s(PhantomData::<SlhDsaBlake3_128s>, 0, 1)]
    #[case::blake3_192s(PhantomData::<SlhDsaBlake3_192s>, 0, 1)]
    #[case::blake3_256s(PhantomData::<SlhDsaBlake3_256s>, 0, 1)]
    #[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>, 0, 1)]
    #[case::blake3_192f(PhantomData::<SlhDsaBlake3_192f>, 0, 1)]
    #[case::blake3_256f(PhantomData::<SlhDsaBlake3_256f>, 0, 1)]
    fn test_sign_vectors<V: Vectors>(
        #[case] _variant: PhantomData<V>,
        #[case] index: usize,
        #[case] expected_lines: usize,
    ) {
        check_sign_vector::<V>(index, expected_lines, false);
    }

    /// Check signature verification and bit-flip rejection for SHA-2 and SHAKE small vectors
    /// in the default profile without running the slower small-profile signing loop.
    #[rstest]
    #[case::sha2_128s_0(PhantomData::<SlhDsaSha2_128s>, 0, 2)]
    #[case::sha2_128s_1(PhantomData::<SlhDsaSha2_128s>, 1, 2)]
    #[case::sha2_192s_0(PhantomData::<SlhDsaSha2_192s>, 0, 2)]
    #[case::sha2_192s_1(PhantomData::<SlhDsaSha2_192s>, 1, 2)]
    #[case::sha2_256s_0(PhantomData::<SlhDsaSha2_256s>, 0, 2)]
    #[case::sha2_256s_1(PhantomData::<SlhDsaSha2_256s>, 1, 2)]
    #[case::shake_128s_0(PhantomData::<SlhDsaShake128s>, 0, 2)]
    #[case::shake_128s_1(PhantomData::<SlhDsaShake128s>, 1, 2)]
    #[case::shake_192s_0(PhantomData::<SlhDsaShake192s>, 0, 2)]
    #[case::shake_192s_1(PhantomData::<SlhDsaShake192s>, 1, 2)]
    #[case::shake_256s_0(PhantomData::<SlhDsaShake256s>, 0, 2)]
    #[case::shake_256s_1(PhantomData::<SlhDsaShake256s>, 1, 2)]
    fn test_verify_vectors_small<V: Vectors>(
        #[case] _variant: PhantomData<V>,
        #[case] index: usize,
        #[case] expected_lines: usize,
    ) {
        check_sign_vector::<V>(index, expected_lines, true);
    }

    /// Check exact signature bytes and verification for the slower SHA-2 and SHAKE small variants.
    #[test_group("slow")]
    #[rstest]
    #[case::sha2_128s_0(PhantomData::<SlhDsaSha2_128s>, 0, 2)]
    #[case::sha2_128s_1(PhantomData::<SlhDsaSha2_128s>, 1, 2)]
    #[case::sha2_192s_0(PhantomData::<SlhDsaSha2_192s>, 0, 2)]
    #[case::sha2_192s_1(PhantomData::<SlhDsaSha2_192s>, 1, 2)]
    #[case::sha2_256s_0(PhantomData::<SlhDsaSha2_256s>, 0, 2)]
    #[case::sha2_256s_1(PhantomData::<SlhDsaSha2_256s>, 1, 2)]
    #[case::shake_128s_0(PhantomData::<SlhDsaShake128s>, 0, 2)]
    #[case::shake_128s_1(PhantomData::<SlhDsaShake128s>, 1, 2)]
    #[case::shake_192s_0(PhantomData::<SlhDsaShake192s>, 0, 2)]
    #[case::shake_192s_1(PhantomData::<SlhDsaShake192s>, 1, 2)]
    #[case::shake_256s_0(PhantomData::<SlhDsaShake256s>, 0, 2)]
    #[case::shake_256s_1(PhantomData::<SlhDsaShake256s>, 1, 2)]
    fn test_sign_vectors_small<V: Vectors>(
        #[case] _variant: PhantomData<V>,
        #[case] index: usize,
        #[case] expected_lines: usize,
    ) {
        check_sign_vector::<V>(index, expected_lines, false);
    }

    /// The matching public key must verify a signature over the framed message.
    #[rstest]
    #[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>)]
    #[case::shake_128f(PhantomData::<SlhDsaShake128f>)]
    #[case::blake3_128s(PhantomData::<SlhDsaBlake3_128s>)]
    #[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>)]
    #[case::blake3_192f(PhantomData::<SlhDsaBlake3_192f>)]
    #[case::blake3_256f(PhantomData::<SlhDsaBlake3_256f>)]
    fn sign_verify<V: Variant>(#[case] _variant: PhantomData<V>) {
        let signer = PrivateKey::<V>::random(TestRng::new(0));
        let signature = signer.sign(NAMESPACE, MESSAGE);
        assert!(signer.public_key().verify(NAMESPACE, MESSAGE, &signature));
    }

    /// Verification binds the namespace, message, signature and public key.
    #[rstest]
    #[case::namespace(b"other-namespace", MESSAGE, false, 0)]
    #[case::message(NAMESPACE, b"other-message", false, 0)]
    #[case::signature(NAMESPACE, MESSAGE, true, 0)]
    #[case::key(NAMESPACE, MESSAGE, false, 1)]
    fn rejects_mismatch<V: Variant>(
        #[case] namespace: &[u8],
        #[case] message: &[u8],
        #[case] flip: bool,
        #[case] verifier: u64,
        #[values(
            PhantomData::<SlhDsaSha2_128f>,
            PhantomData::<SlhDsaShake128f>,
            PhantomData::<SlhDsaBlake3_128f>
        )]
        _variant: PhantomData<V>,
    ) {
        // Start from a valid signature and alter its bytes only in the signature case.
        let mut signature = PrivateKey::<V>::random(TestRng::new(0)).sign(NAMESPACE, MESSAGE);
        if flip {
            let mut raw = signature.to_vec();
            raw[Signature::<V>::SIZE / 2] ^= 1;
            signature = Signature::decode(raw).unwrap();
        }

        // Verify with the identity and message framing selected by the case.
        let public_key = PrivateKey::<V>::random(TestRng::new(verifier)).public_key();
        assert!(!public_key.verify(namespace, message, &signature));
    }

    /// A seed must reproduce the same public key and signature for a fixed message.
    #[rstest]
    #[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>)]
    #[case::shake_128f(PhantomData::<SlhDsaShake128f>)]
    #[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>)]
    fn deterministic<V: Variant>(#[case] _variant: PhantomData<V>) {
        // Repeat one seed and vary the other to distinguish reproducibility from a fixed key.
        let key = PrivateKey::<V>::random(TestRng::new(1));
        let same = PrivateKey::<V>::random(TestRng::new(1));
        let other = PrivateKey::<V>::random(TestRng::new(2));
        assert_eq!(key, same);
        assert_eq!(key.public_key(), same.public_key());
        assert_ne!(key, other);
        assert_ne!(key.public_key(), other.public_key());

        // The private encoding is exactly the randomness drawn during key generation.
        let mut seed = vec![0u8; V::Seed::SIZE];
        TestRng::new(1).fill_bytes(&mut seed);
        assert_eq!(key.encode().as_ref(), seed.as_slice());

        // Repeated signing must agree, while changing the key or message must change the signature.
        let signature = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(signature, key.sign(NAMESPACE, MESSAGE));
        assert_ne!(signature, other.sign(NAMESPACE, MESSAGE));
        assert_ne!(signature, key.sign(NAMESPACE, b"other-message"));
    }

    /// Keys and signatures must round-trip at exactly their encoded sizes.
    #[rstest]
    #[case::blake3_128s(PhantomData::<SlhDsaBlake3_128s>)]
    #[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>)]
    #[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>)]
    #[case::shake_128f(PhantomData::<SlhDsaShake128f>)]
    fn codec<V: Variant>(#[case] _variant: PhantomData<V>) {
        let key = PrivateKey::<V>::random(TestRng::new(0));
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

    /// Fixed arrays and byte slices must preserve the public key and signature encodings.
    #[test]
    fn fixed_array() {
        // Use the 128s parameter set to pin the array widths at compile time.
        let key = PrivateKey::<SlhDsaBlake3_128s>::random(TestRng::new(0));

        // The public key must round-trip through arrays and reject a short slice.
        let public_key = key.public_key();
        let raw: [u8; 32] = (&public_key).into();
        assert_eq!(raw[..], *public_key.as_ref());
        assert_eq!(PublicKey::<SlhDsaBlake3_128s>::from(&raw), public_key);
        assert_eq!(
            PublicKey::<SlhDsaBlake3_128s>::try_from(&raw[..]).unwrap(),
            public_key
        );
        assert!(PublicKey::<SlhDsaBlake3_128s>::try_from(&raw[1..]).is_err());
        assert_eq!(<[u8; 32]>::from(public_key), raw);

        // Signature conversions must preserve all 7856 bytes and reject a short slice.
        let signature = key.sign(NAMESPACE, MESSAGE);
        let raw: [u8; 7856] = (&signature).into();
        assert_eq!(raw[..], *signature.as_ref());
        assert_eq!(Signature::<SlhDsaBlake3_128s>::from(&raw), signature);
        assert_eq!(
            Signature::<SlhDsaBlake3_128s>::try_from(&raw[..]).unwrap(),
            signature
        );
        assert!(Signature::<SlhDsaBlake3_128s>::try_from(&raw[1..]).is_err());
        assert_eq!(<[u8; 7856]>::from(signature), raw);
    }

    /// Formatting must redact private keys and show the encoded bytes of public values.
    #[test]
    fn formatting() {
        // Neither formatting mode may expose the signing seed.
        let key = PrivateKey::<SlhDsaBlake3_128f>::random(TestRng::new(0));
        assert_eq!(format!("{:?}", key), "PrivateKey(Secret([REDACTED]))");
        assert_eq!(format!("{}", key), "PrivateKey(Secret([REDACTED]))");

        // Public values use the hexadecimal representation of their encoded bytes.
        let public_key = key.public_key();
        assert_eq!(format!("{:?}", public_key), hex(&public_key));
        assert_eq!(format!("{}", public_key), hex(&public_key));

        let signature = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(format!("{:?}", signature), hex(&signature));
        assert_eq!(format!("{}", signature), hex(&signature));
    }

    /// Deriving the public key must agree with the signing interface.
    #[test]
    fn from_private_key_to_public_key() {
        let key = PrivateKey::<SlhDsaBlake3_128f>::random(TestRng::new(0));
        assert_eq!(key.public_key(), PublicKey::<SlhDsaBlake3_128f>::from(key));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PrivateKey<SlhDsaBlake3_128s>> => 4,
            CodecConformance<PublicKey<SlhDsaBlake3_128s>> => 64,
            CodecConformance<Signature<SlhDsaBlake3_128s>> => 64,
            CodecConformance<PrivateKey<SlhDsaBlake3_128f>> => 4,
            CodecConformance<PublicKey<SlhDsaBlake3_128f>> => 64,
            CodecConformance<Signature<SlhDsaBlake3_128f>> => 64,
            CodecConformance<PrivateKey<SlhDsaBlake3_192s>> => 4,
            CodecConformance<PublicKey<SlhDsaBlake3_192s>> => 64,
            CodecConformance<Signature<SlhDsaBlake3_192s>> => 64,
            CodecConformance<PrivateKey<SlhDsaBlake3_192f>> => 4,
            CodecConformance<PublicKey<SlhDsaBlake3_192f>> => 64,
            CodecConformance<Signature<SlhDsaBlake3_192f>> => 64,
            CodecConformance<PrivateKey<SlhDsaBlake3_256s>> => 4,
            CodecConformance<PublicKey<SlhDsaBlake3_256s>> => 64,
            CodecConformance<Signature<SlhDsaBlake3_256s>> => 64,
            CodecConformance<PrivateKey<SlhDsaBlake3_256f>> => 4,
            CodecConformance<PublicKey<SlhDsaBlake3_256f>> => 64,
            CodecConformance<Signature<SlhDsaBlake3_256f>> => 64,
            CodecConformance<PrivateKey<SlhDsaSha2_128s>> => 4,
            CodecConformance<PublicKey<SlhDsaSha2_128s>> => 64,
            CodecConformance<Signature<SlhDsaSha2_128s>> => 64,
            CodecConformance<PrivateKey<SlhDsaSha2_128f>> => 4,
            CodecConformance<PublicKey<SlhDsaSha2_128f>> => 64,
            CodecConformance<Signature<SlhDsaSha2_128f>> => 64,
            CodecConformance<PrivateKey<SlhDsaSha2_192s>> => 4,
            CodecConformance<PublicKey<SlhDsaSha2_192s>> => 64,
            CodecConformance<Signature<SlhDsaSha2_192s>> => 64,
            CodecConformance<PrivateKey<SlhDsaSha2_192f>> => 4,
            CodecConformance<PublicKey<SlhDsaSha2_192f>> => 64,
            CodecConformance<Signature<SlhDsaSha2_192f>> => 64,
            CodecConformance<PrivateKey<SlhDsaSha2_256s>> => 4,
            CodecConformance<PublicKey<SlhDsaSha2_256s>> => 64,
            CodecConformance<Signature<SlhDsaSha2_256s>> => 64,
            CodecConformance<PrivateKey<SlhDsaSha2_256f>> => 4,
            CodecConformance<PublicKey<SlhDsaSha2_256f>> => 64,
            CodecConformance<Signature<SlhDsaSha2_256f>> => 64,
            CodecConformance<PrivateKey<SlhDsaShake128s>> => 4,
            CodecConformance<PublicKey<SlhDsaShake128s>> => 64,
            CodecConformance<Signature<SlhDsaShake128s>> => 64,
            CodecConformance<PrivateKey<SlhDsaShake128f>> => 4,
            CodecConformance<PublicKey<SlhDsaShake128f>> => 64,
            CodecConformance<Signature<SlhDsaShake128f>> => 64,
            CodecConformance<PrivateKey<SlhDsaShake192s>> => 4,
            CodecConformance<PublicKey<SlhDsaShake192s>> => 64,
            CodecConformance<Signature<SlhDsaShake192s>> => 64,
            CodecConformance<PrivateKey<SlhDsaShake192f>> => 4,
            CodecConformance<PublicKey<SlhDsaShake192f>> => 64,
            CodecConformance<Signature<SlhDsaShake192f>> => 64,
            CodecConformance<PrivateKey<SlhDsaShake256s>> => 4,
            CodecConformance<PublicKey<SlhDsaShake256s>> => 64,
            CodecConformance<Signature<SlhDsaShake256s>> => 64,
            CodecConformance<PrivateKey<SlhDsaShake256f>> => 4,
            CodecConformance<PublicKey<SlhDsaShake256f>> => 64,
            CodecConformance<Signature<SlhDsaShake256f>> => 64,
        }
    }
}
