use crate::faest::{
    self, Buffer, SignScratch,
    params::{
        FAEST_128F, FAEST_128S, FAEST_192F, FAEST_192S, FAEST_256F, FAEST_256S, FAEST_EM_128F,
        FAEST_EM_128S, FAEST_EM_192F, FAEST_EM_192S, FAEST_EM_256F, FAEST_EM_256S, Params,
    },
};
use alloc::sync::Arc;
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, EncodeSize as _,
    Error as CodecError, FixedSize, Read, ReadExt, Write, util::at_least,
    varint::MAX_U32_VARINT_SIZE,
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
use zeroize::Zeroizing;

/// Largest encoded private key in bytes.
const MAX_SK_BYTES: usize = 64;

/// Largest encoded public key in bytes.
const MAX_PK_BYTES: usize = 64;

/// Largest extended witness in bytes.
const MAX_WITNESS_BYTES: usize = 276;

/// A FAEST v3.0 parameter set.
///
/// The trait is sealed to the 12 NIST Round 3 parameter sets ([Faest128s]..[FaestEm256f]).
pub trait Variant:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedVariant
{
    /// Encoded public key (`owf_input || owf_output`).
    type PublicKeyBytes: Array;
}

mod private {
    use super::Params;

    pub trait SealedVariant {
        /// Parameters fixed by this variant.
        const PARAMS: Params;

        /// The `lambda / 8`-byte tag that separates this variant from the others in `H3`.
        const DETERMINISTIC_RHO: &'static [u8];
    }
}

/// Builds a fixed-size, zero-padded `DETERMINISTIC_RHO` tag from an ASCII variant name.
const fn variant_rho<const N: usize>(tag: &[u8]) -> [u8; N] {
    assert!(!tag.is_empty() && tag.len() <= N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < tag.len() {
        out[i] = tag[i];
        i += 1;
    }
    out
}

macro_rules! define_variant {
    ($name:ident, $doc:expr, $params:ident, $tag:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name;

        impl private::SealedVariant for $name {
            const PARAMS: Params = $params;
            const DETERMINISTIC_RHO: &'static [u8] = &variant_rho::<{ $params.lambda / 8 }>($tag);
        }

        impl Variant for $name {
            type PublicKeyBytes = FixedBytes<{ $params.pk_size }>;
        }

        const _: () = {
            assert!(
                <$name as private::SealedVariant>::DETERMINISTIC_RHO.len() == $params.lambda / 8
            );
            assert!(<$name as Variant>::PublicKeyBytes::SIZE == $params.pk_size);
        };
    };
}

define_variant!(
    Faest128s,
    "FAEST-128s (NIST Category 1, 4,066-byte signatures).",
    FAEST_128S,
    b"FAEST-128s"
);
define_variant!(
    Faest128f,
    "FAEST-128f (NIST Category 1, 5,170-byte signatures).",
    FAEST_128F,
    b"FAEST-128f"
);
define_variant!(
    FaestEm128s,
    "FAEST-EM-128s (NIST Category 1, 3,466-byte signatures).",
    FAEST_EM_128S,
    b"FAEST-EM-128s"
);
define_variant!(
    FaestEm128f,
    "FAEST-EM-128f (NIST Category 1, 4,170-byte signatures).",
    FAEST_EM_128F,
    b"FAEST-EM-128f"
);
define_variant!(
    Faest192s,
    "FAEST-192s (NIST Category 3, 9,410-byte signatures).",
    FAEST_192S,
    b"FAEST-192s"
);
define_variant!(
    Faest192f,
    "FAEST-192f (NIST Category 3, 11,738-byte signatures).",
    FAEST_192F,
    b"FAEST-192f"
);
define_variant!(
    FaestEm192s,
    "FAEST-EM-192s (NIST Category 3, 7,874-byte signatures).",
    FAEST_EM_192S,
    b"FAEST-EM-192s"
);
define_variant!(
    FaestEm192f,
    "FAEST-EM-192f (NIST Category 3, 9,818-byte signatures).",
    FAEST_EM_192F,
    b"FAEST-EM-192f"
);
define_variant!(
    Faest256s,
    "FAEST-256s (NIST Category 5, 16,626-byte signatures).",
    FAEST_256S,
    b"FAEST-256s"
);
define_variant!(
    Faest256f,
    "FAEST-256f (NIST Category 5, 20,856-byte signatures).",
    FAEST_256F,
    b"FAEST-256f"
);
define_variant!(
    FaestEm256s,
    "FAEST-EM-256s (NIST Category 5, 14,554-byte signatures).",
    FAEST_EM_256S,
    b"FAEST-EM-256s"
);
define_variant!(
    FaestEm256f,
    "FAEST-EM-256f (NIST Category 5, 18,084-byte signatures).",
    FAEST_EM_256F,
    b"FAEST-EM-256f"
);

/// FAEST v3.0 private key for variant `V`.
///
/// The encoding is `owf_input || owf_key` with `(owf_key[0] & 0x03) != 0x03`. Decoding validates
/// the key constraint, derives the public key, and precomputes the extended witness once.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    keys: Arc<Keys<V>>,
}

// The public key and witness contain both halves of the encoded private key. Reuse their prefixes
// to avoid storing the secret twice.
//
//     public key   [owf_input | owf_output]
//     witness      [owf_key   | remaining witness]
//     private key  [owf_input | owf_key]
struct Keys<V: Variant> {
    witness: Secret<[u8; MAX_WITNESS_BYTES]>,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    fn from_valid_sk(raw_sk: &[u8]) -> Self {
        let params = &V::PARAMS;
        debug_assert!(faest::validate_sk(raw_sk, params));

        // Expand the witness where it stays.
        let mut pk_buf = [0u8; MAX_PK_BYTES];
        let mut witness = Secret::new([0u8; MAX_WITNESS_BYTES]);
        witness.expose_mut(|witness| {
            faest::expand_sk(
                raw_sk,
                &mut pk_buf[..params.pk_size],
                &mut witness[..params.ell_bytes()],
                params,
            );
        });
        let public_key = PublicKey::decode(Copying(&pk_buf[..params.pk_size]))
            .expect("derived public key must match variant public key size");

        Self {
            keys: Arc::new(Keys {
                witness,
                public_key,
            }),
        }
    }
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

/// Calls `f` with the parts of [union_unique](commonware_utils::union_unique).
///
/// A hash takes the parts one by one, so nothing makes a copy of the message.
///
/// # Panics
///
/// Panics if `namespace` is longer than `u32::MAX` bytes.
fn with_parts<R>(namespace: &[u8], message: &[u8], f: impl FnOnce(&[&[u8]]) -> R) -> R {
    let mut length = [0; MAX_U32_VARINT_SIZE];
    namespace.len().write(&mut &mut length[..]);
    let length = &length[..namespace.len().encode_size()];
    f(&[length, namespace, message])
}

impl<V: Variant> commonware_cryptography::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let params = &V::PARAMS;
        let pk_raw = self.keys.public_key.as_ref();
        let owf_in = &pk_raw[..params.owf_input_size];
        let owf_out = &pk_raw[params.owf_input_size..params.pk_size];

        // The buffer wipes what an interrupted signature leaves.
        let mut sig = Buffer::new(params.sig_size);
        with_parts(namespace, msg, |message| {
            self.keys.witness.expose(|wit| {
                faest::sign_with_randomness(
                    &mut SignScratch::blank(),
                    &mut sig,
                    message,
                    &wit[..params.lambda_bytes()],
                    owf_in,
                    owf_out,
                    &wit[..params.ell_bytes()],
                    V::DETERMINISTIC_RHO,
                    params,
                );
            });
        });
        Signature {
            raw: Bytes::from(sig.publish()),
            _variant: PhantomData,
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        self.keys.public_key.clone()
    }
}

impl<V: Variant> Random for PrivateKey<V> {
    fn random(mut rng: impl CryptoRng) -> Self {
        let params = &V::PARAMS;
        let mut raw = Zeroizing::new([0u8; MAX_SK_BYTES]);
        loop {
            rng.fill_bytes(&mut raw[..params.sk_size]);
            if faest::validate_sk(&raw[..params.sk_size], params) {
                return Self::from_valid_sk(&raw[..params.sk_size]);
            }
        }
    }
}

impl<V: Variant> Write for PrivateKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        let params = &V::PARAMS;
        buf.put_slice(&self.keys.public_key.as_ref()[..params.owf_input_size]);
        self.keys
            .witness
            .expose(|wit| buf.put_slice(&wit[..params.lambda_bytes()]));
    }
}

impl<V: Variant> Read for PrivateKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let params = &V::PARAMS;
        let len = params.sk_size;
        at_least(buf, len)?;
        let mut raw = Zeroizing::new([0u8; MAX_SK_BYTES]);
        buf.copy_to_slice(&mut raw[..len]);
        if !faest::validate_sk(&raw[..len], params) {
            return Err(CodecError::Invalid(
                "faest::PrivateKey",
                "invalid secret key: lowest two key bits cannot both be 1",
            ));
        }
        Ok(Self::from_valid_sk(&raw[..len]))
    }
}

impl<V: Variant> FixedSize for PrivateKey<V> {
    const SIZE: usize = V::PARAMS.sk_size;
}

impl<V: Variant> PartialEq for PrivateKey<V> {
    fn eq(&self, other: &Self) -> bool {
        self.keys.public_key == other.keys.public_key && self.keys.witness == other.keys.witness
    }
}

impl<V: Variant> Eq for PrivateKey<V> {}

impl<V: Variant> Debug for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PrivateKey")
            .field(&self.keys.witness)
            .finish()
    }
}

impl<V: Variant> Display for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for PrivateKey<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let params = &V::PARAMS;
        let mut raw = Zeroizing::new([0u8; MAX_SK_BYTES]);
        u.fill_buffer(&mut raw[..params.sk_size])?;
        if (raw[params.owf_input_size] & 0x03) == 0x03 {
            raw[params.owf_input_size] &= !0x01;
        }
        Ok(Self::from_valid_sk(&raw[..params.sk_size]))
    }
}

/// FAEST v3.0 public key for variant `V`.
///
/// The encoding is `owf_input || owf_output`. Every byte string of the variant's public key size
/// decodes.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::PublicKeyBytes,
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
        let params = &V::PARAMS;
        let raw = self.raw.as_ref();
        with_parts(namespace, msg, |message| {
            faest::verify(
                message,
                sig.as_ref(),
                &raw[..params.owf_input_size],
                &raw[params.owf_input_size..params.pk_size],
                params,
            )
        })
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
        let raw = V::PublicKeyBytes::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for PublicKey<V> {
    const SIZE: usize = V::PARAMS.pk_size;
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
        let mut bytes = [0u8; MAX_PK_BYTES];
        let len = V::PARAMS.pk_size;
        u.fill_buffer(&mut bytes[..len])?;
        Ok(Self::decode(Copying(&bytes[..len]))
            .expect("every byte string of the public key size must decode"))
    }
}

/// FAEST v3.0 signature for variant `V`.
///
/// Decoding checks the encoded size. Verification checks the contents. Clones share the signature
/// bytes.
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
    const SIZE: usize = V::PARAMS.sig_size;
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
        let mut raw = vec![0u8; V::PARAMS.sig_size];
        u.fill_buffer(&mut raw)?;
        Ok(Self {
            raw: Bytes::from(raw),
            _variant: PhantomData,
        })
    }
}

/// Implements fixed-array byte conversions for generic FAEST public keys and signatures.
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
    PublicKey<Faest128s>,
    PublicKey<Faest128f>,
    PublicKey<FaestEm128s>,
    PublicKey<FaestEm128f>,
    PublicKey<Faest192s>,
    PublicKey<Faest192f>,
    PublicKey<FaestEm192s>,
    PublicKey<FaestEm192f>,
    PublicKey<Faest256s>,
    PublicKey<Faest256f>,
    PublicKey<FaestEm256s>,
    PublicKey<FaestEm256f>,
    Signature<Faest128s>,
    Signature<Faest128f>,
    Signature<FaestEm128s>,
    Signature<FaestEm128f>,
    Signature<Faest192s>,
    Signature<Faest192f>,
    Signature<FaestEm192s>,
    Signature<FaestEm192f>,
    Signature<Faest256s>,
    Signature<Faest256f>,
    Signature<FaestEm256s>,
    Signature<FaestEm256f>,
);

#[cfg(test)]
mod tests {
    use super::{private::SealedVariant, *};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_formatting::from_hex;
    use commonware_utils::{test_rng, union_unique};
    use rstest::rstest;
    use std::{format, vec::Vec};

    fn verify_kat<V: Variant>(kat_text: &str) {
        // Read the signing inputs and expected outputs from the reference vector.
        let mut seed = Vec::new();
        let mut msg = Vec::new();
        let mut sk = Vec::new();
        let mut pk = Vec::new();
        let mut witness = Vec::new();
        let mut expected_sig = Vec::new();
        for line in kat_text.lines() {
            if let Some((k, v)) = line.split_once(" = ") {
                match k {
                    "seed" => seed = from_hex(v).unwrap(),
                    "msg" => msg = from_hex(v).unwrap(),
                    "sk" => sk = from_hex(v).unwrap(),
                    "pk" => pk = from_hex(v).unwrap(),
                    "witness" => witness = from_hex(v).unwrap(),
                    "sig" => expected_sig = from_hex(v).unwrap(),
                    _ => {}
                }
            }
        }
        let params = &V::PARAMS;
        assert!(faest::validate_sk(&sk, params));

        // Key expansion must reproduce both the public key and the full witness.
        let mut derived_pk = vec![0u8; params.pk_size];
        let mut derived_wit = vec![0u8; params.ell_bytes()];
        faest::expand_sk(&sk, &mut derived_pk, &mut derived_wit, params);
        assert_eq!(
            derived_pk, pk,
            "the expanded public key must match the reference"
        );
        assert_eq!(
            derived_wit, witness,
            "the extended witness must match the reference"
        );

        // Use the supplied randomness to make every signature byte comparable.
        let mut sig = vec![0u8; params.sig_size];
        faest::sign_with_randomness(
            &mut SignScratch::blank(),
            &mut sig,
            &[&msg],
            &sk[params.owf_input_size..params.sk_size],
            &pk[..params.owf_input_size],
            &pk[params.owf_input_size..],
            &derived_wit,
            &seed,
            params,
        );
        assert_eq!(
            sig, expected_sig,
            "the signature must match the reference vector"
        );

        // Verify the unmodified signature before changing one input at a time.
        assert!(faest::verify(
            &[&msg],
            &sig,
            &pk[..params.owf_input_size],
            &pk[params.owf_input_size..],
            params
        ));

        // Keep the signature fixed while changing the message.
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 0x01;
        assert!(!faest::verify(
            &[&bad_msg],
            &sig,
            &pk[..params.owf_input_size],
            &pk[params.owf_input_size..],
            params
        ));

        // Corrupt the signature while retaining its original length.
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert!(!faest::verify(
            &[&msg],
            &bad_sig,
            &pk[..params.owf_input_size],
            &pk[params.owf_input_size..],
            params
        ));

        // Change the public output of the one-way function and leave its input intact.
        let mut bad_pk = pk;
        bad_pk[params.owf_input_size] ^= 0x01;
        assert!(!faest::verify(
            &[&msg],
            &sig,
            &bad_pk[..params.owf_input_size],
            &bad_pk[params.owf_input_size..],
            params
        ));
    }

    /// Check each parameter set against faest-sign/faest-ref v3.0.4.
    /// Small variants are grouped before fast variants so round-robin slice partitioning splits
    /// the heavier small cases evenly across shards.
    #[rstest]
    #[case::faest_128s(PhantomData::<Faest128s>, include_str!("test_vectors/faest_128s.txt"))]
    #[case::faest_em_128s(PhantomData::<FaestEm128s>, include_str!("test_vectors/faest_em_128s.txt"))]
    #[case::faest_192s(PhantomData::<Faest192s>, include_str!("test_vectors/faest_192s.txt"))]
    #[case::faest_em_192s(PhantomData::<FaestEm192s>, include_str!("test_vectors/faest_em_192s.txt"))]
    #[case::faest_256s(PhantomData::<Faest256s>, include_str!("test_vectors/faest_256s.txt"))]
    #[case::faest_em_256s(PhantomData::<FaestEm256s>, include_str!("test_vectors/faest_em_256s.txt"))]
    #[case::faest_128f(PhantomData::<Faest128f>, include_str!("test_vectors/faest_128f.txt"))]
    #[case::faest_em_128f(PhantomData::<FaestEm128f>, include_str!("test_vectors/faest_em_128f.txt"))]
    #[case::faest_192f(PhantomData::<Faest192f>, include_str!("test_vectors/faest_192f.txt"))]
    #[case::faest_em_192f(PhantomData::<FaestEm192f>, include_str!("test_vectors/faest_em_192f.txt"))]
    #[case::faest_256f(PhantomData::<Faest256f>, include_str!("test_vectors/faest_256f.txt"))]
    #[case::faest_em_256f(PhantomData::<FaestEm256f>, include_str!("test_vectors/faest_em_256f.txt"))]
    fn kat_faest_v3<V: Variant>(#[case] _variant: PhantomData<V>, #[case] vectors: &str) {
        verify_kat::<V>(vectors);
    }

    /// Check key and signature encodings, namespace binding, and message binding for each variant.
    /// Small variants are grouped before fast variants so round-robin slice partitioning splits
    /// the heavier small cases evenly across shards.
    #[rstest]
    #[case::faest_em_128s(PhantomData::<FaestEm128s>)]
    #[case::faest_128s(PhantomData::<Faest128s>)]
    #[case::faest_em_192s(PhantomData::<FaestEm192s>)]
    #[case::faest_192s(PhantomData::<Faest192s>)]
    #[case::faest_em_256s(PhantomData::<FaestEm256s>)]
    #[case::faest_256s(PhantomData::<Faest256s>)]
    #[case::faest_em_128f(PhantomData::<FaestEm128f>)]
    #[case::faest_128f(PhantomData::<Faest128f>)]
    #[case::faest_em_192f(PhantomData::<FaestEm192f>)]
    #[case::faest_192f(PhantomData::<Faest192f>)]
    #[case::faest_em_256f(PhantomData::<FaestEm256f>)]
    #[case::faest_256f(PhantomData::<Faest256f>)]
    fn variant_public_api_roundtrip<V: Variant>(#[case] _variant: PhantomData<V>)
    where
        PublicKey<V>: TryFrom<&'static [u8]>,
    {
        // Use one key pair throughout the signing and decoding checks.
        let mut rng = test_rng();
        let sk = PrivateKey::<V>::random(&mut rng);
        let pk = sk.public_key();

        // Sign the same framed message twice, then verify namespace and message binding.
        let sig1 = sk.sign(b"ns", b"hello faest");
        let sig2 = sk.sign(b"ns", b"hello faest");
        assert_eq!(sig1, sig2, "signing must be deterministic");
        assert!(pk.verify(b"ns", b"hello faest", &sig1));
        assert!(!pk.verify(b"ns", b"other", &sig1));
        assert!(!pk.verify(b"other", b"hello faest", &sig1));

        // PrivateKey formatting must redact key bytes.
        let dbg = format!("{sk:?}");
        assert!(
            dbg.contains("REDACTED"),
            "private key formatting must redact the secret"
        );

        // Codec round-trips and wrong-length rejection.
        let sk_bytes = sk.encode();
        assert_eq!(sk_bytes.len(), PrivateKey::<V>::SIZE);
        assert!(PrivateKey::<V>::decode(Copying(&sk_bytes[..sk_bytes.len() - 1])).is_err());
        let sk_dec = PrivateKey::<V>::decode(sk_bytes.clone()).unwrap();
        assert_eq!(sk, sk_dec);
        assert_eq!(sk.public_key(), sk_dec.public_key());

        let pk_bytes = pk.encode();
        assert_eq!(pk_bytes.len(), PublicKey::<V>::SIZE);
        assert!(PublicKey::<V>::decode(Copying(&pk_bytes[..pk_bytes.len() - 1])).is_err());
        let pk_dec = PublicKey::<V>::decode(pk_bytes).unwrap();
        assert_eq!(pk, pk_dec);

        let sig_bytes = sig1.encode();
        assert_eq!(sig_bytes.len(), Signature::<V>::SIZE);
        assert!(Signature::<V>::decode(Copying(&sig_bytes[..sig_bytes.len() - 1])).is_err());
        let sig_dec = Signature::<V>::decode(sig_bytes.clone()).unwrap();
        assert_eq!(sig1, sig_dec);

        // Decoding from a larger record releases the record. Clones share the signature bytes.
        let record = Bytes::from([sig_bytes.as_ref(), &[0xff; 32]].concat());
        let mut input = record.clone();
        let sig_dec = Signature::<V>::read(&mut input).unwrap();
        assert_eq!(sig1, sig_dec);
        assert_eq!(input.len(), record.len() - Signature::<V>::SIZE);
        drop(input);
        assert!(record.is_unique());
        for sig in [sig1, sig_dec] {
            assert!(core::ptr::eq(sig.as_ref(), sig.clone().as_ref()));
        }

        // Reject private key with lowest two key bits both equal to 1.
        let mut bad_sk = sk_bytes.to_vec();
        bad_sk[V::PARAMS.owf_input_size] |= 0x03;
        assert!(PrivateKey::<V>::decode(Copying(bad_sk.as_slice())).is_err());
    }

    /// Check public key and signature conversions from slices and fixed-size arrays.
    #[test]
    fn fixed_array_conversions() {
        let mut rng = test_rng();
        let sk = PrivateKey::<FaestEm128f>::random(&mut rng);
        let pk = sk.public_key();
        let pk_arr: [u8; 32] = (&pk).into();
        assert_eq!(PublicKey::<FaestEm128f>::from(pk_arr), pk);
        assert_eq!(
            PublicKey::<FaestEm128f>::try_from(pk_arr.as_slice()).unwrap(),
            pk
        );
        let sig = sk.sign(b"ns", b"fixed-arr");
        let sig_arr: [u8; 4170] = (&sig).into();
        assert_eq!(Signature::<FaestEm128f>::from(sig_arr), sig);
        assert_eq!(
            Signature::<FaestEm128f>::try_from(sig_arr.as_slice()).unwrap(),
            sig
        );
    }

    /// Every parameter set must have a non-zero, unique deterministic rho tag.
    #[test]
    fn deterministic_rho_tags_are_distinct() {
        let rhos: [&[u8]; 12] = [
            Faest128s::DETERMINISTIC_RHO,
            Faest128f::DETERMINISTIC_RHO,
            FaestEm128s::DETERMINISTIC_RHO,
            FaestEm128f::DETERMINISTIC_RHO,
            Faest192s::DETERMINISTIC_RHO,
            Faest192f::DETERMINISTIC_RHO,
            FaestEm192s::DETERMINISTIC_RHO,
            FaestEm192f::DETERMINISTIC_RHO,
            Faest256s::DETERMINISTIC_RHO,
            Faest256f::DETERMINISTIC_RHO,
            FaestEm256s::DETERMINISTIC_RHO,
            FaestEm256f::DETERMINISTIC_RHO,
        ];
        for (i, a) in rhos.iter().enumerate() {
            assert!(a.iter().any(|&b| b != 0), "rho tag {i} must be non-zero");
            for (j, b) in rhos.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "rho tags {i} and {j} must be distinct");
                }
            }
        }
    }

    /// Distinct parameter sets must derive distinct iv_pre values even when sharing key bytes.
    #[rstest]
    #[case::faest_128(PhantomData::<(Faest128s, Faest128f)>)]
    #[case::faest_em_128(PhantomData::<(FaestEm128s, FaestEm128f)>)]
    #[case::faest_192(PhantomData::<(Faest192s, Faest192f)>)]
    #[case::faest_em_192(PhantomData::<(FaestEm192s, FaestEm192f)>)]
    #[case::faest_256(PhantomData::<(Faest256s, Faest256f)>)]
    #[case::faest_em_256(PhantomData::<(FaestEm256s, FaestEm256f)>)]
    fn cross_variant_sf_key_reuse_produces_distinct_iv_pre<S: Variant, F: Variant>(
        #[case] _pair: PhantomData<(S, F)>,
    ) {
        // Decode identical secret bytes under both parameter sets.
        let mut rng = test_rng();
        let sk_s = PrivateKey::<S>::random(&mut rng);
        let raw = sk_s.encode();
        let sk_f = PrivateKey::<F>::decode(raw).unwrap();
        assert_eq!(sk_s.public_key().as_ref(), sk_f.public_key().as_ref());

        // Compare the 16 bytes immediately before the opening counter.
        let sig_s = sk_s.sign(b"ns", b"same subject");
        let sig_f = sk_f.sign(b"ns", b"same subject");
        let iv_pre_s = &sig_s[sig_s.len() - 20..sig_s.len() - 4];
        let iv_pre_f = &sig_f[sig_f.len() - 20..sig_f.len() - 4];
        assert_ne!(
            iv_pre_s, iv_pre_f,
            "the s and f variants must derive distinct iv_pre values for this key and message"
        );
    }

    /// The hash of the parts must equal the hash of the message that [union_unique] makes.
    #[test]
    fn parts_equal_union_unique() {
        for length in [0, 1, 127, 128, 300] {
            let namespace = vec![0xab; length];
            let joined = with_parts(&namespace, b"message", |parts| parts.concat());
            assert_eq!(joined, union_unique(&namespace, b"message"));
        }
    }

    /// Reject malformed lengths, modified transcript fields and noncanonical padding.
    #[test]
    fn adversarial_signature_rejections() {
        // Start each mutation from the same valid signature and framed message.
        let mut rng = test_rng();
        let sk = PrivateKey::<Faest128s>::random(&mut rng);
        let pk = sk.public_key();
        let params = &Faest128s::PARAMS;
        let msg = union_unique(b"ns", b"adversarial");
        let sig = sk.sign(b"ns", b"adversarial");
        let owf_in = &pk.as_ref()[..params.owf_input_size];
        let owf_out = &pk.as_ref()[params.owf_input_size..];

        // Wrong signature lengths must fail cleanly without panicking.
        assert!(!faest::verify(
            &[&msg],
            &sig[..sig.len() - 1],
            owf_in,
            owf_out,
            params
        ));
        let mut oversized = sig.to_vec();
        oversized.push(0);
        assert!(!faest::verify(&[&msg], &oversized, owf_in, owf_out, params));

        // A nonzero grinding bit invalidates the third challenge.
        let lb = params.lambda_bytes();
        let chall_3_start = params.sig_size - 4 - 16 - lb;
        let mut bad_grind = sig.to_vec();
        bad_grind[chall_3_start + lb - 1] |= 0x80;
        assert!(!faest::verify(&[&msg], &bad_grind, owf_in, owf_out, params));

        // Changing a byte in any section must invalidate the signature, including the opening and
        // counter.
        let c_mult_start = (params.tau - 1) * params.ell_bytes();
        let u_tilde_start = c_mult_start + params.c_mult_bytes();
        let d_start = u_tilde_start + 4 * lb;
        let a_start = d_start + params.ell_bytes();
        let decom_start = a_start + 6 * lb;
        let iv_pre_start = params.sig_size - 20;
        let ctr_start = params.sig_size - 4;
        for pos in [
            0,
            c_mult_start,
            u_tilde_start,
            d_start,
            a_start,
            decom_start,
            chall_3_start,
            iv_pre_start,
            ctr_start,
        ] {
            let mut mutated = sig.to_vec();
            mutated[pos] ^= 0x01;
            assert!(
                !faest::verify(&[&msg], &mutated, owf_in, owf_out, params),
                "mutated byte at offset {pos} must not verify"
            );
        }

        // Find a valid opening that uses fewer than `T_open` seeds. Changing its final padding byte
        // must invalidate the signature even though no seed depends on that byte.
        let decom_end = chall_3_start;
        let mut tested_padding = false;
        for trial in 0u32..128 {
            let trial_msg = trial.to_le_bytes();
            let s = sk.sign(b"pad", &trial_msg);
            if s[decom_end - lb..decom_end].iter().all(|&b| b == 0) {
                let mut padded = s.to_vec();
                padded[decom_end - 1] = 1;
                let framed = union_unique(b"pad", &trial_msg);
                assert!(!faest::verify(&[&framed], &padded, owf_in, owf_out, params));
                tested_padding = true;
                break;
            }
        }
        assert!(
            tested_padding,
            "at least one test message must leave unused opening bytes"
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::{Conformance, conformance_tests};
        use core::array;
        use std::sync::OnceLock;

        /// Number of signing keys reused across conformance cases for a variant.
        const KEYS: usize = 2;

        /// Namespace shared by the deterministic signing fixtures.
        const NAMESPACE: &[u8] = b"conformance";

        trait Signers: Variant {
            fn signers() -> &'static [PrivateKey<Self>; KEYS];
        }

        fn build_signers<V: Variant>() -> [PrivateKey<V>; KEYS] {
            array::from_fn(|i| {
                let mut raw = vec![(i as u8 + 1).wrapping_mul(0x11); V::PARAMS.sk_size];
                raw[V::PARAMS.owf_input_size] &= !0x03;
                PrivateKey::decode(Copying(raw.as_slice())).unwrap()
            })
        }

        macro_rules! impl_signers {
            ($($v:ty),+ $(,)?) => {$(
                impl Signers for $v {
                    fn signers() -> &'static [PrivateKey<Self>; KEYS] {
                        static SIGNERS: OnceLock<[PrivateKey<$v>; KEYS]> = OnceLock::new();
                        SIGNERS.get_or_init(build_signers)
                    }
                }
            )+};
        }

        impl_signers!(
            Faest128s,
            Faest128f,
            FaestEm128s,
            FaestEm128f,
            Faest192s,
            Faest192f,
            FaestEm192s,
            FaestEm192f,
            Faest256s,
            Faest256f,
            FaestEm256s,
            FaestEm256f,
        );

        /// Pins deterministic public-API signing output across releases and targets.
        struct Sign<V>(PhantomData<V>);

        impl<V: Signers> Conformance for Sign<V> {
            async fn commit(seed: u64) -> Vec<u8> {
                let signer = &V::signers()[(seed % KEYS as u64) as usize];
                signer.sign(NAMESPACE, &seed.to_be_bytes()).to_vec()
            }
        }

        conformance_tests! {
            CodecConformance<PrivateKey<Faest128s>> => 64,
            CodecConformance<PublicKey<Faest128s>> => 64,
            CodecConformance<Signature<Faest128s>> => 64,
            CodecConformance<PrivateKey<Faest128f>> => 64,
            CodecConformance<PublicKey<Faest128f>> => 64,
            CodecConformance<Signature<Faest128f>> => 64,
            CodecConformance<PrivateKey<FaestEm128s>> => 64,
            CodecConformance<PublicKey<FaestEm128s>> => 64,
            CodecConformance<Signature<FaestEm128s>> => 64,
            CodecConformance<PrivateKey<FaestEm128f>> => 64,
            CodecConformance<PublicKey<FaestEm128f>> => 64,
            CodecConformance<Signature<FaestEm128f>> => 64,
            CodecConformance<PrivateKey<Faest192s>> => 64,
            CodecConformance<PublicKey<Faest192s>> => 64,
            CodecConformance<Signature<Faest192s>> => 64,
            CodecConformance<PrivateKey<Faest192f>> => 64,
            CodecConformance<PublicKey<Faest192f>> => 64,
            CodecConformance<Signature<Faest192f>> => 64,
            CodecConformance<PrivateKey<FaestEm192s>> => 64,
            CodecConformance<PublicKey<FaestEm192s>> => 64,
            CodecConformance<Signature<FaestEm192s>> => 64,
            CodecConformance<PrivateKey<FaestEm192f>> => 64,
            CodecConformance<PublicKey<FaestEm192f>> => 64,
            CodecConformance<Signature<FaestEm192f>> => 64,
            CodecConformance<PrivateKey<Faest256s>> => 64,
            CodecConformance<PublicKey<Faest256s>> => 64,
            CodecConformance<Signature<Faest256s>> => 64,
            CodecConformance<PrivateKey<Faest256f>> => 64,
            CodecConformance<PublicKey<Faest256f>> => 64,
            CodecConformance<Signature<Faest256f>> => 64,
            CodecConformance<PrivateKey<FaestEm256s>> => 64,
            CodecConformance<PublicKey<FaestEm256s>> => 64,
            CodecConformance<Signature<FaestEm256s>> => 64,
            CodecConformance<PrivateKey<FaestEm256f>> => 64,
            CodecConformance<PublicKey<FaestEm256f>> => 64,
            CodecConformance<Signature<FaestEm256f>> => 64,
            Sign<Faest128s> => 8,
            Sign<Faest128f> => 8,
            Sign<FaestEm128s> => 8,
            Sign<FaestEm128f> => 8,
            Sign<Faest192s> => 4,
            Sign<Faest192f> => 4,
            Sign<FaestEm192s> => 4,
            Sign<FaestEm192f> => 4,
            Sign<Faest256s> => 4,
            Sign<Faest256f> => 4,
            Sign<FaestEm256s> => 4,
            Sign<FaestEm256f> => 4,
        }
    }
}
