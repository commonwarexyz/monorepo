//! aws-lc implementation of FIPS 204.
//!
//! Key expansion and signature verification use the safe `aws-lc-rs` API. Verification wraps raw
//! public keys in their fixed 22-byte RFC 9881 SubjectPublicKeyInfo header so `aws-lc-rs` always
//! parses the exact raw `rho || t1` bytes without DER-vs-raw ambiguity.
//!
//! Deterministic signing (`rnd = 0`) calls aws-lc's internal `ml_dsa_*_sign_internal` functions
//! because `aws-lc-rs` only exposes hedged (randomized) ML-DSA signing.

use crate::{
    MlDsa44, MlDsa65, MlDsa87, PublicKey, Signature,
    scheme::{SEED_LENGTH, private::Backend},
};
use aws_lc_rs::{
    encoding::AsRawBytes as _,
    signature::{
        KeyPair as _, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
        ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
        UnparsedPublicKey,
    },
};
// Ensure aws-lc-sys is linked directly for the prefixed deterministic signing symbols below.
use aws_lc_sys as _;
use commonware_codec::FixedSize as _;
use core::ffi::c_int;
use zeroize::Zeroizing;

/// Length of the signing randomness `rnd`.
const RND_LENGTH: usize = 32;

/// Length of the fixed RFC 9881 SubjectPublicKeyInfo DER header for ML-DSA-44/65/87.
const SPKI_HEADER_LENGTH: usize = 22;

/// aws-lc's FIPS 204 `ML-DSA.Sign_internal` for one parameter set.
///
/// Signs `pre || message` with the private key at `private_key` and the 32 bytes of signing
/// randomness at `rnd`. Writes the signature to `sig` and its length to `*sig_len`. Returns 1 on
/// success. The arguments are, in order, `private_key`, `sig`, `sig_len`, `message`,
/// `message_len`, `pre`, `pre_len`, and `rnd`.
type SignInternal = unsafe extern "C" fn(
    *const u8,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
) -> c_int;

// aws-lc-sys builds bundled aws-lc with every symbol prefixed by the aws-lc-sys version, and
// these internal functions carry no public C ABI stability guarantee. This crate pins aws-lc-sys
// to "=0.47.0" so upgrades fail loudly at link time until audited, until upstream exposes
// deterministic ML-DSA publicly (https://github.com/aws/aws-lc/issues/3903).
unsafe extern "C" {
    /// [SignInternal] for ML-DSA-44. Reads a 2560 byte private key and writes 2420 bytes to `sig`.
    #[link_name = "aws_lc_0_47_0_ml_dsa_44_sign_internal"]
    #[allow(clippy::too_many_arguments)]
    fn ml_dsa_44_sign_internal(
        private_key: *const u8,
        sig: *mut u8,
        sig_len: *mut usize,
        message: *const u8,
        message_len: usize,
        pre: *const u8,
        pre_len: usize,
        rnd: *const u8,
    ) -> c_int;

    /// [SignInternal] for ML-DSA-65. Reads a 4032 byte private key and writes 3309 bytes to `sig`.
    #[link_name = "aws_lc_0_47_0_ml_dsa_65_sign_internal"]
    #[allow(clippy::too_many_arguments)]
    fn ml_dsa_65_sign_internal(
        private_key: *const u8,
        sig: *mut u8,
        sig_len: *mut usize,
        message: *const u8,
        message_len: usize,
        pre: *const u8,
        pre_len: usize,
        rnd: *const u8,
    ) -> c_int;

    /// [SignInternal] for ML-DSA-87. Reads a 4896 byte private key and writes 4627 bytes to `sig`.
    #[link_name = "aws_lc_0_47_0_ml_dsa_87_sign_internal"]
    #[allow(clippy::too_many_arguments)]
    fn ml_dsa_87_sign_internal(
        private_key: *const u8,
        sig: *mut u8,
        sig_len: *mut usize,
        message: *const u8,
        message_len: usize,
        pre: *const u8,
        pre_len: usize,
        rnd: *const u8,
    ) -> c_int;
}

/// Builds the 22-byte RFC 9881 SubjectPublicKeyInfo DER prefix for an ML-DSA parameter set whose
/// OID ends in `oid_last` (`0x11` for 44, `0x12` for 65, `0x13` for 87) and whose raw public key
/// has length `pk_len`.
///
/// ```text
///   30 82 <seq_len>                                  SEQUENCE (18 + pk_len bytes)
///     30 0b                                          AlgorithmIdentifier (11 bytes, no NULL)
///       06 09 60 86 48 01 65 03 04 03 <oid_last>     OID 2.16.840.1.101.3.4.3.{17,18,19}
///     03 82 <bit_len> 00                             BIT STRING (1 + pk_len bytes, 0 unused)
/// ```
const fn spki_header(oid_last: u8, pk_len: usize) -> [u8; SPKI_HEADER_LENGTH] {
    let bit_len = (pk_len + 1) as u16;
    let seq_len = (pk_len + 18) as u16;
    let [seq_hi, seq_lo] = seq_len.to_be_bytes();
    let [bit_hi, bit_lo] = bit_len.to_be_bytes();
    [
        0x30, 0x82, seq_hi, seq_lo, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x03, oid_last, 0x03, 0x82, bit_hi, bit_lo, 0x00,
    ]
}

/// aws-lc functions and sizes of one parameter set.
struct Algorithm {
    /// Length of the FIPS 204 private key `sk` expanded from a seed.
    signing_key_length: usize,

    /// Length of an encoded public key.
    public_key_length: usize,

    /// Length of an encoded signature.
    signature_length: usize,

    /// Algorithm that expands a seed into a key pair.
    signing: &'static PqdsaSigningAlgorithm,

    /// Algorithm that verifies signatures through `aws-lc-rs`.
    verification: &'static PqdsaVerificationAlgorithm,

    /// Fixed RFC 9881 SPKI header prepended before raw public key bytes.
    spki_header: [u8; SPKI_HEADER_LENGTH],

    /// Signer that reads a private key of `signing_key_length` bytes and writes a signature of
    /// `signature_length` bytes.
    sign_internal: SignInternal,
}

/// Backend that signs and verifies with aws-lc.
pub struct AwsLc;

/// Expands `seed` with FIPS 204 `ML-DSA.KeyGen_internal` into the private key `sk` and the encoded
/// public key.
fn expand(algorithm: &Algorithm, seed: &[u8; SEED_LENGTH]) -> (Zeroizing<Box<[u8]>>, Vec<u8>) {
    // aws-lc cleanses its copies of the seed and the expanded key when `pair` drops, and
    // aws-lc-rs zeroizes `exported` when it drops.
    let pair = PqdsaKeyPair::from_seed(algorithm.signing, seed)
        .expect("aws-lc must expand any 32 byte ML-DSA seed");
    let exported = pair
        .private_key()
        .as_raw_bytes()
        .expect("aws-lc must export the expanded ML-DSA private key");
    let exported: &[u8] = exported.as_ref();
    assert_eq!(
        exported.len(),
        algorithm.signing_key_length,
        "the expanded private key must have the length of its parameter set"
    );
    (
        Zeroizing::new(exported.into()),
        pair.public_key().as_ref().to_vec(),
    )
}

/// Signs `message` under `context` with the private key `signing_key` and the deterministic
/// variant of FIPS 204 `ML-DSA.Sign_internal`.
fn sign(algorithm: &Algorithm, signing_key: &[u8], context: &[u8], message: &[u8]) -> Vec<u8> {
    assert_eq!(
        signing_key.len(),
        algorithm.signing_key_length,
        "the private key must have the length of its parameter set"
    );

    // Pure ML-DSA signs a zero byte, the context length, and the context before the message
    // (FIPS 204, Algorithm 2).
    let context_length =
        u8::try_from(context.len()).expect("a context must hold at most 255 bytes");
    let mut pre = vec![0, context_length];
    pre.extend_from_slice(context);

    // The deterministic variant signs with 32 zero bytes of randomness.
    let rnd = [0u8; RND_LENGTH];
    let mut signature = vec![0u8; algorithm.signature_length];
    let mut signature_len = 0;
    // SAFETY: `algorithm.sign_internal` reads a private key of `algorithm.signing_key_length`
    // bytes, which `signing_key` holds, and writes a signature of `algorithm.signature_length`
    // bytes, which `signature` holds. `message`, `pre`, and `rnd` each hold as many readable bytes
    // as their lengths. aws-lc keeps no pointer to any buffer.
    let ok = unsafe {
        (algorithm.sign_internal)(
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
        ok == 1 && signature_len == algorithm.signature_length,
        "aws-lc must sign with any expanded ML-DSA private key"
    );
    signature
}

/// Verifies `signature` over `message` with pure FIPS 204 `ML-DSA.Verify` and an empty context.
///
/// Prepending the fixed RFC 9881 SPKI header guarantees `aws-lc-rs` always decodes the exact raw
/// `rho || t1` bytes for this parameter set, even if the raw key's leading bytes look like a DER
/// SubjectPublicKeyInfo for a smaller parameter set.
fn verify(algorithm: &Algorithm, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    assert_eq!(
        public_key.len(),
        algorithm.public_key_length,
        "the public key must have the length of its parameter set"
    );

    let mut spki = Vec::with_capacity(SPKI_HEADER_LENGTH + algorithm.public_key_length);
    spki.extend_from_slice(&algorithm.spki_header);
    spki.extend_from_slice(public_key);
    UnparsedPublicKey::new(algorithm.verification, spki)
        .verify(message, signature)
        .is_ok()
}

/// Implements [Backend] for [AwsLc] and the parameter set `$variant` with the aws-lc functions
/// and sizes of that parameter set.
macro_rules! impl_backend {
    ($variant:ty, $algorithm:expr) => {
        impl Backend<$variant> for AwsLc {
            type SigningKey = Zeroizing<Box<[u8]>>;

            fn expand(seed: &[u8; SEED_LENGTH]) -> (Self::SigningKey, Vec<u8>) {
                expand(&$algorithm, seed)
            }

            fn sign(key: &Self::SigningKey, context: &[u8], message: &[u8]) -> Vec<u8> {
                sign(&$algorithm, key, context, message)
            }

            fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
                verify(&$algorithm, public_key, message, signature)
            }

            #[cfg(test)]
            fn decode(signing_key: &[u8]) -> Self::SigningKey {
                Zeroizing::new(signing_key.into())
            }

            #[cfg(test)]
            fn encode(key: &Self::SigningKey) -> Vec<u8> {
                key.to_vec()
            }
        }
    };
}

const ML_DSA_44_SPKI_HEADER: [u8; SPKI_HEADER_LENGTH] =
    spki_header(0x11, PublicKey::<MlDsa44>::SIZE);
const ML_DSA_65_SPKI_HEADER: [u8; SPKI_HEADER_LENGTH] =
    spki_header(0x12, PublicKey::<MlDsa65>::SIZE);
const ML_DSA_87_SPKI_HEADER: [u8; SPKI_HEADER_LENGTH] =
    spki_header(0x13, PublicKey::<MlDsa87>::SIZE);

impl_backend!(
    MlDsa44,
    Algorithm {
        signing_key_length: 2560,
        public_key_length: PublicKey::<MlDsa44>::SIZE,
        signature_length: Signature::<MlDsa44>::SIZE,
        signing: &ML_DSA_44_SIGNING,
        verification: &ML_DSA_44,
        spki_header: ML_DSA_44_SPKI_HEADER,
        sign_internal: ml_dsa_44_sign_internal,
    }
);
impl_backend!(
    MlDsa65,
    Algorithm {
        signing_key_length: 4032,
        public_key_length: PublicKey::<MlDsa65>::SIZE,
        signature_length: Signature::<MlDsa65>::SIZE,
        signing: &ML_DSA_65_SIGNING,
        verification: &ML_DSA_65,
        spki_header: ML_DSA_65_SPKI_HEADER,
        sign_internal: ml_dsa_65_sign_internal,
    }
);
impl_backend!(
    MlDsa87,
    Algorithm {
        signing_key_length: 4896,
        public_key_length: PublicKey::<MlDsa87>::SIZE,
        signature_length: Signature::<MlDsa87>::SIZE,
        signing: &ML_DSA_87_SIGNING,
        verification: &ML_DSA_87,
        spki_header: ML_DSA_87_SPKI_HEADER,
        sign_internal: ml_dsa_87_sign_internal,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PrivateKey, Variant};
    use aws_lc_rs::encoding::AsDer as _;
    use commonware_codec::{DecodeExt as _, FixedSize};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_utils::union_unique;
    use core::marker::PhantomData;
    use rstest::rstest;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    /// Checks that the fixed 22-byte SPKI header matches aws-lc-rs's own X.509 DER encoding, and
    /// that aws-lc-rs agrees with this crate on keys and signatures in both directions.
    #[rstest]
    #[case::ml_dsa_44(
        PhantomData::<MlDsa44>,
        &ML_DSA_44_SIGNING,
        &ML_DSA_44,
        ML_DSA_44_SPKI_HEADER
    )]
    #[case::ml_dsa_65(
        PhantomData::<MlDsa65>,
        &ML_DSA_65_SIGNING,
        &ML_DSA_65,
        ML_DSA_65_SPKI_HEADER
    )]
    #[case::ml_dsa_87(
        PhantomData::<MlDsa87>,
        &ML_DSA_87_SIGNING,
        &ML_DSA_87,
        ML_DSA_87_SPKI_HEADER
    )]
    fn interop_with_aws_lc<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] signing: &'static PqdsaSigningAlgorithm,
        #[case] verification: &'static PqdsaVerificationAlgorithm,
        #[case] header: [u8; SPKI_HEADER_LENGTH],
    ) {
        // The same seed yields the same public key and SPKI DER encoding.
        let seed = [7u8; SEED_LENGTH];
        let key = PrivateKey::<V>::decode(seed.to_vec()).unwrap();
        let pair = PqdsaKeyPair::from_seed(signing, &seed).unwrap();
        assert_eq!(key.public_key().as_ref(), pair.public_key().as_ref());
        let der = pair.public_key().as_der().unwrap();
        assert_eq!(&der.as_ref()[..SPKI_HEADER_LENGTH], &header);
        assert_eq!(&der.as_ref()[SPKI_HEADER_LENGTH..], pair.public_key().as_ref());

        // aws-lc verifies a signature from this crate.
        let payload = union_unique(NAMESPACE, MESSAGE);
        let signature = key.sign(NAMESPACE, MESSAGE);
        UnparsedPublicKey::new(verification, pair.public_key().as_ref())
            .verify(&payload, &signature)
            .unwrap();

        // This crate verifies a hedged signature from aws-lc.
        let mut hedged = vec![0u8; Signature::<V>::SIZE];
        assert_eq!(
            pair.sign(&payload, &mut hedged).unwrap(),
            Signature::<V>::SIZE
        );
        let hedged = Signature::<V>::decode(hedged).unwrap();
        assert!(key.public_key().verify(NAMESPACE, MESSAGE, &hedged));
    }

    /// Checks that an ML-DSA-65 raw public key whose leading bytes encode a valid ML-DSA-44 SPKI
    /// DER key is not misparsed by SPKI wrapping, and matches the pure-Rust verifier.
    #[test]
    fn spki_wrapping_avoids_der_prefix_ambiguity() {
        let pair_44 = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &[1u8; SEED_LENGTH]).unwrap();
        let der_44 = pair_44.public_key().as_der().unwrap();

        let mut crafted_65 = vec![0u8; PublicKey::<MlDsa65>::SIZE];
        crafted_65[..der_44.as_ref().len()].copy_from_slice(der_44.as_ref());
        let sig_65 = vec![0u8; Signature::<MlDsa65>::SIZE];

        // Wrapping as ML-DSA-65 SPKI parses as a valid 1952-byte key (and rejects the dummy sig
        // cleanly, agreeing with the pure-Rust verifier).
        assert!(!<AwsLc as Backend<MlDsa65>>::verify(&crafted_65, MESSAGE, &sig_65));
        assert!(
            !<crate::rustcrypto::RustCrypto as Backend<MlDsa65>>::verify(
                &crafted_65,
                MESSAGE,
                &sig_65
            )
        );
    }
}
