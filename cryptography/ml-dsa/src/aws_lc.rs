//! aws-lc implementation of FIPS 204.
//!
//! Key expansion uses `aws-lc-rs`. Deterministic signing (`rnd = 0`) and raw-key verification call
//! aws-lc's internal `ml_dsa_*` functions because `aws-lc-rs` only exposes hedged signing and its
//! verifier tries DER SubjectPublicKeyInfo parsing before raw `rho || t1` bytes.

use crate::{
    MlDsa44, MlDsa65, MlDsa87, PublicKey, Signature,
    scheme::{SEED_LENGTH, private::Backend},
};
use aws_lc_rs::{
    encoding::AsRawBytes as _,
    signature::{
        KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
        PqdsaSigningAlgorithm,
    },
};
// Ensure aws-lc-sys is linked directly for the prefixed signing and verification symbols below.
use aws_lc_sys as _;
use commonware_codec::FixedSize as _;
use core::ffi::c_int;
use zeroize::Zeroizing;

/// Length of the signing randomness `rnd`.
const RND_LENGTH: usize = 32;

/// aws-lc's FIPS 204 `ML-DSA.Sign_internal` for one parameter set.
///
/// Signs `pre || message` with the private key at `private_key` and the 32 bytes of signing
/// randomness at `rnd`. Writes the signature to `sig` and its length to `*sig_len`. Returns 1 on
/// success. The arguments are, in order, `private_key`, `sig`, `sig_len`, `message`,
/// `message_len`, `pre`, `pre_len`, and `rnd`.
type Sign = unsafe extern "C" fn(
    *const u8,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
) -> c_int;

/// aws-lc's FIPS 204 `ML-DSA.Verify` for one parameter set.
///
/// Verifies the signature of `sig_len` bytes at `sig` over `message` and the context string at
/// `ctx_string` with the public key `rho || t1` at `public_key`. Returns 1 if the signature is
/// valid. The arguments are, in order, `public_key`, `sig`, `sig_len`, `message`, `message_len`,
/// `ctx_string`, and `ctx_string_len`.
type Verify =
    unsafe extern "C" fn(*const u8, *const u8, usize, *const u8, usize, *const u8, usize) -> c_int;

// aws-lc-sys builds bundled aws-lc with every symbol prefixed by the aws-lc-sys version, and
// these internal functions carry no public C ABI stability guarantee. This crate pins aws-lc-sys
// to "=0.47.0" so upgrades fail loudly at link time until audited, until upstream exposes
// deterministic ML-DSA publicly (https://github.com/aws/aws-lc/issues/3903).
unsafe extern "C" {
    /// [Sign] for ML-DSA-44. Reads a 2560 byte private key and writes 2420 bytes to `sig`.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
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

    /// [Sign] for ML-DSA-65. Reads a 4032 byte private key and writes 3309 bytes to `sig`.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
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

    /// [Sign] for ML-DSA-87. Reads a 4896 byte private key and writes 4627 bytes to `sig`.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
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

    /// [Verify] for ML-DSA-44. Reads a 1312 byte public key.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
    #[link_name = "aws_lc_0_47_0_ml_dsa_44_verify"]
    fn ml_dsa_44_verify(
        public_key: *const u8,
        sig: *const u8,
        sig_len: usize,
        message: *const u8,
        message_len: usize,
        ctx_string: *const u8,
        ctx_string_len: usize,
    ) -> c_int;

    /// [Verify] for ML-DSA-65. Reads a 1952 byte public key.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
    #[link_name = "aws_lc_0_47_0_ml_dsa_65_verify"]
    fn ml_dsa_65_verify(
        public_key: *const u8,
        sig: *const u8,
        sig_len: usize,
        message: *const u8,
        message_len: usize,
        ctx_string: *const u8,
        ctx_string_len: usize,
    ) -> c_int;

    /// [Verify] for ML-DSA-87. Reads a 2592 byte public key.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
    #[link_name = "aws_lc_0_47_0_ml_dsa_87_verify"]
    fn ml_dsa_87_verify(
        public_key: *const u8,
        sig: *const u8,
        sig_len: usize,
        message: *const u8,
        message_len: usize,
        ctx_string: *const u8,
        ctx_string_len: usize,
    ) -> c_int;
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

    /// Verifier that reads a public key of `public_key_length` bytes.
    verify: Verify,

    /// Signer that reads a private key of `signing_key_length` bytes and writes a signature of
    /// `signature_length` bytes.
    sign: Sign,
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
    // SAFETY: `algorithm.sign` reads a private key of `algorithm.signing_key_length`
    // bytes, which `signing_key` holds, and writes a signature of `algorithm.signature_length`
    // bytes, which `signature` holds. `message`, `pre`, and `rnd` each hold as many readable bytes
    // as their lengths. aws-lc keeps no pointer to any buffer.
    let ok = unsafe {
        (algorithm.sign)(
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

/// Verifies `signature` over `message` under `context` with pure FIPS 204 `ML-DSA.Verify`.
///
/// The verifier reads `public_key` as `rho || t1` only. The aws-lc-rs verifier first tries to
/// read a key as a DER SubjectPublicKeyInfo, and rejects a key of this parameter set whose first
/// bytes happen to encode a key of a smaller one.
fn verify(
    algorithm: &Algorithm,
    public_key: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    assert_eq!(
        public_key.len(),
        algorithm.public_key_length,
        "the public key must have the length of its parameter set"
    );

    // SAFETY: `algorithm.verify` reads a public key of `algorithm.public_key_length` bytes, which
    // `public_key` holds. `signature`, `message`, and `context` each hold as many readable bytes as
    // their lengths. aws-lc keeps no pointer to any buffer.
    let ok = unsafe {
        (algorithm.verify)(
            public_key.as_ptr(),
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
            context.as_ptr(),
            context.len(),
        )
    };
    ok == 1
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

            fn sign(key: &Self::SigningKey, context: &[u8], message: &[&[u8]]) -> Vec<u8> {
                // aws-lc reads one slice. The message can be secret, so its copy is wiped.
                let message = Zeroizing::new(message.concat());
                sign(&$algorithm, key, context, &message)
            }

            fn verify(
                public_key: &[u8],
                context: &[u8],
                message: &[&[u8]],
                signature: &[u8],
            ) -> bool {
                verify(
                    &$algorithm,
                    public_key,
                    context,
                    &message.concat(),
                    signature,
                )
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

impl_backend!(
    MlDsa44,
    Algorithm {
        signing_key_length: 2560,
        public_key_length: PublicKey::<MlDsa44>::SIZE,
        signature_length: Signature::<MlDsa44>::SIZE,
        signing: &ML_DSA_44_SIGNING,
        verify: ml_dsa_44_verify,
        sign: ml_dsa_44_sign_internal,
    }
);
impl_backend!(
    MlDsa65,
    Algorithm {
        signing_key_length: 4032,
        public_key_length: PublicKey::<MlDsa65>::SIZE,
        signature_length: Signature::<MlDsa65>::SIZE,
        signing: &ML_DSA_65_SIGNING,
        verify: ml_dsa_65_verify,
        sign: ml_dsa_65_sign_internal,
    }
);
impl_backend!(
    MlDsa87,
    Algorithm {
        signing_key_length: 4896,
        public_key_length: PublicKey::<MlDsa87>::SIZE,
        signature_length: Signature::<MlDsa87>::SIZE,
        signing: &ML_DSA_87_SIGNING,
        verify: ml_dsa_87_verify,
        sign: ml_dsa_87_sign_internal,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PrivateKey, Variant, native,
        scheme::{MlDsa44RustCrypto, MlDsa65RustCrypto, MlDsa87RustCrypto},
    };
    use aws_lc_rs::signature::{
        ML_DSA_44, ML_DSA_65, ML_DSA_87, PqdsaVerificationAlgorithm, UnparsedPublicKey,
    };
    use commonware_codec::{DecodeExt as _, FixedSize};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_utils::union_unique;
    use core::marker::PhantomData;
    use rstest::rstest;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test-message";

    /// Checks that aws-lc's own ML-DSA agrees with every implementation of this crate on keys and
    /// accepts signatures over the joined namespace and message in both directions. Each case names
    /// the aws-lc algorithms of its parameter set.
    #[rstest]
    // NIST security category 2
    #[case::ml_dsa_44(PhantomData::<MlDsa44>, &ML_DSA_44_SIGNING, &ML_DSA_44)]
    #[case::native_44(PhantomData::<native::MlDsa44>, &ML_DSA_44_SIGNING, &ML_DSA_44)]
    #[case::rustcrypto_44(PhantomData::<MlDsa44RustCrypto>, &ML_DSA_44_SIGNING, &ML_DSA_44)]
    // NIST security category 3
    #[case::ml_dsa_65(PhantomData::<MlDsa65>, &ML_DSA_65_SIGNING, &ML_DSA_65)]
    #[case::native_65(PhantomData::<native::MlDsa65>, &ML_DSA_65_SIGNING, &ML_DSA_65)]
    #[case::rustcrypto_65(PhantomData::<MlDsa65RustCrypto>, &ML_DSA_65_SIGNING, &ML_DSA_65)]
    // NIST security category 5
    #[case::ml_dsa_87(PhantomData::<MlDsa87>, &ML_DSA_87_SIGNING, &ML_DSA_87)]
    #[case::native_87(PhantomData::<native::MlDsa87>, &ML_DSA_87_SIGNING, &ML_DSA_87)]
    #[case::rustcrypto_87(PhantomData::<MlDsa87RustCrypto>, &ML_DSA_87_SIGNING, &ML_DSA_87)]
    fn interop_with_aws_lc<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] signing: &'static PqdsaSigningAlgorithm,
        #[case] verification: &'static PqdsaVerificationAlgorithm,
    ) {
        // The same seed yields the same public key.
        let seed = [7u8; SEED_LENGTH];
        let key = PrivateKey::<V>::decode(seed.to_vec()).unwrap();
        let pair = PqdsaKeyPair::from_seed(signing, &seed).unwrap();
        assert_eq!(key.public_key().as_ref(), pair.public_key().as_ref());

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
}
