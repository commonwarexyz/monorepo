//! Pure Rust implementation of FIPS 204 from the [ml-dsa](https://crates.io/crates/ml-dsa) crate.

// The variants that run this implementation: those of the crate on targets without aws-lc, and
// those of the tests on the others.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::scheme::{
    MlDsa44RustCrypto as MlDsa44, MlDsa65RustCrypto as MlDsa65, MlDsa87RustCrypto as MlDsa87,
};
use crate::scheme::{SEED_LENGTH, private::Backend};
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
use crate::{MlDsa44, MlDsa65, MlDsa87};
use ::ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsaParams, Seed, Signature,
    VerifyingKey,
    signature::{MultipartSigner as _, MultipartVerifier as _},
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Backend that signs and verifies with the `ml-dsa` crate.
pub struct RustCrypto;

/// Expands `seed` with FIPS 204 `ML-DSA.KeyGen_internal` into the private key and the encoded
/// public key.
fn expand<P: MlDsaParams>(seed: &[u8; SEED_LENGTH]) -> (ExpandedSigningKey<P>, Vec<u8>) {
    // The key zeroizes when it drops. `ml-dsa` leaves the values it derives the key from on the
    // stack.
    let seed: &Seed = seed.into();
    let key = ExpandedSigningKey::<P>::from_seed(seed);
    let public_key = key.verifying_key().encode().to_vec();
    (key, public_key)
}

/// Signs the concatenation of the parts in `message` under `context` with the deterministic variant
/// of pure FIPS 204 `ML-DSA.Sign`.
fn sign<P: MlDsaParams>(key: &ExpandedSigningKey<P>, context: &[u8], message: &[&[u8]]) -> Vec<u8> {
    // Only the functions for an empty context take parts. Every key of this crate signs with an
    // empty context. The message can be secret, so the copy for another context is wiped.
    let signature = if context.is_empty() {
        key.try_multipart_sign(message)
    } else {
        key.sign_deterministic(&Zeroizing::new(message.concat()), context)
    };
    signature
        .expect("ml-dsa must find a signature under a context of at most 255 bytes")
        .encode()
        .to_vec()
}

/// Verifies `signature` over the concatenation of the parts in `message` under `context` with pure
/// FIPS 204 `ML-DSA.Verify`.
fn verify<P: MlDsaParams>(
    public_key: &[u8],
    context: &[u8],
    message: &[&[u8]],
    signature: &[u8],
) -> bool {
    let public_key = EncodedVerifyingKey::<P>::try_from(public_key)
        .expect("the public key must have the size of its parameter set");
    let signature = EncodedSignature::<P>::try_from(signature)
        .expect("the signature must have the size of its parameter set");

    // A signature whose encoding is malformed fails to decode
    let Some(signature) = Signature::<P>::decode(&signature) else {
        return false;
    };
    let public_key = VerifyingKey::<P>::decode(&public_key);
    if context.is_empty() {
        public_key.multipart_verify(message, &signature).is_ok()
    } else {
        // Only tests pass a context, so this copy of the message is not wiped.
        public_key.verify_with_context(&message.concat(), context, &signature)
    }
}

/// Implements [Backend] for [RustCrypto] and the parameter set `$variant` with the `ml-dsa`
/// parameters `$params`.
macro_rules! impl_backend {
    ($variant:ty, $params:ty) => {
        impl Backend<$variant> for RustCrypto {
            type SigningKey = ExpandedSigningKey<$params>;

            fn expand(seed: &[u8; SEED_LENGTH]) -> (Self::SigningKey, Vec<u8>) {
                expand::<$params>(seed)
            }

            fn sign(key: &Self::SigningKey, context: &[u8], message: &[&[u8]]) -> Vec<u8> {
                sign::<$params>(key, context, message)
            }

            fn verify(
                public_key: &[u8],
                context: &[u8],
                message: &[&[u8]],
                signature: &[u8],
            ) -> bool {
                verify::<$params>(public_key, context, message, signature)
            }

            #[cfg(test)]
            #[allow(
                deprecated,
                reason = "The NIST vectors give the expanded private key, which only the deprecated API reads."
            )]
            fn decode(signing_key: &[u8]) -> Self::SigningKey {
                let signing_key = ::ml_dsa::ExpandedSigningKeyBytes::<$params>::try_from(signing_key)
                    .expect("the private key must have the size of its parameter set");
                ExpandedSigningKey::<$params>::from_expanded(&signing_key)
            }

            #[cfg(test)]
            #[allow(
                deprecated,
                reason = "The NIST vectors give the expanded private key, which only the deprecated API writes."
            )]
            fn encode(key: &Self::SigningKey) -> Vec<u8> {
                key.to_expanded().to_vec()
            }
        }
    };
}

impl_backend!(MlDsa44, ::ml_dsa::MlDsa44);
impl_backend!(MlDsa65, ::ml_dsa::MlDsa65);
impl_backend!(MlDsa87, ::ml_dsa::MlDsa87);
