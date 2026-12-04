//! ML-KEM-768 (FIPS 203) implementation of the [crate::Kem] trait, backed by aws-lc.
//!
//! Key generation and encapsulation draw their randomness from the supplied RNG and pass it to
//! aws-lc's derandomized FIPS 203 functions, so a deterministic RNG reproduces every key,
//! ciphertext, and shared secret.
//!
//! ```text
//!   value                 bytes   origin
//!   -------------------   -----   ----------------------------------------
//!   key seed d || z          64   RNG, zeroized after key generation
//!   encapsulation seed m     32   RNG, zeroized after encapsulation
//!   encapsulation key      1184   generate
//!   decapsulation key      2400   generate, zeroized on drop
//!   ciphertext             1088   encapsulate
//!   shared secret            32   encapsulate and decapsulate
//! ```
//!
//! Encapsulation rejects a key that fails the FIPS 203 modulus check. Decapsulation rejects
//! implicitly by yielding an unrelated shared secret for a well-formed but invalid ciphertext.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{Kem, ml_kem::MlKem768};
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // The initiator generates a key pair and sends the encapsulation key
//! let (dk, ek) = MlKem768.generate(&mut rng);
//!
//! // The responder encapsulates a fresh secret and sends the ciphertext
//! let (ct, sent) = MlKem768.encapsulate(&mut rng, &ek).unwrap();
//!
//! // The initiator decapsulates the same secret
//! let received = MlKem768.decapsulate(dk, &ct).unwrap();
//! sent.expose(|sent| received.expose(|received| assert_eq!(sent, received)));
//! ```

use crate::{
    Kem, Secret,
    aws_lc::{evp_pkey_encapsulate_deterministic, evp_pkey_keygen_deterministic},
};
use aws_lc_sys::{
    EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params, EVP_PKEY_CTX_new,
    EVP_PKEY_CTX_new_id, EVP_PKEY_KEM, EVP_PKEY_decapsulate, EVP_PKEY_free,
    EVP_PKEY_get_raw_private_key, EVP_PKEY_get_raw_public_key, EVP_PKEY_kem_new_raw_public_key,
    EVP_PKEY_kem_new_raw_secret_key, EVP_PKEY_keygen_init, NID_MLKEM768,
};
use commonware_utils::sequence::FixedBytes;
use core::ptr::{self, NonNull};
use rand_core::CryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const ENCAPSULATION_KEY_LENGTH: usize = 1184;
const DECAPSULATION_KEY_LENGTH: usize = 2400;
const CIPHERTEXT_LENGTH: usize = 1088;
const SHARED_SECRET_LENGTH: usize = 32;

/// Length of the key generation seed `d || z`.
const KEY_SEED_LENGTH: usize = 64;

/// Length of the encapsulation seed `m`.
const ENCAPSULATION_SEED_LENGTH: usize = 32;

/// ML-KEM-768 encapsulation key.
pub type EncapsulationKey = FixedBytes<ENCAPSULATION_KEY_LENGTH>;

/// ML-KEM-768 ciphertext.
pub type Ciphertext = FixedBytes<CIPHERTEXT_LENGTH>;

/// ML-KEM-768 decapsulation key, the FIPS 203 `dk` held on the heap.
pub struct DecapsulationKey(Zeroizing<Box<[u8]>>);

// The inner `Zeroizing` zeroizes the key on drop.
impl ZeroizeOnDrop for DecapsulationKey {}

/// ML-KEM-768 as a key encapsulation mechanism.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MlKem768;

impl Kem for MlKem768 {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;
    type Ciphertext = Ciphertext;
    type SharedSecret = [u8; SHARED_SECRET_LENGTH];

    fn generate(&self, mut rng: impl CryptoRng) -> (DecapsulationKey, EncapsulationKey) {
        let mut seed = Zeroizing::new([0u8; KEY_SEED_LENGTH]);
        rng.fill_bytes(&mut *seed);
        generate_from_seed(&seed)
    }

    fn encapsulate(
        &self,
        mut rng: impl CryptoRng,
        ek: &EncapsulationKey,
    ) -> Option<(Ciphertext, Secret<Self::SharedSecret>)> {
        let mut seed = Zeroizing::new([0u8; ENCAPSULATION_SEED_LENGTH]);
        rng.fill_bytes(&mut *seed);
        encapsulate_from_seed(ek, &seed)
    }

    fn decapsulate(
        &self,
        dk: DecapsulationKey,
        ct: &Ciphertext,
    ) -> Option<Secret<Self::SharedSecret>> {
        // Import the decapsulation key
        // SAFETY: `dk` holds `dk.0.len()` readable bytes, and aws-lc copies them. The result is an
        // owned key or null.
        let raw =
            unsafe { EVP_PKEY_kem_new_raw_secret_key(NID_MLKEM768, dk.0.as_ptr(), dk.0.len()) };
        let pkey = Pkey::new(raw)?;
        let ctx = pkey.context()?;

        // Decapsulate. A valid decapsulation key yields a secret for any well-sized ciphertext.
        let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
        let mut shared_len = shared.len();
        // SAFETY: `ctx` is a live context for a decapsulation key, `shared` holds `shared_len`
        // writable bytes, and `ct` holds `ct.len()` readable bytes. aws-lc keeps no pointer to
        // either buffer.
        let ok = unsafe {
            EVP_PKEY_decapsulate(
                ctx.as_ptr(),
                shared.as_mut_ptr(),
                &mut shared_len,
                ct.as_ptr(),
                ct.len(),
            )
        };
        if ok != 1 || shared_len != SHARED_SECRET_LENGTH {
            return None;
        }
        Some(Secret::new(*shared))
    }
}

/// Derives the key pair of the FIPS 203 seed `d || z`.
fn generate_from_seed(seed: &[u8; KEY_SEED_LENGTH]) -> (DecapsulationKey, EncapsulationKey) {
    // Configure a context for ML-KEM-768 key generation
    // SAFETY: A null engine selects the built-in implementation. The result is an owned context or
    // null.
    let raw = unsafe { EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, ptr::null_mut()) };
    let ctx = PkeyCtx::new(raw).expect("aws-lc must allocate a KEM context");

    // SAFETY: `ctx` is a live KEM context.
    let configured = unsafe {
        EVP_PKEY_CTX_kem_set_params(ctx.as_ptr(), NID_MLKEM768) == 1
            && EVP_PKEY_keygen_init(ctx.as_ptr()) == 1
    };
    assert!(
        configured,
        "aws-lc must configure ML-KEM-768 key generation"
    );

    // Expand the seed into a key pair
    let mut raw = ptr::null_mut();
    let mut seed_len = seed.len();
    // SAFETY: `ctx` is a live key generation context, `raw` is a null pointer that receives an
    // owned key, and `seed` holds `seed_len` readable bytes. aws-lc frees the key and resets `raw`
    // to null on failure.
    let ok = unsafe {
        evp_pkey_keygen_deterministic(ctx.as_ptr(), &mut raw, seed.as_ptr(), &mut seed_len)
    };
    let pkey = Pkey::new(raw);
    assert_eq!(ok, 1, "aws-lc must derive an ML-KEM-768 key pair");
    let pkey = pkey.expect("aws-lc must return the derived key pair");

    // Export both keys
    let mut dk = Zeroizing::new(vec![0u8; DECAPSULATION_KEY_LENGTH].into_boxed_slice());
    let mut dk_len = dk.len();
    let mut ek = [0u8; ENCAPSULATION_KEY_LENGTH];
    let mut ek_len = ek.len();
    // SAFETY: `pkey` is a live key, and each buffer holds as many writable bytes as its length
    // says. aws-lc writes at most that many and keeps no pointer to either buffer.
    let exported = unsafe {
        EVP_PKEY_get_raw_private_key(pkey.as_ptr(), dk.as_mut_ptr(), &mut dk_len) == 1
            && EVP_PKEY_get_raw_public_key(pkey.as_ptr(), ek.as_mut_ptr(), &mut ek_len) == 1
    };
    assert!(
        exported && dk_len == DECAPSULATION_KEY_LENGTH && ek_len == ENCAPSULATION_KEY_LENGTH,
        "aws-lc must export an ML-KEM-768 key pair"
    );
    (DecapsulationKey(dk), FixedBytes::new(ek))
}

/// Encapsulates a shared secret to `ek` with the FIPS 203 seed `m`, or returns `None` if aws-lc
/// rejects the key.
fn encapsulate_from_seed(
    ek: &EncapsulationKey,
    seed: &[u8; ENCAPSULATION_SEED_LENGTH],
) -> Option<(Ciphertext, Secret<[u8; SHARED_SECRET_LENGTH]>)> {
    // Import the encapsulation key
    // SAFETY: `ek` holds `ek.len()` readable bytes, and aws-lc copies them. The result is an owned
    // key or null.
    let raw = unsafe { EVP_PKEY_kem_new_raw_public_key(NID_MLKEM768, ek.as_ptr(), ek.len()) };
    let pkey = Pkey::new(raw)?;
    let ctx = pkey.context()?;

    // Encapsulate. aws-lc first applies the FIPS 203 modulus check to the key.
    let mut ct = [0u8; CIPHERTEXT_LENGTH];
    let mut ct_len = ct.len();
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
    let mut shared_len = shared.len();
    let mut seed_len = seed.len();
    // SAFETY: `ctx` is a live context for an encapsulation key, `ct` and `shared` hold as many
    // writable bytes as their lengths say, and `seed` holds `seed_len` readable bytes. aws-lc
    // keeps no pointer to any buffer.
    let ok = unsafe {
        evp_pkey_encapsulate_deterministic(
            ctx.as_ptr(),
            ct.as_mut_ptr(),
            &mut ct_len,
            shared.as_mut_ptr(),
            &mut shared_len,
            seed.as_ptr(),
            &mut seed_len,
        )
    };
    if ok != 1 || ct_len != CIPHERTEXT_LENGTH || shared_len != SHARED_SECRET_LENGTH {
        return None;
    }
    Some((FixedBytes::new(ct), Secret::new(*shared)))
}

/// Owned reference to an aws-lc key, released on drop.
///
/// aws-lc reference counts keys, and freeing the last reference cleanses the key material.
struct Pkey(NonNull<EVP_PKEY>);

impl Pkey {
    /// Takes ownership of a key aws-lc returned, or returns `None` if it returned null.
    fn new(raw: *mut EVP_PKEY) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    const fn as_ptr(&self) -> *mut EVP_PKEY {
        self.0.as_ptr()
    }

    /// Returns a context for operations with this key, or `None` if aws-lc fails to allocate one.
    fn context(&self) -> Option<PkeyCtx> {
        // SAFETY: `self` is a live key. The context takes its own reference to it, and the result
        // is an owned context or null.
        let raw = unsafe { EVP_PKEY_CTX_new(self.as_ptr(), ptr::null_mut()) };
        PkeyCtx::new(raw)
    }
}

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: `self` owns one reference to a live key and nothing uses it after drop.
        unsafe { EVP_PKEY_free(self.as_ptr()) };
    }
}

/// Owned aws-lc key context, freed on drop along with its reference to its key.
struct PkeyCtx(NonNull<EVP_PKEY_CTX>);

impl PkeyCtx {
    /// Takes ownership of a context aws-lc returned, or returns `None` if it returned null.
    fn new(raw: *mut EVP_PKEY_CTX) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    const fn as_ptr(&self) -> *mut EVP_PKEY_CTX {
        self.0.as_ptr()
    }
}

impl Drop for PkeyCtx {
    fn drop(&mut self) {
        // SAFETY: `self` owns a live context and nothing uses it after drop.
        unsafe { EVP_PKEY_CTX_free(self.as_ptr()) };
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;

    commonware_conformance::conformance_tests! {
        CodecConformance<EncapsulationKey>,
        CodecConformance<Ciphertext>,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::kem::{
        Ciphertext as AwsCiphertext, DecapsulationKey as AwsDecapsulationKey,
        EncapsulationKey as AwsEncapsulationKey, ML_KEM_768,
    };
    use commonware_codec::DecodeExt;
    use commonware_formatting::from_hex;
    use commonware_utils::{TestRng, test_rng};
    use rand_core::Rng as _;

    // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
    // ML-KEM-768 group (tgId 2), tcId 26 and 27, as `d:z:ek:dk`.
    const KEY_GEN_VECTORS: &str = include_str!("test_vectors/key_gen.txt");

    // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
    // ML-KEM-768 encapsulation group (tgId 2), tcId 26 and 27, as `ek:dk:m:c:k`.
    const ENCAPSULATE_VECTORS: &str = include_str!("test_vectors/encapsulate.txt");

    // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
    // ML-KEM-768 decapsulation group (tgId 5), tcId 86 (valid) and 87 (modified ciphertext), as
    // `dk:c:k`.
    const DECAPSULATE_VECTORS: &str = include_str!("test_vectors/decapsulate.txt");

    /// Decodes the colon-separated hex fields of a vector line.
    fn fields<const N: usize>(line: &str) -> [Vec<u8>; N] {
        let fields: Vec<_> = line
            .split(':')
            .map(|field| from_hex(field).unwrap())
            .collect();
        fields.try_into().unwrap()
    }

    /// Returns the decapsulation key of `bytes`.
    fn decapsulation_key(bytes: Vec<u8>) -> DecapsulationKey {
        DecapsulationKey(Zeroizing::new(bytes.into_boxed_slice()))
    }

    /// Runs one exchange from the RNG stream `seed` and returns every output.
    fn exchange(
        seed: u64,
    ) -> (
        Vec<u8>,
        EncapsulationKey,
        Ciphertext,
        [u8; SHARED_SECRET_LENGTH],
    ) {
        let mut rng = TestRng::new(seed);
        let (dk, ek) = MlKem768.generate(&mut rng);
        let (ct, shared) = MlKem768.encapsulate(&mut rng, &ek).unwrap();
        (dk.0.to_vec(), ek, ct, shared.expose(|shared| *shared))
    }

    /// Checks that decapsulation recovers the encapsulated secret.
    #[test]
    fn roundtrip() {
        let mut rng = test_rng();
        let (dk, ek) = MlKem768.generate(&mut rng);
        let (ct, sent) = MlKem768.encapsulate(&mut rng, &ek).unwrap();
        let received = MlKem768.decapsulate(dk, &ct).unwrap();
        sent.expose(|sent| received.expose(|received| assert_eq!(sent, received)));
    }

    /// Checks that every output comes from the RNG alone. The same stream reproduces every byte,
    /// another stream changes every output, and the bytes drawn are `d || z` followed by `m`.
    #[test]
    fn deterministic() {
        // The same stream reproduces the exchange
        let first = exchange(1);
        assert_eq!(first, exchange(1));

        // Another stream changes every output
        let other = exchange(2);
        assert_ne!(first.0, other.0);
        assert_ne!(first.1, other.1);
        assert_ne!(first.2, other.2);
        assert_ne!(first.3, other.3);

        // The stream supplies the FIPS 203 seeds in order
        let mut rng = TestRng::new(1);
        let mut key_seed = [0u8; KEY_SEED_LENGTH];
        rng.fill_bytes(&mut key_seed);
        let mut encapsulation_seed = [0u8; ENCAPSULATION_SEED_LENGTH];
        rng.fill_bytes(&mut encapsulation_seed);
        let (dk, ek) = generate_from_seed(&key_seed);
        let (ct, shared) = encapsulate_from_seed(&ek, &encapsulation_seed).unwrap();
        assert_eq!(
            (dk.0.to_vec(), ek, ct, shared.expose(|shared| *shared)),
            first
        );
    }

    /// Checks that a modified ciphertext decapsulates to an unrelated secret instead of failing.
    #[test]
    fn implicit_rejection() {
        let mut rng = test_rng();
        let (dk, ek) = MlKem768.generate(&mut rng);
        let (ct, sent) = MlKem768.encapsulate(&mut rng, &ek).unwrap();
        let mut modified: [u8; CIPHERTEXT_LENGTH] = ct.into();
        modified[0] ^= 1;
        let received = MlKem768
            .decapsulate(dk, &Ciphertext::from(modified))
            .unwrap();
        sent.expose(|sent| received.expose(|received| assert_ne!(sent, received)));
    }

    /// Checks that encapsulation rejects a key whose coefficients are not reduced modulo q, as the
    /// FIPS 203 modulus check requires. Every 12 bit coefficient of an all-ones key is 4095.
    #[test]
    fn rejects_unreduced_key() {
        let ek = EncapsulationKey::from([0xFF; ENCAPSULATION_KEY_LENGTH]);
        assert!(MlKem768.encapsulate(test_rng(), &ek).is_none());
    }

    /// Checks that aws-lc's randomized ML-KEM-768 interoperates with [MlKem768] in both directions.
    #[test]
    fn interop_with_aws_lc() {
        let mut rng = test_rng();

        // aws-lc encapsulates to a key pair from this module, and both implementations decapsulate
        let (dk, ek) = MlKem768.generate(&mut rng);
        let (ct, expected) = AwsEncapsulationKey::new(&ML_KEM_768, &ek)
            .unwrap()
            .encapsulate()
            .unwrap();
        let aws_dk = AwsDecapsulationKey::new(&ML_KEM_768, &dk.0).unwrap();
        let shared = aws_dk
            .decapsulate(AwsCiphertext::from(ct.as_ref()))
            .unwrap();
        assert_eq!(shared.as_ref(), expected.as_ref());
        let ct = Ciphertext::decode(ct.as_ref().to_vec()).unwrap();
        let shared = MlKem768.decapsulate(dk, &ct).unwrap();
        shared.expose(|shared| assert_eq!(shared.as_slice(), expected.as_ref()));

        // This module encapsulates to a key pair from aws-lc, and aws-lc decapsulates
        let aws_dk = AwsDecapsulationKey::generate(&ML_KEM_768).unwrap();
        let aws_ek = aws_dk.encapsulation_key().unwrap().key_bytes().unwrap();
        let ek = EncapsulationKey::decode(aws_ek.as_ref().to_vec()).unwrap();
        let (ct, sent) = MlKem768.encapsulate(&mut rng, &ek).unwrap();
        let received = aws_dk
            .decapsulate(AwsCiphertext::from(ct.as_ref()))
            .unwrap();
        sent.expose(|sent| assert_eq!(sent.as_slice(), received.as_ref()));
    }

    /// Checks key generation from `d || z` against NIST ACVP vectors.
    #[test]
    fn acvp_key_gen() {
        for line in KEY_GEN_VECTORS.lines() {
            let [d, z, ek, dk] = fields(line);
            let seed: [u8; KEY_SEED_LENGTH] = [d, z].concat().try_into().unwrap();
            let (computed_dk, computed_ek) = generate_from_seed(&seed);
            assert_eq!(computed_ek.as_ref(), ek.as_slice());
            assert_eq!(&computed_dk.0[..], dk.as_slice());
        }
    }

    /// Checks encapsulation with `m` against NIST ACVP vectors, and that decapsulation recovers
    /// each secret.
    #[test]
    fn acvp_encapsulate() {
        for line in ENCAPSULATE_VECTORS.lines() {
            let [ek, dk, m, c, k] = fields(line);

            // Encapsulation yields the expected ciphertext and secret
            let ek = EncapsulationKey::decode(ek).unwrap();
            let (ct, shared) = encapsulate_from_seed(&ek, &m.try_into().unwrap()).unwrap();
            assert_eq!(ct.as_ref(), c.as_slice());
            shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));

            // Decapsulation recovers the secret
            let shared = MlKem768.decapsulate(decapsulation_key(dk), &ct).unwrap();
            shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));
        }
    }

    /// Checks decapsulation against NIST ACVP vectors, including the implicit rejection secret of
    /// a modified ciphertext.
    #[test]
    fn acvp_decapsulate() {
        for line in DECAPSULATE_VECTORS.lines() {
            let [dk, c, k] = fields(line);
            let ct = Ciphertext::decode(c).unwrap();
            let shared = MlKem768.decapsulate(decapsulation_key(dk), &ct).unwrap();
            shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));
        }
    }
}
