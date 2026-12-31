//! aws-lc implementation of FIPS 203.
//!
//! Key generation and encapsulation call aws-lc's derandomized functions, which take the seeds of
//! FIPS 203 as arguments.

use crate::{
    MlKem512, MlKem768, MlKem1024,
    scheme::{ENCAPSULATION_SEED_LENGTH, KEY_SEED_LENGTH, SHARED_SECRET_LENGTH, private::Backend},
};
use aws_lc_sys::{
    EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params, EVP_PKEY_CTX_new,
    EVP_PKEY_CTX_new_id, EVP_PKEY_KEM, EVP_PKEY_decapsulate, EVP_PKEY_encapsulate_deterministic,
    EVP_PKEY_free, EVP_PKEY_get_raw_private_key, EVP_PKEY_get_raw_public_key,
    EVP_PKEY_kem_new_raw_public_key, EVP_PKEY_kem_new_raw_secret_key,
    EVP_PKEY_keygen_deterministic, EVP_PKEY_keygen_init, NID_MLKEM512, NID_MLKEM768, NID_MLKEM1024,
};
use commonware_cryptography::{
    Secret,
    secret::{Scrub, Stack},
};
use core::{
    ffi::c_int,
    ptr::{self, NonNull},
};
use zeroize::Zeroizing;

/// The implementation of FIPS 203 in aws-lc.
pub struct AwsLc;

/// Derives the key pair of the parameter set `nid` from the FIPS 203 seed `d || z`. Writes the
/// encapsulation key to `ek` and returns the decapsulation key `dk`, of `dk_len` bytes.
fn generate(
    _scrub: Scrub<'_>,
    nid: c_int,
    dk_len: usize,
    seed: &[u8; KEY_SEED_LENGTH],
    ek: &mut [u8],
) -> Zeroizing<Box<[u8]>> {
    // Configure a context for key generation of the parameter set.
    // SAFETY: A null engine selects the built-in implementation. The result is an owned
    // context or null.
    let raw = unsafe { EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, ptr::null_mut()) };
    let ctx = PkeyCtx::new(raw).expect("aws-lc must allocate a KEM context");

    // SAFETY: `ctx` is a live KEM context.
    let configured = unsafe {
        EVP_PKEY_CTX_kem_set_params(ctx.as_ptr(), nid) == 1
            && EVP_PKEY_keygen_init(ctx.as_ptr()) == 1
    };
    assert!(configured, "aws-lc must configure ML-KEM key generation");

    // Expand the seed into a key pair.
    let mut raw = ptr::null_mut();
    let mut seed_len = seed.len();
    // SAFETY: `ctx` is a live key generation context, `raw` is a null pointer that receives an
    // owned key, and `seed` holds `seed_len` readable bytes. aws-lc frees the key and resets
    // `raw` to null on failure.
    let ok = unsafe {
        EVP_PKEY_keygen_deterministic(ctx.as_ptr(), &mut raw, seed.as_ptr(), &mut seed_len)
    };
    let pkey = Pkey::new(raw);
    assert_eq!(ok, 1, "aws-lc must derive an ML-KEM key pair");
    let pkey = pkey.expect("aws-lc must return the derived key pair");

    // Export both keys.
    let mut dk = Zeroizing::new(vec![0u8; dk_len].into_boxed_slice());
    let mut exported_dk_len = dk.len();
    let mut ek_len = ek.len();
    // SAFETY: `pkey` is a live key, and each buffer holds as many writable bytes as its length
    // says. aws-lc writes at most that many and keeps no pointer to either buffer.
    let exported = unsafe {
        EVP_PKEY_get_raw_private_key(pkey.as_ptr(), dk.as_mut_ptr(), &mut exported_dk_len) == 1
            && EVP_PKEY_get_raw_public_key(pkey.as_ptr(), ek.as_mut_ptr(), &mut ek_len) == 1
    };
    assert!(
        exported && exported_dk_len == dk_len && ek_len == ek.len(),
        "aws-lc must export an ML-KEM key pair of the parameter set's sizes"
    );
    dk
}

/// Encapsulates a shared secret to `ek` with the FIPS 203 seed `m` and writes the ciphertext to
/// `ct`, or returns `None` if aws-lc rejects the key.
fn encapsulate(
    scrub: Scrub<'_>,
    nid: c_int,
    ek: &[u8],
    seed: &[u8; ENCAPSULATION_SEED_LENGTH],
    ct: &mut [u8],
) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
    // Import the encapsulation key.
    // SAFETY: `ek` holds `ek.len()` readable bytes, and aws-lc copies them. The result is an
    // owned key or null.
    let raw = unsafe { EVP_PKEY_kem_new_raw_public_key(nid, ek.as_ptr(), ek.len()) };
    let pkey = Pkey::new(raw)?;
    let ctx = pkey.context()?;

    // Encapsulate. aws-lc first applies the FIPS 203 modulus check to the key.
    let mut ct_len = ct.len();
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
    let mut shared_len = shared.len();
    let mut seed_len = seed.len();
    // SAFETY: `ctx` is a live context for an encapsulation key, `ct` and `shared` hold as many
    // writable bytes as their lengths say, and `seed` holds `seed_len` readable bytes. aws-lc
    // keeps no pointer to any buffer.
    let ok = unsafe {
        EVP_PKEY_encapsulate_deterministic(
            ctx.as_ptr(),
            ct.as_mut_ptr(),
            &mut ct_len,
            shared.as_mut_ptr(),
            &mut shared_len,
            seed.as_ptr(),
            &mut seed_len,
        )
    };
    if ok != 1 || ct_len != ct.len() || shared_len != SHARED_SECRET_LENGTH {
        return None;
    }
    Some(Secret::new(scrub, *shared))
}

/// Decapsulates `ct` with the FIPS 203 decapsulation key `dk`, or returns `None` if aws-lc
/// rejects the key or the ciphertext.
fn decapsulate(
    scrub: Scrub<'_>,
    nid: c_int,
    dk: &[u8],
    ct: &[u8],
) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
    // Import the decapsulation key.
    // SAFETY: `dk` holds `dk.len()` readable bytes, and aws-lc copies them. The result is an
    // owned key or null.
    let raw = unsafe { EVP_PKEY_kem_new_raw_secret_key(nid, dk.as_ptr(), dk.len()) };
    let pkey = Pkey::new(raw)?;
    let ctx = pkey.context()?;

    // Decapsulate. A valid decapsulation key yields a secret for any well-sized ciphertext.
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
    let mut shared_len = shared.len();
    // SAFETY: `ctx` is a live context for a decapsulation key, `shared` holds `shared_len`
    // writable bytes, and `ct` holds `ct.len()` readable bytes. aws-lc keeps no pointer to either
    // buffer.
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
    Some(Secret::new(scrub, *shared))
}

/// Implements [Backend] for [AwsLc] and the parameter set `$variant`, which aws-lc identifies as
/// `$nid` and whose decapsulation key `dk` holds `$dk_len` bytes. The last argument gives the KiB
/// of stack that each operation clears.
macro_rules! impl_backend {
    (
        $variant:ty, $nid:expr, $dk_len:literal,
        [$generate:literal, $encapsulate:literal, $decapsulate:literal]
    ) => {
        impl Backend<$variant> for AwsLc {
            type DecapsulationKey = Zeroizing<Box<[u8]>>;

            const GENERATE: Stack = Stack::bytes::<{ $generate << 10 }>();
            const ENCAPSULATE: Stack = Stack::bytes::<{ $encapsulate << 10 }>();
            const DECAPSULATE: Stack = Stack::bytes::<{ $decapsulate << 10 }>();

            fn generate(
                scrub: Scrub<'_>,
                seed: &[u8; KEY_SEED_LENGTH],
                ek: &mut [u8],
            ) -> Self::DecapsulationKey {
                generate(scrub, $nid, $dk_len, seed, ek)
            }

            fn encapsulate(
                scrub: Scrub<'_>,
                ek: &[u8],
                seed: &[u8; ENCAPSULATION_SEED_LENGTH],
                ct: &mut [u8],
            ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
                encapsulate(scrub, $nid, ek, seed, ct)
            }

            fn decapsulate(
                scrub: Scrub<'_>,
                dk: Self::DecapsulationKey,
                ct: &[u8],
            ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
                decapsulate(scrub, $nid, &dk, ct)
            }

            #[cfg(feature = "fuzz")]
            fn public(_: &Self::DecapsulationKey) -> Vec<Vec<u8>> {
                Vec::new()
            }

            #[cfg(test)]
            fn decode(dk: &[u8]) -> Self::DecapsulationKey {
                Zeroizing::new(dk.into())
            }

            #[cfg(test)]
            fn encode(dk: &Self::DecapsulationKey) -> Vec<u8> {
                dk.to_vec()
            }
        }
    };
}

impl_backend!(MlKem512, NID_MLKEM512, 1632, [18, 23, 26]);
impl_backend!(MlKem768, NID_MLKEM768, 2400, [25, 30, 33]);
impl_backend!(MlKem1024, NID_MLKEM1024, 3168, [32, 39, 44]);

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

    /// Returns a context for operations with this key, or `None` if aws-lc fails to allocate
    /// one.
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
