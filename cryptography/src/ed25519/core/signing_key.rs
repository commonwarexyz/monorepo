use super::{Signature, VerificationKey, VerificationKeyBytes};
use crate::{Secret, secret::WipeOnDrop};
use core::convert::Infallible;
use curve25519_dalek::{constants, edwards::EdwardsPoint, scalar::Scalar};
use rand_core::CryptoRng;
use sha2::{
    Digest, Sha512,
    digest::block_api::{Buffer, CoreProxy},
};
use zeroize::{Zeroize, optimization_barrier};

/// An Ed25519 signing key.
///
/// This is also called a secret key by other implementations.
///
/// It does not wipe itself, so the constructors build it in a [Secret].
#[derive(Clone)]
pub struct SigningKey {
    seed: [u8; 32],
    s: Scalar,
    prefix: [u8; 32],
    vk: VerificationKey,
}

/// Working values of a key expansion.
struct ExpandScratch {
    hasher: Sha512,
    digest: [u8; 64],
    /// `A` in projective coordinates, which depend on the private scalar beyond the point itself.
    point: EdwardsPoint,
}

impl ExpandScratch {
    fn new() -> Self {
        Self {
            hasher: blank_hasher(),
            digest: [0; 64],
            point: EdwardsPoint::default(),
        }
    }
}

impl Zeroize for ExpandScratch {
    fn zeroize(&mut self) {
        *self = Self::new();
        optimization_barrier(self);
    }
}

/// Working values of a signature.
struct SignScratch {
    /// Absorbs the prefix and the message, so its state gives the nonce, and then the challenge.
    hasher: Sha512,
    digest: [u8; 64],
    nonce: Scalar,
    /// A hash of the message, which can be secret.
    challenge: Scalar,
    /// `R` in projective coordinates, which depend on the nonce beyond the point itself.
    point: EdwardsPoint,
    /// The product of the challenge and the private scalar.
    product: Scalar,
}

impl SignScratch {
    fn new() -> Self {
        Self {
            hasher: blank_hasher(),
            digest: [0; 64],
            nonce: Scalar::ZERO,
            challenge: Scalar::ZERO,
            point: EdwardsPoint::default(),
            product: Scalar::ZERO,
        }
    }
}

impl Zeroize for SignScratch {
    fn zeroize(&mut self) {
        *self = Self::new();
        optimization_barrier(self);
    }
}

/// Returns an empty hasher that sets every byte when it replaces another one.
///
/// The block of `Sha512::new` is uninitialized, so an assignment of it can leave the input of the
/// old hasher in place. Neither the hasher nor a reset clears it, unless a crate in the build
/// enables the `zeroize` feature of `sha2`.
fn blank_hasher() -> Sha512 {
    let mut block = Buffer::<<Sha512 as CoreProxy>::Core>::default();
    block.set(Default::default(), 0);
    Sha512::compose(Default::default(), block)
}

impl SigningKey {
    /// Generate a new signing key.
    pub fn new(mut rng: impl CryptoRng) -> Secret<Self> {
        let Ok(key) = Self::try_from_seed(|seed| {
            rng.fill_bytes(seed);
            Ok::<_, Infallible>(())
        });
        key
    }

    /// Expands the seed that `fill` writes into a signing key.
    pub fn try_from_seed<E>(
        fill: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
    ) -> Result<Secret<Self>, E> {
        let mut key = Secret::new(Self {
            seed: [0; 32],
            s: Scalar::ZERO,
            prefix: [0; 32],
            vk: VerificationKey {
                minus_A: EdwardsPoint::default(),
                A_bytes: VerificationKeyBytes([0; 32]),
            },
        });
        key.expose_mut(|key| {
            fill(&mut key.seed)?;
            key.expand(&mut ExpandScratch::new());
            Ok(())
        })?;
        Ok(key)
    }

    /// Derives every other field from the seed, with working values in `scratch` that are wiped on
    /// return and unwind.
    fn expand(&mut self, scratch: &mut ExpandScratch) {
        let mut scratch = WipeOnDrop::new(scratch);
        let scratch = &mut *scratch;

        // Expand the seed to a 64-byte array with SHA512.
        scratch.hasher.update(self.seed.as_slice());
        Digest::finalize_into_reset(&mut scratch.hasher, (&mut scratch.digest).into());

        // Cache the high half and leave the low half as a wide integer.
        self.prefix.copy_from_slice(&scratch.digest[32..]);
        scratch.digest[32..].fill(0);

        // Scalar-scalar arithmetic in `sign` requires the reduced representation.
        scratch.digest[0] &= 248;
        scratch.digest[31] &= 127;
        scratch.digest[31] |= 64;
        self.s = Scalar::from_bytes_mod_order_wide(&scratch.digest);

        // Compute the public key as A = [s]B.
        scratch.point = &self.s * constants::ED25519_BASEPOINT_TABLE;
        let encoded = scratch.point.compress().to_bytes();

        // The public key is copied freely, so it holds the point that its encoding gives and not
        // the coordinates of the multiplication.
        self.vk = VerificationKey::try_from(encoded).expect("a multiple of B is a valid key");
    }

    /// View the byte encoding of the signing key.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Obtain the verification key associated with this signing key.
    pub const fn verification_key(&self) -> VerificationKey {
        self.vk
    }

    /// Create a signature on the concatenation of `parts` using this key.
    pub fn sign(&self, parts: &[&[u8]]) -> Signature {
        self.sign_with(&mut SignScratch::new(), parts)
    }

    /// Signs with working values in `scratch`, and wipes them on return and unwind.
    #[allow(non_snake_case)]
    #[allow(
        clippy::op_ref,
        reason = "a reference makes no copy of a secret scalar"
    )]
    fn sign_with(&self, scratch: &mut SignScratch, parts: &[&[u8]]) -> Signature {
        let mut scratch = WipeOnDrop::new(scratch);
        let scratch = &mut *scratch;
        scratch.hasher.update(self.prefix.as_slice());
        for part in parts {
            scratch.hasher.update(part);
        }
        Digest::finalize_into_reset(&mut scratch.hasher, (&mut scratch.digest).into());
        scratch.nonce = Scalar::from_bytes_mod_order_wide(&scratch.digest);

        scratch.point = &scratch.nonce * constants::ED25519_BASEPOINT_TABLE;
        let R_bytes = scratch.point.compress().to_bytes();

        scratch.hasher.update(R_bytes);
        scratch.hasher.update(self.vk.A_bytes.0);
        for part in parts {
            scratch.hasher.update(part);
        }
        Digest::finalize_into_reset(&mut scratch.hasher, (&mut scratch.digest).into());
        scratch.challenge = Scalar::from_bytes_mod_order_wide(&scratch.digest);

        scratch.product = &scratch.challenge * &self.s;
        let s_bytes = (&scratch.nonce + &scratch.product).to_bytes();

        Signature { R_bytes, s_bytes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_macros::test_group;
    use commonware_utils::test_rng;

    /// Returns every byte of a hasher.
    ///
    /// # Safety
    ///
    /// The block of the hasher must be initialized, as in a hasher that [blank_hasher] returned.
    unsafe fn hasher_bytes(hasher: &Sha512) -> [u8; size_of::<Sha512>()] {
        const { assert!(size_of::<Sha512>() == 64 + 16 + 128, "no padding") }
        // SAFETY: The state, the length and the block fill the hasher. The caller guarantees that
        // the block is initialized.
        unsafe { core::mem::transmute_copy(hasher) }
    }

    /// Returns the coordinates of a point, which can differ between equal points.
    fn point_bytes(point: &EdwardsPoint) -> [u8; 160] {
        // SAFETY: The four coordinates of 40 bytes each fill the point, and all are initialized.
        unsafe { core::mem::transmute(*point) }
    }

    /// The first block of input stays in a hasher until something overwrites it.
    #[test_group("miri")]
    #[test]
    fn blank_hasher_replaces_every_byte() {
        let mut hasher = blank_hasher();
        hasher.update([7; 100]);
        // SAFETY: Both hashers started as a blank one.
        unsafe { assert_ne!(hasher_bytes(&hasher), hasher_bytes(&blank_hasher())) };
        hasher = blank_hasher();
        // SAFETY: Both hashers are blank.
        unsafe { assert_eq!(hasher_bytes(&hasher), hasher_bytes(&blank_hasher())) };

        // It hashes like any new hasher.
        hasher.update(b"message");
        assert_eq!(hasher.finalize(), Sha512::digest(b"message"));
    }

    #[test_group("miri")]
    #[test]
    fn points_show_their_coordinates() {
        let blank = point_bytes(&EdwardsPoint::default());
        assert_ne!(point_bytes(&constants::ED25519_BASEPOINT_POINT), blank);
    }

    #[test]
    fn expansion_wipes_its_working_values() {
        let expected = SigningKey::new(test_rng());
        let mut scratch = ExpandScratch {
            hasher: blank_hasher(),
            digest: [1; 64],
            point: constants::ED25519_BASEPOINT_POINT,
        };
        SigningKey::new(test_rng()).expose_mut(|key| {
            key.prefix = [0; 32];
            key.expand(&mut scratch);
            expected.expose(|expected| assert_eq!(key.prefix, expected.prefix));
        });

        let blank = ExpandScratch::new();
        // SAFETY: Both hashers started as a blank one.
        unsafe { assert_eq!(hasher_bytes(&scratch.hasher), hasher_bytes(&blank.hasher)) };
        assert_eq!(scratch.digest, [0; 64]);
        assert_eq!(point_bytes(&scratch.point), point_bytes(&blank.point));
    }

    #[test]
    fn signing_wipes_its_working_values() {
        let mut scratch = SignScratch {
            hasher: blank_hasher(),
            digest: [1; 64],
            nonce: Scalar::ONE,
            challenge: Scalar::ONE,
            point: constants::ED25519_BASEPOINT_POINT,
            product: Scalar::ONE,
        };
        SigningKey::new(test_rng()).expose(|key| {
            let signature = key.sign_with(&mut scratch, &[b"mess", b"age"]);
            assert_eq!(signature.to_bytes(), key.sign(&[b"message"]).to_bytes());
            assert!(key.vk.verify(&signature, &[b"message"]).is_ok());
        });

        let blank = SignScratch::new();
        // SAFETY: Both hashers started as a blank one.
        unsafe { assert_eq!(hasher_bytes(&scratch.hasher), hasher_bytes(&blank.hasher)) };
        assert_eq!(scratch.digest, [0; 64]);
        for scalar in [scratch.nonce, scratch.challenge, scratch.product] {
            assert_eq!(scalar, Scalar::ZERO);
        }
        assert_eq!(point_bytes(&scratch.point), point_bytes(&blank.point));
    }
}
