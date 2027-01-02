//! Ed25519 signing keys, signatures, and verification.
//!
//! # Validation criteria (ZIP215)
//!
//! Signature validation follows [ZIP215], the criteria that make Ed25519 safe for consensus:
//!
//! - The point encodings of the verifying key `A` and the signature component `R` are accepted
//!   even when non-canonical (a `y` coordinate at or above `p`, or a negative-zero `x`), as long
//!   as they decode to a curve point. The criteria accept points of any order.
//! - The scalar component `s` must be canonical (`s < L`), ruling out signature malleability.
//! - The verification equation is cofactored: `[8](s*B - R - H(R || A || M)*A) == identity`.
//!
//! [`VerifyingKey`] decoding rejects an `A` that is not a curve point, so every [`VerifyingKey`]
//! holds a curve point. [`Signature`] decoding accepts any 64 bytes, and verification rejects an
//! `R` that is not a curve point or a non-canonical `s`.
//!
//! [`VerifyingKey::verify`] and [`VerifyingKey::verify_batch`] apply the same criteria.
//! A non-empty batch of at most `u32::MAX` signatures is always accepted when every signature
//! verifies individually. Because batch verification checks a randomized linear combination, an
//! invalid batch may be accepted with probability about `2^-128`, provided each verification
//! call draws a fresh seed from an RNG unpredictable to whoever assembled the batch. See
//! [this post] for why these criteria matter.
//!
//! [this post]: https://hdevalence.ca/blog/2020-10-04-its-25519am
//! [ZIP215]: https://zips.z.cash/zip-0215

mod core;
#[cfg(any(test, feature = "arbitrary"))]
mod zip215;

use self::core::{Scalar, SecretArithmetic};
use crate::curve::{G, GAffine};
use ::core::{
    fmt::{self, Debug, Display},
    hash::{Hash, Hasher},
    ops::Deref,
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize as _, FixedSize, Read, Write, util::at_least_items, varint::MAX_U32_VARINT_SIZE,
};
#[cfg(feature = "arbitrary")]
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::{
    BatchEntry, BatchVerifier, Secret, Signer, Verifier, secret::WipeOnDrop,
};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span};
use rand_core::CryptoRng;
use sha2::{
    Digest, Sha512,
    digest::block_api::{Buffer, CoreProxy},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing, optimization_barrier};
#[cfg(any(test, feature = "arbitrary"))]
pub(crate) use zip215::ZIP215_POINTS;

/// An Ed25519 signing key.
///
/// Secret material is wiped when the key is dropped.
/// Serialization writes the raw secret seed, so callers must protect the encoded bytes as
/// secret key material.
#[derive(Clone)]
pub struct SigningKey {
    secret: Secret<Expanded>,
    /// The verifying key derived from the secret scalar.
    verifying_key: VerifyingKey,
}

impl ZeroizeOnDrop for SigningKey {}

/// The secret part of a [`SigningKey`].
#[derive(Clone)]
struct Expanded {
    /// When serializing, we want to just write the seed, so we keep it around.
    seed: [u8; 32],
    /// The private prefix we use to derive a deterministic nonce for each message.
    prefix: [u8; 32],
    /// The pruned secret scalar, reduced modulo the basepoint order.
    scalar: Scalar,
}

/// Working values of a key expansion or a signature.
struct Scratch {
    hasher: Sha512,
    digest: [u8; 64],
    /// The scalar that multiplies the basepoint.
    bytes: [u8; 32],
    /// The product in projective coordinates, which depend on the scalar beyond the point itself.
    point: G,
    nonce: Scalar,
    /// A hash of the message, which can be secret.
    challenge: Scalar,
    /// The product of the challenge and the secret scalar.
    product: Scalar,
    arithmetic: SecretArithmetic,
}

impl Scratch {
    fn new() -> Self {
        Self {
            hasher: blank_hasher(),
            digest: [0; 64],
            bytes: [0; 32],
            point: G::IDENTITY,
            nonce: Scalar::ZERO,
            challenge: Scalar::ZERO,
            product: Scalar::ZERO,
            arithmetic: SecretArithmetic::ZERO,
        }
    }
}

impl Zeroize for Scratch {
    fn zeroize(&mut self) {
        *self = Self::new();
        optimization_barrier(self);
    }
}

/// Returns an empty hasher that sets every byte when it replaces another one.
///
/// The block of `Sha512::new` is uninitialized, so an assignment of it can leave the input of the
/// old hasher in place. The hasher has no destructor that clears it.
fn blank_hasher() -> Sha512 {
    let mut block = Buffer::<<Sha512 as CoreProxy>::Core>::default();
    block.set(Default::default(), 0);
    Sha512::compose(Default::default(), block)
}

/// Calls `f` with the parts of [`commonware_utils::union_unique`].
///
/// A message can be secret, so a hasher takes the parts one by one instead of a copy that joins them.
#[inline]
fn with_parts<R>(namespace: &[u8], message: &[u8], f: impl FnOnce(&[&[u8]]) -> R) -> R {
    let mut length = [0; MAX_U32_VARINT_SIZE];
    namespace.len().write(&mut &mut length[..]);
    f(&[&length[..namespace.len().encode_size()], namespace, message])
}

impl SigningKey {
    fn from_seed(seed: &[u8; 32]) -> Self {
        let mut secret = Secret::new(Expanded {
            seed: [0; 32],
            prefix: [0; 32],
            scalar: Scalar::ZERO,
        });
        let point = secret.expose_mut(|secret| secret.expand(seed, &mut Scratch::new()));
        Self {
            secret,
            verifying_key: VerifyingKey {
                bytes: core::VerifyingKeyBytes::new(point.compress()),
                point,
            },
        }
    }

    /// Signs the concatenation of `parts`.
    fn sign_parts(&self, parts: &[&[u8]]) -> Signature {
        self.secret
            .expose(|secret| secret.sign(&self.verifying_key, parts, &mut Scratch::new()))
    }

    /// The verifying key associated with this signing key.
    ///
    /// Signatures produced by this signing key can be verified using this public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key.clone()
    }

    /// Signs a namespaced message using deterministic Ed25519.
    ///
    /// The namespace is committed to the signature to prevent its reuse in another context.
    /// Signing is deterministic per [RFC 8032]: the nonce is derived from the key and the
    /// message, so signing the same message twice yields the same signature and no randomness
    /// is consumed.
    ///
    /// # Panics
    ///
    /// Panics if `namespace` is longer than `u32::MAX` bytes.
    ///
    /// [RFC 8032]: https://www.rfc-editor.org/rfc/rfc8032
    pub fn sign(&self, namespace: &[u8], msg: &[u8]) -> Signature {
        with_parts(namespace, msg, |parts| self.sign_parts(parts))
    }

    /// Signs an unframed message for raw Ed25519 test-vector checks.
    #[cfg(test)]
    pub(crate) fn sign_raw(&self, msg: &[u8]) -> Signature {
        self.sign_parts(&[msg])
    }
}

impl Expanded {
    /// Derives every field from `seed`, and wipes `scratch` on return and unwind. Returns the point
    /// of the verifying key.
    fn expand(&mut self, seed: &[u8; 32], scratch: &mut Scratch) -> GAffine {
        let mut scratch = WipeOnDrop::new(scratch);
        let scratch = &mut *scratch;

        // Following: https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5.
        // The first half becomes our secret scalar material, while the second half
        // is the private prefix we use to derive deterministic nonces.
        self.seed.copy_from_slice(seed);
        scratch.hasher.update(seed);
        Digest::finalize_into_reset(&mut scratch.hasher, (&mut scratch.digest).into());
        let (low, high) = scratch.digest.split_at_mut(32);
        self.prefix.copy_from_slice(high);

        // We want the integer represented by these little-endian bytes to be a
        // multiple of the curve's cofactor, 8, so we "clamp" it by zeroing its
        // three least-significant bits. This is part of Ed25519 key derivation too,
        // not just key exchange.
        low[0] &= 0b1111_1000;
        // We also want the scalar to fit in 255 bits, so we unset bit 255. This
        // doesn't put it below L; scalar-field arithmetic still has to reduce it
        // modulo L.
        low[31] &= 0b0111_1111;
        // The RFC also requires us to set bit 254, giving the scalar a fixed 255-bit
        // length. Among other things, this forces scalar-multiplication implementations
        // that start at the highest set bit to use the same number of iterations. It
        // doesn't make a variable-time implementation safe by itself.
        low[31] |= 0b0100_0000;
        scratch.bytes.copy_from_slice(low);
        high.fill(0);
        self.scalar = scratch.arithmetic.reduce_bytes(&scratch.digest);

        G::mul_base_secret(&scratch.bytes, &mut scratch.point);
        scratch.point.to_affine()
    }

    /// Signs the concatenation of `parts` for `verifying_key`, and wipes `scratch` on return and
    /// unwind.
    fn sign(
        &self,
        verifying_key: &VerifyingKey,
        parts: &[&[u8]],
        scratch: &mut Scratch,
    ) -> Signature {
        let mut scratch = WipeOnDrop::new(scratch);
        let scratch = &mut *scratch;

        scratch.hasher.update(self.prefix.as_slice());
        for part in parts {
            scratch.hasher.update(part);
        }
        Digest::finalize_into_reset(&mut scratch.hasher, (&mut scratch.digest).into());
        scratch.nonce = scratch.arithmetic.reduce_bytes(&scratch.digest);
        scratch.nonce.write_bytes(&mut scratch.bytes);
        G::mul_base_secret(&scratch.bytes, &mut scratch.point);
        let r_bytes = scratch.point.compress();

        scratch.hasher.update(r_bytes);
        scratch.hasher.update(verifying_key.bytes.as_bytes());
        for part in parts {
            scratch.hasher.update(part);
        }
        Digest::finalize_into_reset(&mut scratch.hasher, (&mut scratch.digest).into());
        scratch.challenge = scratch.arithmetic.reduce_bytes(&scratch.digest);
        scratch.product = scratch
            .arithmetic
            .mul_mod_l(&scratch.challenge, &self.scalar);
        let s = scratch
            .arithmetic
            .add_mod_l(&scratch.nonce, &scratch.product);

        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&r_bytes);
        bytes[32..].copy_from_slice(&s.to_bytes());
        Signature { bytes }
    }
}

impl commonware_cryptography::PrivateKey for SigningKey {}

impl Signer for SigningKey {
    type Signature = Signature;
    type PublicKey = VerifyingKey;

    fn public_key(&self) -> VerifyingKey {
        self.verifying_key()
    }

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Signature {
        Self::sign(self, namespace, msg)
    }
}

impl Random for SigningKey {
    fn random(mut rng: impl rand_core::CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }
}

impl Write for SigningKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.secret.expose(|secret| secret.seed.write(buf));
    }
}

impl FixedSize for SigningKey {
    const SIZE: usize = 32;
}

impl Read for SigningKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let mut seed = Zeroizing::new([0u8; Self::SIZE]);
        buf.try_copy_to_slice(&mut seed[..])
            .map_err(|_| commonware_codec::Error::EndOfBuffer)?;
        Ok(Self::from_seed(&seed))
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for SigningKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut seed = Zeroizing::new([0u8; Self::SIZE]);
        u.fill_buffer(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }
}

/// A public key used to check signatures.
///
/// Decoding accepts exactly the encodings of curve points and rejects every other 32 bytes. The
/// accepted encodings include non-canonical ones (a `y` coordinate at or above `p`, or a
/// negative-zero `x`) and points of any order.
/// Equality, ordering, and hashing use the original encoding: distinct encodings of the same
/// point are distinct keys, and verification hashes the received bytes as required by ZIP215.
#[derive(Clone)]
pub struct VerifyingKey {
    /// The encoding as received.
    bytes: core::VerifyingKeyBytes,
    /// The point `bytes` encodes, in affine coordinates.
    ///
    /// The projective coordinates of a secret scalar multiplication depend on the scalar beyond
    /// the point itself, and this type is copied freely and never zeroized, so a cached point must
    /// carry only the point.
    point: GAffine,
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for VerifyingKey {}

impl PartialOrd for VerifyingKey {
    fn partial_cmp(&self, other: &Self) -> Option<::core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VerifyingKey {
    fn cmp(&self, other: &Self) -> ::core::cmp::Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl Hash for VerifyingKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(self.bytes.as_bytes()))
    }
}

impl Display for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(self.bytes.as_bytes()))
    }
}

impl AsRef<[u8]> for VerifyingKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_bytes()
    }
}

impl Deref for VerifyingKey {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes.as_bytes()
    }
}

impl Write for VerifyingKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.bytes.as_bytes().write(buf);
    }
}

impl FixedSize for VerifyingKey {
    const SIZE: usize = 32;
}

impl Read for VerifyingKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let bytes = <[u8; Self::SIZE]>::read_cfg(buf, cfg)?;
        let point = GAffine::decompress(&bytes).ok_or(Self::NOT_A_POINT)?;
        Ok(Self {
            bytes: core::VerifyingKeyBytes::new(bytes),
            point,
        })
    }

    // Decompresses the keys in batches. Accepts exactly the inputs, and produces exactly the keys,
    // that repeated `read_cfg` would. The length check runs before allocating because `len`
    // comes from the input.
    fn read_vec(
        buf: &mut impl Buf,
        len: usize,
        _: &Self::Cfg,
    ) -> Result<Vec<Self>, commonware_codec::Error> {
        at_least_items(buf, len, Self::SIZE)?;
        core::read_points(buf, len, |bytes, point| Self { bytes, point }).ok_or(Self::NOT_A_POINT)
    }
}

impl Span for VerifyingKey {}

impl Array for VerifyingKey {}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for VerifyingKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        // Random bytes almost never encode a small-order point or a non-canonical encoding, so
        // draw those from the list of them.
        let bytes: [u8; 32] = if u.ratio(1, 16)? {
            *u.choose(&ZIP215_POINTS)?
        } else {
            u.arbitrary()?
        };

        // About half of all 32-byte strings encode a point, of any order. A key is derived from
        // the rest.
        Ok(Self::decode(Copying(&bytes[..]))
            .unwrap_or_else(|_| SigningKey::from_seed(&bytes).verifying_key()))
    }
}

impl VerifyingKey {
    /// The decoding error for an encoding that is not a curve point.
    const NOT_A_POINT: commonware_codec::Error = commonware_codec::Error::Invalid(
        "commonware_cryptography_curve25519::signing::VerifyingKey",
        "encoding is not a curve point",
    );

    fn verify_parts(&self, parts: &[&[u8]], sig: &Signature) -> bool {
        core::verify(
            &self.bytes,
            &self.point,
            &core::Signature::from_bytes(sig.bytes),
            parts,
        )
    }

    /// Verifies `sig` over the namespaced message, per the [module's validation
    /// criteria](self).
    ///
    /// # Panics
    ///
    /// Panics if `namespace` is longer than `u32::MAX` bytes.
    #[must_use]
    pub fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Signature) -> bool {
        with_parts(namespace, msg, |parts| self.verify_parts(parts, sig))
    }

    /// Verifies an unframed message for raw Ed25519 test-vector checks.
    #[cfg(test)]
    pub(crate) fn verify_raw(&self, msg: &[u8], sig: &Signature) -> bool {
        self.verify_parts(&[msg], sig)
    }

    /// Returns the canonical encoding of this key's point, so tests and fuzz targets can compare
    /// decoded points.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) fn canonical_point(&self) -> [u8; 32] {
        self.point.compress()
    }

    /// Batch-verifies unframed messages for raw Ed25519 test-vector checks.
    #[cfg(test)]
    pub(crate) fn verify_batch_raw(
        rng: &mut impl CryptoRng,
        items: &[(&Self, &Signature, &[u8])],
        strategy: &impl Strategy,
    ) -> bool {
        let items: Vec<_> = items
            .iter()
            .map(|&(key, signature, message)| signature.batch_item(key, None, message))
            .collect();
        core::verify_batch_bytes(rng, &items, strategy)
    }
}

impl commonware_cryptography::PublicKey for VerifyingKey {}

impl Verifier for VerifyingKey {
    type Signature = Signature;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Signature) -> bool {
        Self::verify(self, namespace, msg, sig)
    }
}

impl BatchVerifier for VerifyingKey {
    /// Checks all the signatures projected from `items`, per the [module's validation
    /// criteria](self). The projection receives each item's index in `items` and must return the
    /// same entry for a given index and item.
    ///
    /// Empty batches and batches containing more than `u32::MAX` signatures are rejected. Within
    /// that limit, a non-empty batch is always accepted when every signature verifies individually.
    /// Because this checks a randomized linear combination, an invalid batch may be accepted when
    /// the random weights make the combined equation hold, an event of negligible probability
    /// (about `2^-128`).
    ///
    /// This bound requires an RNG unpredictable to whoever assembled the batch. A predictable
    /// `rng` lets an attacker construct an invalid batch that passes verification.
    ///
    /// Rejecting an invalid batch can cost as much as accepting a valid batch of the same size.
    /// Bound the number of signatures and the size of messages taken from untrusted sources.
    ///
    /// # Panics
    ///
    /// Panics if a namespace is longer than `u32::MAX` bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use commonware_cryptography::{BatchEntry, BatchVerifier as _};
    /// use commonware_cryptography_curve25519::signing::{SigningKey, VerifyingKey};
    /// use commonware_math::algebra::Random;
    /// use commonware_parallel::Sequential;
    /// use commonware_utils::test_rng;
    ///
    /// let key = SigningKey::random(test_rng());
    /// let verifying_key = key.verifying_key();
    /// let namespace = b"example";
    /// let records = [(b"message".as_slice(), key.sign(namespace, b"message"))];
    /// assert!(VerifyingKey::verify_batch(
    ///     &mut test_rng(),
    ///     &records,
    ///     |_, (message, signature)| BatchEntry {
    ///         namespace,
    ///         message,
    ///         public_key: &verifying_key,
    ///         signature,
    ///     },
    ///     &Sequential,
    /// ));
    /// ```
    fn verify_batch<'a, R, T, F>(
        rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
    {
        // Sorting and grouping use compact indices, so the limit is enforced before any item is
        // projected or stored: a slice of zero-sized items can be far longer than the vector of
        // projected items it would otherwise allocate.
        if items.is_empty() || u32::try_from(items.len()).is_err() {
            return false;
        }
        let items: Vec<_> = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let entry = project(i, item);
                entry
                    .signature
                    .batch_item(entry.public_key, Some(entry.namespace), entry.message)
            })
            .collect();
        core::verify_batch_bytes(rng, &items, strategy)
    }
}

/// An Ed25519 signature.
///
/// For an honestly generated [`VerifyingKey`], successful verification demonstrates approval by
/// the holder of the corresponding [`SigningKey`]. A maliciously generated verifying key can
/// admit a signature that verifies for any message.
///
/// Decoding accepts any 64 bytes. Point decoding and scalar canonicality are checked during
/// verification. Equality, ordering, and hashing compare the original encoding.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature {
    bytes: [u8; 64],
}

impl Signature {
    /// Borrows this signature's `R` and `s` encodings with the signer's key and message as a
    /// batch item.
    const fn batch_item<'a>(
        &'a self,
        key: &'a VerifyingKey,
        namespace: Option<&'a [u8]>,
        message: &'a [u8],
    ) -> core::Item<'a> {
        let halves = self.bytes.as_chunks::<32>().0;
        core::Item {
            key: &key.bytes,
            point: &key.point,
            r: &halves[0],
            s: &halves[1],
            namespace,
            message,
        }
    }
}

impl Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(&self.bytes))
    }
}

impl Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(&self.bytes))
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Deref for Signature {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Write for Signature {
    fn write(&self, buf: &mut impl BufMut) {
        self.bytes.write(buf);
    }
}

impl FixedSize for Signature {
    const SIZE: usize = 64;
}

impl Read for Signature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            bytes: <[u8; Self::SIZE]>::read_cfg(buf, cfg)?,
        })
    }
}

impl Span for Signature {}

impl Array for Signature {}

impl commonware_cryptography::Signature for Signature {}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Signature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            bytes: u.arbitrary()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Digest as _, G, GAffine, Scalar, Scratch, SecretArithmetic, Sha512, SigningKey,
        VerifyingKey, blank_hasher,
    };
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_cryptography::{BatchEntry, BatchVerifier as _, PrivateKey, Verifier};
    use commonware_macros::test_group;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use core::cmp::Ordering;
    use std::collections::HashSet;

    #[test]
    fn batch_entries_use_union_unique_framing() {
        // Signing frames each message with `union_unique`. The pairs include an empty namespace
        // and message, and a 200-byte namespace whose length prefix takes two bytes.
        let signer = SigningKey::from_seed(&[3; 32]);
        let key = signer.verifying_key();
        let pairs = [
            (&b""[..], &b""[..]),
            (b"ns", b"message"),
            (&[7; 200][..], b"m"),
        ];
        let signed: Vec<_> = pairs
            .iter()
            .map(|&(namespace, message)| (namespace, message, signer.sign(namespace, message)))
            .collect();
        let verify = |entries: &[(&[u8], &[u8], super::Signature)]| {
            VerifyingKey::verify_batch(
                &mut test_rng(),
                entries,
                |_, (namespace, message, signature)| BatchEntry {
                    namespace,
                    message,
                    public_key: &key,
                    signature,
                },
                &Sequential,
            )
        };
        assert!(verify(&signed));

        // Moving bytes from the message into the namespace changes the framed message.
        let (_, _, signature) = signed[1].clone();
        assert!(!verify(&[(&b"nsm"[..], &b"essage"[..], signature)]));
    }

    /// Equality, ordering, and hashing follow the encoding: a decoded copy equals the original,
    /// and two encodings of the same point stay distinct keys.
    #[test]
    fn verifying_key_identity_follows_encoding() {
        let key =
            <SigningKey as commonware_math::algebra::Random>::random(test_rng()).verifying_key();
        let decoded = VerifyingKey::decode(key.encode()).unwrap();
        assert_eq!(key, decoded);
        assert_eq!(key.cmp(&decoded), Ordering::Equal);
        assert!(!HashSet::from([key]).insert(decoded));

        // `y = 1` and the non-canonical `y = p + 1` both encode the identity.
        let mut canonical = [0u8; 32];
        canonical[0] = 1;
        let mut noncanonical = [0xffu8; 32];
        noncanonical[0] = 0xee;
        noncanonical[31] = 0x7f;
        let point = |bytes| {
            crate::curve::GAffine::decompress(bytes)
                .unwrap()
                .to_extended()
        };
        assert_eq!(
            point(&canonical).compress(),
            point(&noncanonical).compress()
        );
        let canonical = VerifyingKey::decode(Copying(&canonical[..])).unwrap();
        let noncanonical = VerifyingKey::decode(Copying(&noncanonical[..])).unwrap();
        assert_ne!(canonical, noncanonical);
        assert_ne!(canonical.cmp(&noncanonical), Ordering::Equal);
        assert!(HashSet::from([canonical]).insert(noncanonical));
    }

    #[test]
    fn empty_batch_is_invalid() {
        let empty: [(); 0] = [];
        assert!(!VerifyingKey::verify_batch(
            &mut test_rng(),
            &empty,
            |_, _| unreachable!(),
            &Sequential
        ));
    }

    /// Decoding accepts every encoding of a curve point, including small-order points, `y`
    /// encodings at or above `p`, and negative-zero `x`, and rejects every other encoding.
    #[test]
    fn verifying_key_decoding_requires_a_curve_point() {
        let decode = |bytes: [u8; 32]| VerifyingKey::decode(Copying(&bytes[..]));

        // Every small-order point, in canonical and non-canonical encodings.
        for bytes in crate::test::ZIP215_POINTS {
            assert_eq!(decode(bytes).unwrap().as_ref(), bytes);
        }

        // `x = 0` with the sign bit set (negative zero), for `y = 1` and `y = -1`.
        let mut negative_zero = [0u8; 32];
        negative_zero[0] = 1;
        negative_zero[31] = 0x80;
        assert!(decode(negative_zero).is_ok());
        let mut negative_zero = [0xffu8; 32];
        negative_zero[0] = 0xec;
        assert!(decode(negative_zero).is_ok());

        // `y + p` decodes exactly when `y` does, to the same point, whatever the sign bit.
        let mut accepted = 0;
        for y in 0..=18u8 {
            for sign in [0, 0x80] {
                let mut canonical = [0u8; 32];
                canonical[0] = y;
                canonical[31] = sign;
                let mut noncanonical = [0xffu8; 32];
                noncanonical[0] = 0xed + y;
                noncanonical[31] = 0x7f | sign;
                match (decode(canonical), decode(noncanonical)) {
                    (Ok(canonical), Ok(noncanonical)) => {
                        accepted += 1;
                        assert_eq!(canonical.canonical_point(), noncanonical.canonical_point());
                    }
                    (Err(_), Err(error)) => assert!(matches!(
                        error,
                        commonware_codec::Error::Invalid(_, "encoding is not a curve point")
                    )),
                    _ => panic!("y = {y}, sign = {sign}"),
                }
            }
        }

        // The 38 pairs include both accepted and rejected encodings.
        assert!((1..38).contains(&accepted));
    }

    /// A slice longer than the batch limit is rejected before its items are projected. Zero-sized
    /// items make such a slice cheap to build, while the projected items would not be.
    #[test]
    fn oversized_batch_is_invalid() {
        let signer = SigningKey::from_seed(&[9; 32]);
        let key = signer.verifying_key();
        let signature = signer.sign(b"namespace", b"message");
        let items = vec![(); usize::MAX];
        assert!(!VerifyingKey::verify_batch(
            &mut test_rng(),
            &items,
            |_, _| BatchEntry {
                namespace: b"namespace",
                message: b"message",
                public_key: &key,
                signature: &signature,
            },
            &Sequential
        ));
    }

    #[test]
    fn signature_is_bound_to_namespace() {
        const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_CURVE25519_SIGNING_TEST";
        const WRONG_NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_CURVE25519_SIGNING_TEST_WRONG";

        let signing_key = SigningKey::from_seed(&[42; 32]);
        let verifying_key = signing_key.verifying_key();
        let message = b"message";
        let signature = signing_key.sign(NAMESPACE, message);

        assert!(verifying_key.verify(NAMESPACE, message, &signature));
        assert!(!verifying_key.verify(WRONG_NAMESPACE, message, &signature));
    }

    /// Signing and verifying through the `commonware-cryptography` traits match the inherent
    /// methods.
    #[test]
    fn sign_and_verify() {
        fn sign<S: PrivateKey>(
            signer: &S,
            namespace: &[u8],
            msg: &[u8],
        ) -> (S::PublicKey, S::Signature) {
            (signer.public_key(), signer.sign(namespace, msg))
        }

        let signing_key = SigningKey::from_seed(&[5; 32]);
        let (verifying_key, signature) = sign(&signing_key, b"namespace", b"message");
        assert_eq!(verifying_key, signing_key.verifying_key());
        assert_eq!(signature, signing_key.sign(b"namespace", b"message"));
        assert!(Verifier::verify(
            &verifying_key,
            b"namespace",
            b"message",
            &signature
        ));
        assert!(!Verifier::verify(
            &verifying_key,
            b"other",
            b"message",
            &signature
        ));
    }

    #[test]
    fn signing_key_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<SigningKey>();
        assert!(core::mem::needs_drop::<SigningKey>());
    }

    /// Returns every byte of a hasher.
    ///
    /// # Safety
    ///
    /// The block of the hasher must be initialized, as in a hasher that [`blank_hasher`] returned.
    unsafe fn hasher_bytes(hasher: &Sha512) -> [u8; size_of::<Sha512>()] {
        const { assert!(size_of::<Sha512>() == 64 + 16 + 128, "no padding") }
        // SAFETY: The state, the length and the block fill the hasher. The caller guarantees that
        // the block is initialized.
        unsafe { ::core::mem::transmute_copy(hasher) }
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

    #[test]
    fn signing_and_expansion_wipe_their_working_values() {
        fn assert_blank(scratch: &Scratch) {
            let Scratch {
                hasher,
                digest,
                bytes,
                point,
                nonce,
                challenge,
                product,
                arithmetic,
            } = scratch;
            // SAFETY: Both hashers started as a blank one.
            unsafe { assert_eq!(hasher_bytes(hasher), hasher_bytes(&blank_hasher())) };
            assert_eq!(digest, &[0; 64]);
            assert_eq!(bytes, &[0; 32]);
            assert_eq!(point.limbs(), G::IDENTITY.limbs());
            for scalar in [nonce, challenge, product] {
                assert_eq!(scalar.to_bytes(), [0; 32]);
            }
            assert!(arithmetic.is_zero());
        }

        let used = || Scratch {
            hasher: blank_hasher(),
            digest: [1; 64],
            bytes: [1; 32],
            point: GAffine::BASEPOINT.to_extended(),
            nonce: Scalar::from_u128(1),
            challenge: Scalar::from_u128(1),
            product: Scalar::from_u128(1),
            arithmetic: SecretArithmetic::ZERO,
        };
        let key = SigningKey::from_seed(&[9; 32]);
        key.secret.clone().expose_mut(|secret| {
            let mut scratch = used();
            let signature = secret.sign(&key.verifying_key, &[b"message"], &mut scratch);
            assert!(key.verifying_key.verify_raw(b"message", &signature));
            assert_blank(&scratch);

            let mut scratch = used();
            let point = secret.expand(&[9; 32], &mut scratch);
            assert_eq!(point.compress(), *key.verifying_key.bytes.as_bytes());
            assert_blank(&scratch);
        });
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::super::{Signature, SigningKey, VerifyingKey};
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<SigningKey> => 1024,
            CodecConformance<VerifyingKey> => 16384,
            CodecConformance<Signature>,
        }
    }
}
