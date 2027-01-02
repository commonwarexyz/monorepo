//! X25519 key exchange.
//!
//! Each party generates a fresh [`SecretKey`], sends the corresponding [`PublicKey`] to the
//! other, and combines its secret key with the other party's public key to derive the same
//! [`SharedSecret`]:
//!
//! ```
//! use commonware_cryptography_curve25519::key_exchange::SecretKey;
//! use commonware_math::algebra::Random;
//!
//! let mut rng = commonware_utils::test_rng();
//! let alice = SecretKey::random(&mut rng);
//! let bob = SecretKey::random(&mut rng);
//! let (alice_public, bob_public) = (alice.public_key(), bob.public_key());
//! let alice_shared = alice.exchange(&bob_public).expect("honest key is contributory");
//! let bob_shared = bob.exchange(&alice_public).expect("honest key is contributory");
//! alice_shared.expose(|alice| bob_shared.expose(|bob| assert_eq!(alice, bob)));
//! ```

use crate::curve::{F, montgomery};
use bytes::BufMut;
use commonware_codec::{Buf, FixedSize, Read, Write};
use commonware_cryptography::Secret;
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use core::fmt::{self, Debug, Display};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

/// The u-coordinate of the X25519 base point.
const BASEPOINT_U: [u8; 32] = {
    let mut bytes = [0u8; 32];
    bytes[0] = 9;
    bytes
};

/// A secret key, usable for exactly one key exchange.
///
/// Keys can only be generated freshly at random, and [`Self::exchange`] consumes the key, so a
/// key cannot be used across sessions. There is deliberately no way to serialize one: forward
/// secrecy relies on secret keys not outliving their exchange. Secret material is wiped when
/// the key is dropped.
pub struct SecretKey {
    bytes: Secret<[u8; 32]>,
}

impl ZeroizeOnDrop for SecretKey {}

impl Random for SecretKey {
    fn random(mut rng: impl rand_core::CryptoRng) -> Self {
        let mut bytes = Secret::new([0u8; 32]);
        bytes.expose_mut(|bytes| rng.fill_bytes(bytes));
        Self { bytes }
    }
}

// Public methods.
impl SecretKey {
    /// Constructs a secret key from raw scalar bytes for test-vector checks.
    #[cfg(test)]
    pub(crate) fn from_raw(bytes: [u8; 32]) -> Self {
        Self {
            bytes: Secret::new(bytes),
        }
    }

    /// The public key to send to the other party.
    pub fn public_key(&self) -> PublicKey {
        let mut public = PublicKey { bytes: [0; 32] };
        self.bytes
            .expose(|bytes| montgomery::x25519(bytes, &BASEPOINT_U, &mut public.bytes));
        public
    }

    /// Performs a key exchange with the other party's public key, consuming this key.
    ///
    /// This returns `None` when the other party's key is a low-order point, which would force
    /// the result to a value everybody can compute. Keys produced by [`Self::public_key`] never
    /// cause this failure.
    pub fn exchange(self, other: &PublicKey) -> Option<SharedSecret> {
        let mut shared = Secret::new([0; 32]);
        let contributory = self.bytes.expose(|bytes| {
            shared.expose_mut(|shared| {
                montgomery::x25519(bytes, &other.bytes, shared);

                // X25519 exposes only whether the result is all zero. Compare every byte before
                // branching on that public classification.
                bool::from(!shared.ct_eq(&[0; 32]))
            })
        });
        contributory.then_some(SharedSecret { bytes: shared })
    }
}

/// A public key another party can use to perform a key exchange.
///
/// Equality compares decoded u-coordinates. Distinct encodings that X25519 processes as the same
/// field element therefore compare equal, while serialization preserves the original bytes.
/// Protocol transcripts should bind the transmitted bytes available through [`AsRef`].
#[derive(Clone)]
pub struct PublicKey {
    /// The little-endian u-coordinate of a point on the Montgomery form of the curve.
    ///
    /// Every 32-byte string is accepted: X25519 processes any coordinate, and misbehavior
    /// surfaces as a failed [`SecretKey::exchange`] rather than a decoding error.
    bytes: [u8; 32],
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        F::from_bytes(&self.bytes).eq(&F::from_bytes(&other.bytes))
    }
}

impl Eq for PublicKey {}

impl Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(&self.bytes))
    }
}

impl Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(&self.bytes))
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Write for PublicKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.bytes.write(buf);
    }
}

impl FixedSize for PublicKey {
    const SIZE: usize = 32;
}

impl Read for PublicKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            bytes: <[u8; Self::SIZE]>::read_cfg(buf, cfg)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for PublicKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            bytes: u.arbitrary()?,
        })
    }
}

/// The secret both parties derive from a key exchange.
///
/// Values are only constructed from contributory exchanges; X25519's all-zero output is
/// rejected.
///
/// The bytes are a curve point coordinate, not a uniformly random string: feed them into a
/// key-derivation function bound to the protocol context rather than using them directly as
/// a cipher key. The bytes are wiped when the shared secret is dropped.
pub struct SharedSecret {
    bytes: Secret<[u8; 32]>,
}

impl ZeroizeOnDrop for SharedSecret {}

impl SharedSecret {
    /// Lends the raw bytes of the shared secret to a closure.
    ///
    /// The caller owns what the closure copies out of them.
    pub fn expose<R>(&self, f: impl for<'a> FnOnce(&'a [u8; 32]) -> R) -> R {
        self.bytes.expose(f)
    }
}

#[cfg(test)]
mod tests {
    use super::{BASEPOINT_U, PublicKey, SecretKey, SharedSecret};
    use commonware_formatting::hex;

    #[test]
    fn secret_types_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<SecretKey>();
        assert_zeroize_on_drop::<SharedSecret>();
        assert!(core::mem::needs_drop::<SecretKey>());
        assert!(core::mem::needs_drop::<SharedSecret>());
    }

    #[test]
    fn public_key_equality_uses_decoded_coordinates() {
        let mut basepoint_with_high_bit = BASEPOINT_U;
        basepoint_with_high_bit[31] |= 0x80;
        let mut one = [0u8; 32];
        one[0] = 1;

        let aliases = [
            (BASEPOINT_U, basepoint_with_high_bit),
            (
                [0; 32],
                hex!("0xedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            ),
            (
                one,
                hex!("0xeeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            ),
        ];

        for (canonical_bytes, alias_bytes) in aliases {
            let canonical = PublicKey {
                bytes: canonical_bytes,
            };
            let alias = PublicKey { bytes: alias_bytes };
            assert_eq!(canonical, alias);
            assert_ne!(canonical.as_ref(), alias.as_ref());

            let canonical_shared = SecretKey::from_raw([42; 32]).exchange(&canonical);
            let alias_shared = SecretKey::from_raw([42; 32]).exchange(&alias);
            match (canonical_shared, alias_shared) {
                (Some(canonical), Some(alias)) => {
                    canonical
                        .expose(|canonical| alias.expose(|alias| assert_eq!(canonical, alias)));
                }
                (None, None) => {}
                _ => panic!("equivalent coordinates must produce equivalent exchanges"),
            }
        }

        assert_ne!(PublicKey { bytes: [0; 32] }, PublicKey { bytes: one });
    }

    #[test]
    fn low_order_public_keys_are_rejected() {
        // Every low-order point on the curve and its twist, plus the non-canonical encodings
        // of the first two, forces the exchange output to zero.
        let low_order = [
            // u = 0, the point (0, 0) of order 2.
            hex!("0x0000000000000000000000000000000000000000000000000000000000000000"),
            // u = 1, of order 4.
            hex!("0x0100000000000000000000000000000000000000000000000000000000000000"),
            // A point of order 8 on the curve.
            hex!("0xe0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            // Another point of order 8 on the curve.
            hex!("0x5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            // u = p - 1, of order 4 on the twist.
            hex!("0xecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // u = p, a non-canonical encoding of 0.
            hex!("0xedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            // u = p + 1, a non-canonical encoding of 1.
            hex!("0xeeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ];
        for bytes in low_order {
            let secret = SecretKey::from_raw([42; 32]);
            assert!(secret.exchange(&PublicKey { bytes }).is_none());
        }
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::super::PublicKey;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PublicKey>,
        }
    }
}
