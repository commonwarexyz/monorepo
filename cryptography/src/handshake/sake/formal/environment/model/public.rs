//! The instances of production's public traits that the claims about production's public steps
//! run them with: the signer and identity key of a participant, its signatures, and random number
//! generators.
//!
//! A participant is a byte. Its signature is the participant, and verifies under exactly the key of
//! that participant, whatever the message: the claims about single steps say only whose key a step
//! checks a signature against. Which transcript a signature covers is the subject of the claims
//! about runs, over the terms of [`super::symbolic`].

use super::super::{
    super::super::{EphemeralPublicKey, SecretKey, X25519},
    rules,
};
use crate::{
    Kem as _, PublicKey, Signature, Signer, Verifier,
    transcript::{Summary, Transcript},
};
use commonware_codec::{Buf, Encode, FixedSize, Read, ReadExt, Write};
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span};
use core::{
    convert::Infallible,
    fmt::{Debug, Display, Formatter},
    ops::Deref,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};

/// The identity key of a participant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct Key(pub(crate) [u8; 1]);

/// A signature: the participant that made it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct Sig(pub(crate) [u8; 1]);

/// The signer of a participant.
#[derive(Clone, Copy)]
pub(crate) struct Participant(pub(crate) u8);

impl Signer for Participant {
    type Signature = Sig;
    type PublicKey = Key;

    fn from_seed(seed: u64) -> Self {
        Self(seed as u8)
    }

    fn public_key(&self) -> Key {
        Key([self.0])
    }

    fn sign(&self, _namespace: &[u8], _msg: &[u8]) -> Sig {
        Sig([self.0])
    }
}

impl Random for Participant {
    fn random(mut rng: impl CryptoRng) -> Self {
        Self((rng.next_u32() & 0xff) as u8)
    }
}

impl Verifier for Key {
    type Signature = Sig;

    fn verify(&self, _namespace: &[u8], _msg: &[u8], sig: &Sig) -> bool {
        participant(&sig.0) == participant(&self.0)
    }
}

/// The participant that a key or a signature names.
pub(crate) fn participant(bytes: &[u8; 1]) -> u8 {
    let bytes: &[u8] = bytes;
    bytes[0]
}

impl PublicKey for Key {}
impl Signature for Sig {}

macro_rules! byte {
    ($name:ident) => {
        impl FixedSize for $name {
            const SIZE: usize = 1;
        }

        impl Write for $name {
            fn write(&self, buf: &mut impl bytes::BufMut) {
                buf.put_slice(&self.0);
            }
        }

        impl Read for $name {
            type Cfg = ();

            fn read_cfg(
                buf: &mut impl Buf,
                _cfg: &Self::Cfg,
            ) -> Result<Self, commonware_codec::Error> {
                Ok(Self(ReadExt::read(buf)?))
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Debug for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                write!(f, "{:?}", self.0)
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                write!(f, "{:?}", self.0)
            }
        }

        impl Span for $name {}
        impl Array for $name {}
    };
}

byte!(Key);
byte!(Sig);

/// A random number generator that yields the 32 bytes of an X25519 secret once. Any other draw panics,
/// so a claim about a step that is given it covers every secret, and says that the step draws no more.
pub(crate) struct Draws(Option<[u8; 32]>);

impl Draws {
    pub(crate) const fn new(secret: [u8; 32]) -> Self {
        Self(Some(secret))
    }
}

impl TryRng for Draws {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("drew a number")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("drew a number")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        match self.0.take() {
            Some(secret) => dst.copy_from_slice(&secret),
            None => panic!("drew twice"),
        }
        Ok(())
    }
}

impl TryCryptoRng for Draws {}

/// A random number generator that panics when it is used: a step given it must not draw.
pub(crate) struct Refuses;

impl TryRng for Refuses {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("drew a secret")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("drew a secret")
    }

    fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Infallible> {
        panic!("drew a secret")
    }
}

impl TryCryptoRng for Refuses {}

/// Production's BLAKE3 transcript and X25519 key exchange, instantiating [`rules`] for the
/// refinement claims that compare production's `protocol` against [`rules`].
pub(crate) struct Scheme;

impl rules::Terms for Scheme {
    type Transcript = Transcript;
    type Ephemeral = EphemeralPublicKey;

    fn time(&self, transcript: &mut Transcript, time_ms: u64) {
        transcript.commit(time_ms.to_be_bytes().as_slice());
    }

    fn syn_time(&self, transcript: &mut Transcript, early: bool, time_ms: u64) {
        if early {
            transcript.commit(time_ms.to_be_bytes().as_slice());
        } else {
            transcript.commit(time_ms.encode());
        }
    }

    fn ephemeral(&self, transcript: &mut Transcript, key: &EphemeralPublicKey) {
        transcript.commit(key.encode());
    }
}

impl rules::Exchange<Transcript, EphemeralPublicKey> for Scheme {
    type Secret = SecretKey;

    fn public(&self, secret: &SecretKey) -> EphemeralPublicKey {
        secret.public()
    }

    fn exchange(
        &self,
        transcript: &mut Transcript,
        secret: SecretKey,
        peer: &EphemeralPublicKey,
    ) -> bool {
        let Some(shared) = X25519::decapsulate(secret, peer) else {
            return false;
        };
        shared.expose(|secret| transcript.commit(secret.as_ref()));
        true
    }
}

impl rules::Confirm<Transcript> for Scheme {
    type Confirmation = Summary;

    fn confirmation(&self, transcript: &Transcript, label: &'static [u8]) -> Summary {
        transcript.fork(label).summarize()
    }

    fn same(&self, a: &Summary, b: &Summary) -> bool {
        a == b
    }
}

impl<S: Signer> rules::Identity<Transcript> for S {
    type Signature = <S as Signer>::Signature;

    fn commit(&self, transcript: &mut Transcript) {
        transcript.commit(self.public_key().encode());
    }

    fn sign(&self, transcript: &Transcript) -> <S as Signer>::Signature {
        transcript.sign(self)
    }
}

impl<P: PublicKey> rules::Peer<Transcript> for P {
    type Signature = <P as Verifier>::Signature;

    fn commit(&self, transcript: &mut Transcript) {
        transcript.commit(self.encode());
    }

    fn verify(&self, transcript: &Transcript, signature: &<P as Verifier>::Signature) -> bool {
        transcript.verify(self, signature)
    }
}

impl<R: CryptoRng> rules::Fresh<SecretKey> for R {
    fn draw(self) -> SecretKey {
        X25519::generate(self).0
    }
}
