//! Both native signers share Simplex's individual certificate implementation.
//! The roster selects the algorithm. A signature of the other kind is invalid.

use bytes::{Buf as _, BufMut, Bytes};
use commonware_codec::{Buf, Error, FixedSize, Read, ReadExt as _, Viewing, Write};
use commonware_cryptography::{PublicKey, Signature, Signer, Verifier};
use commonware_cryptography_fn_dsa::{self as falcon, FnDsa512};
use commonware_cryptography_ml_dsa::{self as lattice, MlDsa65};
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span};
use rand_core::CryptoRng;
use std::{fmt, ops::Deref};

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Key<M, F> {
    Ml(M),
    Fn(F),
}

pub type Private = Key<lattice::PrivateKey<MlDsa65>, falcon::PrivateKey<FnDsa512>>;
type Public = Field<lattice::PublicKey<MlDsa65>, falcon::PublicKey<FnDsa512>>;
type Vote = Field<lattice::Signature<MlDsa65>, falcon::Signature<FnDsa512>>;

impl Random for Private {
    fn random(mut rng: impl CryptoRng) -> Self {
        if rng.next_u32() & 1 == 0 {
            Self::Ml(lattice::PrivateKey::random(rng))
        } else {
            Self::Fn(falcon::PrivateKey::random(rng))
        }
    }
}

impl Signer for Private {
    type PublicKey = Public;
    type Signature = Vote;

    fn public_key(&self) -> Public {
        Public::new(match self {
            Self::Ml(key) => Key::Ml(key.public_key()),
            Self::Fn(key) => Key::Fn(key.public_key()),
        })
    }

    fn sign(&self, namespace: &[u8], message: &[u8]) -> Vote {
        Vote::new(match self {
            Self::Ml(key) => Key::Ml(key.sign(namespace, message)),
            Self::Fn(key) => Key::Fn(key.sign(namespace, message)),
        })
    }
}

impl PublicKey for Public {}
impl Signature for Vote {}

impl Verifier for Public {
    type Signature = Vote;

    fn verify(&self, namespace: &[u8], message: &[u8], signature: &Vote) -> bool {
        match (&self.value, &signature.value) {
            (Key::Ml(key), Key::Ml(sig)) => key.verify(namespace, message, sig),
            (Key::Fn(key), Key::Fn(sig)) => key.verify(namespace, message, sig),
            _ => false,
        }
    }
}

// Individual signatures and public keys are fixed-width arrays.
//
//   [ kind | native bytes | zero padding to the wider variant ]
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Field<M, F> {
    value: Key<M, F>,
    bytes: Bytes,
}

impl<M: Array, F: Array> Field<M, F> {
    fn new(value: Key<M, F>) -> Self {
        let (tag, raw) = match &value {
            Key::Ml(m) => (0, m.as_ref()),
            Key::Fn(f) => (1, f.as_ref()),
        };
        let mut bytes = vec![0; Self::SIZE];
        bytes[0] = tag;
        bytes[1..1 + raw.len()].copy_from_slice(raw);
        Self {
            value,
            bytes: bytes.into(),
        }
    }
}

impl<M: Array, F: Array> Read for Field<M, F> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let bytes: Bytes = buf
            .try_take_owned(Self::SIZE)
            .map_err(|_| Error::EndOfBuffer)?;
        let mut input = Viewing::new(&bytes);
        let value = match u8::read(&mut input)? {
            0 => Key::Ml(M::read(&mut input)?),
            1 => Key::Fn(F::read(&mut input)?),
            tag => return Err(Error::InvalidEnum(tag)),
        };
        if input.chunk().iter().any(|b| *b != 0) {
            return Err(Error::Invalid("vote", "nonzero padding"));
        }
        Ok(Self { value, bytes })
    }
}

impl<M: Array, F: Array> FixedSize for Field<M, F> {
    const SIZE: usize = 1 + commonware_utils::max(M::SIZE, F::SIZE);
}

impl<M, F> Write for Field<M, F> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.bytes);
    }
}

impl<M, F> AsRef<[u8]> for Field<M, F> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<M, F> Deref for Field<M, F> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<M: Array, F: Array> fmt::Display for Field<M, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.value)
    }
}

impl<M: Array, F: Array> Span for Field<M, F> {}
impl<M: Array, F: Array> Array for Field<M, F> {}
