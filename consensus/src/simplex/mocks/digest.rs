//! A digest whose byte view omits the tag that its codec and equality include.

use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::Digest;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span};
use rand_core::CryptoRng;
use std::{fmt, ops::Deref};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Tagged(pub [u8; 2]);

impl AsRef<[u8]> for Tagged {
    fn as_ref(&self) -> &[u8] {
        &self.0[1..]
    }
}

impl Deref for Tagged {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Tagged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl Write for Tagged {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl FixedSize for Tagged {
    const SIZE: usize = 2;
}

impl Read for Tagged {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        <[u8; 2]>::read(buf).map(Self)
    }
}

impl Random for Tagged {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut bytes = [0; 2];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl Span for Tagged {}
impl Array for Tagged {}
impl Digest for Tagged {
    const EMPTY: Self = Self([0; 2]);
}
