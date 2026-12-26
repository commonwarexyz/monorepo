//! Renders keyless operations through production's public `Write` implementation on
//! `keyless::Operation`, for the claims in [`super::super::claims`]. Nothing is assumed about the
//! value codec, so this needs little review.

use super::super::claims::inputs::Operation as InputOp;
use crate::{
    merkle::{Family, Location},
    qmdb::{
        keyless::Operation,
        value::{FixedEncoding, VariableEncoding},
    },
};
use alloc::vec::Vec;
use bytes::{Bytes, BytesMut};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, FixedSize, Read, Write};
use commonware_runtime::BufMut;
use core::marker::PhantomData;

/// A variable-size value given directly by its encoded bytes.
#[derive(Clone)]
pub(crate) struct Raw(pub(crate) Vec<u8>);

impl Write for Raw {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl EncodeSize for Raw {
    fn encode_size(&self) -> usize {
        self.0.len()
    }
}

impl Read for Raw {
    type Cfg = ();

    fn read_cfg(_buf: &mut impl Buf, _cfg: &()) -> Result<Self, CodecError> {
        unreachable!()
    }
}

/// A fixed value size `SIZE`, passed as a type parameter so the fixed-encoding claim quantifies
/// over every fixed value width.
pub(crate) trait FixedLen: Send + Sync + 'static {
    /// Width of the fixed value in bytes.
    const SIZE: usize;
}

/// A fixed-size value of `S::SIZE` bytes given directly by its encoded bytes.
pub(crate) struct FixedRaw<S>(pub(crate) Vec<u8>, PhantomData<S>);

impl<S: FixedLen> Clone for FixedRaw<S> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

impl<S: FixedLen> FixedSize for FixedRaw<S> {
    const SIZE: usize = S::SIZE;
}

impl<S: FixedLen> Write for FixedRaw<S> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.0);
    }
}

impl<S: FixedLen> Read for FixedRaw<S> {
    type Cfg = ();

    fn read_cfg(_buf: &mut impl Buf, _cfg: &()) -> Result<Self, CodecError> {
        unreachable!()
    }
}

/// Build production's `keyless::Operation` with variable-size raw payloads from `op`.
pub(crate) fn variable_op<F: Family>(op: &InputOp) -> Operation<F, VariableEncoding<Raw>> {
    match op {
        InputOp::Append(v) => Operation::Append(Raw(v.clone())),
        InputOp::Commit(None, floor) => Operation::Commit(None, Location::new(*floor)),
        InputOp::Commit(Some(m), floor) => {
            Operation::Commit(Some(Raw(m.clone())), Location::new(*floor))
        }
    }
}

/// The variable encoding of `op`, as production's public `Write` on `keyless::Operation` writes
/// it.
pub(crate) fn variable<F: Family>(op: &InputOp) -> Bytes {
    let op = variable_op::<F>(op);
    let mut buf = BytesMut::new();
    op.write(&mut buf);
    buf.freeze()
}

/// The fixed encoding of `op`, as production's public `Write` on `keyless::Operation` writes it
/// for values of `S::SIZE` bytes.
pub(crate) fn fixed<F: Family, S: FixedLen>(op: &InputOp) -> Bytes {
    let op: Operation<F, FixedEncoding<FixedRaw<S>>> = match op {
        InputOp::Append(v) => Operation::Append(FixedRaw(v.clone(), PhantomData)),
        InputOp::Commit(None, floor) => Operation::Commit(None, Location::new(*floor)),
        InputOp::Commit(Some(m), floor) => Operation::Commit(
            Some(FixedRaw(m.clone(), PhantomData)),
            Location::new(*floor),
        ),
    };
    let mut buf = BytesMut::new();
    op.write(&mut buf);
    buf.freeze()
}
