//! impl Buf for Bytes has no row: a Buf method at Bytes is a hard error.
use bytes::{Buf, Bytes};

pub fn f(mut b: Bytes) -> usize {
    b.advance(1);
    b.remaining()
}
