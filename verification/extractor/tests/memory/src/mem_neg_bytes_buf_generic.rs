//! impl Buf for Bytes asked for by a callee's bound: refused, as a direct call is.
use bytes::{Buf, Bytes};

fn left<B: Buf>(b: &mut B) -> usize {
    b.advance(1);
    b.remaining()
}

pub fn f(mut b: Bytes) -> usize {
    left(&mut b)
}
