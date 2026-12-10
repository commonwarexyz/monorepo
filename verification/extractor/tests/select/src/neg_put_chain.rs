//! put of a Chain of a Take of a buffer and another buffer. Buf for Chain and Buf::chain have no
//! model: a declaration in their place would be uninterpreted, so the call of chain is refused.
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub fn f(a: &mut &[u8], b: &mut &[u8]) -> Bytes {
    let mut bytes = BytesMut::with_capacity(4);
    bytes.put(a.take(1).chain(b));
    bytes.freeze()
}
