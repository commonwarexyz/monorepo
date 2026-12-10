//! A generic put into a BytesMut over raw memory, through BufMut. With raw bytes, BytesMut has
//! rows for some of its own methods and no model of its BufMut impl, so a callee whose bound asks
//! for that impl is refused, as a direct call is (raw_bytes.rs value_region).
use bytes::{BufMut, BytesMut};
fn put<B: BufMut>(b: &mut B) {
    b.put_u8(1)
}
pub fn f(mut b: BytesMut) -> BytesMut {
    put(&mut b);
    b
}
