//! A Limit over a Vec<u8>: the adapter writes through chunk_mut, for which a value has no region.
use bytes::BufMut;

pub fn f(v: &mut Vec<u8>) {
    let mut l = v.limit(2);
    l.put_u8(1);
}
