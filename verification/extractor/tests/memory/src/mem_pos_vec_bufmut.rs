//! A Vec<u8> written through BufMut: put_u64, put_slice and put_bytes.
use bytes::BufMut;

pub fn f(x: u64, s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    v.put_u64(x);
    v.put_slice(s);
    v.put_bytes(7, 2);
    v
}
