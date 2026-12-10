// BufMut::chunk_mut at a &mut [u8] without a memory switch: the slice is a value in the
// model (Std/Bytes.lean), so chunk_mut has no region to lend.
use bytes::BufMut;

pub fn f(buf: &mut [u8]) -> usize {
    let mut b = buf;
    b.chunk_mut().len()
}
