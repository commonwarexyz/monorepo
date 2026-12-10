// BufMut::chunk_mut at a &mut [u8] under the memory switch raw (select/neg_bufmut_slice.toml): the
// slice is a value in Lean, so chunk_mut has no region in memory to lend (raw_bytes.rs row).
use bytes::BufMut;

pub fn f(buf: &mut [u8]) -> usize {
    let mut b = buf;
    b.chunk_mut().len()
}
