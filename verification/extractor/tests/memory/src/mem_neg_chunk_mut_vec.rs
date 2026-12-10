//! chunk_mut at a Vec<u8>: its region is not in memory in the model.
use bytes::BufMut;
pub fn f(v: &mut Vec<u8>) -> usize {
    v.chunk_mut().len()
}
