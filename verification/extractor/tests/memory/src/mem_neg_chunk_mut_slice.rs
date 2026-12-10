//! chunk_mut at a &mut [u8]: the window is a value in the model, so its region is not in
//! memory.
use bytes::BufMut;
pub fn f(s: &mut [u8]) -> usize {
    let mut w = s;
    w.chunk_mut().len()
}
