// A generic fill takes its buffer by a type parameter: a Vec there has no region to lend.
use bytes::BufMut;
fn fill<B: BufMut>(b: &mut B) -> usize {
    b.chunk_mut().len()
}
pub fn f(v: &mut Vec<u8>) -> usize {
    fill(v)
}
