//! A write-only region made from a raw pointer, the empty region of UninitSlice::new(&mut []),
//! a sub-region, and a copy into it.
use bytes::buf::UninitSlice;
use std::ptr::NonNull;

pub struct Buf {
    ptr: NonNull<u8>,
    len: usize,
    cap: usize,
}

impl Buf {
    fn chunk(&mut self) -> &mut UninitSlice {
        unsafe { UninitSlice::from_raw_parts_mut(self.ptr.as_ptr().add(self.len), self.cap - self.len) }
    }
}

pub fn f(b: &mut Buf, src: &[u8], empty: bool) -> usize {
    let s = if empty { UninitSlice::new(&mut []) } else { b.chunk() };
    let n = s.len().min(src.len());
    s[..n].copy_from_slice(&src[..n]);
    n
}
