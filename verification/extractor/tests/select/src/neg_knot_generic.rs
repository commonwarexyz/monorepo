//! A method of a generic impl that reaches itself through the instance of its own impl: its
//! fixed point is written for a function without type parameters, so it is refused.
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub struct Src<T> {
    data: Vec<u8>,
    pos: usize,
    tag: T,
}

impl<T> Buf for Src<T> {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn chunk(&self) -> &[u8] {
        &self.data[self.pos..]
    }

    fn advance(&mut self, cnt: usize) {
        self.pos += cnt;
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        let mut bytes = BytesMut::with_capacity(len);
        bytes.put(self.take(len));
        bytes.freeze()
    }
}

pub fn f(s: &mut Src<u8>) -> Bytes {
    s.copy_to_bytes(2)
}
