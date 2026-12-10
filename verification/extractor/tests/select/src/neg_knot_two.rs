//! Two methods of one impl that each reach the instance of the impl: one fixed point cannot hold
//! both, so the extractor refuses the pair.
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub struct Src {
    data: Vec<u8>,
    pos: usize,
}

impl Buf for Src {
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

    fn copy_to_slice(&mut self, dst: &mut [u8]) {
        let b = self.copy_to_bytes(dst.len());
        dst.copy_from_slice(&b);
    }
}

pub fn f(s: &mut Src) -> Bytes {
    s.copy_to_bytes(2)
}
