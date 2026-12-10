//! copy_to_bytes that puts a Take of itself into a BytesMut of capacity cap, then sets cap to
//! len: the first call (cap 0) reaches put's branch for capacity 0, which calls copy_to_bytes of
//! the Take and so this method again, now at capacity len. The nested call returns a unique
//! buffer, which try_into_mut turns into the outer BytesMut. The recursion runs at depth 2.
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub struct Src {
    data: Vec<u8>,
    pos: usize,
    cap: usize,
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
        let mut bytes = BytesMut::with_capacity(self.cap);
        self.cap = len;
        bytes.put(self.take(len));
        bytes.freeze()
    }
}

pub fn f(s: &mut Src, len: usize) -> Bytes {
    s.copy_to_bytes(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    // What tests/lean/select_pos_put_recurse.lean states of the generated f.
    #[test]
    fn nested_call_gives_its_buffer() {
        let mut s = Src { data: vec![1, 2, 3, 4], pos: 1, cap: 0 };
        let b = f(&mut s, 2);
        assert_eq!(&b[..], &[2, 3]);
        assert_eq!((s.pos, s.cap), (3, 2));
        let mut s = Src { data: vec![1, 2, 3, 4], pos: 0, cap: 5 };
        assert_eq!(&f(&mut s, 3)[..], &[1, 2, 3]);
        assert_eq!((s.pos, s.cap), (3, 3));
    }

    // The model of BytesMut after try_into_mut of a view at an offset (Std/BytesMutRaw.lean):
    // the capacity after the view, and the growth of the whole vector when the front is
    // shorter than the bytes. tests/lean/select_pos_put_recurse.lean states the same numbers.
    #[test]
    fn try_into_mut_keeps_the_front() {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let b = Bytes::from(v);
        let view = b.slice(4..);
        drop(b);
        let mut m = view.try_into_mut().expect("unique");
        assert_eq!((&m[..], m.capacity()), (&[5u8, 6, 7, 8, 9, 10][..], 12));
        m.extend_from_slice(&[0; 7]);
        assert_eq!((m.len(), m.capacity()), (13, 28));
        let shared = Bytes::from_static(&[1, 2, 3]);
        assert!(shared.try_into_mut().is_err());
    }
}
