use std::mem::ManuallyDrop;

// The shape of From<Vec<u8>> for IoBufMut and Owner::adopt_vec, called by generated code. The
// trait method owns the vector, reads its capacity once and hands vector and answer to the
// adopting function. Every call reads another vector, so each call draws one answer.
fn adopt(vec: Vec<u8>) -> (*mut u8, usize, usize) {
    let mut vec = ManuallyDrop::new(vec);
    let len = vec.len();
    let cap = vec.capacity();
    assert!(cap > 0, "capacity must be greater than zero");
    (vec.as_mut_ptr(), len, cap)
}

pub struct Buf(Option<(*mut u8, usize, usize)>);

impl From<Vec<u8>> for Buf {
    fn from(vec: Vec<u8>) -> Self {
        if vec.capacity() == 0 {
            return Buf(None);
        }
        Buf(Some(adopt(vec)))
    }
}

fn cap(b: &Buf) -> usize {
    match b.0 {
        Some((_, _, c)) => c,
        None => 0,
    }
}

pub fn f(a: Vec<u8>, b: Vec<u8>) -> usize {
    cap(&Buf::from(a)).wrapping_add(cap(&Buf::from(b)))
}
