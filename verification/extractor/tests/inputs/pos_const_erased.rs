//! A const parameter of an impl that only sizes an array does not reach Lean, where an
//! array has no length: the instance and its method take no binder for it. Two impls whose
//! trait arguments differ only inside Vec get names that tell them apart.
pub struct W {
    n: u64,
}

impl<const N: usize> From<[u64; N]> for W {
    fn from(a: [u64; N]) -> Self {
        let _ = a;
        W { n: 0 }
    }
}

impl From<Vec<u8>> for W {
    fn from(v: Vec<u8>) -> Self {
        drop(v);
        W { n: 1 }
    }
}

impl From<Vec<u16>> for W {
    fn from(v: Vec<u16>) -> Self {
        drop(v);
        W { n: 2 }
    }
}

pub fn f(a: [u64; 4], b: Vec<u8>, c: Vec<u16>) -> u64 {
    W::from(a).n + W::from(b).n + W::from(c).n
}
