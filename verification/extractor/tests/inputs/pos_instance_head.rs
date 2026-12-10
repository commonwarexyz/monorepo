//! An array and a static slice are both Array U8 in Lean, so Lean cannot tell the instances of
//! these two impls apart. Each call names the instance of the impl rustc chose.
pub struct W {
    n: u64,
}

impl From<[u8; 4]> for W {
    fn from(a: [u8; 4]) -> Self {
        let _ = a;
        W { n: 0 }
    }
}

impl From<&'static [u8]> for W {
    fn from(a: &'static [u8]) -> Self {
        let _ = a;
        W { n: 1 }
    }
}

pub fn f(a: [u8; 4], b: &'static [u8]) -> u64 {
    W::from(a).n + W::from(b).n
}
