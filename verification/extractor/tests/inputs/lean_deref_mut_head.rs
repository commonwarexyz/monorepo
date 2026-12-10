// An impl of DerefMut, whose Lean class takes the instance of Deref in its header. The head of
// the instance names the instance of the Deref impl, which comes first though its impl comes
// later here.
use std::ops::{Deref, DerefMut};

pub struct W {
    v: Option<u64>,
}

impl DerefMut for W {
    fn deref_mut(&mut self) -> &mut u64 {
        self.v.as_mut().expect("v")
    }
}

impl Deref for W {
    type Target = u64;

    fn deref(&self) -> &u64 {
        self.v.as_ref().expect("v")
    }
}

pub fn f(v: u64) -> u64 {
    let mut w = W { v: Some(v) };
    let a = *w;
    *w = 5;
    a + *w
}
