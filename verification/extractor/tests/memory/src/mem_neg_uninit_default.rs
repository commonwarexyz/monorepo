//! A default trait method stores the pointer into its receiver.
use bytes::buf::UninitSlice;
pub struct Keep {
    pub p: *mut u8,
}
pub trait Stash {
    fn set(&mut self, p: *mut u8);
    fn keep(&mut self, u: &mut UninitSlice) {
        self.set(u.as_mut_ptr())
    }
}
impl Stash for Keep {
    fn set(&mut self, p: *mut u8) {
        self.p = p;
    }
}
pub fn f(buf: &mut [u8]) {
    let mut k = Keep { p: core::ptr::null_mut() };
    let u = UninitSlice::new(buf);
    k.keep(u);
    unsafe { core::ptr::write_bytes(k.p, 42, 1) }
}
