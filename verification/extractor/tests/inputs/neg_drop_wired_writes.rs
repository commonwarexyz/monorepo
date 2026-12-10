// A Drop impl whose drop method changes a field that the destructor drops after it. When the
// method panics after the write, Rust drops the field as the method left it.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub struct Guard {
    pub inner: Loud,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.inner = Loud(1);
        assert!(self.inner.0 == 0);
    }
}

pub fn f(g: Guard) -> u8 {
    g.inner.0
}
