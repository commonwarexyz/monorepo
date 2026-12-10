// A Drop impl whose drop method takes the value out of an Option field that the destructor drops
// after it, through a mutable borrow of the field.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub struct Guard {
    pub n: u8,
    pub inner: Option<Loud>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let taken = self.inner.take();
        self.n = taken.map_or(0, |l| l.0);
    }
}

pub fn f(g: Guard) -> u8 {
    g.n
}
