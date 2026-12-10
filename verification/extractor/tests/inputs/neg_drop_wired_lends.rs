// A Drop impl whose drop method lends self mutably to a method, which may change any field,
// also one that the destructor drops after the drop method.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub struct Guard {
    pub inner: Loud,
    pub n: u8,
}

impl Guard {
    fn bump(&mut self) {
        self.n += 1;
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.bump();
    }
}

pub fn f(g: Guard) -> u8 {
    g.n
}
