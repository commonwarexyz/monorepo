// A type with a Drop impl whose drop is generated: its destructor runs Drop::drop and then
// the destructors of the fields.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub struct Guard {
    pub n: u64,
    pub inner: Loud,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.n = 0;
    }
}

pub fn f(g: Guard) -> u64 {
    g.n + 1
}
