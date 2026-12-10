// A Drop impl whose drop method reads the fields that the destructor drops after it, through
// shared borrows, and writes a field that has no destructor. The fields drop as they were.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub struct Guard {
    pub sum: u64,
    pub a: Loud,
    pub b: Loud,
}

impl Guard {
    fn total(&self) -> u64 {
        self.a.0 as u64 + self.b.0 as u64
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let t = self.total();
        let first = &self.a;
        self.sum = t + first.0 as u64;
    }
}

pub fn f(g: Guard) -> u64 {
    g.sum
}
