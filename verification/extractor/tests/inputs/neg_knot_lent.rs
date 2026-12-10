// An iterator whose next reaches itself through a callee that takes an iterator of its type.
// Iterator::next takes the drops of its caller's unwind edge as lent, which a fixed point does
// not thread: refused.
pub struct Down {
    pub n: u64,
}

fn step<I: Iterator>(it: I) -> Option<I::Item> {
    let mut it = it;
    it.next()
}

impl Iterator for Down {
    type Item = u64;
    fn next(&mut self) -> Option<u64> {
        if self.n == 0 {
            return None;
        }
        self.n -= 1;
        match step(Down { n: self.n }) {
            Some(k) => Some(k + 1),
            None => Some(0),
        }
    }
}

pub fn f() -> Option<u64> {
    Down { n: 3 }.next()
}
