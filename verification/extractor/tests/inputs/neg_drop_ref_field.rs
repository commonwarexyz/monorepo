// The destructor of S drops its field p, whose Lean type Bomb × Bomb would drop the Bomb that the
// reference points to.
pub struct Bomb(pub u32);

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!()
    }
}

pub struct S<'a> {
    pub p: (Bomb, &'a Bomb),
}

pub fn f(s: S) -> u32 {
    s.p.0 .0
}
