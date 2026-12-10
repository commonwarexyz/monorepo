// Rust drops the Bomb of the pair and not the one the reference points to. Lean writes the pair
// as Bomb × Bomb, whose destructor drops both.
pub struct Bomb(pub u32);

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!()
    }
}

pub fn f(o: (Bomb, &Bomb)) -> u32 {
    o.1 .0
}
