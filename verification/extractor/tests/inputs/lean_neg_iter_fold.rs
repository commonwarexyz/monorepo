// A local Iterator that overrides fold, a provided method that the hand model of Iterator
// defines as a function over next: a call of fold must run the override. The crate runs its
// unwind edges (lean_neg_iter_fold.toml): an impl of Iterator::next runs its caller's drops.
pub struct Count(pub u8);

impl Iterator for Count {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        if self.0 == 0 {
            None
        } else {
            self.0 -= 1;
            Some(self.0)
        }
    }
    fn fold<B, F: FnMut(B, u8) -> B>(self, init: B, _f: F) -> B {
        init
    }
}

pub fn f(c: Count) -> u8 {
    c.fold(7, |a, x| a + x)
}
