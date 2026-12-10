//! mem::take through the receiver of a trait method, at a type with a Drop impl: the old
//! value comes out and the default goes back through the reference. The crate runs its unwind
//! edges (pos_mem_take.toml): an impl of Iterator::next runs its caller's drops at a panic.
pub struct W {
    v: Vec<u8>,
    n: u64,
}

impl Default for W {
    fn default() -> Self {
        W { v: Vec::new(), n: 0 }
    }
}

impl Drop for W {
    fn drop(&mut self) {}
}

impl Iterator for W {
    type Item = u64;
    fn next(&mut self) -> Option<u64> {
        if self.n == 3 {
            let drained = std::mem::take(self);
            return Some(drained.n);
        }
        None
    }
}

pub fn f(w: &mut W) -> Option<u64> {
    w.next()
}
