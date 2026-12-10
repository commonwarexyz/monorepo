// rustc chose core's impl Clone for &T at the first two clones: each copies the reference.
// A reference is its referent in Lean, and Counted has a Clone of its own, which adds one: the
// file must not let Lean take it for those clones. The third clone is Counted's own.
pub struct Counted {
    n: usize,
}

impl Clone for Counted {
    fn clone(&self) -> Counted {
        Counted { n: self.n + 1 }
    }
}

fn dup<T: Clone>(t: T) -> (T, T) {
    (t.clone(), t)
}

pub fn f(c: Counted) -> usize {
    let (a, b) = dup(&c);
    let r: &Counted = &c;
    let d = Clone::clone(&r);
    let e = c.clone();
    a.n + b.n + d.n + e.n
}
