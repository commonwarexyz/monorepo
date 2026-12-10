// two asks for Clone at &Counted and at Counted. Both are the goal Clone Counted in Lean, so
// the clone of the reference, bound around the head of the call, would also stand for the
// clone of Counted.
pub struct Counted {
    n: usize,
}

impl Clone for Counted {
    fn clone(&self) -> Counted {
        Counted { n: self.n + 1 }
    }
}

fn two<A: Clone, B: Clone>(a: A, b: B) -> (A, B) {
    (a.clone(), b.clone())
}

pub fn f(c: Counted) -> usize {
    let (x, y) = two(&c, Counted { n: c.n });
    x.n + y.n
}
