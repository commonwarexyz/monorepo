// A quiet_drop entry names Q, so its callers skip its drop. A drop that goes through its
// instance, as a Vec of Q does, runs the generated destructor of its field: the instance
// takes the destructor of D as a binder instead of falling back to the uninterpreted one.
pub struct D {
    n: u64,
}

impl Drop for D {
    fn drop(&mut self) {
        self.n = 0;
    }
}

pub struct Q {
    d: D,
}

pub fn f(q: Vec<Q>) -> usize {
    q.len()
}
