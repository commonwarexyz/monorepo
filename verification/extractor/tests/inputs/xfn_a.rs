//! The crate whose function another crate makes into a pointer (xfn_b), and whose function
//! with a pointer in its signature no root of its own reaches (xfn_b_neg calls it).

pub fn inc(x: u64) -> u64 {
    x + 1
}

pub fn apply(op: fn(u64) -> u64, x: u64) -> u64 {
    op(x)
}
