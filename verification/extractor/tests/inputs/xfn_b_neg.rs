//! A pointer of this crate handed to a function of another crate whose declared signature names
//! the pointer type: that crate's Lean type of the pointer cannot list this crate's function.

fn dbl(x: u64) -> u64 {
    x * 2
}

pub fn f() -> u64 {
    xfn_a::apply(dbl, 1)
}
