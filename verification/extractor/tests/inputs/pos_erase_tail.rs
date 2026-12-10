// A control for erasure: the erased macro is the tail expression of a branch, so the unit
// result of the function is assigned inside the region. Skipping the region must still
// bind it. Found by review.
macro_rules! observe {
    ($x:expr) => {{
        let _seen = $x;
    }};
}

pub fn f(c: bool, x: u64) {
    if c {
        observe!(x)
    }
}
