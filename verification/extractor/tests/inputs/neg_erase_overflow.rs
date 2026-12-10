// An erased macro whose argument can overflow. Rust panics there, and skipping the region
// would drop that panic.
macro_rules! observe {
    ($x:expr) => {{
        let _seen = $x + 1;
    }};
}

pub fn f(x: u64) {
    observe!(x)
}
