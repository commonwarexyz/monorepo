// An erased macro assigns a local that the function reads afterwards. Skipping the region
// would leave that local without a value.
macro_rules! observe {
    ($d:ident, $x:expr) => {
        $d = $x;
    };
}

pub fn f(x: u64) -> u64 {
    let y;
    observe!(y, x);
    y
}
