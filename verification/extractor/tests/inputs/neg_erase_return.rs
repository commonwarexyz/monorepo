// An erased macro returns from the function. Skipping its region would change control flow.
macro_rules! observe {
    ($x:expr) => {
        if $x > 3 {
            return $x;
        }
    };
}

pub fn f(x: u64) -> u64 {
    observe!(x);
    x
}
