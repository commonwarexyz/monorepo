// The atomic is the second argument of the bound usize: Into<T>, not its own type.
use std::sync::atomic::AtomicUsize;
fn convert<T>(x: usize) -> T
where
    usize: Into<T>,
{
    x.into()
}
pub fn f() -> AtomicUsize {
    convert::<AtomicUsize>(1)
}
