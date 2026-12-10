// The bound of mk is higher-ranked: it counts for the weak switch with its regions erased.
use std::sync::atomic::AtomicUsize;
pub trait Make<'a> {
    fn make(x: usize) -> Self;
}
impl<'a> Make<'a> for AtomicUsize {
    fn make(x: usize) -> Self {
        AtomicUsize::new(x)
    }
}
fn mk<T>(x: usize) -> T
where
    for<'a> T: Make<'a>,
{
    T::make(x)
}
pub fn f() -> AtomicUsize {
    mk::<AtomicUsize>(7)
}
