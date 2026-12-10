// The atomic is reached through a projection of the bound A::Out: Default.
use std::sync::atomic::AtomicUsize;
pub trait Assoc {
    type Out;
}
pub struct S;
impl Assoc for S {
    type Out = AtomicUsize;
}
fn mk<A: Assoc>() -> A::Out
where
    A::Out: Default,
{
    A::Out::default()
}
pub fn f() -> AtomicUsize {
    mk::<S>()
}
