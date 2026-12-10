// A generic body calls Default::default of its type parameter, and a caller instantiates it
// with an atomic: the weak switch would not see that atomic operation.
use core::sync::atomic::AtomicUsize;

fn mk<T: Default>() -> T {
    T::default()
}

pub fn f() -> AtomicUsize {
    mk::<AtomicUsize>()
}
