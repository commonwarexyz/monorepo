#![feature(panic_internals)]
#![allow(internal_features)]
// A panic that never unwinds: Rust aborts the process at panic_nounwind and runs no destructor.
pub fn f(n: u64) -> u64 {
    if n == 0 {
        core::panicking::panic_nounwind("zero");
    }
    n
}
