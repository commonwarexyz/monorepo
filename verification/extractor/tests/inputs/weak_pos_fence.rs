// Under the weak switch a fence is the fence of the weak model, with the ordering the MIR
// passes.
use std::sync::atomic::{fence, Ordering};

pub fn f() {
    fence(Ordering::Acquire);
}
