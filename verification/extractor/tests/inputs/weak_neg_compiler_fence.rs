// A compiler fence has no weak operation.
use std::sync::atomic::{compiler_fence, Ordering};

pub fn f() {
    compiler_fence(Ordering::Acquire);
}
