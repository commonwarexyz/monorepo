// An atomic fence is the row fence.
use std::sync::atomic::{fence, Ordering};
pub fn f() {
    fence(Ordering::Acquire);
}
