// A SeqCst fence is refused like a SeqCst access.
use std::sync::atomic::{fence, Ordering};

pub fn f() {
    fence(Ordering::SeqCst);
}
