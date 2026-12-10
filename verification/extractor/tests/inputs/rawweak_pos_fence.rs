// With raw memory on too, a fence is still the fence of the weak model, never the row of
// the raw model.
use std::sync::atomic::{fence, Ordering};

pub fn f() {
    fence(Ordering::Release);
}
