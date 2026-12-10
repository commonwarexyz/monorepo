// The ordering of a fence must be a constant of the body.
use std::sync::atomic::{fence, Ordering};

pub fn f(o: Ordering) {
    fence(o);
}
