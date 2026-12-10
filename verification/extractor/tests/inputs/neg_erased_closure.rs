// An erased call runs a closure. Dropping the call would drop the effects of the closure.
// Found by review.
mod metrics {
    pub fn scope(f: impl FnOnce() -> u64) {
        f();
    }
}

pub fn f(x: u64) {
    metrics::scope(|| x + 1);
}
