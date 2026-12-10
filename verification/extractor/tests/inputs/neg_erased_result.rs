// The result of an erased call is used. Dropping the call would leave it without a value.
mod metrics {
    pub fn count() -> u64 {
        1
    }
}

pub fn f() -> u64 {
    metrics::count() + 1
}
