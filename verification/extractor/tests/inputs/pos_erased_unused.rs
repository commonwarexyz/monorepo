// A control for erasure: the result of an erased call is ignored, so the call vanishes.
mod metrics {
    pub fn count() -> u64 {
        1
    }
}

pub fn f(x: u64) -> u64 {
    let _ = metrics::count();
    x
}
