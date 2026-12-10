// An erased function takes a reference to a value of a type parameter. The parameter can be
// an atomic or a lock, which the erased code could change.
pub mod metrics {
    pub fn record<T>(_x: &T) {}
}

pub fn f<T>(x: &T) {
    metrics::record(x);
}
