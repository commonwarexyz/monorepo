// The entry names code that appears in the file only on a line that does not panic (this
// comment: x / 2): refused, the code must be on the line of the panic.
mod metrics {
    pub fn enabled() -> bool {
        true
    }
    pub fn log_enabled() -> bool {
        false
    }
    pub fn emit(_v: u64) {}
}

macro_rules! observe {
    ($x:expr) => {{
        if metrics::enabled() {
            metrics::emit($x);
        }
    }};
}

pub fn f(x: u64) {
    if x > 0 {
        observe!(x - 1)
    }
}
