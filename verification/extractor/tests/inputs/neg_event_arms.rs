// An erased event whose arms compute different arguments. One draw cannot stand for both.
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
    ($x:expr, $y:expr) => {{
        if metrics::enabled() {
            metrics::emit($x);
        } else if metrics::log_enabled() {
            metrics::emit($y);
        }
    }};
}

pub fn f(x: u64) {
    observe!(x - 1, x - 2)
}
