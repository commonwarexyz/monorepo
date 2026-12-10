// An erased event whose argument can overflow, in a function under quiet_events: the model
// skips the argument, for the reason the entry gives.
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
