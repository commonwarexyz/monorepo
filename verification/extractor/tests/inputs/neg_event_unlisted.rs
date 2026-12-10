// An erased event whose argument can overflow, in a function under neither events nor
// quiet_events. Skipping the argument would drop the panic Rust has when the event is enabled.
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
    observe!(x - 1)
}
