// The entry names the panic by its code: lines added above the panic change nothing.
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

// Three lines that move the event code down.
//
//
pub fn f(x: u64) {
    if x > 0 {
        observe!(x - 1)
    }
}
