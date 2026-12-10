// The event code a quiet_events entry skips can panic, and the entry names the panic by its
// line: refused, an edit that moves the line would make the extraction fail.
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
