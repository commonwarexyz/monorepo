// The event code a quiet_events entry skips can panic, and the entry names the panic by code that
// the file has on two lines: refused, a later panic on the other line would pass as this one.
mod metrics {
    pub fn enabled() -> bool {
        true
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

pub fn f(x: u64) -> u64 {
    if x > 0 {
        observe!(x - 1)
    }
    x - 1
}
