// An erased event whose argument can overflow, in a function under quiet_events whose entry
// lists no panic: the check finds the panic of x - 1 and refuses the entry.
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

pub fn f(x: u64) {
    observe!(x - 1)
}
