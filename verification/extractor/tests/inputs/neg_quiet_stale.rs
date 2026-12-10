// An erased event whose argument cannot panic, in a function under quiet_events whose entry
// lists a panic: the listed line has none, so the entry is refused.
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
    observe!(x & 1)
}
