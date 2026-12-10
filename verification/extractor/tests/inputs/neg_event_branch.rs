// An erased event whose argument branches on a value of the caller. The overflow happens
// only on one side, so the effect cannot run unconditionally when the event is enabled.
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

pub fn f(x: u64, c: bool) {
    observe!(if c { x - 1 } else { 0 })
}
