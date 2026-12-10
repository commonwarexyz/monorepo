// An erased event whose argument can overflow, evaluated on two arms as tracing's event!
// does. The function is listed under events: the model draws whether the event is enabled
// and computes the argument once when it is.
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
        } else if metrics::log_enabled() {
            metrics::emit($x);
        }
    }};
}

pub fn f(x: u64) {
    observe!(x - 1)
}
