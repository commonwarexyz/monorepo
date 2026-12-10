// The entry names the panic by its code, and a line in another field: refused, every field
// of an entry is checked for a source line.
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
