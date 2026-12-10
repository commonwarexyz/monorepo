// An erased event whose argument calls a local function free of effects, in a function under
// quiet_events without panics: the check follows the call into its MIR and accepts the entry.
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

fn half(x: u64) -> u64 {
    x & 1
}

pub fn f(x: u64) {
    observe!(half(x))
}
