// A panic whose message formats a value with a Debug of this crate: Rust runs that Debug before
// the unwind, so the panic is a call of the model of core::panicking::panic_fmt, which the test
// models lack.
pub struct E(pub u8);

impl core::fmt::Debug for E {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("E")
    }
}

pub fn f(e: E) {
    panic!("{e:?}");
}
