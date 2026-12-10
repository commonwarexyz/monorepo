// write! into a local writer of first-order data, elaborated against the hand models: the
// generated Cell instance of the writer is the one the formatter model asks for.
use std::fmt::{self, Write};

pub struct Log {
    pub text: String,
    pub writes: u64,
}

impl Write for Log {
    fn write_str(&mut self, _s: &str) -> fmt::Result {
        self.writes += 1;
        Ok(())
    }
}

pub fn f(w: &mut Log, n: u64) -> fmt::Result {
    write!(w, "{}", n)
}
