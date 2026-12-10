// write! into a local writer of first-order data: the formatter keeps it in a cell, so the
// writer type gets its Cell instance.
use std::fmt::{self, Write};

pub struct Log {
    pub text: String,
    pub writes: u64,
}

impl Write for Log {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.text.push_str(s);
        self.writes += 1;
        Ok(())
    }
}

pub fn f(w: &mut Log, n: u64) -> fmt::Result {
    write!(w, "{}", n)
}
