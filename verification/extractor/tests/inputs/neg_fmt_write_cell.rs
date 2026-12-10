// core::fmt::write formats into a writer whose value cannot live in a cell of the world.
use std::fmt::{self, Write};
pub struct Log {
    pub text: String,
    pub since: std::time::Duration,
}
impl Write for Log {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.text.push_str(s);
        Ok(())
    }
}
pub fn f(w: &mut Log, n: u64) -> fmt::Result {
    fmt::write(w, format_args!("{}", n))
}
