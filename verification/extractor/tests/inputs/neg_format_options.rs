// A format placeholder with a width: Rust pads the text, and the Formatter model has
// default options only.
pub fn f(n: u64) -> String {
    format!("[{:>5}]", n)
}
