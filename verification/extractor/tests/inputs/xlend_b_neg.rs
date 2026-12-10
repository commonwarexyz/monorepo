// A function item given to the root of another crate whose callable has state: refused.
fn seven() -> u8 {
    7
}

pub fn f() -> u8 {
    xlend_a::fill(seven)
}
