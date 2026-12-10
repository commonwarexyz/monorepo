// A function item given to a root whose callable has state: refused, since only a closure becomes
// an FnSt over the state ().
pub fn seven() -> u8 {
    7
}

pub fn fill<F: FnMut() -> u8>(mut make: F) -> u8 {
    make()
}

pub fn f() -> u8 {
    fill(seven)
}
