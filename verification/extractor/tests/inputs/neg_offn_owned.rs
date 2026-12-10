// A closure without state whose captures have a destructor, given to a root whose callable has
// state: refused, since its FnSt over the state () would not run that destructor.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub fn fill<F: FnMut() -> u8>(mut make: F) -> u8 {
    make()
}

pub fn f() -> u8 {
    let g = Loud(7);
    fill(move || {
        let _r = &g;
        7
    })
}
