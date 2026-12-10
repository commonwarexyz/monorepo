// A closure without state that takes a mutable reference, given to a root whose callable has
// state: refused, since the FnSt over the state () gives back no argument.
pub fn apply<F: FnMut(&mut u8)>(mut g: F) -> u8 {
    let mut x = 1;
    g(&mut x);
    x
}

pub fn f() -> u8 {
    apply(|x| *x += 1)
}
