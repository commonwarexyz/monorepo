// A type listed under no_drop holds a value whose destructor runs code. The listing covers
// the holder only, so the drop of what it holds would be lost.
pub mod ext {
    pub struct Holder<T> {
        pub value: T,
    }
}

pub struct Bomb;

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("drop");
    }
}

pub fn f(h: ext::Holder<Bomb>) -> u64 {
    let _ = &h;
    42
}
