// The element type holds the type parameter behind a Box only: rustc gives it one layout
// for every instantiation, so its Lean type names one size.
pub struct Shared<B> {
    pub blob: Box<B>,
    pub index: u64,
}

fn alloc<B>(n: usize) -> Vec<Shared<B>> {
    Vec::with_capacity(n)
}

pub fn f(n: usize) -> Vec<Shared<u8>> {
    alloc::<u8>(n)
}
