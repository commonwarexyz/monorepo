// The element type is an associated type: its size is the one of each impl.
pub trait Tr {
    type Elem;
}

impl Tr for u8 {
    type Elem = Box<u8>;
}

fn alloc<A: Tr>(n: usize) -> Vec<A::Elem> {
    Vec::with_capacity(n)
}

pub fn f(n: usize) -> Vec<Box<u8>> {
    alloc::<u8>(n)
}
