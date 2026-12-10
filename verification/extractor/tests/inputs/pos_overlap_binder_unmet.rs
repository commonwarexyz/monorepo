// The blanket impl unifies with the impl for usize, but no instance of Fixed matches Usize:
// Lean backtracks out of the blanket instance as Rust does.
pub trait Fixed {
    fn size() -> usize;
}

pub trait Size {
    fn size_of(&self) -> usize;
}

impl Fixed for u64 {
    fn size() -> usize {
        8
    }
}

impl<T: Fixed> Size for T {
    fn size_of(&self) -> usize {
        T::size()
    }
}

impl Size for usize {
    fn size_of(&self) -> usize {
        1
    }
}

pub fn f(a: u64, b: usize) -> usize {
    a.size_of() + b.size_of()
}
