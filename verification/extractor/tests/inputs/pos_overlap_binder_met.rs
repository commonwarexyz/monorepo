// The blanket impl and the impl for Vec<u8> do not overlap in Rust: Vec<u8> is not Fixed.
// In Lean Vec<u8> is Array U8, and the impl of Fixed for [u8; 4] makes Fixed (Array U8)
// hold, so Lean could take the blanket instance for a Vec<u8>.
pub trait Fixed {
    fn size() -> usize;
}

pub trait Size {
    fn size_of(&self) -> usize;
}

impl Fixed for [u8; 4] {
    fn size() -> usize {
        4
    }
}

impl<T: Fixed> Size for T {
    fn size_of(&self) -> usize {
        T::size()
    }
}

impl Size for Vec<u8> {
    fn size_of(&self) -> usize {
        self.len()
    }
}

pub fn f(a: [u8; 4], v: Vec<u8>) -> usize {
    a.size_of() + v.size_of()
}
