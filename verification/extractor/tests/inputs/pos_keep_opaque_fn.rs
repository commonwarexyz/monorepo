// A call names a declaration, and only its binders count. A function of this crate that is not
// extracted is declared without a body and takes no Cell instance, so the body behind it, which
// holds a type the translation refuses, is not read for the values it keeps.
pub mod ext {
    use std::cell::Cell;

    pub struct Shared {
        pub count: Cell<u32>,
    }

    pub fn helper<T>(v: T) -> T {
        let s = Shared { count: Cell::new(2) };
        s.count.set(s.count.get() + 1);
        v
    }
}

pub fn f(x: u32) -> u32 {
    ext::helper(x)
}
