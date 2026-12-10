// A callee may put the arguments into its result in another order than it takes them. The
// places of the handle follow the references in the result type, not the arguments.
pub mod ext {
    pub struct Ch<A, B> {
        pub a: A,
        pub b: B,
    }

    pub fn rev<A, B>(a: A, b: B) -> Ch<B, A> {
        Ch { a: b, b: a }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>, y: &mut Vec<u8>) {
    let mut h = ext::rev(x, y);
    ext::fill(&mut h);
}
