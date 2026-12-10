// Two arguments declared as one type parameter: the result type does not say which reference
// sits where.
pub mod ext {
    pub struct Pair<T> {
        pub a: T,
        pub b: T,
    }

    pub fn pair<T>(a: T, b: T) -> Pair<T> {
        Pair { a, b }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>, y: &mut Vec<u64>) {
    let mut h = ext::pair(x, y);
    ext::fill(&mut h);
}
