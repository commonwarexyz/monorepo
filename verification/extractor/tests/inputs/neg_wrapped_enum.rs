// An enum that wraps the reference has no field that holds it in every value.
pub mod ext {
    pub enum E<T> {
        A(T),
        B,
    }

    pub fn wrap<T>(t: T) -> E<T> {
        E::A(t)
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>) {
    let mut h = ext::wrap(x);
    ext::fill(&mut h);
}
