// A trait object of FnMut called twice: its state is as hidden as that of a type parameter.
pub fn f(g: &mut dyn FnMut() -> u64) -> u64 {
    let a = g();
    let b = g();
    a.wrapping_add(b)
}
