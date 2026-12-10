// A tuple with two components that keep a borrow holds two handles: no single place reads back
// from it.
pub mod ext {
    pub struct Half<'a>(pub &'a mut [u64]);

    pub fn halves(v: &mut [u64]) -> (Half<'_>, Half<'_>) {
        let (a, b) = v.split_at_mut(1);
        (Half(a), Half(b))
    }
}

pub fn f(v: &mut [u64]) -> usize {
    let h = ext::halves(v);
    drop(h);
    v.len()
}
