// consume drops its T. At T = vec::IntoIter<&Bomb> Rust drops the references left, which runs
// nothing, while Lean writes the iterator as one over Bomb and drops each Bomb left.
pub struct Bomb(pub u32);

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!()
    }
}

fn consume<T>(t: T) {
    drop(t);
}

pub fn f(v: Vec<&Bomb>) {
    consume(v.into_iter());
}
