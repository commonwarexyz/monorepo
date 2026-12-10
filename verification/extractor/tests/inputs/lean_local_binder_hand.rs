// From<Box<T>> is From T T in Lean once Box is erased, so the binder of conv meets the goal of
// the reflexive From<T> for T that rustc chose in the else branch. That call passes the
// instance of the reflexive impl by name, so Lean does not take the binder in its place.
pub struct Bomb(pub u32);
impl From<Box<Bomb>> for Bomb {
    fn from(_: Box<Bomb>) -> Self {
        panic!()
    }
}
pub fn conv<T: From<Box<T>>>(flag: bool, x: T, y: Box<T>) -> T {
    if flag { <T as From<Box<T>>>::from(y) } else { <T as From<T>>::from(x) }
}
pub fn f(b: Bomb, y: Box<Bomb>) -> Bomb {
    conv(false, b, y)
}
