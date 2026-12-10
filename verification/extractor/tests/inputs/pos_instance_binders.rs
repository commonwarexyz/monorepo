// The instance of an impl asks for what its methods use: here the destructor of B. A
// function that uses the instance has to ask its own caller for the same binder. Without
// it Lean would look for the destructor on its own and find one of lower priority.
pub struct Wrapper<B>(pub B);
pub struct Closed;

impl<B> From<Wrapper<B>> for Closed {
    fn from(w: Wrapper<B>) -> Closed {
        drop(w);
        Closed
    }
}

pub fn f<B>(w: Wrapper<B>) -> Closed {
    Closed::from(w)
}
