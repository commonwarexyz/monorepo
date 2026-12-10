// A bound that fixes the item type of the hand-written IntoIterator class and leaves IntoIter
// open. The model declares the class Pinned with IntoIter as a field: the definition takes
// [IntoIterator.Pinned I C].
pub struct C(pub u8);

fn first(items: impl IntoIterator<Item = C>) -> Option<C> {
    items.into_iter().next()
}

pub fn f(v: Vec<C>) -> Option<C> {
    first(v)
}
