// A bound that fixes IntoIter and leaves Item open. The class Pinned takes the item type as
// an argument and declares IntoIter as a field, so it does not describe this bound.
pub struct C(pub u8);

fn first(items: impl IntoIterator<IntoIter = std::vec::IntoIter<C>>) -> usize {
    items.into_iter().len()
}

pub fn f(v: Vec<C>) -> usize {
    first(v)
}
