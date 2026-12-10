// A bound that fixes the item type of the hand-written Iterator class, whose model declares
// no class for it.
pub struct C(pub u8);

fn first(mut items: impl Iterator<Item = C>) -> Option<C> {
    items.next()
}

pub fn f(v: Vec<C>) -> Option<C> {
    first(v.into_iter())
}
