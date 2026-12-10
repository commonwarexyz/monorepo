// A bound on the open iterator type that the trait does not declare (Clone). The class of the
// pinned bound does not carry it, and a caller could not pass it through the projection.
#[derive(Clone)]
pub struct C(pub u8);

fn first<I: IntoIterator<Item = C>>(items: I) -> Option<C>
where
    I::IntoIter: Clone,
{
    let it = items.into_iter();
    it.clone().next()
}

pub fn f(v: Vec<C>) -> Option<C> {
    first(v)
}
