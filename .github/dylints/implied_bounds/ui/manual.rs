#![allow(dead_code)]

// A removal that would delete a comment has no suggestion.
pub fn commented<T: Ord /* total */ + Eq>(t: T) -> T {
    t
}

// A bound list cannot drop its last bound, so it has no suggestion.
pub trait Copyable: Clone
where
    Self: Copy,
{
}

// A nested associated type bound has no suggestion.
pub fn nested<I: Iterator<Item: Copy + Clone>>(mut i: I) -> Option<I::Item> {
    i.next()
}

// A declared nested bound is reported, and the bound that carries it is kept.
pub trait Stored {
    type Value: IntoIterator;
}
pub fn iter<S: Stored>(v: S::Value) -> <S::Value as IntoIterator>::IntoIter
where
    S::Value: IntoIterator<IntoIter: Iterator>,
{
    v.into_iter()
}

// Report redundant bounds in a macro without editing its shared template.
macro_rules! generated {
    () => {
        pub fn generated<T: Ord + Eq>(t: T) -> T {
            t
        }
    };
}
generated!();

fn main() {}
