//! A method of a type of a Commonware crate whose private field has its name takes the prime,
//! as it does in the crate that extracts the type, where the structure owns the plain name.
use commonware_codec::field::Counted;

pub fn f(c: &Counted) -> usize {
    c.len()
}
