//! Iterator::flat_map in a generic function whose inner type is its type parameter: rustc picks
//! the impls of that type at each caller (exact.rs flat_map_inner). Refused at the call.
fn g<U: Iterator<Item = u8>>(us: std::option::IntoIter<U>) -> Option<u8> {
    us.flat_map(|u| u).next()
}

pub fn f() -> Option<u8> {
    g(Some(0..2u8).into_iter())
}
