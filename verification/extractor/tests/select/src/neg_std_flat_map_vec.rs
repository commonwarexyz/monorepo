//! Iterator::flat_map whose closure returns a Vec: its IntoIterator gives vec::IntoIter, another
//! type than the value the model of FlatMap keeps (exact.rs flat_map_inner). Refused at the call.
pub fn f() -> Option<u8> {
    (0..2u8).flat_map(|x| vec![x; 2]).next()
}
