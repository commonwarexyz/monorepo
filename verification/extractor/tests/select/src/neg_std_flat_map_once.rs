//! Iterator::flat_map whose closure returns std::iter::Once, a OneShot iterator for which core
//! specializes next (exact.rs flat_map_inner). Refused at the call.
pub fn f() -> Option<u8> {
    (0..2u8).flat_map(std::iter::once).next()
}
