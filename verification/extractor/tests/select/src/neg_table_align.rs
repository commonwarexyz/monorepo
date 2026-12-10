//! hashbrown aligns the control bytes of a table to the larger of the element's alignment and its
//! group width, and the models of its table take the group width. An element aligned to 16
//! bytes is refused.
use hashbrown::HashTable;

#[repr(align(16))]
pub struct Wide(pub u64);

pub fn f() -> HashTable<Wide> {
    HashTable::with_capacity(4)
}
