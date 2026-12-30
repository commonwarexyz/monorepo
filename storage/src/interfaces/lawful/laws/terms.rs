//! Observable results of production calls, in script order.

pub(in crate::interfaces::lawful) const PAGE: usize = 4096;

#[derive(PartialEq)]
pub(in crate::interfaces::lawful) enum Event {
    Size(u64),
    Position(u64),
    Boundary(u64),
    NeedsSync(bool),
    Bytes(Vec<u8>),
    Previous(Option<Vec<u64>>),
    Present(bool),
    Entries(Vec<(u64, Vec<u64>)>),
    Count(usize),
    Exhausted(bool),
}

/// The reference map is a sorted list of distinct keys.
pub(super) fn lower_bound(entries: &[(u64, Vec<u64>)], key: u64) -> usize {
    let mut i = 0;
    while i < entries.len() && entries[i].0 < key {
        i += 1;
    }
    i
}
