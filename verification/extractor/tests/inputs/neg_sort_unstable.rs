// Pairs sorted by their first field: two pairs with the same key compare equal but differ,
// and sort_unstable may leave them in either order. The model sorts stably.
#[derive(PartialEq, Eq, PartialOrd)]
pub struct ByKey(pub u64, pub u64);

impl Ord for ByKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

pub fn f(v: &mut Vec<ByKey>) -> usize {
    v.sort_unstable();
    v.len()
}
