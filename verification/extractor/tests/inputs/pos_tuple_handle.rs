// A call result that is a tuple with one component that keeps the borrow is a handle on the
// borrowed place, which is read back from that component (OccupiedEntry::remove gives
// (T, VacantEntry)).
pub mod ext {
    pub struct Slot<'a>(pub &'a mut Vec<u64>);

    pub fn take(v: &mut Vec<u64>) -> (u64, Slot<'_>) {
        (v.len() as u64, Slot(v))
    }
}

pub fn f(v: &mut Vec<u64>) -> u64 {
    ext::take(v).0
}
