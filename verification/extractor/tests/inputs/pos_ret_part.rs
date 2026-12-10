// The result holds a field of a vector element: a part of the referent that IndexMut lent.
// A write through the result goes into the element, then into the vector, then into self.
pub struct Slot {
    pub key: u64,
    pub value: u64,
}

pub struct Table {
    pub slots: Vec<Slot>,
    pub hits: u64,
}

impl Table {
    pub fn slot_mut(&mut self, i: usize) -> (usize, &mut u64) {
        self.hits += 1;
        (i, &mut self.slots[i].value)
    }
}

pub fn f(t: &mut Table, i: usize) -> u64 {
    let (_, v) = t.slot_mut(i);
    *v = 9;
    t.hits
}
