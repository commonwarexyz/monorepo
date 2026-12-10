//! A struct that carries a mutable reference out of a call and is taken apart at once: the
//! write through the reference goes back into the array. Rust: f() = 9121.

pub struct Slot<'a> {
    pub index: usize,
    pub value: &'a mut u64,
    pub prior: Option<u64>,
}

struct Table {
    values: [u64; 3],
    hits: u64,
}

impl Table {
    fn slot(&mut self, i: usize) -> Slot<'_> {
        self.hits += 1;
        let prior = Some(self.values[i]);
        Slot {
            index: i,
            value: &mut self.values[i],
            prior,
        }
    }
}

pub fn f() -> u64 {
    let mut t = Table {
        values: [1, 2, 3],
        hits: 0,
    };
    let Slot {
        index,
        value,
        prior,
    } = t.slot(1);
    *value = 9;
    let p = match prior {
        Some(p) => p,
        None => 0,
    };
    t.values[1] * 1000 + (index as u64) * 100 + p * 10 + t.hits
}
