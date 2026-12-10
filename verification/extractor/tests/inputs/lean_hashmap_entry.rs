//! A std HashMap through its entries, as the page cache's residency lists use them: an occupied
//! entry read, then removed or set, a vacant entry dropped, then remove and get. Rust: f() = 177074.
use std::collections::hash_map::{Entry, HashMap};

/// The value under `k`, taken out when it is even and raised by 10 when it is odd.
fn pop(m: &mut HashMap<u64, u64>, k: u64) -> Option<u64> {
    let Entry::Occupied(mut e) = m.entry(k) else {
        return None;
    };
    let v = *e.get();
    if v % 2 == 0 {
        e.remove();
    } else {
        e.insert(v + 10);
    }
    Some(v)
}

pub fn f() -> u64 {
    let mut m = HashMap::new();
    m.insert(1, 4);
    m.insert(2, 7);
    m.insert(3, 9);
    let a = pop(&mut m, 1).unwrap_or(0);
    let b = pop(&mut m, 2).unwrap_or(0);
    let c = pop(&mut m, 5).unwrap_or(100);
    let d = m.remove(&3).unwrap_or(0);
    let e = m.remove(&1).unwrap_or(1000);
    let g = match m.get(&2) {
        Some(v) => *v,
        None => 0,
    };
    let h = match m.get(&1) {
        Some(v) => *v,
        None => 5000,
    };
    a + b * 10 + c + d * 100 + e + g * 10000 + h
}
