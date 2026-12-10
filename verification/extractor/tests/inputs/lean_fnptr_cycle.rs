//! A struct holds function pointers whose type takes the struct that holds it, as the page cache
//! holds batches whose insert takes the cache. The code type names no other type, so the types
//! have no cycle. Rust: f() = 11.

struct Batch {
    insert: fn(&mut Cache, u64),
    n: u64,
}

struct Cache {
    batches: Vec<Batch>,
    total: u64,
}

fn add(c: &mut Cache, x: u64) {
    c.total += x;
}

fn twice(c: &mut Cache, x: u64) {
    c.total += 2 * x;
}

pub fn f() -> u64 {
    let mut c = Cache {
        batches: Vec::new(),
        total: 0,
    };
    c.batches.push(Batch { insert: add, n: 3 });
    c.batches.push(Batch { insert: twice, n: 4 });
    let mut i = 0;
    while i < 2 {
        let insert = c.batches[i].insert;
        let n = c.batches[i].n;
        insert(&mut c, n);
        i += 1;
    }
    c.total
}
