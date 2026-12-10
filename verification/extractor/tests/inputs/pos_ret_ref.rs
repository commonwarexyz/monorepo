// A function returns a mutable reference to a field of its parameter. Its result is the
// referent, with a write-back function that puts a new referent into that field.
pub struct Counter {
    hits: u64,
    name: u64,
}

fn hits(counter: &mut Counter) -> &mut u64 {
    counter.name = 7;
    &mut counter.hits
}

pub fn f(counter: &mut Counter) {
    let h = hits(counter);
    *h += 1;
}
