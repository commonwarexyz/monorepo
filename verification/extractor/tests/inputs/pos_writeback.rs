// A control for functions that return a mutable reference: Option::as_mut (the reference
// sits inside the result) and IndexMut on a Vec (the result is the reference).
pub struct Pair {
    pub a: Option<u64>,
    pub v: Vec<u64>,
}

pub fn f(p: &mut Pair, i: usize) -> u64 {
    if let Some(x) = p.a.as_mut() {
        *x += 1;
    }
    p.v[i] = 7;
    p.v[i] += 1;
    match p.a {
        Some(x) => x + p.v[i],
        None => 0,
    }
}
