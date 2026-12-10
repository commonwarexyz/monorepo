// Vec::capacity passed as a value: each call through it would draw its own capacity answer
// for one vector, where the calls of exact.rs read it once.
fn twice<F: Fn(&Vec<u8>) -> usize>(f: F, v: &Vec<u8>) -> (usize, usize) {
    (f(v), f(v))
}

pub fn f(v: Vec<u8>) -> (usize, usize) {
    twice(Vec::<u8>::capacity, &v)
}
