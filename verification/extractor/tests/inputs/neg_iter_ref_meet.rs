// both asks for IntoIterator at &Vec<u64> and at Vec<u64>, which are one goal in Lean: the
// instance bound for the reference would stand for the impl by value too.
pub fn both<A: IntoIterator, B: IntoIterator>(a: A, b: B) -> bool {
    let _ = a.into_iter();
    let _ = b.into_iter();
    true
}

pub fn f(v: &Vec<u64>) -> bool {
    both(v, v.clone())
}
