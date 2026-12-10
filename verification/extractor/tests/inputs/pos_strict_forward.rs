// rustc chose impl PartialOrd<&B> for &A, which compares the referents. Lean's goal is the
// goal of the referents, which is the impl's where clause and is decided on its own.
pub fn less<T: PartialOrd>(a: T, b: T) -> bool {
    a < b
}

pub fn f(a: &u64, b: &u64) -> bool {
    less(a, b)
}
