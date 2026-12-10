// The generated files erase the fallback destructor: a drop at a type without an instance
// of its own does not elaborate after them.
pub fn f(x: u64) -> u64 {
    x
}
