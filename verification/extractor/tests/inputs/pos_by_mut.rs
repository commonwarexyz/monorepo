// A control for a &mut that enters a callee through a type parameter and does not live on
// in the result: the model returns the referent after its result, under a name with 'mut.
pub fn f(it: &mut std::vec::IntoIter<u64>) -> usize {
    Iterator::count(it)
}
