// Vec::clear drops the elements: the model runs their destructor, so a generic caller takes
// the destructor of the element type as a binder.
pub fn f<T>(v: &mut Vec<T>) {
    v.clear();
}
