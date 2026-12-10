// A part of a field is moved out before the second return and not before the first. Both
// returns share the drop of the owner. What is left of that field has nothing to drop, so
// one flag per field of the owner decides which destructors run.
pub struct State<T> {
    blobs: T,
    cursor: usize,
}

pub struct Owner<T, C> {
    context: C,
    state: State<T>,
}

fn consume<T>(_x: T) {}

pub fn f<T, C>(early: bool, late: bool, owner: Owner<T, C>) -> usize {
    if early {
        return 0;
    }
    let State { blobs, cursor } = owner.state;
    consume(blobs);
    if late {
        return 1;
    }
    cursor
}
