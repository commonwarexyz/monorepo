// A callable parameter is called with a mutable reference. The call passes the referent and
// gets the new value back, like every call with a &mut argument.
fn apply(value: &mut u64, update: impl FnOnce(&mut u64)) {
    update(value);
}

pub fn f(value: &mut u64) {
    apply(value, |v| *v += 1);
}
