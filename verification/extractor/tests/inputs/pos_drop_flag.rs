// The value is moved on one path only, so whether its destructor runs at the end depends on
// the path. A flag follows the move and guards the destructor.
fn consume<T>(_x: T) {}

pub fn f<T>(c: bool, x: T) {
    if c {
        consume(x);
    }
}
