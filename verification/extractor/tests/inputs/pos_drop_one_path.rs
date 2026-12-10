// The local is assigned on one path only: rustc drops it under a drop flag, and the IR holds it
// in an Option that is some only where it was assigned.
pub fn f<T>(c: bool, y: T) {
    let x: T;
    if c {
        x = y;
    }
}
