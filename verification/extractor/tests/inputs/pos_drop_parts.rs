// Each arm leaves nothing with a destructor behind: the payload is moved out in one arm
// and the other variant has no field. No destructor call may appear.
pub fn f<T>(x: Option<(u8, T)>) -> (u8, Option<T>) {
    match x {
        Some((n, v)) => (n, Some(v)),
        None => (0, None),
    }
}
