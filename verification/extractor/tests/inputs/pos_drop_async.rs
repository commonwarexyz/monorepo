// The body of an async function owns its arguments. An argument that is still there at
// the end is dropped by the body.
pub async fn f<T>(_x: T) -> u8 {
    7
}
