// The content of the Box is moved out and put back on the success path. On the failure path
// the Box is empty, so its drop only releases memory. No destructor call may appear.
pub struct Wrap<T> {
    pub inner: T,
    pub count: u8,
}

fn step<T>(w: Wrap<T>) -> Result<Wrap<T>, u8> {
    if w.count == 0 {
        return Ok(w);
    }
    Ok(Wrap { inner: w.inner, count: w.count - 1 })
}

pub fn f<T>(mut b: Box<Wrap<T>>) -> Result<Box<Wrap<T>>, u8> {
    *b = step(*b)?;
    Ok(b)
}
