// An async fn re-points its mutable slice parameter at its own tail in a loop, after an await of
// a future that borrows it and after a call that borrows it. The coroutine body moves the
// parameter into a local first, and that local is the cursor. Every write lands in the slice
// the caller passed.
async fn fill_some(buf: &mut [u8], v: u8) -> usize {
    buf[0] = v;
    if buf.len() > 1 {
        buf[1] = v;
        2
    } else {
        1
    }
}

fn mark(buf: &mut [u8], v: u8) -> usize {
    buf[0] = v + 100;
    1
}

pub async fn f(mut buf: &mut [u8], mut v: u8) -> usize {
    let mut total = 0;
    while !buf.is_empty() {
        let n = fill_some(buf, v).await;
        total += n;
        buf = &mut buf[n..];
        if buf.is_empty() {
            break;
        }
        let m = mark(buf, v);
        total += m;
        buf = &mut buf[m..];
        v += 1;
    }
    total
}
