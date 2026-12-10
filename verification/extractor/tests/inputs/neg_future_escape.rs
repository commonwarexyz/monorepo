// A future that holds a mutable borrow is handed to another function instead of being
// awaited. The extractor cannot tell when the borrowed place changes.
async fn g(x: &mut u64) {
    *x += 1;
}

fn consume<F>(_f: F) {}

pub async fn f(x: &mut u64) {
    let fut = g(x);
    consume(fut);
}
