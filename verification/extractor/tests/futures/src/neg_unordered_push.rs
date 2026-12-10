// FuturesUnordered::push adds a future through a shared reference. The model holds the set by
// value, so the push would be lost: refused at the call.
use crate::common::Now;
use futures::stream::FuturesUnordered;

pub struct Holder {
    futures: FuturesUnordered<Now>,
}

pub fn f(h: &Holder) {
    h.futures.push(Now(1))
}
