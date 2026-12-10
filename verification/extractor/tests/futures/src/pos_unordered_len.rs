// A FuturesUnordered in a field, read through a shared reference: len only reads the set.
use crate::common::Now;
use futures::stream::FuturesUnordered;

pub struct Holder {
    futures: FuturesUnordered<Now>,
}

pub fn f(h: &Holder) -> usize {
    h.futures.len()
}
