// An impl of Iterator whose Item has a Drop impl that is not extracted, used where no body drops
// an Item: the destructor of the Item would name the instance of that Drop impl, so the extractor
// refuses the impl, located.
use core::sync::atomic::{AtomicUsize, Ordering};

/// Yields one DA, then nothing.
pub struct Once {
    pub log: &'static AtomicUsize,
    pub left: bool,
}

impl Iterator for Once {
    type Item = DA;
    fn next(&mut self) -> Option<DA> {
        if self.left {
            self.left = false;
            Some(DA { log: self.log })
        } else {
            None
        }
    }
}

pub struct DA {
    pub log: &'static AtomicUsize,
}

impl Drop for DA {
    fn drop(&mut self) {
        self.log.fetch_add(10, Ordering::Relaxed);
    }
}

fn low<I: Iterator>(i: &I) -> usize {
    i.size_hint().0
}

/// The lower bound of the hint of a Once: 0.
pub fn f(log: &'static AtomicUsize) -> usize {
    let it = Once { log, left: true };
    low(&it)
}
