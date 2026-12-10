// A list with a Drop impl whose field holds the rest of the list: its drop glue reaches itself,
// refused at the type.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct List {
    pub log: &'static AtomicUsize,
    pub id: usize,
    pub tail: Option<Box<List>>,
}

impl Drop for List {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub fn f(log: &'static AtomicUsize) {
    let c = List { log, id: 3, tail: None };
    let b = List { log, id: 2, tail: Some(Box::new(c)) };
    let _a = List { log, id: 1, tail: Some(Box::new(b)) };
}
