// A list without a Drop impl whose nodes hold a value with one: the drop glue of Node reaches
// itself through tail and runs code at each node, refused at the type.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub struct Node {
    pub d: D,
    pub tail: Option<Box<Node>>,
}

pub fn f(log: &'static AtomicUsize) {
    let c = Node { d: D { log, id: 3 }, tail: None };
    let b = Node { d: D { log, id: 2 }, tail: Some(Box::new(c)) };
    let _a = Node { d: D { log, id: 1 }, tail: Some(Box::new(b)) };
}
