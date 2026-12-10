// A drop and replace of a part of a part behind a guard of a cell whose value derefs mutably to
// the part (a DerefMut impl of this crate), while a second guard is held. The instance of DerefMut
// names the one of Deref, which declares the destructor of its Target, and that reaches D.
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::cell::RefCell;

pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom")
        }
    }
}

pub struct Leaf {
    pub tag: usize,
    pub slot: Option<D>,
}

pub struct Inner {
    pub flag: bool,
    pub leaf: Leaf,
}

pub struct Pane {
    pub inner: Inner,
    pub mark: D,
}

impl Deref for Pane {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}

impl DerefMut for Pane {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.inner
    }
}

pub fn f(
    c1: &RefCell<Pane>,
    c2: &RefCell<(usize, Option<D>)>,
    log: &'static AtomicUsize,
) {
    let mut g1 = c1.borrow_mut();
    let mut g2 = c2.borrow_mut();
    g2.0 = 4;
    g1.flag = true;
    g1.leaf.tag = 5;
    g1.leaf.slot = Some(D { log, id: 2 });
}
