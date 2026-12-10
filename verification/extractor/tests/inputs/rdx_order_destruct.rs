// Instances whose associated types reach Drop impls of this crate written after them: each
// instance declares the destructor of each associated type (NAME.destruct_FIELD), which names the
// instances of those Drop impls, so it follows them (assemble.rs flush_late).
use core::ops::{Add, Deref};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Iterator: yields one DA, then nothing.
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

/// Add whose Output has a Drop impl.
pub struct Num {
    pub log: &'static AtomicUsize,
}

impl Add for Num {
    type Output = DB;
    fn add(self, _o: Num) -> DB {
        DB { log: self.log }
    }
}

/// Deref to a value with a Drop impl whose field has one too.
pub struct Pan {
    pub e: EC,
}

impl Deref for Pan {
    type Target = EC;
    fn deref(&self) -> &EC {
        &self.e
    }
}

/// IntoIterator: two associated types, one Drop impl written before and one after.
pub struct Bag {
    pub log: &'static AtomicUsize,
}

impl IntoIterator for Bag {
    type Item = D1;
    type IntoIter = Drain;
    fn into_iter(self) -> Drain {
        Drain { d: D2 { log: self.log }, left: false }
    }
}

/// An iterator that holds a D2 and yields nothing.
pub struct Drain {
    pub d: D2,
    pub left: bool,
}

impl Iterator for Drain {
    type Item = D1;
    fn next(&mut self) -> Option<D1> {
        if self.left {
            self.left = false;
            Some(D1 { log: self.d.log })
        } else {
            None
        }
    }
}

/// A generic Deref whose Target has a generic Drop impl.
pub struct W<T> {
    pub h: Holder<T>,
}

impl<T> Deref for W<T> {
    type Target = Holder<T>;
    fn deref(&self) -> &Holder<T> {
        &self.h
    }
}

pub struct D1 {
    pub log: &'static AtomicUsize,
}

impl Drop for D1 {
    fn drop(&mut self) {
        self.log.fetch_add(1, Ordering::Relaxed);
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

pub struct DB {
    pub log: &'static AtomicUsize,
}

impl Drop for DB {
    fn drop(&mut self) {
        self.log.fetch_add(100, Ordering::Relaxed);
    }
}

pub struct EC {
    pub d: DC,
}

impl Drop for EC {
    fn drop(&mut self) {
        self.d.log.fetch_add(1000, Ordering::Relaxed);
    }
}

pub struct DC {
    pub log: &'static AtomicUsize,
}

impl Drop for DC {
    fn drop(&mut self) {
        self.log.fetch_add(10000, Ordering::Relaxed);
    }
}

pub struct D2 {
    pub log: &'static AtomicUsize,
}

impl Drop for D2 {
    fn drop(&mut self) {
        self.log.fetch_add(100000, Ordering::Relaxed);
    }
}

pub struct Holder<T> {
    pub v: Option<T>,
    pub log: &'static AtomicUsize,
}

impl<T> Drop for Holder<T> {
    fn drop(&mut self) {
        self.log.fetch_add(1000000, Ordering::Relaxed);
    }
}

/// Uses each instance: 1111110 in Rust (the bag yields no D1).
pub fn f(log: &'static AtomicUsize) {
    for _a in (Once { log, left: true }) {}
    let _b = Num { log } + Num { log };
    let p = Pan { e: EC { d: DC { log } } };
    let _n = p.d.log.load(Ordering::Relaxed);
    for _d in (Bag { log }) {}
    let w: W<u8> = W { h: Holder { v: None, log } };
    let _v = w.v.is_none();
}
