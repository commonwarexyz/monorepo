//! A LocalKey made by a call of LocalKey::new that thread_local! did not write: an unsafe call
//! without a model.
#![feature(thread_local_internals)]

use std::thread::LocalKey;

static mut V: u64 = 7;

fn inner(_: Option<&mut Option<u64>>) -> *const u64 {
    &raw const V
}

pub fn f() -> u64 {
    let k: LocalKey<u64> = unsafe { LocalKey::new(inner) };
    let k: &'static LocalKey<u64> = Box::leak(Box::new(k));
    k.with(|v| *v)
}
