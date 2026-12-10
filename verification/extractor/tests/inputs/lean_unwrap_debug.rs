// Result::unwrap and expect format the error with its Debug in the panic hook, then drop it
// while the panic unwinds; unwrap_err formats and drops the Ok value. Debug of an E adds 1 to the
// counter every E of the input shares, its drop adds 10. A Debug that never returns: no panic.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::fmt;

pub struct E(pub AtomicUsize);

impl fmt::Debug for E {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fetch_add(1, Ordering::Relaxed);
        f.write_str("E")
    }
}

impl Drop for E {
    fn drop(&mut self) {
        self.0.fetch_add(10, Ordering::Relaxed);
    }
}

pub struct Spin;

impl fmt::Debug for Spin {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        loop {}
    }
}

pub fn unwrap_of(r: Result<u8, E>) -> u8 {
    r.unwrap()
}

pub fn expect_of(r: Result<u8, E>) -> u8 {
    r.expect("m")
}

pub fn unwrap_err_of(r: Result<E, u8>) -> u8 {
    r.unwrap_err()
}

pub fn unwrap_spin(r: Result<u8, Spin>) -> u8 {
    r.unwrap()
}

pub fn f() {}
