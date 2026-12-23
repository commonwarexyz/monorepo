//! Finds secrets that an operation leaves in memory.
//!
//! An operation runs with several secrets and the same public input. A byte that it leaves behind
//! and that changes with the secret holds part of it. The comparison needs no list of intermediate
//! values, and it treats a named buffer, a moved value and a spilled register alike.
//!
//! This crate holds only tests. The stack scan needs an optimized build.

#![cfg(all(test, target_os = "linux", not(miri)))]

mod cases;
mod heap;
mod scan;
mod stack;
