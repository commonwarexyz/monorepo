//! Finds secrets that an operation leaves in memory.
//!
//! An operation runs with several secrets and the same public input. A byte that it leaves behind
//! and that changes with the secret holds part of it. The comparison needs no list of intermediate
//! values, and it treats a named buffer, a moved value and a spilled register alike.
//!
//! Run the checks with `just test-wiping`, and add `--no-capture` to print how much stack each
//! operation uses and how much its scrub clears. The recipe adds `--cfg commonware_scrub_probe`,
//! without which there is no check of the sizes. The sizes assume optimized code, so the test
//! profile of the workspace optimizes this crate and the hashers. An unoptimized build fails.
//!
//! This crate holds only tests, for Linux. Miri cannot run them, because its stack has no frames to
//! scan and it does not provide `/proc/self/mem`.

#![cfg(all(test, target_os = "linux", not(miri)))]

mod cases;
#[cfg(commonware_scrub_probe)]
mod depth;
mod heap;
mod owners;
mod scan;
mod schemes;
mod stack;
mod wrap;
