//! The platform allocator, as the baseline.

#![allow(unknown_lints)]
#![allow(
    benchmark_allocator,
    reason = "each binary measures the allocator it is named after"
)]

mod common;

fn main() {
    common::run("system");
}
