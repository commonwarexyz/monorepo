//! bcmalloc with its default configuration.

#![allow(unknown_lints)]
#![allow(
    benchmark_allocator,
    reason = "each binary measures the allocator it is named after"
)]

mod common;

use commonware_allocator::bcmalloc::Bcmalloc;

#[global_allocator]
static GLOBAL: Bcmalloc = Bcmalloc::new();

fn main() {
    common::run("bcmalloc");
}
