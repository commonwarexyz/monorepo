//! snmalloc.

#![allow(unknown_lints)]
#![allow(
    benchmark_allocator,
    reason = "each binary measures the allocator it is named after"
)]

mod common;

#[global_allocator]
static GLOBAL: snmalloc_rs::SnMalloc = snmalloc_rs::SnMalloc;

fn main() {
    common::run("snmalloc");
}
