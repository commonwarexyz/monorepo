//! mailloc with its default configuration.

#![allow(unknown_lints)]
#![allow(
    benchmark_allocator,
    reason = "each binary measures the allocator it is named after"
)]

mod common;

use commonware_allocator::mailloc::Mailloc;

#[global_allocator]
static GLOBAL: Mailloc = Mailloc::new();

fn main() {
    common::run("mailloc");
}
