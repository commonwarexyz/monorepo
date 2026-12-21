//! mimalloc, as commonware-allocator vendors it, with its default configuration.

mod common;

use commonware_allocator::mimalloc;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

fn main() {
    common::run("mimalloc");
}
