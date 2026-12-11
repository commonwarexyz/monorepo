//! Feeds arbitrary bcmalloc chunk allocator operations to its reference model.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| commonware_allocator::bcmalloc::testing::run_chunk_ops(data));
