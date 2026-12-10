// A function of this crate over any allocator: a caller can give one whose deallocate runs code.
// Refused at its parameters.
#![feature(allocator_api)]
use std::alloc::Allocator;

pub fn f<A: Allocator>(b: Box<u64, A>) -> u64 {
    let v = *b;
    v
}
