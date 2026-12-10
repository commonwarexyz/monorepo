// A parameter that is an allocator through a supertrait of its bound: T: MyAlloc with
// MyAlloc: Allocator. A caller gives an allocator whose code the models skip. Refused at the
// parameters, whose bounds are read with their supertraits.
#![feature(allocator_api)]
use std::alloc::Allocator;

pub trait MyAlloc: Allocator + Default {}

pub fn f<T: MyAlloc>() -> usize {
    let mut v: Vec<u8, T> = Vec::new_in(T::default());
    v.push(1);
    v.len()
}
