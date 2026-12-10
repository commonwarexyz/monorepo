//! Programs over raw pointers for the semantic check of the raw memory rows (extractor/src/raw.rs,
//! DESIGN.md 4.7). The native side runs the defined ones (src/pure/raw.rs). raw/check.sh
//! extracts this file with memory = ["raw"] and runs the generated Lean on the same inputs, and
//! raw/miri.py runs every program under Miri.
//!
//! ```text
//!  name       std docs                      native run  expected result      Miri
//!  ub_*       undefined behaviour           never       ub                   reports UB
//!  alias_*    undefined by an aliasing      never       that of its defined  reports UB under a
//!             rule of from_raw_parts_mut                pair: the model has  borrow model only
//!                                                       no aliasing rules
//!  any other  defined                       yes         the native result    the native result
//! ```
#![allow(dead_code)]

use std::{
    alloc::{Layout, alloc, alloc_zeroed, dealloc},
    mem::ManuallyDrop,
    ptr::{self, NonNull},
    sync::atomic::{AtomicUsize, Ordering},
};

/// A digest of a byte slice that changes when a byte is lost, added or moved.
fn digest(s: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    let mut i = 0;
    while i < s.len() {
        acc = (acc * 31 + s[i] as u64 + 1) % 1_000_000_007;
        i += 1;
    }
    acc
}

fn layout(n: usize) -> Layout {
    Layout::array::<u8>(n).expect("layout")
}

/// Allocate, write a slice value, read it back, free.
pub fn write_read(vals: &[u8]) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    let d = digest(unsafe { std::slice::from_raw_parts(p, n) });
    unsafe { dealloc(p, layout(n)) };
    d
}

/// Read the bytes from offset k on.
pub fn offset_read(vals: &[u8], k: usize) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    let q = unsafe { p.add(k) };
    let d = digest(unsafe { std::slice::from_raw_parts(q, n - k) });
    let back = unsafe { q.sub(k) };
    unsafe { dealloc(back, layout(n)) };
    d
}

/// A zeroed allocation reads as zeros.
pub fn zeroed(n: usize) -> u64 {
    let p = unsafe { alloc_zeroed(layout(n)) };
    let d = digest(unsafe { std::slice::from_raw_parts(p, n) });
    unsafe { dealloc(p, layout(n)) };
    d
}

/// write_bytes over the second half, then a copy of a slice value over the first half.
pub fn fill(vals: &[u8], v: u8) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(2 * n)) };
    unsafe { ptr::write_bytes(p.add(n), v, n) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    let d = digest(unsafe { std::slice::from_raw_parts(p, 2 * n) });
    unsafe { dealloc(p, layout(2 * n)) };
    d
}

/// Copy from raw memory into a mutable slice value.
pub fn copy_back(vals: &[u8], out: &mut [u8]) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    unsafe { ptr::copy_nonoverlapping(p, out.as_mut_ptr(), n) };
    unsafe { dealloc(p, layout(n)) };
    digest(out)
}

pub struct Rec {
    pub refs: AtomicUsize,
    pub a: u64,
    pub b: u64,
}

/// A boxed record, read through a reference made from its raw pointer, then freed.
pub fn box_ref(a: u64) -> u64 {
    let r = Box::into_raw(Box::new(Rec {
        refs: AtomicUsize::new(1),
        a,
        b: a % 7,
    }));
    let x = unsafe { &*r };
    x.refs.fetch_add(2, Ordering::Relaxed);
    let v = x.a + x.b + x.refs.load(Ordering::Relaxed) as u64;
    unsafe { dealloc(r as *mut u8, Layout::new::<Rec>()) };
    v
}

/// A slice made from a raw pointer, written through twice, then the bytes read back.
pub fn slice_mut(vals: &[u8], v: u8) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    let s = unsafe { std::slice::from_raw_parts_mut(p, n) };
    s[0] = v;
    s[n - 1] = s[0] / 2 + 1;
    let d = digest(unsafe { std::slice::from_raw_parts(p, n) });
    unsafe { dealloc(p, layout(n)) };
    d
}

/// Owner::adopt_vec (runtime/src/iobuf/owner.rs) without the owner word: the vector's buffer
/// becomes an allocation of its capacity, freed later with the returned layout.
fn adopt_vec(vec: Vec<u8>) -> (NonNull<u8>, usize, usize, Layout) {
    let mut vec = ManuallyDrop::new(vec);
    let len = vec.len();
    let cap = vec.capacity();
    assert!(cap > 0, "capacity must be greater than zero");
    let layout = Layout::array::<u8>(cap).expect("vec capacity must fit a layout");
    let base = unsafe { NonNull::new_unchecked(vec.as_mut_ptr()) };
    (base, len, cap, layout)
}

/// From<Vec<u8>> for IoBufMut (runtime/src/iobuf/buf.rs) without the owner word: a vector
/// without capacity gives an empty buffer, any other is adopted.
pub fn from_vec(vec: Vec<u8>) -> (NonNull<u8>, usize, usize, Layout) {
    if vec.capacity() == 0 {
        return (NonNull::dangling(), 0, 0, Layout::new::<u8>());
    }
    adopt_vec(vec)
}

/// from_vec, then the readable bytes read back and the allocation freed. The digest and the
/// capacity, as digest + 1_000_000_007 * capacity.
pub fn from_vec_read(vec: Vec<u8>) -> u64 {
    let (ptr, len, cap, layout) = from_vec(vec);
    if cap == 0 {
        return 0;
    }
    let d = digest(unsafe { std::slice::from_raw_parts(ptr.as_ptr(), len) });
    unsafe { dealloc(ptr.as_ptr(), layout) };
    d + 1_000_000_007 * cap as u64
}

/// Read after the allocation is freed.
pub fn ub_use_after_free(vals: &[u8]) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    unsafe { dealloc(p, layout(n)) };
    digest(unsafe { std::slice::from_raw_parts(p, n) })
}

/// Free twice.
pub fn ub_double_free(n: usize) -> u64 {
    let p = unsafe { alloc(layout(n)) };
    unsafe { dealloc(p, layout(n)) };
    unsafe { dealloc(p, layout(n)) };
    0
}

/// An offset past the end of the allocation.
pub fn ub_out_of_bounds(vals: &[u8], extra: usize) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    let q = unsafe { p.add(n + extra) };
    let _ = q;
    unsafe { dealloc(p, layout(n)) };
    0
}

/// A read one byte past the end.
pub fn ub_read_past_end(vals: &[u8]) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    digest(unsafe { std::slice::from_raw_parts(p, n + 1) })
}

/// A read of bytes nothing has written.
pub fn ub_unwritten_read(n: usize) -> u64 {
    let p = unsafe { alloc(layout(n)) };
    digest(unsafe { std::slice::from_raw_parts(p, n) })
}

/// A use of a reference made from a raw pointer after the record is freed.
pub fn ub_ref_after_free(a: u64) -> u64 {
    let r = Box::into_raw(Box::new(Rec {
        refs: AtomicUsize::new(1),
        a,
        b: 0,
    }));
    let x = unsafe { &*r };
    unsafe { dealloc(r as *mut u8, Layout::new::<Rec>()) };
    x.a
}

/// A mutable slice over bytes nothing has written: "data must point to len consecutive
/// properly initialized values of type T".
pub fn ub_slice_mut_unwritten(n: usize) -> u64 {
    let p = unsafe { alloc(layout(n)) };
    let s = unsafe { std::slice::from_raw_parts_mut(p, n) };
    s[0] = 1;
    0
}

/// A free with a layout other than the allocation's.
pub fn ub_wrong_layout(n: usize) -> u64 {
    let p = unsafe { alloc(layout(n)) };
    unsafe { dealloc(p, layout(n + 1)) };
    0
}

/// A boxed word.
pub struct Word {
    pub v: u64,
}

/// Half a word.
pub struct Half {
    pub v: u32,
}

/// A boxed word read back through a reference made from its raw pointer, cast to bytes and back.
pub fn aligned_read(a: u64) -> u64 {
    let r = Box::into_raw(Box::new(Word { v: a }));
    let x = unsafe { &*(r as *mut u8 as *const Word) };
    let v = x.v;
    unsafe { dealloc(r as *mut u8, Layout::new::<Word>()) };
    v
}

/// A half word read through a reference made from a pointer one byte into a boxed word: in
/// bounds, but "the pointer must be properly aligned".
pub fn ub_misaligned_read(a: u64) -> u64 {
    let r = Box::into_raw(Box::new(Word { v: a }));
    let x = unsafe { &*((r as *mut u8).add(1) as *const Half) };
    let v = x.v as u64;
    unsafe { dealloc(r as *mut u8, Layout::new::<Word>()) };
    v
}

/// A mutable slice over the bytes, then a shared slice made from the same raw pointer and read,
/// then a write through the mutable slice. slice::from_raw_parts_mut: "the memory referenced by
/// the returned slice must not be accessed through any other pointer". Stacked Borrows reports
/// the write, Tree Borrows does not.
pub fn alias_read_write(vals: &[u8], v: u8) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    let s = unsafe { std::slice::from_raw_parts_mut(p, n) };
    let d = digest(unsafe { std::slice::from_raw_parts(p, n) });
    s[0] = v;
    let e = digest(unsafe { std::slice::from_raw_parts(p, n) });
    unsafe { dealloc(p, layout(n)) };
    d + e
}

/// The defined pair of alias_read_write: the reads go through the mutable slice, so no other
/// pointer accesses the memory while it lives.
pub fn slice_read_write(vals: &[u8], v: u8) -> u64 {
    let n = vals.len();
    let p = unsafe { alloc(layout(n)) };
    unsafe { ptr::copy_nonoverlapping(vals.as_ptr(), p, n) };
    let s = unsafe { std::slice::from_raw_parts_mut(p, n) };
    let d = digest(s);
    s[0] = v;
    let e = digest(s);
    unsafe { dealloc(p, layout(n)) };
    d + e
}
