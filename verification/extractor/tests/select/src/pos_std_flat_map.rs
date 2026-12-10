//! Iterator::flat_map over chunks_exact (Std/Flatten.lean), the page loop of
//! Writer::append_full_pages: the second page of two buffers of 4 and 2 bytes, enumerated.
pub fn f() -> Option<(usize, u8)> {
    let a = [0u8, 1, 2, 3];
    let b = [4u8, 5];
    let bufs = [&a[..], &b[..]];
    let mut pages = bufs.iter().flat_map(|c| c.chunks_exact(2)).enumerate();
    pages.next();
    pages.next().map(|(i, p)| (i, p[0]))
}
