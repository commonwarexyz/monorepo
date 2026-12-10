// A closure that captures a mutable reference goes to a generic function that calls it once
// per element, as IoBufsMut::coalesce does with for_each_chunk_mut. The callee is written as
// a variant 'lend that threads the closure state and returns it, and the caller reads the
// captured variable back from that state.
pub struct W {
    a: [u64; 2],
}

fn each(w: &mut W, mut g: impl FnMut(&mut u64)) {
    for x in w.a.iter_mut() {
        g(x);
    }
}

fn visit(w: &W, mut g: impl FnMut(u64)) {
    g(w.a[0]);
    g(w.a[1]);
}

pub fn f(w: &mut W) -> u64 {
    let mut total = 0u64;
    each(w, |x| {
        total += *x;
        *x = 0;
    });
    let src = [1u64, 2];
    visit(w, |v| total += v + src[1]);
    total
}
