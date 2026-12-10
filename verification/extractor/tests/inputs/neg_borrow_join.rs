// Two branches point one reference at different places. The borrows pass must reject the
// write through it, because no single place stands for the reference after the join.
pub fn f(c: bool, a: &mut (u64, u64)) {
    let r = if c { &mut a.0 } else { &mut a.1 };
    *r = 1;
}
