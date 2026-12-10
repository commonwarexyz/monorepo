// Control: the five shapes with closures that own nothing whose drop runs code.
pub struct Holder<G> {
    pub g: G,
}
pub fn run_holder<G: FnOnce(Option<u32>, F) -> bool, F>(h: Holder<G>, o: Option<u32>, f: F) -> bool {
    (h.g)(o, f)
}
pub fn apply<G: FnOnce(Option<u32>, F) -> bool, F>(g: G, o: Option<u32>, f: F) -> bool {
    g(o, f)
}
pub fn apply_ref<G: Fn(Option<u32>, F) -> bool, F>(g: &G, o: Option<u32>, f: F) -> bool {
    g(o, f)
}
pub fn pick<F: FnOnce(u32) -> bool>() -> Holder<impl FnOnce(Option<u32>, F) -> bool> {
    Holder { g: Option::is_some_and }
}
pub struct Caller<F> {
    pub f: F,
}
impl<F: FnOnce(u32) -> bool> Caller<F> {
    pub fn run(self, o: Option<u32>) -> bool {
        apply(Option::is_some_and, o, self.f)
    }
}
pub fn by_field<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    run_holder(Holder { g: Option::is_some_and }, o, f)
}
pub fn by_ref<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    apply_ref(&Option::is_some_and, o, f)
}
pub fn by_return<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    let h = pick::<F>();
    (h.g)(o, f)
}
pub fn f() -> u32 {
    let k = 7u32;
    let mut n = 0u32;
    if by_field(Some(7), move |x| x == k) {
        n += 1;
    }
    if !by_ref(None, move |x| x == k) {
        n += 10;
    }
    if by_return(Some(3), move |x| x > k) {
        n += 100;
    }
    if (Caller { f: move |x: u32| x < k }).run(Some(2)) {
        n += 1000;
    }
    n
}
