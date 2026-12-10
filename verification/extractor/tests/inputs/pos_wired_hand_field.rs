// The Drop impl of Outer is wired to the destructor of its field r, of the type ext::Res that
// this crate does not generate. The hand model of Res has a Destruct instance, the model of the
// drop glue of Res with its own Drop impl: the wired destructor drops r through it.
pub mod ext {
    pub struct Res(pub u32);

    impl Drop for Res {
        fn drop(&mut self) {}
    }
}

pub struct Outer {
    pub r: ext::Res,
    pub n: u32,
}

impl Drop for Outer {
    fn drop(&mut self) {
        self.n = 0;
    }
}

pub fn f(o: Outer) {
    drop(o);
}
