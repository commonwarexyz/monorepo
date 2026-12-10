// As pos_wired_hand_field, without a hand model of the drop of ext::Res: its Drop impl is
// neither extracted nor modelled, so the wired destructor of Outer cannot drop r.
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
