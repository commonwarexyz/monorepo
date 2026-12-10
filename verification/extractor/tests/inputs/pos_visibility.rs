// The visibility of generated code (visibility.txt) is rustc's effective visibility: a pub item
// that cannot be reached from outside the crate is internal.
pub struct Api {
    pub shown: u64,
    hidden: u64,
}

impl Api {
    pub fn get(&self) -> u64 {
        self.shown + self.helper()
    }

    fn helper(&self) -> u64 {
        self.hidden
    }
}

pub(crate) fn crate_only(a: &Api) -> u64 {
    a.get()
}

mod inner {
    pub struct Hidden {
        pub x: u64,
    }

    pub fn make() -> Hidden {
        Hidden { x: 1 }
    }
}

pub fn f(a: &Api) -> u64 {
    crate_only(a) + inner::make().x
}
