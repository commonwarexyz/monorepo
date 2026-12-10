// rustc's effective visibility through the paths that reach an item from outside: a glob
// re-export and a re-export in a pub module export, a pub(crate) re-export does not, a type that
// only a pub function returns exports its pub method and field. A trait method of a type that
// only an impl Trait of a pub function reaches stays internal.
mod inner {
    pub fn deep() -> u8 {
        1
    }

    pub fn globbed() -> u8 {
        2
    }

    pub fn crated() -> u8 {
        3
    }

    pub struct Hidden {
        pub x: u8,
    }

    impl Hidden {
        pub fn get(&self) -> u8 {
            self.x
        }
    }

    pub struct Opaque(pub u8);

    impl super::Get for Opaque {
        fn get(&self) -> u8 {
            self.0
        }
    }
}

pub trait Get {
    fn get(&self) -> u8;
}

pub mod outer {
    pub use crate::inner::deep;
}

mod g {
    pub use crate::inner::globbed;
}
pub use g::*;

pub(crate) use inner::crated;

pub fn make() -> inner::Hidden {
    inner::Hidden { x: 1 }
}

pub fn opaque() -> impl Get {
    inner::Opaque(2)
}

pub fn f() -> u8 {
    outer::deep() + globbed() + crated() + make().get() + make().x + opaque().get()
}
