// A quiet_drop entry may not list a destructor that the drop glue of its type does not reach.
pub mod ext {
    pub struct Plain {
        pub items: Vec<u64>,
    }
}

pub fn f(p: ext::Plain) -> usize {
    p.items.len()
}
