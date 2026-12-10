// A closure that owns a value with a destructor is given to Option::map. When the option is
// None the closure is dropped, and its model, a Lean function, has no destructor to run.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub fn f(o: Option<u8>, l: Loud) -> Option<u8> {
    o.map(move |x| {
        let k = &l;
        x + k.0
    })
}
