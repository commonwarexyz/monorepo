// std has its own impl of Debug for dyn Any + Send (core/src/any.rs): code fixed at
// extraction, not a vtable call. Without a hand instance it is refused like any other impl of
// another crate.
pub fn f(r: Result<u8, Box<dyn core::any::Any + Send>>) -> u8 {
    r.unwrap()
}
