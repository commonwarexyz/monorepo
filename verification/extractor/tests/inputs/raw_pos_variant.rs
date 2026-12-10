// A field under an enum downcast through a reference made from a raw pointer is Ref.variant,
// and the match reads the value with Ref.get first.
pub enum Storage { Native { base: *mut u8, len: usize }, External(u64) }
pub struct Record { pub storage: Storage }
#[derive(Clone, Copy)]
pub struct Owner(*mut Record);
impl Owner {
    unsafe fn storage<'a>(self) -> Option<&'a Storage> {
        if self.0.is_null() {
            return None;
        }
        Some(&unsafe { &*self.0 }.storage)
    }
}
pub fn f(o: Owner) -> u64 {
    if let Some(Storage::External(inner)) = unsafe { o.storage() } {
        return *inner;
    }
    0
}
