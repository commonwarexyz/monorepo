// A downcast of a value read through a reference made from a raw pointer: another variant is
// undefined behaviour, as Ref.variant says, not a panic.
pub enum Storage { Native { base: *mut u8, len: usize }, External(u64) }
pub struct Record { pub storage: Storage }
pub fn f(p: *const Record) -> usize {
    let r = unsafe { &*p };
    match r.storage {
        Storage::Native { len, .. } => len,
        Storage::External(_) => 0,
    }
}
