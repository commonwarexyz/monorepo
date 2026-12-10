// The root uses a local impl that the extractor cannot translate. The run must stop with
// the location inside that impl, not leave a missing instance for Lean to find.
pub struct Wide(pub u64);

impl From<Wide> for u64 {
    fn from(w: Wide) -> u64 {
        let p = &w.0 as *const u64;
        unsafe { *p }
    }
}

pub fn f(w: Wide) -> u64 {
    u64::from(w)
}
