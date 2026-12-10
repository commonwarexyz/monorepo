// unwrap and expect of the error types of core: the extractor binds their hand Debug models,
// so the panic path runs a modelled Debug and the call panics, as the Rust program does.
pub fn u32_expect(x: usize) -> u32 {
    u32::try_from(x).expect("m")
}

pub fn array_unwrap(v: &[u8]) -> [u8; 4] {
    <[u8; 4]>::try_from(v).unwrap()
}

pub fn f() {}
