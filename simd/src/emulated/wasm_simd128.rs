//! Emulation of WebAssembly SIMD128.

/// Emulated WebAssembly SIMD128 token with 16 byte, eight u16, four u32, and two u64 lanes.
///
/// Executes [`crate::Operation::wasm`] on any host.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmulatedWasmSimd128;

super::common::impl_common!(EmulatedWasmSimd128, 16, 8, 4, 2, wasm);

#[cfg(test)]
mod tests {
    use super::EmulatedWasmSimd128;

    #[test]
    fn common_contracts() {
        super::super::test_utils::common(EmulatedWasmSimd128);
        super::super::test_utils::basic_common(EmulatedWasmSimd128);
    }
}
