//! Native execution tokens obtained after checking their CPU feature requirements.
//!
//! On x86-64 with SSE2 enabled, `NativeX86V4C` implements the x86v4c profile.
//! `NativeX86V3` implements only the common instructions with AVX2 and executes the
//! portable operation path.
//!
//! The AArch64 backends exist only when NEON is enabled at compile time. Targets without
//! it cannot enable NEON per function or name vector registers, so they fall back to the
//! portable scalar backend instead of failing to build.
//!
//! On `wasm32` with `simd128` enabled at compile time, `NativeWasmSimd128` implements
//! the common instructions with 128-bit `v128` vectors and executes the portable
//! operation path. Its constructor checks nothing because the type exists only in
//! those builds.

#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon"),
    all(
        target_arch = "wasm32",
        target_feature = "simd128",
        not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED,
        ))
    )
))]
mod partial;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub use neon::NativeNeon;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
macro_rules! impl_polynomial {
    () => {
        #[inline]
        fn clmul_u64(self, a: u64, b: u64) -> u128 {
            // SAFETY: Both x86 tokens guarantee SSE2 and PCLMULQDQ. The low word
            // of the product occupies the low 64 bits of a little-endian u128.
            unsafe {
                let x = _mm_cvtsi64_si128(a as i64);
                let y = _mm_cvtsi64_si128(b as i64);
                core::mem::transmute::<__m128i, u128>(_mm_clmulepi64_si128::<0>(x, y))
            }
        }

        #[inline]
        fn crc32c_u8(self, crc: u32, word: u8) -> u32 {
            // SAFETY: Construction established SSE4.2.
            unsafe { core::arch::x86_64::_mm_crc32_u8(crc, word) }
        }

        #[inline]
        fn crc32c_u16(self, crc: u32, word: u16) -> u32 {
            // SAFETY: Construction established SSE4.2.
            unsafe { core::arch::x86_64::_mm_crc32_u16(crc, word) }
        }

        #[inline]
        fn crc32c_u32(self, crc: u32, word: u32) -> u32 {
            // SAFETY: Construction established SSE4.2.
            unsafe { core::arch::x86_64::_mm_crc32_u32(crc, word) }
        }

        #[inline]
        fn crc32c_u64(self, crc: u32, word: u64) -> u32 {
            // SAFETY: Construction established SSE4.2.
            unsafe { core::arch::x86_64::_mm_crc32_u64(u64::from(crc), word) as u32 }
        }
    };
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86_u32x4;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86_v4c;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub use x86_v4c::NativeX86V4C;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86_v3;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub use x86_v3::NativeX86V3;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod arm_v9;
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub use arm_v9::NativeArmV9;

commonware_macros::stability_scope!(ALPHA, cfg(all(target_arch = "wasm32", target_feature = "simd128")) {
    mod wasm_simd128;
    pub use wasm_simd128::NativeWasmSimd128;
});

#[cfg(any(test, feature = "fuzz"))]
commonware_macros::stability_mod!(ALPHA, pub(crate) mod fuzz);
