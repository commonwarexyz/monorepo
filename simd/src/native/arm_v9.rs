//! Native implementation of the Armv9-A SVE2 instruction profile.

use super::neon::NativeNeon;
use crate::{ArmV9, ClMul, Neon, Operation, Simd};
#[commonware_macros::stability(ALPHA)]
use core::arch::aarch64::{vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64};
use core::arch::{
    aarch64::{vreinterpretq_u32_u64, vreinterpretq_u64_u32},
    asm,
};

/// Native Armv9 execution token for the NEON profile plus SHA3, SVE and SVE2.
///
/// Every SVE register has at least 128 bits. Using only the low 128 bits preserves
/// the NEON lane counts across threads with different SVE vector lengths.
#[derive(Clone, Copy, Debug)]
pub struct NativeArmV9(NativeNeon);

impl NativeArmV9 {
    /// Returns a token when the CPU supports the NEON profile, SHA3, SVE and SVE2.
    ///
    /// With `std`, checks at runtime. Otherwise all features must be enabled at
    /// compile time.
    #[inline]
    pub fn new() -> Option<Self> {
        let neon = NativeNeon::new()?;

        // Rust's sha3 feature includes both FEAT_SHA3 and FEAT_SHA512.
        #[cfg(feature = "std")]
        let supported = std::arch::is_aarch64_feature_detected!("sha3")
            && std::arch::is_aarch64_feature_detected!("sve")
            && std::arch::is_aarch64_feature_detected!("sve2");
        #[cfg(not(feature = "std"))]
        let supported = cfg!(all(
            target_feature = "sha3",
            target_feature = "sve",
            target_feature = "sve2"
        ));
        supported.then_some(Self(neon))
    }

    #[inline]
    #[target_feature(enable = "neon,sha2,sha3,crc,aes,sve,sve2")]
    unsafe fn execute_arm_v9<O: Operation<Self>>(self, operation: O) -> O::Output {
        operation.arm_v9(self)
    }

    /// Applies the destructive SVE2 bitwise instruction `ENCODING` with `dn` in Zdn, `m` in
    /// Zm, and `k` in Zk, and returns the new Zdn.
    #[inline]
    fn sve2_bitwise3<const ENCODING: u32>(
        self,
        mut dn: <Self as Simd>::U64,
        m: <Self as Simd>::U64,
        k: <Self as Simd>::U64,
    ) -> <Self as Simd>::U64 {
        const { assert!(ENCODING == EOR3_ENCODING || ENCODING == BCAX_ENCODING) };
        // SAFETY: Construction established NEON, SVE, and SVE2. Every SVE vector
        // length is at least 128 bits. Vn aliases Zn's low 128 bits, and EOR3
        // and BCAX are bitwise, so arbitrary higher source bits cannot affect
        // the modeled lanes. Only the declared destination register is written,
        // and both other source registers are preserved. Destination bits above
        // 128 may change, and no Rust value of this type observes them. Neither
        // instruction accesses memory, the stack, or flags.
        unsafe {
            asm!(
                ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                ".ifc {dn:v},v\\n",
                ".set .Lsve2_dn, \\n",
                ".endif",
                ".ifc {m:v},v\\n",
                ".set .Lsve2_m, \\n",
                ".endif",
                ".ifc {k:v},v\\n",
                ".set .Lsve2_k, \\n",
                ".endif",
                ".endr",
                ".inst {encoding} + (.Lsve2_m << 16) + (.Lsve2_k << 5) + .Lsve2_dn",
                dn = inout(vreg) dn,
                m = in(vreg) m,
                k = in(vreg) k,
                encoding = const ENCODING,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        dn
    }

    /// Applies the destructive SVE2 instruction `XAR Zdn, Zdn, Zm, #N` on `WIDTH`-bit
    /// elements with `dn` in Zdn and `m` in Zm, and returns the new Zdn.
    ///
    /// Callers reject `N == 0` and `N >= WIDTH` before reaching the instruction.
    #[inline]
    fn sve2_xar<const WIDTH: u32, const N: u32>(
        self,
        mut dn: <Self as Simd>::U64,
        m: <Self as Simd>::U64,
    ) -> <Self as Simd>::U64 {
        const { assert!(WIDTH == 32 || WIDTH == 64) };
        // SAFETY: Construction established NEON, SVE, and SVE2. Every SVE vector
        // length is at least 128 bits. Vn aliases Zn's low 128 bits, and XAR acts
        // independently on each element, so arbitrary higher source bits cannot
        // affect the modeled lanes. Only the declared destination register is
        // written, and the source register is preserved. Destination bits above
        // 128 may change, and no Rust value of this type observes them. XAR does
        // not access memory, the stack, or flags.
        unsafe {
            asm!(
                ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                ".ifc {dn:v},v\\n",
                ".set .Lxar_dn, \\n",
                ".endif",
                ".ifc {m:v},v\\n",
                ".set .Lxar_m, \\n",
                ".endif",
                ".endr",
                ".inst {encoding} + (.Lxar_m << 5) + .Lxar_dn",
                dn = inout(vreg) dn,
                m = in(vreg) m,
                encoding = const xar_encoding(WIDTH, N),
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        dn
    }

    /// Counts leading zeros in each 64-bit lane via SVE `CLZ Zd.D, P0/M, Zn.D`.
    #[inline]
    fn sve_clz64(self, value: <Self as Simd>::U64) -> <Self as Simd>::U64 {
        let out: <Self as Simd>::U64;

        // SAFETY: The token establishes NEON and SVE. Vn aliases the low 128 bits of Zn. PTRUE
        // enables every 64-bit lane and P0 is declared clobbered. CLZ overwrites each lane
        // independently, so the two low results depend only on the input V register. Upper lanes
        // are discarded. Neither instruction touches memory, the stack or flags.
        unsafe {
            asm!(
                ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                ".ifc {out:v},v\\n",
                ".set .Lclz_d, \\n",
                ".endif",
                ".ifc {src:v},v\\n",
                ".set .Lclz_n, \\n",
                ".endif",
                ".endr",
                ".inst {ptrue}",
                ".inst {clz} + (.Lclz_n << 5) + .Lclz_d",
                out = lateout(vreg) out,
                src = in(vreg) value,
                ptrue = const PTRUE_P0_D_ENCODING,
                clz = const CLZ_P0_D_ENCODING,
                out("p0") _,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        out
    }
}

const _: () = crate::core::assert_lane_relation::<NativeArmV9>();

impl Simd for NativeArmV9 {
    #[inline]
    fn clmul_u64(self, a: u64, b: u64) -> u128 {
        self.0.clmul_u64(a, b)
    }

    #[inline]
    fn crc32c_u8(self, crc: u32, word: u8) -> u32 {
        self.0.crc32c_u8(crc, word)
    }

    #[inline]
    fn crc32c_u16(self, crc: u32, word: u16) -> u32 {
        self.0.crc32c_u16(crc, word)
    }

    #[inline]
    fn crc32c_u32(self, crc: u32, word: u32) -> u32 {
        self.0.crc32c_u32(crc, word)
    }

    #[inline]
    fn crc32c_u64(self, crc: u32, word: u64) -> u32 {
        self.0.crc32c_u64(crc, word)
    }

    type U32x4 = <NativeNeon as Simd>::U32x4;

    #[inline]
    fn u32x4_load(self, input: &[u32]) -> Self::U32x4 {
        self.0.u32x4_load(input)
    }

    #[inline]
    fn u32x4_store(self, value: Self::U32x4, output: &mut [u32]) {
        self.0.u32x4_store(value, output)
    }

    #[inline]
    fn u32x4_add(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_add(a, b)
    }

    #[inline]
    fn u32x4_shuffle<const MASK: i32>(self, value: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_shuffle::<MASK>(value)
    }

    #[inline]
    fn u32x4_load_be(self, input: &[u8]) -> Self::U32x4 {
        self.0.u32x4_load_be(input)
    }

    #[inline]
    fn u32x4_load_be2(self, input: &[u8]) -> Self::U32x4 {
        self.0.u32x4_load_be2(input)
    }

    #[inline]
    fn u32x4_store_be(self, value: Self::U32x4, output: &mut [u8]) {
        self.0.u32x4_store_be(value, output)
    }

    #[inline]
    fn u32x4_align<const N: i32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_align::<N>(a, b)
    }

    #[inline]
    fn u32x4_blend<const MASK: i32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_blend::<MASK>(a, b)
    }

    #[inline]
    fn u32x4_load_le(self, input: &[u8]) -> Self::U32x4 {
        self.0.u32x4_load_le(input)
    }

    #[inline]
    fn u32x4_store_le(self, value: Self::U32x4, output: &mut [u8]) {
        self.0.u32x4_store_le(value, output)
    }

    #[inline]
    fn u32x4_xor(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_xor(a, b)
    }

    #[inline]
    fn u32x4_rotate_right<const N: u32>(self, value: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_rotate_right::<N>(value)
    }

    #[inline]
    fn u32x4_zip_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_zip_lo(a, b)
    }

    #[inline]
    fn u32x4_zip_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_zip_hi(a, b)
    }

    #[inline]
    fn u32x4_zip64_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_zip64_lo(a, b)
    }

    #[inline]
    fn u32x4_zip64_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_zip64_hi(a, b)
    }

    #[inline]
    fn u32x4_unzip_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_unzip_lo(a, b)
    }

    #[inline]
    fn u32x4_unzip_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.u32x4_unzip_hi(a, b)
    }

    #[inline]
    fn prefetch_read(self, data: &[u8]) {
        self.0.prefetch_read(data);
    }

    type U8 = <NativeNeon as Simd>::U8;
    const U8_LANES: usize = 16;
    type U16 = <NativeNeon as Simd>::U16;
    const U16_LANES: usize = 8;
    type U32 = <NativeNeon as Simd>::U32;
    const U32_LANES: usize = 4;
    type U64 = <NativeNeon as Simd>::U64;
    const U64_LANES: usize = 2;

    #[inline]
    fn u8_load(self, input: &[u8]) -> Self::U8 {
        self.0.u8_load(input)
    }

    #[inline]
    fn u8_store(self, value: Self::U8, output: &mut [u8]) {
        self.0.u8_store(value, output)
    }

    #[inline]
    fn u8_splat(self, value: u8) -> Self::U8 {
        self.0.u8_splat(value)
    }

    #[inline]
    fn u8_xor(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_xor(a, b)
    }

    #[inline]
    fn u8_load_partial(self, input: &[u8]) -> Self::U8 {
        self.0.u8_load_partial(input)
    }

    #[inline]
    fn u8_store_partial(self, value: Self::U8, output: &mut [u8]) {
        self.0.u8_store_partial(value, output)
    }

    #[inline]
    fn u8_and(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_and(a, b)
    }

    type U8Table = <NativeNeon as Simd>::U8Table;

    #[inline]
    fn u8_table_load(self, table: &[u8; 16]) -> Self::U8Table {
        self.0.u8_table_load(table)
    }

    #[inline]
    fn u8_table_lookup(self, table: Self::U8Table, indices: Self::U8) -> Self::U8 {
        self.0.u8_table_lookup(table, indices)
    }

    #[inline]
    fn u8_or(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_or(a, b)
    }

    #[inline]
    fn u8_add(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_add(a, b)
    }

    #[inline]
    fn u8_sub(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_sub(a, b)
    }

    #[inline]
    fn u8_add_saturating(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_add_saturating(a, b)
    }

    #[inline]
    fn u8_sub_saturating(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_sub_saturating(a, b)
    }

    #[inline]
    fn u8_min(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_min(a, b)
    }

    #[inline]
    fn u8_max(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_max(a, b)
    }

    #[inline]
    fn u8_eq(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_eq(a, b)
    }

    #[inline]
    fn u8_gt(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_gt(a, b)
    }

    #[inline]
    fn u8_movemask(self, value: Self::U8) -> u64 {
        self.0.u8_movemask(value)
    }

    #[inline]
    fn u8_any(self, value: Self::U8) -> bool {
        self.0.u8_any(value)
    }

    #[inline]
    fn u8_all(self, value: Self::U8) -> bool {
        self.0.u8_all(value)
    }

    #[inline]
    fn u8_zip_lo(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_zip_lo(a, b)
    }

    #[inline]
    fn u8_zip_hi(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_zip_hi(a, b)
    }

    #[inline]
    fn u8_unzip_even(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_unzip_even(a, b)
    }

    #[inline]
    fn u8_unzip_odd(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        self.0.u8_unzip_odd(a, b)
    }

    #[inline]
    fn u8_shl<const N: u32>(self, value: Self::U8) -> Self::U8 {
        self.0.u8_shl::<N>(value)
    }

    #[inline]
    fn u8_shr<const N: u32>(self, value: Self::U8) -> Self::U8 {
        self.0.u8_shr::<N>(value)
    }

    #[inline]
    fn u8_xor_fold(self, value: Self::U8) -> u8 {
        self.0.u8_xor_fold(value)
    }

    #[inline]
    fn u16_load(self, input: &[u16]) -> Self::U16 {
        self.0.u16_load(input)
    }

    #[inline]
    fn u16_store(self, value: Self::U16, output: &mut [u16]) {
        self.0.u16_store(value, output)
    }

    #[inline]
    fn u16_splat(self, value: u16) -> Self::U16 {
        self.0.u16_splat(value)
    }

    #[inline]
    fn u16_add(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_add(a, b)
    }

    #[inline]
    fn u16_sub(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_sub(a, b)
    }

    #[inline]
    fn u16_mul(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_mul(a, b)
    }

    #[inline]
    fn u16_mul_high(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_mul_high(a, b)
    }

    #[inline]
    fn u16_mul_add_pairs(self, a: Self::U16, b: Self::U16) -> Self::U32 {
        self.0.u16_mul_add_pairs(a, b)
    }

    #[inline]
    fn u16_min(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_min(a, b)
    }

    #[inline]
    fn u16_and(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_and(a, b)
    }

    #[inline]
    fn u16_xor(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_xor(a, b)
    }

    #[inline]
    fn u16_shl<const N: u32>(self, value: Self::U16) -> Self::U16 {
        self.0.u16_shl::<N>(value)
    }

    #[inline]
    fn u16_shr<const N: u32>(self, value: Self::U16) -> Self::U16 {
        self.0.u16_shr::<N>(value)
    }

    #[inline]
    fn u32_load(self, input: &[u32]) -> Self::U32 {
        self.0.u32_load(input)
    }

    #[inline]
    fn u32_store(self, value: Self::U32, output: &mut [u32]) {
        self.0.u32_store(value, output)
    }

    #[inline]
    fn u32_load_le(self, input: &[u8]) -> Self::U32 {
        self.0.u32_load_le(input)
    }

    #[inline]
    fn u32_store_le(self, value: Self::U32, output: &mut [u8]) {
        self.0.u32_store_le(value, output)
    }

    #[inline]
    fn u32_splat(self, value: u32) -> Self::U32 {
        self.0.u32_splat(value)
    }

    #[inline]
    fn u32_xor(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_xor(a, b)
    }

    #[inline]
    fn u32_add(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_add(a, b)
    }

    #[inline]
    fn u32_rotate_right<const N: u32>(self, value: Self::U32) -> Self::U32 {
        self.0.u32_rotate_right::<N>(value)
    }

    #[inline]
    fn u32_sub(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_sub(a, b)
    }

    #[inline]
    fn u32_and(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_and(a, b)
    }

    #[inline]
    fn u32_or(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_or(a, b)
    }

    #[inline]
    fn u32_shl<const N: u32>(self, value: Self::U32) -> Self::U32 {
        self.0.u32_shl::<N>(value)
    }

    #[inline]
    fn u32_shr<const N: u32>(self, value: Self::U32) -> Self::U32 {
        self.0.u32_shr::<N>(value)
    }

    #[inline]
    fn u32_select(self, mask: Self::U32, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_select(mask, a, b)
    }

    #[inline]
    fn u32_mul(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_mul(a, b)
    }

    #[inline]
    fn u32_mul_even(self, a: Self::U32, b: Self::U32) -> Self::U64 {
        self.0.u32_mul_even(a, b)
    }

    #[inline]
    fn u32_mul_odd(self, a: Self::U32, b: Self::U32) -> Self::U64 {
        self.0.u32_mul_odd(a, b)
    }

    #[inline]
    fn u32_min(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_min(a, b)
    }

    #[inline]
    fn u32_max(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_max(a, b)
    }

    #[inline]
    fn u32_permute(self, value: Self::U32, indices: Self::U32) -> Self::U32 {
        self.0.u32_permute(value, indices)
    }

    #[inline]
    fn u32_permute2(self, a: Self::U32, b: Self::U32, indices: Self::U32) -> Self::U32 {
        self.0.u32_permute2(a, b, indices)
    }

    #[inline]
    fn u64_load(self, input: &[u64]) -> Self::U64 {
        self.0.u64_load(input)
    }

    #[inline]
    fn u64_store(self, value: Self::U64, output: &mut [u64]) {
        self.0.u64_store(value, output)
    }

    #[inline]
    fn u64_splat(self, value: u64) -> Self::U64 {
        self.0.u64_splat(value)
    }

    #[inline]
    fn u64_add(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_add(a, b)
    }

    #[inline]
    fn u64_shl<const N: u32>(self, value: Self::U64) -> Self::U64 {
        self.0.u64_shl::<N>(value)
    }

    #[inline]
    fn u64_shr<const N: u32>(self, value: Self::U64) -> Self::U64 {
        self.0.u64_shr::<N>(value)
    }

    #[inline]
    fn u64_shl_var(self, value: Self::U64, shift: Self::U64) -> Self::U64 {
        self.0.u64_shl_var(value, shift)
    }

    #[inline]
    fn u64_shr_var(self, value: Self::U64, shift: Self::U64) -> Self::U64 {
        self.0.u64_shr_var(value, shift)
    }

    #[inline]
    fn u64_and(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_and(a, b)
    }

    #[inline]
    fn u64_or(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_or(a, b)
    }

    #[inline]
    fn u64_sub(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_sub(a, b)
    }

    #[inline]
    fn u64_xor(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_xor(a, b)
    }

    #[inline]
    fn u64_rotate_left<const N: u32>(self, value: Self::U64) -> Self::U64 {
        self.0.u64_rotate_left::<N>(value)
    }

    #[inline]
    fn u64_rotate_right<const N: u32>(self, value: Self::U64) -> Self::U64 {
        self.0.u64_rotate_right::<N>(value)
    }

    #[inline]
    fn u64_andnot(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_andnot(a, b)
    }

    #[inline]
    fn u64_xor3(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
        self.sve2_bitwise3::<EOR3_ENCODING>(a, b, c)
    }

    #[inline]
    fn u64_select(self, mask: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_select(mask, a, b)
    }

    #[inline]
    fn u64_extract<const N: usize>(self, value: Self::U64) -> u64 {
        self.0.u64_extract::<N>(value)
    }

    #[inline]
    fn u64_insert<const N: usize>(self, value: Self::U64, lane: u64) -> Self::U64 {
        self.0.u64_insert::<N>(value, lane)
    }

    #[inline]
    fn u8_as_u16(self, value: Self::U8) -> Self::U16 {
        self.0.u8_as_u16(value)
    }

    #[inline]
    fn u16_as_u8(self, value: Self::U16) -> Self::U8 {
        self.0.u16_as_u8(value)
    }

    #[inline]
    fn u16_as_u32(self, value: Self::U16) -> Self::U32 {
        self.0.u16_as_u32(value)
    }

    #[inline]
    fn u32_as_u16(self, value: Self::U32) -> Self::U16 {
        self.0.u32_as_u16(value)
    }

    #[inline]
    fn u8_as_u32(self, value: Self::U8) -> Self::U32 {
        self.0.u8_as_u32(value)
    }

    #[inline]
    fn u32_as_u8(self, value: Self::U32) -> Self::U8 {
        self.0.u32_as_u8(value)
    }

    #[inline]
    fn u8_as_u64(self, value: Self::U8) -> Self::U64 {
        self.0.u8_as_u64(value)
    }

    #[inline]
    fn u64_as_u8(self, value: Self::U64) -> Self::U8 {
        self.0.u64_as_u8(value)
    }

    #[inline]
    fn u32_as_u64(self, value: Self::U32) -> Self::U64 {
        self.0.u32_as_u64(value)
    }

    #[inline]
    fn u64_as_u32(self, value: Self::U64) -> Self::U32 {
        self.0.u64_as_u32(value)
    }

    #[inline]
    fn execute<O: Operation<Self>>(self, operation: O) -> O::Output {
        // SAFETY: The inner token guarantees NEON, SHA2, CRC, AES, and PMULL.
        // The Armv9 constructor also checks SHA3, SVE and SVE2.
        unsafe { self.execute_arm_v9(operation) }
    }
}

impl ClMul for NativeArmV9 {
    #[inline]
    fn u64_clmul<const A: usize, const B: usize>(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_clmul::<A, B>(a, b)
    }
}

impl Neon for NativeArmV9 {
    #[commonware_macros::stability(ALPHA)]
    #[inline(always)]
    fn xor_rotated_u64<const N: u32>(self, a: u64, b: u64) -> u64 {
        self.0.xor_rotated_u64::<N>(a, b)
    }

    #[commonware_macros::stability(ALPHA)]
    #[inline(always)]
    fn andnot_rotated_u64<const N: u32>(self, a: u64, b: u64) -> u64 {
        self.0.andnot_rotated_u64::<N>(a, b)
    }

    #[commonware_macros::stability(ALPHA)]
    #[inline]
    fn u64_ext(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_ext(a, b)
    }

    #[inline]
    fn sha256_h(self, abcd: Self::U32x4, efgh: Self::U32x4, wk: Self::U32x4) -> Self::U32x4 {
        self.0.sha256_h(abcd, efgh, wk)
    }
    #[inline]
    fn sha256_h2(self, efgh: Self::U32x4, abcd: Self::U32x4, wk: Self::U32x4) -> Self::U32x4 {
        self.0.sha256_h2(efgh, abcd, wk)
    }
    #[inline]
    fn sha256_su0(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.0.sha256_su0(a, b)
    }
    #[inline]
    fn sha256_su1(self, a: Self::U32x4, b: Self::U32x4, c: Self::U32x4) -> Self::U32x4 {
        self.0.sha256_su1(a, b, c)
    }

    #[inline]
    fn u32_eq(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_eq(a, b)
    }

    #[inline]
    fn u64_eq(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        self.0.u64_eq(a, b)
    }

    type U32Half = <NativeNeon as Neon>::U32Half;

    #[inline]
    fn u8_table(self, table: Self::U8) -> Self::U8Table {
        self.0.u8_table(table)
    }

    #[inline]
    fn u8_clmul_lo(self, a: Self::U8, b: Self::U8) -> Self::U16 {
        self.0.u8_clmul_lo(a, b)
    }

    #[inline]
    fn u8_clmul_hi(self, a: Self::U8, b: Self::U8) -> Self::U16 {
        self.0.u8_clmul_hi(a, b)
    }

    #[inline]
    fn u16_narrow_pair(self, low: Self::U16, high: Self::U16) -> Self::U8 {
        self.0.u16_narrow_pair(low, high)
    }

    #[inline]
    fn u16_widen_madd_lo(self, acc: Self::U32, a: Self::U16, b: Self::U16) -> Self::U32 {
        self.0.u16_widen_madd_lo(acc, a, b)
    }

    #[inline]
    fn u16_widen_madd_hi(self, acc: Self::U32, a: Self::U16, b: Self::U16) -> Self::U32 {
        self.0.u16_widen_madd_hi(acc, a, b)
    }

    #[inline]
    fn u16_doubling_mul_high(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        self.0.u16_doubling_mul_high(a, b)
    }

    #[inline]
    fn u64_narrow(self, value: Self::U64) -> Self::U32Half {
        self.0.u64_narrow(value)
    }

    #[inline]
    fn u32_half_splat(self, value: u32) -> Self::U32Half {
        self.0.u32_half_splat(value)
    }

    #[inline]
    fn u32_half_add(self, a: Self::U32Half, b: Self::U32Half) -> Self::U32Half {
        self.0.u32_half_add(a, b)
    }

    #[inline]
    fn u32_half_shl<const N: u32>(self, value: Self::U32Half) -> Self::U32Half {
        self.0.u32_half_shl::<N>(value)
    }

    #[inline]
    fn u32_widen_mul(self, a: Self::U32Half, b: Self::U32Half) -> Self::U64 {
        self.0.u32_widen_mul(a, b)
    }

    #[inline]
    fn u32_widen_madd(self, acc: Self::U64, a: Self::U32Half, b: Self::U32Half) -> Self::U64 {
        self.0.u32_widen_madd(acc, a, b)
    }

    #[inline]
    fn u32_widen_madd_lo(self, acc: Self::U64, a: Self::U32, b: Self::U32) -> Self::U64 {
        self.0.u32_widen_madd_lo(acc, a, b)
    }

    #[inline]
    fn u32_widen_madd_hi(self, acc: Self::U64, a: Self::U32, b: Self::U32) -> Self::U64 {
        self.0.u32_widen_madd_hi(acc, a, b)
    }

    #[inline]
    fn u32_doubling_mul_high(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        self.0.u32_doubling_mul_high(a, b)
    }

    #[inline]
    fn aes_enc(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        self.0.aes_enc(state, round_key)
    }

    #[inline]
    fn aes_mix_columns(self, state: Self::U8) -> Self::U8 {
        self.0.aes_mix_columns(state)
    }
}

impl ArmV9 for NativeArmV9 {
    #[commonware_macros::stability(ALPHA)]
    #[inline]
    fn sha512_h(self, v: Self::U64, fg: Self::U64, de: Self::U64) -> Self::U64 {
        // SAFETY: The token guarantees SHA512H.
        unsafe { vsha512hq_u64(v, fg, de) }
    }

    #[commonware_macros::stability(ALPHA)]
    #[inline]
    fn sha512_h2(self, t: Self::U64, cd: Self::U64, ab: Self::U64) -> Self::U64 {
        // SAFETY: The token guarantees SHA512H2.
        unsafe { vsha512h2q_u64(t, cd, ab) }
    }

    #[commonware_macros::stability(ALPHA)]
    #[inline]
    fn sha512_su0(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        // SAFETY: The token guarantees SHA512SU0.
        unsafe { vsha512su0q_u64(a, b) }
    }

    #[commonware_macros::stability(ALPHA)]
    #[inline]
    fn sha512_su1(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
        // SAFETY: The token guarantees SHA512SU1.
        unsafe { vsha512su1q_u64(a, b, c) }
    }

    #[inline]
    fn u32_xor_rotate_right<const N: u32>(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        assert!(N < 32);
        if N == 0 {
            return self.0.u32_xor(a, b);
        }

        // The register operands are relabeled as u64 lanes without moving any bits, and
        // the 32-bit element width is encoded in the instruction.
        // SAFETY: Construction established NEON support.
        unsafe {
            vreinterpretq_u32_u64(
                self.sve2_xar::<32, N>(vreinterpretq_u64_u32(a), vreinterpretq_u64_u32(b)),
            )
        }
    }

    #[inline]
    fn u32x4_xor_rotate_right<const N: u32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.u32_xor_rotate_right::<N>(a, b)
    }

    #[inline]
    fn u64_xor_rotate_right<const N: u32>(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        assert!(N < 64);
        if N == 0 {
            return self.0.u64_xor(a, b);
        }
        self.sve2_xar::<64, N>(a, b)
    }

    #[inline]
    fn u64_bcax(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
        self.sve2_bitwise3::<BCAX_ENCODING>(a, b, c)
    }

    #[inline]
    fn u64_leading_zeros(self, value: Self::U64) -> Self::U64 {
        self.sve_clz64(value)
    }
}

/// Encodes XAR Zdn, Zdn, Zm on `element_bits`-bit elements with zero register fields.
const fn xar_encoding(element_bits: u32, rotation: u32) -> u32 {
    // Invalid rotations panic in the instruction method before reaching assembly.
    if rotation == 0 || rotation >= element_bits {
        return 0;
    }

    // The element size and rotation share a field containing twice the element width
    // minus the rotation.
    let field = 2 * element_bits - rotation;
    0x0420_3400 | (((field >> 5) & 3) << 22) | (((field >> 3) & 3) << 19) | ((field & 7) << 16)
}

/// EOR3 Zdn.D, Zdn.D, Zm.D, Zk.D with zero register fields.
const EOR3_ENCODING: u32 = 0x0420_3800;

/// BCAX Zdn.D, Zdn.D, Zm.D, Zk.D with zero register fields.
const BCAX_ENCODING: u32 = 0x0460_3800;

/// PTRUE P0.D (all 64-bit lanes active, non-flag-setting).
const PTRUE_P0_D_ENCODING: u32 = 0x25d8_e3e0;

/// CLZ Zd.D, P0/M, Zn.D with zero register fields.
const CLZ_P0_D_ENCODING: u32 = 0x04d9_a000;

#[cfg(test)]
mod tests {
    use super::{
        BCAX_ENCODING, CLZ_P0_D_ENCODING, EOR3_ENCODING, NativeArmV9, PTRUE_P0_D_ENCODING,
        xar_encoding,
    };
    use crate::{ArmV9, Simd};

    #[test]
    fn test_xar32_encoding() {
        // LLVM's assembler encodings for XAR Z0.S, Z0.S, Z0.S.
        assert_eq!(xar_encoding(32, 16), 0x0470_3400);
        assert_eq!(xar_encoding(32, 7), 0x0479_3400);
        // For 32-bit elements, tszh is 01 and the contiguous tszl:imm3 field at bits 16-20
        // holds 32 - rotation.
        for rotation in 1..32 {
            assert_eq!(
                xar_encoding(32, rotation),
                0x0460_3400 | ((32 - rotation) << 16),
                "rotation {rotation}"
            );
        }
        assert_eq!(xar_encoding(32, 0), 0);
        assert_eq!(xar_encoding(32, 32), 0);
    }

    /// Inserts the Zdn and Zm register numbers as the native XAR assembly does.
    const fn xar_registers(encoding: u32, dn: u32, m: u32) -> u32 {
        encoding + (m << 5) + dn
    }

    /// Inserts the Zdn, Zm, and Zk register numbers as the native EOR3 and BCAX assembly does.
    const fn bitwise3_registers(encoding: u32, dn: u32, m: u32, k: u32) -> u32 {
        encoding + (m << 16) + (k << 5) + dn
    }

    #[test]
    fn test_xar64_encoding() {
        // Words printed by objdump -d after assembling each instruction with
        // clang -target aarch64-linux-gnu -march=armv9-a+sve2 (Apple clang).
        assert_eq!(xar_encoding(64, 1), 0x04ff_3400); // xar z0.d, z0.d, z0.d, #1
        assert_eq!(xar_encoding(64, 32), 0x04e0_3400); // xar z0.d, z0.d, z0.d, #32
        assert_eq!(xar_encoding(64, 44), 0x04b4_3400); // xar z0.d, z0.d, z0.d, #44
        assert_eq!(xar_encoding(64, 63), 0x04a1_3400); // xar z0.d, z0.d, z0.d, #63
        // xar z0.d, z0.d, z1.d, #3
        assert_eq!(xar_registers(xar_encoding(64, 3), 0, 1), 0x04fd_3420);
        // xar z5.d, z5.d, z17.d, #14
        assert_eq!(xar_registers(xar_encoding(64, 14), 5, 17), 0x04f2_3625);
        // xar z31.d, z31.d, z30.d, #8
        assert_eq!(xar_registers(xar_encoding(64, 8), 31, 30), 0x04f8_37df);

        // For 64-bit elements, tszh<1> is 1, and the tszh<0>:tszl:imm3 field at bits 22,
        // 19-20, and 16-18 holds 64 - rotation.
        for rotation in 1..64 {
            let field = 64 - rotation;
            assert_eq!(
                xar_encoding(64, rotation),
                0x04a0_3400 | ((field >> 5) << 22) | ((field & 31) << 16),
                "rotation {rotation}"
            );
        }
        assert_eq!(xar_encoding(64, 0), 0);
        assert_eq!(xar_encoding(64, 64), 0);
    }

    #[test]
    fn test_bitwise3_encoding() {
        // Words printed by objdump -d after assembling each instruction with
        // clang -target aarch64-linux-gnu -march=armv9-a+sve2 (Apple clang).
        // eor3 z0.d, z0.d, z0.d, z0.d
        assert_eq!(EOR3_ENCODING, 0x0420_3800);
        // eor3 z0.d, z0.d, z1.d, z2.d
        assert_eq!(bitwise3_registers(EOR3_ENCODING, 0, 1, 2), 0x0421_3840);
        // eor3 z7.d, z7.d, z19.d, z31.d
        assert_eq!(bitwise3_registers(EOR3_ENCODING, 7, 19, 31), 0x0433_3be7);
        // eor3 z31.d, z31.d, z3.d, z16.d
        assert_eq!(bitwise3_registers(EOR3_ENCODING, 31, 3, 16), 0x0423_3a1f);
        // bcax z0.d, z0.d, z0.d, z0.d
        assert_eq!(BCAX_ENCODING, 0x0460_3800);
        // bcax z0.d, z0.d, z1.d, z2.d
        assert_eq!(bitwise3_registers(BCAX_ENCODING, 0, 1, 2), 0x0461_3840);
        // bcax z7.d, z7.d, z19.d, z31.d
        assert_eq!(bitwise3_registers(BCAX_ENCODING, 7, 19, 31), 0x0473_3be7);
        // bcax z31.d, z31.d, z3.d, z16.d
        assert_eq!(bitwise3_registers(BCAX_ENCODING, 31, 3, 16), 0x0463_3a1f);
    }

    #[test]
    fn test_clz64_encoding() {
        // Check the PTRUE and CLZ instruction words against llvm-mc with SVE enabled.
        assert_eq!(PTRUE_P0_D_ENCODING, 0x25d8_e3e0);

        // CLZ encodes the source at bit 5 and the destination at bit 0. Exercise zero, distinct and
        // high register indices.
        assert_eq!(CLZ_P0_D_ENCODING, 0x04d9_a000);
        assert_eq!(CLZ_P0_D_ENCODING + (17 << 5) + 5, 0x04d9_a225);
        assert_eq!(CLZ_P0_D_ENCODING + (30 << 5) + 31, 0x04d9_a3df);
    }

    #[test]
    fn test_clz64_lanes() {
        let Some(simd) = NativeArmV9::new() else {
            return;
        };

        // Exercise the register operands as well as the instruction encoding.
        for lanes in [[0u64, 1], [1 << 63, 1 << 32], [1 << 7, u64::MAX]] {
            let counts = simd.u64_leading_zeros(simd.u64_load(&lanes));
            let mut actual = [0; 2];
            simd.u64_store(counts, &mut actual);
            assert_eq!(actual, lanes.map(|x| u64::from(x.leading_zeros())));
        }
    }
}
