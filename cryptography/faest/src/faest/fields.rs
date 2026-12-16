//! Binary extension fields GF(2^m) and GF(2) linear algebra for FAEST v3.0.
//!
//! The x86v4c backend uses PCLMULQDQ for individual products and VPCLMULQDQ for
//! groups of four. NEON and Armv9 use PMULL. The portable path has a fixed schedule.

use commonware_simd::{ClMul, Neon, Operation, Simd, X86V4C, dispatch};
use zeroize::Zeroize;

/// Backend providing 64x64 -> 128-bit carry-less multiplication.
pub(crate) trait ClmulEngine: Copy {
    /// Computes two independent 64x64 -> 128-bit carry-less products.
    fn clmul64x2(self, a: [u64; 2], b: [u64; 2]) -> [(u64, u64); 2];

    /// Computes three independent 64x64 -> 128-bit carry-less products.
    fn clmul64x3(self, a: [u64; 3], b: [u64; 3]) -> [(u64, u64); 3];

    /// Multiplies one word by all four words of a 256-bit polynomial.
    fn clmul64x4(self, a: u64, b: [u64; 4]) -> [(u64, u64); 4];
}

/// Kernel parameterized by a [ClmulEngine] for single-dispatch SIMD execution.
pub(crate) trait ClmulKernel {
    type Output;
    fn run<E: ClmulEngine>(self, eng: E) -> Self::Output;
}

struct ClmulAdapter<K>(K);

impl<S: Simd, K: ClmulKernel> Operation<S> for ClmulAdapter<K> {
    type Output = K::Output;

    fn portable(self, _simd: S) -> Self::Output {
        // The emulated carry-less multiply stops at the top set bit. FAEST
        // multiplies secret operands and must process all 64 bits.
        self.0.run(PortableClmul)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        self.0.run(HwClmul(simd))
    }

    #[inline(always)]
    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        self.0.run(HwClmul(simd))
    }
}

/// Runs `kernel` with the carry-less multiplication backend selected for this CPU.
#[inline(always)]
pub(crate) fn dispatch_clmul<K: ClmulKernel>(kernel: K) -> K::Output {
    dispatch(ClmulAdapter(kernel))
}

#[derive(Clone, Copy)]
pub(crate) struct PortableClmul;

/// Constant-time 64x64 -> 128-bit carry-less multiplication using 4-bit masked steps.
///
/// Precomputing `a0 = a`, `a1 = a << 1`, `a2 = a << 2`, `a3 = a << 3` lets each iteration
/// process 4 bits of `b` in parallel without lookup tables or secret-dependent branches.
#[inline(always)]
fn clmul64_portable(a: u64, b: u64) -> (u64, u64) {
    let a0 = u128::from(a);
    let a1 = a0 << 1;
    let a2 = a0 << 2;
    let a3 = a0 << 3;
    let mut prod = 0u128;
    let mut i = 0u32;
    while i < 64 {
        let nib = (b >> i) & 0x0f;
        let m0 = 0u128.wrapping_sub(u128::from(nib & 1));
        let m1 = 0u128.wrapping_sub(u128::from((nib >> 1) & 1));
        let m2 = 0u128.wrapping_sub(u128::from((nib >> 2) & 1));
        let m3 = 0u128.wrapping_sub(u128::from((nib >> 3) & 1));
        let term = (a0 & m0) ^ (a1 & m1) ^ (a2 & m2) ^ (a3 & m3);
        prod ^= term << i;
        i += 4;
    }
    (prod as u64, (prod >> 64) as u64)
}

impl ClmulEngine for PortableClmul {
    #[inline(always)]
    fn clmul64x2(self, a: [u64; 2], b: [u64; 2]) -> [(u64, u64); 2] {
        [clmul64_portable(a[0], b[0]), clmul64_portable(a[1], b[1])]
    }

    #[inline(always)]
    fn clmul64x3(self, a: [u64; 3], b: [u64; 3]) -> [(u64, u64); 3] {
        [
            clmul64_portable(a[0], b[0]),
            clmul64_portable(a[1], b[1]),
            clmul64_portable(a[2], b[2]),
        ]
    }

    #[inline(always)]
    fn clmul64x4(self, a: u64, b: [u64; 4]) -> [(u64, u64); 4] {
        [
            clmul64_portable(a, b[0]),
            clmul64_portable(a, b[1]),
            clmul64_portable(a, b[2]),
            clmul64_portable(a, b[3]),
        ]
    }
}

#[derive(Clone, Copy)]
pub(crate) struct HwClmul<S: ClMul>(pub S);

impl<S: ClMul> ClmulEngine for HwClmul<S> {
    #[inline(always)]
    fn clmul64x2(self, a: [u64; 2], b: [u64; 2]) -> [(u64, u64); 2] {
        let p0 = self.0.clmul_u64(a[0], b[0]);
        let p1 = self.0.clmul_u64(a[1], b[1]);
        [
            (p0 as u64, (p0 >> 64) as u64),
            (p1 as u64, (p1 >> 64) as u64),
        ]
    }

    #[inline(always)]
    fn clmul64x3(self, a: [u64; 3], b: [u64; 3]) -> [(u64, u64); 3] {
        let p0 = self.0.clmul_u64(a[0], b[0]);
        let p1 = self.0.clmul_u64(a[1], b[1]);
        let p2 = self.0.clmul_u64(a[2], b[2]);
        [
            (p0 as u64, (p0 >> 64) as u64),
            (p1 as u64, (p1 >> 64) as u64),
            (p2 as u64, (p2 >> 64) as u64),
        ]
    }

    #[inline(always)]
    fn clmul64x4(self, a: u64, b: [u64; 4]) -> [(u64, u64); 4] {
        // VPCLMULQDQ multiplies the low words of four 128-bit lanes at once.
        if S::U64_LANES == 8 {
            let x = self.0.u64_splat(a);
            let y = self.0.u64_load(&[b[0], 0, b[1], 0, b[2], 0, b[3], 0]);
            let products = self.0.u64_clmul::<0, 0>(x, y);
            let mut words = [0; 8];
            self.0.u64_store(products, &mut words);
            return core::array::from_fn(|i| (words[2 * i], words[2 * i + 1]));
        }

        // A 128-bit register holds a single product.
        let p0 = self.0.clmul_u64(a, b[0]);
        let p1 = self.0.clmul_u64(a, b[1]);
        let p2 = self.0.clmul_u64(a, b[2]);
        let p3 = self.0.clmul_u64(a, b[3]);
        [
            (p0 as u64, (p0 >> 64) as u64),
            (p1 as u64, (p1 >> 64) as u64),
            (p2 as u64, (p2 >> 64) as u64),
            (p3 as u64, (p3 >> 64) as u64),
        ]
    }
}

/// Inserts a zero bit between every pair of bits of `v` (polynomial squaring in `GF(2)[X]`).
#[inline(always)]
const fn square_expand_u64(v: u64) -> (u64, u64) {
    let mut lo = v & 0xffff_ffff;
    let mut hi = v >> 32;
    lo = (lo | (lo << 16)) & 0x0000_ffff_0000_ffff;
    hi = (hi | (hi << 16)) & 0x0000_ffff_0000_ffff;
    lo = (lo | (lo << 8)) & 0x00ff_00ff_00ff_00ff;
    hi = (hi | (hi << 8)) & 0x00ff_00ff_00ff_00ff;
    lo = (lo | (lo << 4)) & 0x0f0f_0f0f_0f0f_0f0f;
    hi = (hi | (hi << 4)) & 0x0f0f_0f0f_0f0f_0f0f;
    lo = (lo | (lo << 2)) & 0x3333_3333_3333_3333;
    hi = (hi | (hi << 2)) & 0x3333_3333_3333_3333;
    (
        (lo | (lo << 1)) & 0x5555_5555_5555_5555,
        (hi | (hi << 1)) & 0x5555_5555_5555_5555,
    )
}

/// Reduces a binary polynomial of degree below `64 * M` modulo `X^(64*N) + X^S3 + X^S2 + X^S1 + 1`.
#[inline(always)]
fn reduce_pentanomial<
    const N: usize,
    const M: usize,
    const S1: u32,
    const S2: u32,
    const S3: u32,
>(
    c: &mut [u64; M],
) {
    let mut i = M;
    while i > N {
        i -= 1;
        let h = c[i];
        let low = i - N;
        c[low] ^= h ^ (h << S1) ^ (h << S2) ^ (h << S3);
        c[low + 1] ^= (h >> (64 - S1)) ^ (h >> (64 - S2)) ^ (h >> (64 - S3));
    }
}

/// Operations on the FAEST binary extension fields GF(2^128), GF(2^192), and GF(2^256).
pub(crate) trait BinaryField: Copy + Default + Zeroize {
    /// Encoded width of one field element in bytes.
    const NUM_BYTES: usize;

    /// Extension degree over GF(2), also the security parameter in bits.
    const LAMBDA: usize;

    /// Number of 32-bit words in the AES key.
    const NK: usize = Self::LAMBDA / 32;

    /// Bit distance between schedule words that require SubWord.
    const IWD_INC: usize = if Self::LAMBDA == 192 { 192 } else { 128 };

    /// Number of substituted key bytes between round constants.
    const RCON_EVERY: usize = 4 * (Self::LAMBDA / 128);

    /// Images of the seven nonconstant byte basis elements in the extension field.
    const ALPHA: [Self; 7];

    /// Eight linear coefficients and the constant term of the affine S-box map.
    const SBOX_C: [Self; 9];

    /// Field embedding of the byte 0x02 for MixColumns.
    const BC_2: Self;

    fn zero() -> Self;
    fn from_bit(bit: u8) -> Self;
    fn load(src: &[u8]) -> Self;
    fn store(self, dst: &mut [u8]);
    fn add(self, rhs: Self) -> Self;
    fn add_assign(&mut self, rhs: Self);

    /// Coefficients of a polynomial product before reduction modulo the field polynomial.
    type Product: Default + AsMut<[u64]> + IntoIterator<Item = u64>;

    fn product<E: ClmulEngine>(self, rhs: Self, eng: E) -> Self::Product;
    fn reduce(product: Self::Product) -> Self;

    #[inline(always)]
    fn mul<E: ClmulEngine>(self, rhs: Self, eng: E) -> Self {
        Self::reduce(self.product(rhs, eng))
    }

    fn mul_64<E: ClmulEngine>(self, rhs: u64, eng: E) -> Self;
    fn square(self) -> Self;
    fn mul_bit(self, bit: u8) -> Self;

    #[inline(always)]
    fn mul_bit_8(self, byte: u8) -> [Self; 8] {
        [
            self.mul_bit(byte & 1),
            self.mul_bit((byte >> 1) & 1),
            self.mul_bit((byte >> 2) & 1),
            self.mul_bit((byte >> 3) & 1),
            self.mul_bit((byte >> 4) & 1),
            self.mul_bit((byte >> 5) & 1),
            self.mul_bit((byte >> 6) & 1),
            self.mul_bit((byte >> 7) & 1),
        ]
    }

    #[inline(always)]
    fn byte_combine<E: ClmulEngine>(x: &[Self], eng: E) -> Self {
        // Reduction is linear over GF(2), so all seven products share one reduction.
        let mut acc = Self::Product::default();
        for (alpha, &xi) in Self::ALPHA.iter().zip(&x[1..8]) {
            for (word, term) in acc.as_mut().iter_mut().zip(alpha.product(xi, eng)) {
                *word ^= term;
            }
        }
        Self::reduce(acc).add(x[0])
    }

    #[inline(always)]
    fn byte_combine_bits(x: u8) -> Self {
        let mut acc = Self::from_bit(x & 1);
        for i in 1..8 {
            acc.add_assign(Self::ALPHA[i - 1].mul_bit((x >> i) & 1));
        }
        acc
    }

    #[inline(always)]
    fn sq_bit_inplace(tag: &mut [Self; 8]) {
        tag[0].add_assign(tag[4]);
        tag[0].add_assign(tag[6]);
        let i1 = tag[1];
        tag[1] = tag[4].add(tag[6]);
        tag[1].add_assign(tag[7]);
        let i2 = tag[2];
        tag[2] = i1.add(tag[5]);
        let i3 = tag[3];
        tag[3] = tag[4].add(tag[5]);
        tag[3].add_assign(tag[6]);
        tag[3].add_assign(tag[7]);
        tag[4].add_assign(tag[7]);
        tag[4].add_assign(i2);
        let i5 = tag[5];
        tag[5].add_assign(tag[6]);
        let i6 = tag[6];
        tag[6] = i3.add(i5);
        tag[7].add_assign(i6);
    }

    #[inline(always)]
    fn sq_bit(src: &[Self]) -> [Self; 8] {
        let mut out = [
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ];
        Self::sq_bit_inplace(&mut out);
        out
    }

    #[inline(always)]
    fn byte_combine_sq<E: ClmulEngine>(x: &[Self], eng: E) -> Self {
        let sq = Self::sq_bit(x);
        Self::byte_combine(&sq, eng)
    }
}

const fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Element of GF(2^128) modulo X^128 + X^7 + X^2 + X + 1.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Bf128(pub [u64; 2]);

impl Zeroize for Bf128 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

const fn bf128_const(b: [u8; 16]) -> Bf128 {
    Bf128([le_u64(&b, 0), le_u64(&b, 8)])
}

impl BinaryField for Bf128 {
    const NUM_BYTES: usize = 16;
    const LAMBDA: usize = 128;
    const ALPHA: [Self; 7] = [
        bf128_const([
            0x0d, 0xce, 0x60, 0x55, 0xac, 0xe8, 0x3f, 0xa1, 0x1c, 0x9a, 0x97, 0xa9, 0x55, 0x85,
            0x3d, 0x05,
        ]),
        bf128_const([
            0xe1, 0xae, 0x88, 0x34, 0xca, 0x59, 0x77, 0xec, 0x84, 0xbb, 0xbf, 0x9c, 0x43, 0xb7,
            0xf4, 0x4c,
        ]),
        bf128_const([
            0xa8, 0x46, 0x39, 0x36, 0xae, 0x02, 0xcf, 0xbf, 0xc6, 0xd2, 0x51, 0x7d, 0x4f, 0x60,
            0xad, 0x35,
        ]),
        bf128_const([
            0x49, 0x98, 0x2e, 0x3c, 0x48, 0x30, 0x83, 0x6b, 0xfe, 0x22, 0xa2, 0x40, 0x46, 0x36,
            0xcb, 0x0d,
        ]),
        bf128_const([
            0xb4, 0x82, 0x1b, 0x7b, 0x27, 0x49, 0x2b, 0x25, 0xa5, 0xde, 0x88, 0x1a, 0xe1, 0x10,
            0x98, 0x54,
        ]),
        bf128_const([
            0x22, 0xff, 0x21, 0x25, 0xef, 0xf2, 0x2b, 0xc7, 0x75, 0x1f, 0x0c, 0x6c, 0x68, 0xa5,
            0x81, 0xd6,
        ]),
        bf128_const([
            0xbc, 0xf9, 0x36, 0xe1, 0x94, 0x8e, 0x7a, 0x7a, 0xe0, 0x8f, 0xb7, 0x4f, 0x1a, 0x31,
            0x50, 0x09,
        ]),
    ];
    const SBOX_C: [Self; 9] = [
        bf128_const([
            0xe0, 0xae, 0x88, 0x34, 0xca, 0x59, 0x77, 0xec, 0x84, 0xbb, 0xbf, 0x9c, 0x43, 0xb7,
            0xf4, 0x4c,
        ]),
        bf128_const([
            0xa9, 0x46, 0x39, 0x36, 0xae, 0x02, 0xcf, 0xbf, 0xc6, 0xd2, 0x51, 0x7d, 0x4f, 0x60,
            0xad, 0x35,
        ]),
        bf128_const([
            0xca, 0x5a, 0x1b, 0xb5, 0xba, 0x07, 0x36, 0x4c, 0x08, 0xbe, 0xc0, 0x04, 0x9a, 0xd2,
            0x2f, 0xb3,
        ]),
        bf128_const([
            0x54, 0x2c, 0x93, 0x4f, 0xed, 0x10, 0x5c, 0xc9, 0x21, 0x65, 0x37, 0x86, 0xa2, 0xa7,
            0x6c, 0x18,
        ]),
        bf128_const([
            0x82, 0xb2, 0xaa, 0xb7, 0xde, 0x5c, 0x8e, 0x1f, 0x4a, 0xd7, 0x2e, 0xe5, 0x96, 0x05,
            0x76, 0xca,
        ]),
        bf128_const([
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ]),
        bf128_const([
            0xa1, 0x4d, 0x8b, 0x92, 0x31, 0xae, 0xa5, 0xd8, 0x3f, 0xc8, 0x22, 0x89, 0xfe, 0xa0,
            0xf7, 0x1c,
        ]),
        bf128_const([
            0xf9, 0xdf, 0xe7, 0xb6, 0x5c, 0x3d, 0xfd, 0x88, 0xbe, 0x7c, 0xce, 0x07, 0x43, 0x63,
            0x34, 0x75,
        ]),
        bf128_const([
            0x9a, 0xb3, 0x5a, 0x0b, 0x64, 0x53, 0x3f, 0x43, 0xcc, 0x5b, 0x13, 0xdf, 0xdc, 0x30,
            0x24, 0x87,
        ]),
    ];
    const BC_2: Self = Self::ALPHA[0];

    #[inline(always)]
    fn zero() -> Self {
        Self([0, 0])
    }

    #[inline(always)]
    fn from_bit(bit: u8) -> Self {
        Self([u64::from(bit & 1), 0])
    }

    #[inline(always)]
    fn load(src: &[u8]) -> Self {
        Self([
            u64::from_le_bytes(src[0..8].try_into().unwrap()),
            u64::from_le_bytes(src[8..16].try_into().unwrap()),
        ])
    }

    #[inline(always)]
    fn store(self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        dst[8..16].copy_from_slice(&self.0[1].to_le_bytes());
    }

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([self.0[0] ^ rhs.0[0], self.0[1] ^ rhs.0[1]])
    }

    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.0[0] ^= rhs.0[0];
        self.0[1] ^= rhs.0[1];
    }

    type Product = [u64; 4];

    #[inline(always)]
    fn product<E: ClmulEngine>(self, rhs: Self, eng: E) -> Self::Product {
        let [p00, p11, pm] = eng.clmul64x3(
            [self.0[0], self.0[1], self.0[0] ^ self.0[1]],
            [rhs.0[0], rhs.0[1], rhs.0[0] ^ rhs.0[1]],
        );
        let mid0 = pm.0 ^ p00.0 ^ p11.0;
        let mid1 = pm.1 ^ p00.1 ^ p11.1;
        [p00.0, p00.1 ^ mid0, p11.0 ^ mid1, p11.1]
    }

    #[inline(always)]
    fn reduce(mut c: Self::Product) -> Self {
        reduce_pentanomial::<2, 4, 1, 2, 7>(&mut c);
        Self([c[0], c[1]])
    }

    #[inline(always)]
    fn mul_64<E: ClmulEngine>(self, rhs: u64, eng: E) -> Self {
        let [p0, p1] = eng.clmul64x2([self.0[0], self.0[1]], [rhs, rhs]);
        let mut c = [p0.0, p0.1 ^ p1.0, p1.1];
        reduce_pentanomial::<2, 3, 1, 2, 7>(&mut c);
        Self([c[0], c[1]])
    }

    #[inline(always)]
    fn square(self) -> Self {
        let (s0, s1) = square_expand_u64(self.0[0]);
        let (s2, s3) = square_expand_u64(self.0[1]);
        let mut c = [s0, s1, s2, s3];
        reduce_pentanomial::<2, 4, 1, 2, 7>(&mut c);
        Self([c[0], c[1]])
    }

    #[inline(always)]
    fn mul_bit(self, bit: u8) -> Self {
        let m = 0u64.wrapping_sub(u64::from(bit & 1));
        Self([self.0[0] & m, self.0[1] & m])
    }
}

/// Element of GF(2^192) modulo X^192 + X^7 + X^2 + X + 1.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Bf192(pub [u64; 3]);

impl Zeroize for Bf192 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

const fn bf192_const(b: [u8; 24]) -> Bf192 {
    Bf192([le_u64(&b, 0), le_u64(&b, 8), le_u64(&b, 16)])
}

impl BinaryField for Bf192 {
    const NUM_BYTES: usize = 24;
    const LAMBDA: usize = 192;
    const ALPHA: [Self; 7] = [
        bf192_const([
            0x63, 0x97, 0x38, 0x6f, 0xd5, 0xa3, 0xc8, 0xcc, 0xea, 0xbd, 0x6e, 0x96, 0x6c, 0xd7,
            0x65, 0xe6, 0x62, 0x36, 0x6b, 0x0e, 0x14, 0xc8, 0x0b, 0x31,
        ]),
        bf192_const([
            0xbb, 0x50, 0xf4, 0x7c, 0x9e, 0x61, 0x33, 0xb2, 0x26, 0x3f, 0x63, 0xd5, 0x19, 0x1f,
            0xf6, 0x7b, 0x34, 0xdb, 0x91, 0xd4, 0x26, 0x37, 0x93, 0xda,
        ]),
        bf192_const([
            0x0d, 0x8a, 0x39, 0xf5, 0x13, 0x2c, 0x6d, 0x9c, 0x19, 0x8d, 0x32, 0x06, 0x77, 0xe3,
            0x32, 0x82, 0xf6, 0x4e, 0x75, 0x3c, 0x70, 0x0d, 0x3b, 0x0c,
        ]),
        bf192_const([
            0x5d, 0xf7, 0x2b, 0xbd, 0x7c, 0x74, 0x20, 0xdd, 0x2e, 0xd2, 0x58, 0x00, 0xab, 0x42,
            0x55, 0x7a, 0x51, 0x12, 0xbc, 0x94, 0x9c, 0x51, 0xec, 0x45,
        ]),
        bf192_const([
            0xf8, 0x2b, 0xce, 0x8a, 0xe2, 0x0c, 0xd5, 0xd8, 0x84, 0xbe, 0xde, 0x67, 0xb7, 0x8c,
            0x16, 0x08, 0x45, 0x70, 0xa6, 0x4b, 0x6a, 0x14, 0x7d, 0xd6,
        ]),
        bf192_const([
            0xba, 0xe1, 0xd5, 0xee, 0x76, 0x9c, 0x0f, 0x97, 0x48, 0x20, 0xd7, 0x5f, 0xae, 0xf7,
            0xea, 0xf3, 0x43, 0xea, 0x6c, 0x69, 0x5f, 0xbd, 0xa6, 0x29,
        ]),
        bf192_const([
            0x71, 0x85, 0x06, 0x65, 0xc2, 0x5d, 0x94, 0xf5, 0xd3, 0xe9, 0x06, 0x39, 0x62, 0xfd,
            0x19, 0x60, 0xb0, 0xc4, 0x87, 0x0f, 0x54, 0x56, 0x7c, 0xc7,
        ]),
    ];
    const SBOX_C: [Self; 9] = [
        bf192_const([
            0xba, 0x50, 0xf4, 0x7c, 0x9e, 0x61, 0x33, 0xb2, 0x26, 0x3f, 0x63, 0xd5, 0x19, 0x1f,
            0xf6, 0x7b, 0x34, 0xdb, 0x91, 0xd4, 0x26, 0x37, 0x93, 0xda,
        ]),
        bf192_const([
            0x0c, 0x8a, 0x39, 0xf5, 0x13, 0x2c, 0x6d, 0x9c, 0x19, 0x8d, 0x32, 0x06, 0x77, 0xe3,
            0x32, 0x82, 0xf6, 0x4e, 0x75, 0x3c, 0x70, 0x0d, 0x3b, 0x0c,
        ]),
        bf192_const([
            0x62, 0x32, 0x0f, 0x49, 0x39, 0x95, 0x03, 0xfb, 0x28, 0x28, 0x65, 0x07, 0xa7, 0x27,
            0x82, 0x63, 0x11, 0x02, 0x84, 0x85, 0x8d, 0xa3, 0x70, 0x71,
        ]),
        bf192_const([
            0x42, 0x7b, 0x3a, 0xf6, 0x7c, 0x6d, 0xe6, 0x6a, 0xa2, 0x81, 0xbd, 0xb2, 0xae, 0x93,
            0xe0, 0x73, 0x71, 0xab, 0x37, 0x9f, 0x4c, 0x23, 0xee, 0x0c,
        ]),
        bf192_const([
            0xd5, 0xe8, 0xc2, 0xc0, 0xb4, 0xd8, 0x5d, 0xd5, 0x17, 0x9a, 0x34, 0xd4, 0xc9, 0xdb,
            0x46, 0x9a, 0xd3, 0x97, 0x60, 0x6d, 0xdb, 0x99, 0xd8, 0xa7,
        ]),
        bf192_const([
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]),
        bf192_const([
            0x6e, 0x09, 0x17, 0x2e, 0xc2, 0x44, 0x52, 0x42, 0x5f, 0xba, 0xe3, 0x8b, 0x67, 0x2c,
            0xac, 0x69, 0x90, 0x7d, 0x0c, 0x04, 0x84, 0x24, 0x7e, 0x8e,
        ]),
        bf192_const([
            0xa5, 0xc8, 0xf3, 0x83, 0x9a, 0xb3, 0x02, 0x17, 0x06, 0xe6, 0x39, 0x7c, 0x60, 0xd6,
            0xb8, 0x7f, 0x10, 0x67, 0x08, 0xe9, 0x16, 0xa4, 0xdf, 0x20,
        ]),
        bf192_const([
            0x20, 0x5d, 0x23, 0x0b, 0x41, 0x33, 0x12, 0x83, 0x26, 0x23, 0x67, 0xae, 0x75, 0xac,
            0x99, 0x1d, 0x64, 0xac, 0xa1, 0x2c, 0x21, 0x61, 0xd0, 0xce,
        ]),
    ];
    const BC_2: Self = Self::ALPHA[0];

    #[inline(always)]
    fn zero() -> Self {
        Self([0, 0, 0])
    }

    #[inline(always)]
    fn from_bit(bit: u8) -> Self {
        Self([u64::from(bit & 1), 0, 0])
    }

    #[inline(always)]
    fn load(src: &[u8]) -> Self {
        Self([
            u64::from_le_bytes(src[0..8].try_into().unwrap()),
            u64::from_le_bytes(src[8..16].try_into().unwrap()),
            u64::from_le_bytes(src[16..24].try_into().unwrap()),
        ])
    }

    #[inline(always)]
    fn store(self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        dst[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        dst[16..24].copy_from_slice(&self.0[2].to_le_bytes());
    }

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
        ])
    }

    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.0[0] ^= rhs.0[0];
        self.0[1] ^= rhs.0[1];
        self.0[2] ^= rhs.0[2];
    }

    type Product = [u64; 6];

    #[inline(always)]
    fn product<E: ClmulEngine>(self, rhs: Self, eng: E) -> Self::Product {
        let a = self.0;
        let b = rhs.0;
        let [p00, p01, p02] = eng.clmul64x3([a[0]; 3], b);
        let [p10, p11, p12] = eng.clmul64x3([a[1]; 3], b);
        let [p20, p21, p22] = eng.clmul64x3([a[2]; 3], b);
        [
            p00.0,
            p00.1 ^ p01.0 ^ p10.0,
            p01.1 ^ p10.1 ^ p02.0 ^ p11.0 ^ p20.0,
            p02.1 ^ p11.1 ^ p20.1 ^ p12.0 ^ p21.0,
            p12.1 ^ p21.1 ^ p22.0,
            p22.1,
        ]
    }

    #[inline(always)]
    fn reduce(mut c: Self::Product) -> Self {
        reduce_pentanomial::<3, 6, 1, 2, 7>(&mut c);
        Self([c[0], c[1], c[2]])
    }

    #[inline(always)]
    fn mul_64<E: ClmulEngine>(self, rhs: u64, eng: E) -> Self {
        let [p0, p1, p2] = eng.clmul64x3(self.0, [rhs; 3]);
        let mut c = [p0.0, p0.1 ^ p1.0, p1.1 ^ p2.0, p2.1];
        reduce_pentanomial::<3, 4, 1, 2, 7>(&mut c);
        Self([c[0], c[1], c[2]])
    }

    #[inline(always)]
    fn square(self) -> Self {
        let (s0, s1) = square_expand_u64(self.0[0]);
        let (s2, s3) = square_expand_u64(self.0[1]);
        let (s4, s5) = square_expand_u64(self.0[2]);
        let mut c = [s0, s1, s2, s3, s4, s5];
        reduce_pentanomial::<3, 6, 1, 2, 7>(&mut c);
        Self([c[0], c[1], c[2]])
    }

    #[inline(always)]
    fn mul_bit(self, bit: u8) -> Self {
        let m = 0u64.wrapping_sub(u64::from(bit & 1));
        Self([self.0[0] & m, self.0[1] & m, self.0[2] & m])
    }
}

/// Element of GF(2^256) modulo X^256 + X^10 + X^5 + X^2 + 1.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Bf256(pub [u64; 4]);

impl Zeroize for Bf256 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

const fn bf256_const(b: [u8; 32]) -> Bf256 {
    Bf256([le_u64(&b, 0), le_u64(&b, 8), le_u64(&b, 16), le_u64(&b, 24)])
}

impl BinaryField for Bf256 {
    const NUM_BYTES: usize = 32;
    const LAMBDA: usize = 256;
    const ALPHA: [Self; 7] = [
        bf256_const([
            0xe7, 0xfe, 0xde, 0x0b, 0x42, 0x88, 0x97, 0x96, 0x67, 0x4e, 0x47, 0xa0, 0x38, 0x8d,
            0xd6, 0xbe, 0x6a, 0xe1, 0xf1, 0xf8, 0x45, 0x98, 0x22, 0xdf, 0x33, 0x58, 0xc9, 0x20,
            0xcf, 0xa8, 0xc9, 0x04,
        ]),
        bf256_const([
            0xc1, 0x89, 0x22, 0xd5, 0x2a, 0xf5, 0x5a, 0xa9, 0x2f, 0x07, 0x42, 0x2c, 0x8d, 0xc4,
            0xa5, 0x2b, 0xea, 0xb0, 0x00, 0x6c, 0x37, 0x0d, 0x4a, 0xd1, 0xf1, 0x4a, 0x5b, 0x9c,
            0x69, 0x4d, 0x4e, 0x06,
        ]),
        bf256_const([
            0x1d, 0x9d, 0x80, 0x3f, 0x83, 0xb3, 0xda, 0x55, 0x57, 0x0f, 0x3b, 0x53, 0x1e, 0x83,
            0x71, 0x17, 0x10, 0xac, 0x3f, 0xad, 0x3f, 0x57, 0x96, 0xfb, 0x8d, 0xf6, 0x11, 0x70,
            0xdb, 0xe3, 0x95, 0x61,
        ]),
        bf256_const([
            0xd5, 0xcd, 0x1b, 0xb0, 0x19, 0x05, 0x01, 0xde, 0xf6, 0xe3, 0x30, 0x1a, 0x91, 0x58,
            0x27, 0x75, 0x3f, 0xa0, 0x9e, 0x48, 0xb6, 0x78, 0x07, 0x2a, 0x38, 0x88, 0x76, 0x4f,
            0xd6, 0x4f, 0xc2, 0x56,
        ]),
        bf256_const([
            0xb6, 0x30, 0x8a, 0xe9, 0x29, 0xf5, 0xc2, 0x98, 0x82, 0x84, 0xf1, 0x40, 0xd4, 0xdb,
            0xc4, 0x1b, 0x81, 0xa9, 0x49, 0x7d, 0x94, 0x09, 0xbe, 0x2f, 0xfc, 0x4f, 0x57, 0x71,
            0x6d, 0x0b, 0x27, 0x22,
        ]),
        bf256_const([
            0x0b, 0x67, 0x44, 0xde, 0xb9, 0xaf, 0x75, 0x9e, 0xbc, 0xaf, 0xf1, 0x66, 0xc6, 0x66,
            0xed, 0xac, 0x7e, 0x1f, 0x99, 0xf2, 0x3f, 0x25, 0x01, 0xf0, 0xf3, 0x29, 0xfa, 0xd1,
            0x2f, 0x37, 0x3d, 0xc0,
        ]),
        bf256_const([
            0x8b, 0xe8, 0x32, 0xb3, 0x98, 0xb6, 0x43, 0xba, 0x0d, 0x6f, 0xb8, 0x25, 0xd6, 0xc4,
            0x37, 0x52, 0x45, 0x15, 0xe8, 0xf4, 0x2a, 0x2b, 0x65, 0x2f, 0xb8, 0x7b, 0x6b, 0xd2,
            0x09, 0xea, 0x3e, 0x13,
        ]),
    ];
    const SBOX_C: [Self; 9] = [
        bf256_const([
            0xc0, 0x89, 0x22, 0xd5, 0x2a, 0xf5, 0x5a, 0xa9, 0x2f, 0x07, 0x42, 0x2c, 0x8d, 0xc4,
            0xa5, 0x2b, 0xea, 0xb0, 0x00, 0x6c, 0x37, 0x0d, 0x4a, 0xd1, 0xf1, 0x4a, 0x5b, 0x9c,
            0x69, 0x4d, 0x4e, 0x06,
        ]),
        bf256_const([
            0x1c, 0x9d, 0x80, 0x3f, 0x83, 0xb3, 0xda, 0x55, 0x57, 0x0f, 0x3b, 0x53, 0x1e, 0x83,
            0x71, 0x17, 0x10, 0xac, 0x3f, 0xad, 0x3f, 0x57, 0x96, 0xfb, 0x8d, 0xf6, 0x11, 0x70,
            0xdb, 0xe3, 0x95, 0x61,
        ]),
        bf256_const([
            0xff, 0xef, 0x67, 0x0b, 0x92, 0x5a, 0x2f, 0x37, 0x92, 0xa8, 0xb3, 0x4a, 0x4b, 0xa2,
            0x48, 0x87, 0x95, 0xaf, 0x99, 0x9e, 0x08, 0x28, 0x4b, 0x21, 0x02, 0x63, 0xa1, 0x4d,
            0x46, 0x7a, 0x73, 0xc6,
        ]),
        bf256_const([
            0x76, 0xb9, 0xa8, 0x3c, 0x03, 0x00, 0x98, 0x31, 0xad, 0x83, 0xb3, 0x6c, 0x59, 0x1f,
            0x61, 0x30, 0x6b, 0x19, 0x49, 0x11, 0xa3, 0x04, 0xf4, 0xfe, 0x0d, 0x05, 0x0c, 0xed,
            0x04, 0x46, 0x69, 0x24,
        ]),
        bf256_const([
            0x22, 0xfb, 0xc5, 0xe1, 0x3b, 0x1c, 0xaf, 0xcb, 0xea, 0xa0, 0xca, 0x35, 0xd8, 0xe5,
            0x9c, 0xbb, 0x6f, 0xb3, 0xa6, 0x5f, 0x00, 0x72, 0x97, 0x0b, 0x7e, 0xdf, 0xeb, 0xa1,
            0xf4, 0xd4, 0xa8, 0xa1,
        ]),
        bf256_const([
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ]),
        bf256_const([
            0x28, 0x9c, 0x81, 0x3f, 0x82, 0xb3, 0xda, 0x55, 0x56, 0x0f, 0x3b, 0x53, 0x1e, 0x83,
            0x71, 0x17, 0x11, 0xac, 0x3f, 0xad, 0x3f, 0x57, 0x96, 0xfb, 0x8d, 0xf6, 0x11, 0x70,
            0xdb, 0xe3, 0x95, 0x61,
        ]),
        bf256_const([
            0xb1, 0x02, 0x4e, 0x52, 0x73, 0x78, 0x54, 0xd0, 0x12, 0x29, 0x86, 0xfa, 0x7d, 0x0e,
            0x35, 0xd0, 0xd5, 0xe8, 0x26, 0xcd, 0x67, 0xe9, 0x9b, 0xda, 0xf7, 0x9f, 0xe8, 0x1e,
            0x74, 0xec, 0x2c, 0x70,
        ]),
        bf256_const([
            0x5b, 0xa9, 0x10, 0x3c, 0xd2, 0xd2, 0x20, 0x90, 0x59, 0x65, 0x47, 0x86, 0x2a, 0x30,
            0xff, 0x09, 0x95, 0x57, 0x21, 0x77, 0xee, 0xb4, 0x9d, 0x00, 0x3c, 0x3e, 0x64, 0x80,
            0x8d, 0x94, 0xd3, 0xe6,
        ]),
    ];
    const BC_2: Self = Self::ALPHA[0];

    #[inline(always)]
    fn zero() -> Self {
        Self([0, 0, 0, 0])
    }

    #[inline(always)]
    fn from_bit(bit: u8) -> Self {
        Self([u64::from(bit & 1), 0, 0, 0])
    }

    #[inline(always)]
    fn load(src: &[u8]) -> Self {
        Self([
            u64::from_le_bytes(src[0..8].try_into().unwrap()),
            u64::from_le_bytes(src[8..16].try_into().unwrap()),
            u64::from_le_bytes(src[16..24].try_into().unwrap()),
            u64::from_le_bytes(src[24..32].try_into().unwrap()),
        ])
    }

    #[inline(always)]
    fn store(self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        dst[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        dst[16..24].copy_from_slice(&self.0[2].to_le_bytes());
        dst[24..32].copy_from_slice(&self.0[3].to_le_bytes());
    }

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }

    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.0[0] ^= rhs.0[0];
        self.0[1] ^= rhs.0[1];
        self.0[2] ^= rhs.0[2];
        self.0[3] ^= rhs.0[3];
    }

    type Product = [u64; 8];

    #[inline(always)]
    fn product<E: ClmulEngine>(self, rhs: Self, eng: E) -> Self::Product {
        let a = self.0;
        let b = rhs.0;
        let mut c = [0u64; 8];
        for i in 0..4 {
            let p = eng.clmul64x4(a[i], b);
            for j in 0..4 {
                c[i + j] ^= p[j].0;
                c[i + j + 1] ^= p[j].1;
            }
        }
        c
    }

    #[inline(always)]
    fn reduce(mut c: Self::Product) -> Self {
        reduce_pentanomial::<4, 8, 2, 5, 10>(&mut c);
        Self([c[0], c[1], c[2], c[3]])
    }

    #[inline(always)]
    fn mul_64<E: ClmulEngine>(self, rhs: u64, eng: E) -> Self {
        let [p0, p1, p2, p3] = eng.clmul64x4(rhs, self.0);
        let mut c = [p0.0, p0.1 ^ p1.0, p1.1 ^ p2.0, p2.1 ^ p3.0, p3.1];
        reduce_pentanomial::<4, 5, 2, 5, 10>(&mut c);
        Self([c[0], c[1], c[2], c[3]])
    }

    #[inline(always)]
    fn square(self) -> Self {
        let (s0, s1) = square_expand_u64(self.0[0]);
        let (s2, s3) = square_expand_u64(self.0[1]);
        let (s4, s5) = square_expand_u64(self.0[2]);
        let (s6, s7) = square_expand_u64(self.0[3]);
        let mut c = [s0, s1, s2, s3, s4, s5, s6, s7];
        reduce_pentanomial::<4, 8, 2, 5, 10>(&mut c);
        Self([c[0], c[1], c[2], c[3]])
    }

    #[inline(always)]
    fn mul_bit(self, bit: u8) -> Self {
        let m = 0u64.wrapping_sub(u64::from(bit & 1));
        Self([self.0[0] & m, self.0[1] & m, self.0[2] & m, self.0[3] & m])
    }
}

/// Computes FAEST-128 leaf universal hash in GF(2^384) modulo X^384 + X^12 + X^3 + X^2 + 1.
#[inline(always)]
pub(crate) fn leaf_hash_128_with<E: ClmulEngine>(h: &mut [u8], uhash: &[u8], x: &[u8], eng: E) {
    let mut u = [0u64; 6];
    for (i, w) in u.iter_mut().enumerate() {
        *w = u64::from_le_bytes(uhash[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    let x0 = [
        u64::from_le_bytes(x[0..8].try_into().unwrap()),
        u64::from_le_bytes(x[8..16].try_into().unwrap()),
    ];
    let x0_sum = x0[0] ^ x0[1];
    let mut c = [0u64; 8];
    for chunk in [0usize, 2, 4] {
        let u0 = u[chunk];
        let u1 = u[chunk + 1];
        let [p00, p11, pm] = eng.clmul64x3([u0, u1, u0 ^ u1], [x0[0], x0[1], x0_sum]);
        let mid0 = pm.0 ^ p00.0 ^ p11.0;
        let mid1 = pm.1 ^ p00.1 ^ p11.1;
        c[chunk] ^= p00.0;
        c[chunk + 1] ^= p00.1 ^ mid0;
        c[chunk + 2] ^= p11.0 ^ mid1;
        c[chunk + 3] ^= p11.1;
    }
    reduce_pentanomial::<6, 8, 2, 3, 12>(&mut c);
    for i in 0..6 {
        let x1_w = u64::from_le_bytes(x[16 + i * 8..16 + (i + 1) * 8].try_into().unwrap());
        h[i * 8..(i + 1) * 8].copy_from_slice(&(c[i] ^ x1_w).to_le_bytes());
    }
}

#[inline(always)]
pub(crate) fn leaf_hash_192_with<E: ClmulEngine>(h: &mut [u8], uhash: &[u8], x: &[u8], eng: E) {
    let mut u = [0u64; 9];
    for (i, w) in u.iter_mut().enumerate() {
        *w = u64::from_le_bytes(uhash[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    let x0 = [
        u64::from_le_bytes(x[0..8].try_into().unwrap()),
        u64::from_le_bytes(x[8..16].try_into().unwrap()),
        u64::from_le_bytes(x[16..24].try_into().unwrap()),
    ];
    let mut c = [0u64; 12];
    for i in 0..9 {
        let [p0, p1, p2] = eng.clmul64x3([u[i]; 3], x0);
        c[i] ^= p0.0;
        c[i + 1] ^= p0.1 ^ p1.0;
        c[i + 2] ^= p1.1 ^ p2.0;
        c[i + 3] ^= p2.1;
    }
    reduce_pentanomial::<9, 12, 3, 4, 13>(&mut c);
    for i in 0..9 {
        let x1_w = u64::from_le_bytes(x[24 + i * 8..24 + (i + 1) * 8].try_into().unwrap());
        h[i * 8..(i + 1) * 8].copy_from_slice(&(c[i] ^ x1_w).to_le_bytes());
    }
}

#[inline(always)]
pub(crate) fn leaf_hash_256_with<E: ClmulEngine>(h: &mut [u8], uhash: &[u8], x: &[u8], eng: E) {
    let mut u = [0u64; 12];
    for (i, w) in u.iter_mut().enumerate() {
        *w = u64::from_le_bytes(uhash[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    let x0 = [
        u64::from_le_bytes(x[0..8].try_into().unwrap()),
        u64::from_le_bytes(x[8..16].try_into().unwrap()),
        u64::from_le_bytes(x[16..24].try_into().unwrap()),
        u64::from_le_bytes(x[24..32].try_into().unwrap()),
    ];
    let mut c = [0u64; 16];
    for i in 0..12 {
        let p = eng.clmul64x4(u[i], x0);
        for j in 0..4 {
            c[i + j] ^= p[j].0;
            c[i + j + 1] ^= p[j].1;
        }
    }
    reduce_pentanomial::<12, 16, 4, 17, 19>(&mut c);
    for i in 0..12 {
        let x1_w = u64::from_le_bytes(x[32 + i * 8..32 + (i + 1) * 8].try_into().unwrap());
        h[i * 8..(i + 1) * 8].copy_from_slice(&(c[i] ^ x1_w).to_le_bytes());
    }
}

/// Returns bit `idx` (0 or 1) from a little-endian bit-packed byte slice.
#[inline(always)]
pub(crate) const fn get_bit(src: &[u8], idx: usize) -> u8 {
    (src[idx >> 3] >> (idx & 7)) & 1
}

/// Returns a bitmask with the lowest `bits` bits set (or `u64::MAX` when `bits >= 64`).
#[inline]
pub(crate) const fn bit_word_mask(bits: usize) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

#[inline]
pub(crate) fn load_src_word(src: &[u8], word_idx: usize, rows: usize) -> u64 {
    let remaining_bits = rows - word_idx * 64;
    let off = word_idx * 8;
    if remaining_bits >= 64 {
        return u64::from_le_bytes(src[off..off + 8].try_into().unwrap());
    }
    let rem_bytes = remaining_bits.div_ceil(8);
    let mut buf = [0u8; 8];
    buf[..rem_bytes].copy_from_slice(&src[off..off + rem_bytes]);
    u64::from_le_bytes(buf) & bit_word_mask(remaining_bits)
}

#[inline]
fn xor_dst_word(dst: &mut [u8], word_idx: usize, dst_bits: usize, value: u64) {
    if word_idx >= dst_bits.div_ceil(64) {
        return;
    }
    let word_bits = (dst_bits - word_idx * 64).min(64);
    let word_bytes = word_bits.div_ceil(8);
    let off = word_idx * 8;
    let mut buf = [0u8; 8];
    buf[..word_bytes].copy_from_slice(&dst[off..off + word_bytes]);
    let updated = u64::from_le_bytes(buf) ^ (value & bit_word_mask(word_bits));
    dst[off..off + word_bytes].copy_from_slice(&updated.to_le_bytes()[..word_bytes]);
}

/// Multiplies a packed GF(2) vector `src` (`rows` bits) by a column-major table `table`
/// (`columns` columns of `table_words` u64s each) into `dst`.
pub(crate) fn bf2_matrix_mul_tbl(
    dst: &mut [u8],
    src: &[u8],
    table: &[u64],
    rows: usize,
    columns: usize,
    table_words: usize,
) {
    // Pack the input once. The final word excludes bits beyond the declared row count.
    let row_words = rows.div_ceil(64);
    let mut src_words = [0u64; 32];
    debug_assert!(row_words <= src_words.len());
    for (w, slot) in src_words.iter_mut().enumerate().take(row_words) {
        *slot = load_src_word(src, w, rows);
    }

    // Each output bit is the parity of a dot product with one packed column.
    let full_bytes = columns / 8;
    if row_words == 2 {
        let s0 = src_words[0];
        let s1 = src_words[1];
        for (byte_idx, dst_byte) in dst.iter_mut().enumerate().take(full_bytes) {
            let mut out = 0u8;
            let col_base = byte_idx * 8;
            for b in 0..8 {
                let base = (col_base + b) * table_words;
                let acc = (s0 & table[base]) ^ (s1 & table[base + 1]);
                out |= ((acc.count_ones() & 1) as u8) << b;
            }
            *dst_byte = out;
        }
        for col in (full_bytes * 8)..columns {
            let base = col * table_words;
            let acc = (s0 & table[base]) ^ (s1 & table[base + 1]);
            let bit = (acc.count_ones() & 1) as u8;
            let byte_idx = col >> 3;
            let bit_idx = col & 7;
            dst[byte_idx] = (dst[byte_idx] & !(1u8 << bit_idx)) | (bit << bit_idx);
        }
        return;
    }

    for (byte_idx, dst_byte) in dst.iter_mut().enumerate().take(full_bytes) {
        let mut out = 0u8;
        let col_base = byte_idx * 8;
        for b in 0..8 {
            let base = (col_base + b) * table_words;
            let mut acc = 0u64;
            for (w, &sw) in src_words.iter().enumerate().take(row_words) {
                acc ^= sw & table[base + w];
            }
            out |= ((acc.count_ones() & 1) as u8) << b;
        }
        *dst_byte = out;
    }
    for col in (full_bytes * 8)..columns {
        let base = col * table_words;
        let mut acc = 0u64;
        for (w, &sw) in src_words.iter().enumerate().take(row_words) {
            acc ^= sw & table[base + w];
        }
        let bit = (acc.count_ones() & 1) as u8;
        let byte_idx = col >> 3;
        let bit_idx = col & 7;
        dst[byte_idx] = (dst[byte_idx] & !(1u8 << bit_idx)) | (bit << bit_idx);
    }
}

/// Multiplies a packed GF(2) polynomial `src` (`src_bits` bits) by `table` (`table_bits` bits)
/// and XORs into `dst`.
pub(crate) fn bf2_poly_mul(
    dst: &mut [u8],
    src: &[u8],
    src_bits: usize,
    table: &[u64],
    table_bits: usize,
) {
    let src_words = src_bits.div_ceil(64);
    let dst_bits = src_bits + table_bits - 1;
    let table_words = table_bits.div_ceil(64);

    for sw in 0..src_words {
        let src_word = load_src_word(src, sw, src_bits);
        let word_bits = (src_bits - sw * 64).min(64);
        for sb in 0..word_bits {
            let mask = 0u64.wrapping_sub((src_word >> sb) & 1);
            let shift = sw * 64 + sb;
            let dst_word_idx = shift / 64;
            let bit_off = shift % 64;
            let mut carry = 0u64;
            for (tw, &tw_val) in table.iter().enumerate().take(table_words) {
                let shifted = if bit_off != 0 {
                    let s = (tw_val << bit_off) | carry;
                    carry = tw_val >> (64 - bit_off);
                    s
                } else {
                    tw_val
                };
                xor_dst_word(dst, dst_word_idx + tw, dst_bits, shifted & mask);
            }
            if bit_off != 0 {
                xor_dst_word(dst, dst_word_idx + table_words, dst_bits, carry & mask);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{Operation, Simd, check_consistent};
    use core::array;

    /// Compare field products and leaf hashes across the SIMD backends.
    #[test]
    fn binary_field_simd_consistent_across_profiles() {
        // Use distinct limbs so swapping halves changes the field products.
        let a = [
            0x0123_4567_89ab_cdefu64,
            0xfedc_ba98_7654_3210,
            0xdead_beef_cafe_babe,
            0x1122_3344_5566_7788,
        ];
        let b = [
            0x8877_6655_4433_2211u64,
            0x5555_aaaa_3333_cccc,
            0x8000_0000_0000_0001,
            0xffff_0000_1234_5678,
        ];
        let uh: [u8; 96] = array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7));
        let x: [u8; 128] = array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(3));

        // Compare field products and leaf hashes at all three security levels.
        check_consistent(|| {
            struct FieldCheck {
                a: [u64; 4],
                b: [u64; 4],
                uh: [u8; 96],
                x: [u8; 128],
            }
            impl FieldCheck {
                fn run<E: ClmulEngine>(&self, eng: E) -> ([u64; 9], [u8; 48], [u8; 72], [u8; 96]) {
                    let m128 =
                        Bf128([self.a[0], self.a[1]]).mul(Bf128([self.b[0], self.b[1]]), eng);
                    let m192 = Bf192([self.a[0], self.a[1], self.a[2]])
                        .mul(Bf192([self.b[0], self.b[1], self.b[2]]), eng);
                    let m256 = Bf256(self.a).mul(Bf256(self.b), eng);
                    let mut h128 = [0u8; 48];
                    let mut h192 = [0u8; 72];
                    let mut h256 = [0u8; 96];
                    leaf_hash_128_with(&mut h128, &self.uh[..48], &self.x[..64], eng);
                    leaf_hash_192_with(&mut h192, &self.uh[..72], &self.x[..96], eng);
                    leaf_hash_256_with(&mut h256, &self.uh[..96], &self.x[..128], eng);
                    let words = [
                        m128.0[0], m128.0[1], m192.0[0], m192.0[1], m192.0[2], m256.0[0],
                        m256.0[1], m256.0[2], m256.0[3],
                    ];
                    (words, h128, h192, h256)
                }
            }
            impl<S: Simd> Operation<S> for FieldCheck {
                type Output = ([u64; 9], [u8; 48], [u8; 72], [u8; 96]);
                fn portable(self, _simd: S) -> Self::Output {
                    self.run(PortableClmul)
                }
                fn x86_v4c(self, simd: S) -> Self::Output
                where
                    S: X86V4C,
                {
                    self.run(HwClmul(simd))
                }
                fn neon(self, simd: S) -> Self::Output
                where
                    S: Neon,
                {
                    self.run(HwClmul(simd))
                }
            }
            FieldCheck { a, b, uh, x }
        });
    }
}
