//! Finite field arithmetic for MAYO and Vinaigrette:
//!
//! - `GF(16) = GF(2)[x] / (x^4 + x + 1)`: base field for MAYO polynomials and signatures.
//! - `GF(256) = GF(16)[u] / (u^2 + u + x^3)`: quadratic extension of `GF(16)` supporting
//!   Shamir `(t, n)` secret sharing for up to `n = 255` parties with zero-communication
//!   `GF(16)`-linear projection to additive shares.
//! - `GF(2^128) = GF(16)[Y] / (Y^32 + Y^3 + Y + x)`: degree-32 extension of `GF(16)`
//!   providing 128-bit statistical security for SPDZ active-security MACs and oblivious
//!   verification zero-checks.

use commonware_math::algebra::{Additive, Field, Multiplicative, Object, Random, Ring};
use core::ops::{Add, AddAssign, BitXor, BitXorAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use rand_core::CryptoRng;
use zeroize::Zeroize;

/// Element of `GF(16) = GF(2)[x] / (x^4 + x + 1)`, canonicalized to `0..16`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf16(u8);

impl Gf16 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Construct a `GF(16)` element from the low 4 bits of `v`.
    #[inline(always)]
    pub const fn new(v: u8) -> Self {
        Self(v & 0x0f)
    }

    /// Return the canonical nibble value in `0..16`.
    #[inline(always)]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Constant-time multiplicative inverse in `GF(16)`. Returns 0 for 0.
    #[inline(always)]
    pub const fn inv_const(self) -> Self {
        Self(gf16_inv_ct(self.0))
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add<&Self> for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: &Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl AddAssign for Gf16 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl AddAssign<&Self> for Gf16 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: &Self) {
        self.0 ^= rhs.0;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub<&Self> for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: &Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl SubAssign for Gf16 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl SubAssign<&Self> for Gf16 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: &Self) {
        self.0 ^= rhs.0;
    }
}

impl Neg for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        self
    }
}

impl Mul for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self(gf16_mul_ct(self.0, rhs.0))
    }
}

impl Mul<&Self> for Gf16 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: &Self) -> Self {
        Self(gf16_mul_ct(self.0, rhs.0))
    }
}

impl MulAssign for Gf16 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        self.0 = gf16_mul_ct(self.0, rhs.0);
    }
}

impl MulAssign<&Self> for Gf16 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: &Self) {
        self.0 = gf16_mul_ct(self.0, rhs.0);
    }
}

impl Object for Gf16 {}

impl Additive for Gf16 {
    #[inline(always)]
    fn zero() -> Self {
        Self::ZERO
    }

    #[inline(always)]
    fn double(&mut self) {
        self.0 = 0;
    }

    #[inline(always)]
    fn scale(&self, bits_le: &[u64]) -> Self {
        if bits_le.first().is_some_and(|w| (w & 1) != 0) {
            *self
        } else {
            Self::ZERO
        }
    }
}

impl Multiplicative for Gf16 {}

impl Ring for Gf16 {
    #[inline(always)]
    fn one() -> Self {
        Self::ONE
    }
}

impl Field for Gf16 {
    #[inline(always)]
    fn inv(&self) -> Self {
        self.inv_const()
    }
}

impl Random for Gf16 {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut b = [0u8; 1];
        rng.fill_bytes(&mut b);
        Self(b[0] & 0x0f)
    }
}

/// Constant-time multiplication in `GF(16) = GF(2)[x] / (x^4 + x + 1)`.
///
/// Inputs are masked to their low 4 bits. No secret-dependent branches or table lookups.
#[inline(always)]
pub const fn gf16_mul_ct(a: u8, b: u8) -> u8 {
    let a = a & 0x0f;
    let b = b & 0x0f;
    // Unrolled polynomial product in GF(2)[x]
    let p0 = a & 0u8.wrapping_sub(b & 1);
    let p1 = (a & 0u8.wrapping_sub((b >> 1) & 1)) << 1;
    let p2 = (a & 0u8.wrapping_sub((b >> 2) & 1)) << 2;
    let p3 = (a & 0u8.wrapping_sub((b >> 3) & 1)) << 3;
    let p = p0 ^ p1 ^ p2 ^ p3;
    // Reduce degree <= 6 mod x^4 + x + 1 (0x13)
    let hi = p >> 4;
    let r = (p & 0x0f) ^ hi ^ (hi << 1);
    // Final fold for bit 4 produced by (hi << 1)
    let c = r >> 4;
    (r & 0x0f) ^ c ^ (c << 1)
}

/// Constant-time multiplicative inverse in `GF(16)` via `a^14`. Returns 0 for 0.
#[inline(always)]
pub const fn gf16_inv_ct(a: u8) -> u8 {
    let a2 = gf16_mul_ct(a, a);
    let a4 = gf16_mul_ct(a2, a2);
    let a8 = gf16_mul_ct(a4, a4);
    gf16_mul_ct(gf16_mul_ct(a2, a4), a8)
}

/// Build the 16x16 low-nibble multiplication table: `LO_MUL_TABLE[c][a] = c * a`.
const fn build_lo_mul_table() -> [[u8; 16]; 16] {
    let mut t = [[0u8; 16]; 16];
    let mut c = 0;
    while c < 16 {
        let mut a = 0;
        while a < 16 {
            t[c][a] = gf16_mul_ct(c as u8, a as u8);
            a += 1;
        }
        c += 1;
    }
    t
}

/// Build the 16x16 high-nibble multiplication table: `HI_MUL_TABLE[c][a] = (c * a) << 4`.
const fn build_hi_mul_table() -> [[u8; 16]; 16] {
    let mut t = [[0u8; 16]; 16];
    let mut c = 0;
    while c < 16 {
        let mut a = 0;
        while a < 16 {
            t[c][a] = gf16_mul_ct(c as u8, a as u8) << 4;
            a += 1;
        }
        c += 1;
    }
    t
}

/// Low-nibble GF(16) multiplication lookup tables indexed by scalar `c in 0..16`.
pub const GF16_LO_TABLE: [[u8; 16]; 16] = build_lo_mul_table();

/// High-nibble GF(16) multiplication lookup tables indexed by scalar `c in 0..16`.
pub const GF16_HI_TABLE: [[u8; 16]; 16] = build_hi_mul_table();

/// Public multiplication by `x`, `x^2`, `x^3` on a packed byte (2 GF(16) elements).
#[inline(always)]
pub const fn gf16_mul_packed_scalar(byte: u8, scalar: u8) -> u8 {
    let s = (scalar & 0x0f) as usize;
    GF16_LO_TABLE[s][(byte & 0x0f) as usize] | GF16_HI_TABLE[s][(byte >> 4) as usize]
}

/// Element of `GF(256) = GF(16)[u] / (u^2 + u + x^3)`.
///
/// Represented as `lo + hi * u` where `lo = byte & 0x0f` and `hi = byte >> 4`.
/// The subfield `GF(16)` embeds as elements with `hi == 0`.
/// Because `GF(256)` is a 2-dimensional vector space over `GF(16)`, the map
/// `pi_0(lo + hi * u) = lo` is `GF(16)`-linear and projects Shamir additive shares
/// of a `GF(16)` secret directly into `GF(16)` additive shares with zero interaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf256(pub u8);

impl Gf256 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Construct `lo + hi * u` from two `GF(16)` elements.
    #[inline(always)]
    pub const fn new(lo: u8, hi: u8) -> Self {
        Self((lo & 0x0f) | ((hi & 0x0f) << 4))
    }

    /// Embed a `GF(16)` element as `a + 0 * u`.
    #[inline(always)]
    pub const fn from_gf16(a: u8) -> Self {
        Self(a & 0x0f)
    }

    /// Constant (`1`-component) projection `pi_0(lo + hi * u) = lo in GF(16)`.
    #[inline(always)]
    pub const fn lo(self) -> u8 {
        self.0 & 0x0f
    }

    /// `u`-component `hi in GF(16)`.
    #[inline(always)]
    pub const fn hi(self) -> u8 {
        self.0 >> 4
    }

    /// Constant-time multiplication in `GF(16)[u] / (u^2 + u + x^3)`.
    ///
    /// `(a0 + a1 u)(b0 + b1 u) = (a0 b0 + x^3 a1 b1) + (a0 b1 + a1 b0 + a1 b1) u`.
    #[inline(always)]
    pub const fn mul_const(self, rhs: Self) -> Self {
        let a0 = self.0 & 0x0f;
        let a1 = self.0 >> 4;
        let b0 = rhs.0 & 0x0f;
        let b1 = rhs.0 >> 4;
        let a0b0 = gf16_mul_ct(a0, b0);
        let a1b1 = gf16_mul_ct(a1, b1);
        let cross = gf16_mul_ct(a0 ^ a1, b0 ^ b1) ^ a0b0;
        // u^2 = u + x^3 (x^3 = 8 in GF(16))
        let lo = a0b0 ^ gf16_mul_ct(8, a1b1);
        let hi = cross;
        Self(lo | (hi << 4))
    }

    /// Constant-time multiplicative inverse in `GF(256)` via `a^254`. Returns 0 for 0.
    #[inline(always)]
    pub const fn inv(self) -> Self {
        let a2 = self.mul_const(self);
        let a4 = a2.mul_const(a2);
        let a8 = a4.mul_const(a4);
        let a16 = a8.mul_const(a8);
        let a32 = a16.mul_const(a16);
        let a64 = a32.mul_const(a32);
        let a128 = a64.mul_const(a64);
        a2.mul_const(a4)
            .mul_const(a8)
            .mul_const(a16)
            .mul_const(a32)
            .mul_const(a64)
            .mul_const(a128)
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl AddAssign for Gf256 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl SubAssign for Gf256 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Mul for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}

impl MulAssign for Gf256 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_const(rhs);
    }
}

/// Element of `GF(2^128) = GF(16)[Y] / (Y^32 + Y^3 + Y + x)`.
///
/// Stored as 16 bytes holding 32 packed `GF(16)` nibbles (nibble `2*i` in low bits,
/// nibble `2*i+1` in high bits of `bytes[i]`).
///
/// Because `GF(16)` embeds as degree-0 constants, multiplying a `Gf128` element by a
/// `GF(16)` scalar is simply nibble-wise `GF(16)` multiplication across all 16 bytes
/// with zero polynomial reduction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf128(pub [u8; 16]);

impl Gf128 {
    pub const ZERO: Self = Self([0u8; 16]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// Construct from 16 raw bytes.
    #[inline(always)]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Return the underlying 16 bytes.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Embed a `GF(16)` scalar as a degree-0 constant in `GF(2^128)`.
    #[inline(always)]
    pub const fn from_gf16(a: u8) -> Self {
        let mut out = [0u8; 16];
        out[0] = a & 0x0f;
        Self(out)
    }

    /// Return nibble `idx in 0..32`.
    #[inline(always)]
    pub const fn nibble(&self, idx: usize) -> u8 {
        let byte = self.0[idx >> 1];
        if (idx & 1) == 0 {
            byte & 0x0f
        } else {
            byte >> 4
        }
    }

    /// Constant-time scalar multiplication by `s in GF(16)`.
    #[inline]
    pub const fn scale_gf16(&self, s: u8) -> Self {
        let s = s & 0x0f;
        let m0 = 0u8.wrapping_sub(s & 1);
        let m1 = 0u8.wrapping_sub((s >> 1) & 1);
        let m2 = 0u8.wrapping_sub((s >> 2) & 1);
        let m3 = 0u8.wrapping_sub((s >> 3) & 1);
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            let b = self.0[i];
            let lo = b & 0x0f;
            let hi = b >> 4;
            let r_lo = gf16_mul_masked(lo, m0, m1, m2, m3);
            let r_hi = gf16_mul_masked(hi, m0, m1, m2, m3);
            out[i] = r_lo | (r_hi << 4);
            i += 1;
        }
        Self(out)
    }

    /// Constant-time full multiplication in `GF(16)[Y] / (Y^32 + Y^3 + Y + x)`.
    ///
    /// Uses packed 64-bit nibble-sliced polynomial multiplication followed by sparse
    /// reduction modulo `Y^32 + Y^3 + Y + x`.
    pub fn mul_full(self, rhs: Self) -> Self {
        // Unpack 32 nibbles of self and rhs
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        for i in 0..16 {
            a[2 * i] = self.0[i] & 0x0f;
            a[2 * i + 1] = self.0[i] >> 4;
            b[2 * i] = rhs.0[i] & 0x0f;
            b[2 * i + 1] = rhs.0[i] >> 4;
        }

        // Pack 4 bit-planes of a and b into 32-bit masks? Wait: even faster in GF(16)[Y]:
        // Carryless schoolbook over 32 nibbles = 1024 GF(16) muls, or bit-sliced using
        // 4-bit planes into u64 carryless product!
        // Here 4 bit-planes of length 32 let us use 4x4 = 16 u32 carryless muls!
        let mut pa = [0u32; 4];
        let mut pb = [0u32; 4];
        for i in 0..32 {
            let ai = a[i];
            let bi = b[i];
            pa[0] |= ((ai & 1) as u32) << i;
            pa[1] |= (((ai >> 1) & 1) as u32) << i;
            pa[2] |= (((ai >> 2) & 1) as u32) << i;
            pa[3] |= (((ai >> 3) & 1) as u32) << i;
            pb[0] |= ((bi & 1) as u32) << i;
            pb[1] |= (((bi >> 1) & 1) as u32) << i;
            pb[2] |= (((bi >> 2) & 1) as u32) << i;
            pb[3] |= (((bi >> 3) & 1) as u32) << i;
        }

        // Compute degree-6 polynomial over bit-planes (each plane is a 63-bit polynomial in Y)
        let mut c = [0u64; 7];
        for i in 0..4 {
            for j in 0..4 {
                c[i + j] ^= clmul32(pa[i], pb[j]);
            }
        }
        // Reduce x-degree 4, 5, 6 mod (x^4 + x + 1):
        // x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2
        let mut r0 = c[0] ^ c[4];
        let mut r1 = c[1] ^ c[4] ^ c[5];
        let mut r2 = c[2] ^ c[5] ^ c[6];
        let mut r3 = c[3] ^ c[6];

        // Reduce Y-degree >= 32 mod (Y^32 + Y^3 + Y + x):
        // For a 63-bit plane vector (p0, p1, p2, p3), high bits h = p >> 32 (degree <= 30)
        // satisfy Y^32 = Y^3 + Y + x.
        // Multiply (h0, h1, h2, h3) by x in GF(16):
        //   (h0, h1, h2, h3) * x = (h3, h0 ^ h3, h1, h2)
        // First fold bits 32..63 into 0..33:
        let h0 = r0 >> 32;
        let h1 = r1 >> 32;
        let h2 = r2 >> 32;
        let h3 = r3 >> 32;
        r0 = (r0 & 0xffff_ffff) ^ (h0 << 3) ^ (h0 << 1) ^ h3;
        r1 = (r1 & 0xffff_ffff) ^ (h1 << 3) ^ (h1 << 1) ^ h0 ^ h3;
        r2 = (r2 & 0xffff_ffff) ^ (h2 << 3) ^ (h2 << 1) ^ h1;
        r3 = (r3 & 0xffff_ffff) ^ (h3 << 3) ^ (h3 << 1) ^ h2;

        // Second fold for overflow bits 32..33 (at most 2 bits):
        let t0 = r0 >> 32;
        let t1 = r1 >> 32;
        let t2 = r2 >> 32;
        let t3 = r3 >> 32;
        r0 = (r0 & 0xffff_ffff) ^ (t0 << 3) ^ (t0 << 1) ^ t3;
        r1 = (r1 & 0xffff_ffff) ^ (t1 << 3) ^ (t1 << 1) ^ t0 ^ t3;
        r2 = (r2 & 0xffff_ffff) ^ (t2 << 3) ^ (t2 << 1) ^ t1;
        r3 = (r3 & 0xffff_ffff) ^ (t3 << 3) ^ (t3 << 1) ^ t2;

        // Pack 4 bit-planes back into 16 nibble-packed bytes
        let mut out = [0u8; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            let e0 = 2 * i;
            let e1 = e0 + 1;
            let lo = (((r0 >> e0) & 1) as u8)
                | ((((r1 >> e0) & 1) as u8) << 1)
                | ((((r2 >> e0) & 1) as u8) << 2)
                | ((((r3 >> e0) & 1) as u8) << 3);
            let hi = (((r0 >> e1) & 1) as u8)
                | ((((r1 >> e1) & 1) as u8) << 1)
                | ((((r2 >> e1) & 1) as u8) << 2)
                | ((((r3 >> e1) & 1) as u8) << 3);
            *slot = lo | (hi << 4);
        }
        Self(out)
    }

    /// Return `true` if all 16 bytes are zero (constant-time).
    #[inline]
    pub fn is_zero(&self) -> bool {
        let mut acc = 0u8;
        for &b in &self.0 {
            acc |= b;
        }
        acc == 0
    }

    /// Return `Y^exp` in `GF(16)[Y] / (Y^32 + Y^3 + Y + x)` for `exp in 0..32`.
    #[inline(always)]
    pub const fn from_y_power(exp: usize) -> Self {
        let mut out = [0u8; 16];
        let byte_idx = exp >> 1;
        out[byte_idx] = if (exp & 1) == 0 { 0x01 } else { 0x10 };
        Self(out)
    }

    /// Square `self` `n` times in `GF(2^128)`.
    #[inline]
    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.mul_full(self);
        }
        self
    }

    /// Constant-time multiplicative inverse in `GF(2^128)` via `a^(2^128 - 2)`.
    /// Returns `0` for `0`.
    pub fn inv_full(self) -> Self {
        // Addition chain for 2^127 - 1, then one final squaring gives 2^128 - 2.
        let x1 = self;
        let x2 = x1.sq_n(1).mul_full(x1);
        let x4 = x2.sq_n(2).mul_full(x2);
        let x8 = x4.sq_n(4).mul_full(x4);
        let x16 = x8.sq_n(8).mul_full(x8);
        let x32 = x16.sq_n(16).mul_full(x16);
        let x64 = x32.sq_n(32).mul_full(x32);
        let x96 = x64.sq_n(32).mul_full(x32);
        let x112 = x96.sq_n(16).mul_full(x16);
        let x120 = x112.sq_n(8).mul_full(x8);
        let x124 = x120.sq_n(4).mul_full(x4);
        let x126 = x124.sq_n(2).mul_full(x2);
        let x127 = x126.sq_n(1).mul_full(x1);
        x127.sq_n(1)
    }
}

/// Branchless GF(16) multiply given pre-expanded bit masks `m0..m3 in {0x00, 0xff}`.
#[inline(always)]
const fn gf16_mul_masked(a: u8, m0: u8, m1: u8, m2: u8, m3: u8) -> u8 {
    let p = (a & m0) ^ ((a & m1) << 1) ^ ((a & m2) << 2) ^ ((a & m3) << 3);
    let hi = p >> 4;
    let r = (p & 0x0f) ^ hi ^ (hi << 1);
    let c = r >> 4;
    (r & 0x0f) ^ c ^ (c << 1)
}

/// Constant-time 32x32-bit carryless multiplication in `GF(2)[Y]`.
#[inline(always)]
const fn clmul32(a: u32, b: u32) -> u64 {
    let a = a as u64;
    let mut res = 0u64;
    // Unrolled 4-way for ILP, zero branches.
    let mut i = 0u32;
    while i < 32 {
        let m0 = 0u64.wrapping_sub(((b >> i) & 1) as u64);
        let m1 = 0u64.wrapping_sub(((b >> (i + 1)) & 1) as u64);
        let m2 = 0u64.wrapping_sub(((b >> (i + 2)) & 1) as u64);
        let m3 = 0u64.wrapping_sub(((b >> (i + 3)) & 1) as u64);
        res ^=
            ((a & m0) << i) ^ ((a & m1) << (i + 1)) ^ ((a & m2) << (i + 2)) ^ ((a & m3) << (i + 3));
        i += 4;
    }
    res
}

impl BitXor for Gf128 {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = self.0[i] ^ rhs.0[i];
        }
        Self(out)
    }
}

impl BitXorAssign for Gf128 {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        for i in 0..16 {
            self.0[i] ^= rhs.0[i];
        }
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add for Gf128 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self ^ rhs
    }
}

impl AddAssign for Gf128 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self ^= rhs;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub for Gf128 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self ^ rhs
    }
}

impl SubAssign for Gf128 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self ^= rhs;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add<&Self> for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: &Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl AddAssign<&Self> for Gf256 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: &Self) {
        self.0 ^= rhs.0;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub<&Self> for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: &Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl SubAssign<&Self> for Gf256 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: &Self) {
        self.0 ^= rhs.0;
    }
}

impl Neg for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        self
    }
}

impl Mul<&Self> for Gf256 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: &Self) -> Self {
        self.mul_const(*rhs)
    }
}

impl MulAssign<&Self> for Gf256 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: &Self) {
        *self = self.mul_const(*rhs);
    }
}

impl Object for Gf256 {}

impl Additive for Gf256 {
    #[inline(always)]
    fn zero() -> Self {
        Self::ZERO
    }

    #[inline(always)]
    fn double(&mut self) {
        self.0 = 0;
    }

    #[inline(always)]
    fn scale(&self, bits_le: &[u64]) -> Self {
        if bits_le.first().is_some_and(|w| (w & 1) != 0) {
            *self
        } else {
            Self::ZERO
        }
    }
}

impl Multiplicative for Gf256 {}

impl Ring for Gf256 {
    #[inline(always)]
    fn one() -> Self {
        Self::ONE
    }
}

impl Field for Gf256 {
    #[inline(always)]
    fn inv(&self) -> Self {
        Self::inv(*self)
    }
}

impl Random for Gf256 {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut b = [0u8; 1];
        rng.fill_bytes(&mut b);
        Self(b[0])
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add<&Self> for Gf128 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: &Self) -> Self {
        self ^ *rhs
    }
}

impl AddAssign<&Self> for Gf128 {
    #[inline]
    fn add_assign(&mut self, rhs: &Self) {
        *self ^= *rhs;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub<&Self> for Gf128 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: &Self) -> Self {
        self ^ *rhs
    }
}

impl SubAssign<&Self> for Gf128 {
    #[inline]
    fn sub_assign(&mut self, rhs: &Self) {
        *self ^= *rhs;
    }
}

impl Neg for Gf128 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        self
    }
}

impl Mul for Gf128 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_full(rhs)
    }
}

impl Mul<&Self> for Gf128 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: &Self) -> Self {
        self.mul_full(*rhs)
    }
}

impl MulAssign for Gf128 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_full(rhs);
    }
}

impl MulAssign<&Self> for Gf128 {
    #[inline]
    fn mul_assign(&mut self, rhs: &Self) {
        *self = self.mul_full(*rhs);
    }
}

impl Object for Gf128 {}

impl Additive for Gf128 {
    #[inline(always)]
    fn zero() -> Self {
        Self::ZERO
    }

    #[inline(always)]
    fn double(&mut self) {
        *self = Self::ZERO;
    }

    #[inline(always)]
    fn scale(&self, bits_le: &[u64]) -> Self {
        if bits_le.first().is_some_and(|w| (w & 1) != 0) {
            *self
        } else {
            Self::ZERO
        }
    }
}

impl Multiplicative for Gf128 {}

impl Ring for Gf128 {
    #[inline(always)]
    fn one() -> Self {
        Self::ONE
    }
}

impl Field for Gf128 {
    #[inline]
    fn inv(&self) -> Self {
        self.inv_full()
    }
}

impl Random for Gf128 {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut b = [0u8; 16];
        rng.fill_bytes(&mut b);
        Self(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf16_field_axioms() {
        for a in 0u8..16 {
            assert_eq!(gf16_mul_ct(a, 0), 0);
            assert_eq!(gf16_mul_ct(a, 1), a);
            if a != 0 {
                let inv = gf16_inv_ct(a);
                assert_eq!(gf16_mul_ct(a, inv), 1);
            } else {
                assert_eq!(gf16_inv_ct(0), 0);
            }
            for b in 0u8..16 {
                assert_eq!(gf16_mul_ct(a, b), gf16_mul_ct(b, a));
                assert_eq!(GF16_LO_TABLE[a as usize][b as usize], gf16_mul_ct(a, b));
                assert_eq!(
                    GF16_HI_TABLE[a as usize][b as usize],
                    gf16_mul_ct(a, b) << 4
                );
            }
        }
    }

    #[test]
    fn gf256_field_axioms_and_subfield_embedding() {
        // Every non-zero element has a unique inverse.
        for a in 1u8..=255 {
            let x = Gf256(a);
            assert_eq!(x * x.inv(), Gf256::ONE);
        }
        assert_eq!(Gf256::ZERO.inv(), Gf256::ZERO);

        // GF(16) embeds homomorphically into GF(256).
        for a in 0u8..16 {
            for b in 0u8..16 {
                let prod = Gf256::from_gf16(a) * Gf256::from_gf16(b);
                assert_eq!(prod.hi(), 0);
                assert_eq!(prod.lo(), gf16_mul_ct(a, b));
            }
        }

        // Distributivity & associativity spot checks.
        for a in [1u8, 7, 19, 137, 255] {
            for b in [2u8, 15, 88, 200] {
                for c in [3u8, 42, 173] {
                    let (ga, gb, gc) = (Gf256(a), Gf256(b), Gf256(c));
                    assert_eq!((ga * gb) * gc, ga * (gb * gc));
                    assert_eq!(ga * (gb + gc), (ga * gb) + (ga * gc));
                }
            }
        }
    }

    #[test]
    fn gf128_field_axioms_and_scalar_compatibility() {
        let a = Gf128([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65,
            0x43, 0x21,
        ]);
        let b = Gf128([
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
            0x8f, 0x90,
        ]);
        let c = Gf128([
            0x55, 0xaa, 0x33, 0xcc, 0x0f, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xbb,
        ]);

        // Commutativity, associativity, distributivity
        assert_eq!(a * b, b * a);
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * (b + c), (a * b) + (a * c));
        assert_eq!(a * Gf128::ONE, a);
        assert_eq!(a * Gf128::ZERO, Gf128::ZERO);

        // Scalar multiplication matches full multiplication by embedded GF(16) constant.
        for s in 0u8..16 {
            assert_eq!(a.scale_gf16(s), a * Gf128::from_gf16(s));
        }

        // Check irreducibility sanity: Y^32 == Y^3 + Y + x
        let mut y_bytes = [0u8; 16];
        y_bytes[0] = 0x10; // nibble 1 = 1 => Y
        let y = Gf128(y_bytes);
        let mut y32 = y;
        for _ in 0..5 {
            y32 = y32 * y32;
        }
        let mut expected = [0u8; 16];
        expected[0] = 0x12; // nibble 0 = x (2), nibble 1 = 1 (Y)
        expected[1] = 0x10; // nibble 3 = 1 (Y^3)
        assert_eq!(y32, Gf128(expected));

        // Verify Gf128 multiplicative inverse via Field trait.
        assert_eq!(Gf128::ZERO.inv(), Gf128::ZERO);
        assert_eq!(Gf128::ONE.inv(), Gf128::ONE);
        assert_eq!(a * a.inv(), Gf128::ONE);
        assert_eq!(b * b.inv(), Gf128::ONE);
        assert_eq!(c * c.inv(), Gf128::ONE);
        assert_eq!(y * y.inv(), Gf128::ONE);
    }

    #[test]
    fn commonware_math_field_and_poly_interop() {
        use commonware_math::{
            algebra::{Additive as _, Field as _, Ring as _},
            poly::{Interpolator, Poly},
        };
        use commonware_parallel::Sequential;
        use commonware_utils::ordered::Map;

        // Verify Gf16 Field trait
        for a in 0u8..16 {
            let x = Gf16::new(a);
            assert_eq!(x + x, Gf16::zero());
            if a != 0 {
                assert_eq!(x * x.inv(), Gf16::one());
            } else {
                assert_eq!(x.inv(), Gf16::zero());
            }
        }

        // Verify Poly<Gf256> and Interpolator<usize, Gf256> recover polynomial constant
        let mut rng = commonware_utils::test_rng();
        let poly = Poly::new_with_constant(&mut rng, 3, Gf256::from_gf16(11));
        let pts = [
            (0usize, Gf256(1)),
            (1, Gf256(2)),
            (2, Gf256(3)),
            (3, Gf256(4)),
        ];
        let interp = Interpolator::new(pts);
        let evals = Map::from_iter_dedup(pts.iter().map(|&(i, x)| (i, poly.eval(&x))));
        assert_eq!(
            interp.interpolate(&evals, &Sequential),
            Some(*poly.constant())
        );
    }
}
