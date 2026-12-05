//! Finite field arithmetic for UOV and Vinaigrette threshold MPC.
//!
//! - [`Gf256`]: `GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)` (AES polynomial `0x11b`),
//!   used natively for UOV arithmetic and Shamir secret sharing up to `n = 255` participants.
//! - [`Gf32`]: `GF(2^32) = GF(256)[Y] / (Y^4 + Y^3 + Y + 0x07)` (exact `GF(256)`-linear extension).
//! - [`Gf64`]: `GF(2^64) = GF(256)[Y] / (Y^8 + Y^3 + Y + 0x0e)` (exact `GF(256)`-linear extension).
//! - [`Gf128`]: `GF(2^128) = GF(256)[Y] / (Y^16 + Y^3 + Y + 0x06)` (exact `GF(256)`-linear extension).
//!
//! Because [`Gf32`], [`Gf64`], and [`Gf128`] are polynomial extensions directly over [`Gf256`],
//! scalar multiplication by `c in GF(256)` is simply bytewise `gf256_mul(c, x[k])`, making
//! Carter-Wegman / BDOZ MACs strictly `GF(256)`-linear and directly SIMD-vectorizable.

use commonware_codec::{FixedSize, Read, ReadExt, Write};
use commonware_math::algebra::{Additive, Field, Multiplicative, Object, Random, Ring};
use commonware_utils::{Array, Span};
use core::{
    fmt::{self, Debug, Display},
    ops::{Add, AddAssign, BitXor, BitXorAssign, Deref, Mul, MulAssign, Neg, Sub, SubAssign},
};
use rand_core::CryptoRng;
use zeroize::Zeroize;

/// Constant-time `GF(256)` multiplication modulo `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
#[inline]
pub const fn gf256_mul_ct(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
        i += 1;
    }
    p
}

/// Constant-time `GF(256)` multiplicative inverse (`a^254`; returns `0` for `0`).
#[inline]
pub const fn gf256_inv_ct(a: u8) -> u8 {
    let a2 = gf256_mul_ct(a, a);
    let a3 = gf256_mul_ct(a2, a);
    let a6 = gf256_mul_ct(a3, a3);
    let a7 = gf256_mul_ct(a6, a);
    let a14 = gf256_mul_ct(a7, a7);
    let a15 = gf256_mul_ct(a14, a);
    let a30 = gf256_mul_ct(a15, a15);
    let a60 = gf256_mul_ct(a30, a30);
    let a120 = gf256_mul_ct(a60, a60);
    let a127 = gf256_mul_ct(a120, a7);
    gf256_mul_ct(a127, a127)
}

/// Precomputed low-nibble SIMD lookup tables: `GF256_LO_TABLE[s][lo] = s * lo`.
pub const GF256_LO_TABLE: [[u8; 16]; 256] = {
    let mut t = [[0u8; 16]; 256];
    let mut s = 0usize;
    while s < 256 {
        let mut lo = 0usize;
        while lo < 16 {
            t[s][lo] = gf256_mul_ct(s as u8, lo as u8);
            lo += 1;
        }
        s += 1;
    }
    t
};

/// Precomputed high-nibble SIMD lookup tables: `GF256_HI_TABLE[s][hi] = s * (hi << 4)`.
pub const GF256_HI_TABLE: [[u8; 16]; 256] = {
    let mut t = [[0u8; 16]; 256];
    let mut s = 0usize;
    while s < 256 {
        let mut hi = 0usize;
        while hi < 16 {
            t[s][hi] = gf256_mul_ct(s as u8, (hi as u8) << 4);
            hi += 1;
        }
        s += 1;
    }
    t
};

/// Precomputed `GF(256)` inverse lookup table (public/non-secret fast path).
pub const GF256_INV_TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut a = 0usize;
    while a < 256 {
        t[a] = gf256_inv_ct(a as u8);
        a += 1;
    }
    t
};

/// Element of `GF(256) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)`.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf256(pub u8);

impl Gf256 {
    /// Additive identity `0`.
    pub const ZERO: Self = Self(0);
    /// Multiplicative identity `1`.
    pub const ONE: Self = Self(1);

    /// Multiplicative inverse (`0` maps to `0`).
    #[inline]
    pub const fn inv(self) -> Self {
        Self(gf256_inv_ct(self.0))
    }

    /// Raises `self` to `exp`.
    #[inline]
    pub const fn pow(self, mut exp: u32) -> Self {
        let mut acc = Self::ONE;
        let mut base = self;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = Self(gf256_mul_ct(acc.0, base.0));
            }
            base = Self(gf256_mul_ct(base.0, base.0));
            exp >>= 1;
        }
        acc
    }
}

impl Debug for Gf256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Gf256(0x{:02x})", self.0)
    }
}

impl Display for Gf256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:02x}", self.0)
    }
}

impl Add for Gf256 {
    type Output = Self;
    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}
impl AddAssign for Gf256 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}
impl Sub for Gf256 {
    type Output = Self;
    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}
impl SubAssign for Gf256 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}
impl Neg for Gf256 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        self
    }
}
impl BitXor for Gf256 {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}
impl BitXorAssign for Gf256 {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}
impl Mul for Gf256 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(gf256_mul_ct(self.0, rhs.0))
    }
}
impl MulAssign for Gf256 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        self.0 = gf256_mul_ct(self.0, rhs.0);
    }
}

impl AsRef<[u8]> for Gf256 {
    fn as_ref(&self) -> &[u8] {
        core::slice::from_ref(&self.0)
    }
}
impl Deref for Gf256 {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        core::slice::from_ref(&self.0)
    }
}
impl Write for Gf256 {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        buf.put_u8(self.0);
    }
}
impl FixedSize for Gf256 {
    const SIZE: usize = 1;
}
impl Read for Gf256 {
    type Cfg = ();
    fn read_cfg(
        buf: &mut impl commonware_codec::Buf,
        _: &(),
    ) -> Result<Self, commonware_codec::Error> {
        Ok(Self(u8::read(buf)?))
    }
}
impl Add<&Self> for Gf256 {
    type Output = Self;
    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: &Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}
impl AddAssign<&Self> for Gf256 {
    #[inline]
    fn add_assign(&mut self, rhs: &Self) {
        self.0 ^= rhs.0;
    }
}
impl Sub<&Self> for Gf256 {
    type Output = Self;
    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: &Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}
impl SubAssign<&Self> for Gf256 {
    #[inline]
    fn sub_assign(&mut self, rhs: &Self) {
        self.0 ^= rhs.0;
    }
}
impl Mul<&Self> for Gf256 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: &Self) -> Self {
        Self(gf256_mul_ct(self.0, rhs.0))
    }
}
impl MulAssign<&Self> for Gf256 {
    #[inline]
    fn mul_assign(&mut self, rhs: &Self) {
        self.0 = gf256_mul_ct(self.0, rhs.0);
    }
}
impl Span for Gf256 {}
impl Array for Gf256 {}
impl Object for Gf256 {}
impl Additive for Gf256 {
    #[inline]
    fn zero() -> Self {
        Self::ZERO
    }
    #[inline]
    fn double(&mut self) {
        self.0 = 0;
    }
    #[inline]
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
    fn one() -> Self {
        Self::ONE
    }
}
impl Field for Gf256 {
    fn inv(&self) -> Self {
        (*self).inv()
    }
}
impl Random for Gf256 {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut b = [0u8; 1];
        rng.fill_bytes(&mut b);
        Self(b[0])
    }
}

/// Element of `GF(2^32) = GF(256)[Y] / (Y^4 + Y^3 + Y + 0x07)`.
///
/// Exact `GF(256)`-linear extension used for compact 4-byte Carter-Wegman MAC tags.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf32(pub [u8; 4]);

impl Gf32 {
    /// Additive identity `0`.
    pub const ZERO: Self = Self([0; 4]);
    /// Multiplicative identity `1`.
    pub const ONE: Self = Self([1, 0, 0, 0]);

    /// Constructs a random element from `rng`.
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut b = [0u8; 4];
        rng.fill_bytes(&mut b);
        Self(b)
    }

    /// Multiplies `self` by a `GF(256)` scalar (exact `GF(256)`-linear scaling).
    #[inline]
    pub const fn scale_gf256(self, c: u8) -> Self {
        Self([
            gf256_mul_ct(self.0[0], c),
            gf256_mul_ct(self.0[1], c),
            gf256_mul_ct(self.0[2], c),
            gf256_mul_ct(self.0[3], c),
        ])
    }

    /// Multiplies two `GF(2^32)` elements modulo `Y^4 + Y^3 + Y + 0x07`.
    #[inline]
    pub const fn mul_ct(self, rhs: Self) -> Self {
        let mut prod = [0u8; 7];
        let mut i = 0;
        while i < 4 {
            let mut j = 0;
            while j < 4 {
                prod[i + j] ^= gf256_mul_ct(self.0[i], rhs.0[j]);
                j += 1;
            }
            i += 1;
        }
        let mut k = 6;
        while k >= 4 {
            let c = prod[k];
            let s = k - 4;
            prod[s + 3] ^= c;
            prod[s + 1] ^= c;
            prod[s] ^= gf256_mul_ct(c, 0x07);
            k -= 1;
        }
        Self([prod[0], prod[1], prod[2], prod[3]])
    }
}

impl Debug for Gf32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Gf32({:02x}{:02x}{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl BitXor for Gf32 {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        let mut out = [0u8; 4];
        let mut i = 0;
        while i < 4 {
            out[i] = self.0[i] ^ rhs.0[i];
            i += 1;
        }
        Self(out)
    }
}
impl BitXorAssign for Gf32 {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        for i in 0..4 {
            self.0[i] ^= rhs.0[i];
        }
    }
}
impl Mul for Gf32 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_ct(rhs)
    }
}
impl MulAssign for Gf32 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_ct(rhs);
    }
}

/// Element of `GF(2^64) = GF(256)[Y] / (Y^8 + Y^3 + Y + 0x0e)`.
///
/// Exact `GF(256)`-linear extension used for 8-byte Carter-Wegman MAC tags.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf64(pub [u8; 8]);

impl Gf64 {
    /// Additive identity `0`.
    pub const ZERO: Self = Self([0; 8]);
    /// Multiplicative identity `1`.
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    /// Constructs a random element from `rng`.
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut b = [0u8; 8];
        rng.fill_bytes(&mut b);
        Self(b)
    }

    /// Multiplies `self` by a `GF(256)` scalar (exact `GF(256)`-linear scaling).
    #[inline]
    pub const fn scale_gf256(self, c: u8) -> Self {
        let mut out = [0u8; 8];
        let mut i = 0;
        while i < 8 {
            out[i] = gf256_mul_ct(self.0[i], c);
            i += 1;
        }
        Self(out)
    }

    /// Multiplies two `GF(2^64)` elements modulo `Y^8 + Y^3 + Y + 0x0e`.
    #[inline]
    pub const fn mul_ct(self, rhs: Self) -> Self {
        let mut prod = [0u8; 15];
        let mut i = 0;
        while i < 8 {
            let mut j = 0;
            while j < 8 {
                prod[i + j] ^= gf256_mul_ct(self.0[i], rhs.0[j]);
                j += 1;
            }
            i += 1;
        }
        let mut k = 14;
        while k >= 8 {
            let c = prod[k];
            let s = k - 8;
            prod[s + 3] ^= c;
            prod[s + 1] ^= c;
            prod[s] ^= gf256_mul_ct(c, 0x0e);
            k -= 1;
        }
        Self([
            prod[0], prod[1], prod[2], prod[3], prod[4], prod[5], prod[6], prod[7],
        ])
    }
}

impl Debug for Gf64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Gf64({:016x})", u64::from_le_bytes(self.0))
    }
}

impl BitXor for Gf64 {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        let mut out = [0u8; 8];
        let mut i = 0;
        while i < 8 {
            out[i] = self.0[i] ^ rhs.0[i];
            i += 1;
        }
        Self(out)
    }
}
impl BitXorAssign for Gf64 {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        for i in 0..8 {
            self.0[i] ^= rhs.0[i];
        }
    }
}
impl Mul for Gf64 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_ct(rhs)
    }
}
impl MulAssign for Gf64 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_ct(rhs);
    }
}

/// Element of `GF(2^128) = GF(256)[Y] / (Y^16 + Y^3 + Y + 0x06)`.
///
/// Exact `GF(256)`-linear extension used for 16-byte Carter-Wegman MAC tags and 128-bit
/// active-security random linear combinations.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize)]
#[repr(transparent)]
pub struct Gf128(pub [u8; 16]);

impl Gf128 {
    /// Additive identity `0`.
    pub const ZERO: Self = Self([0; 16]);
    /// Multiplicative identity `1`.
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// Constructs a random element from `rng`.
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut b = [0u8; 16];
        rng.fill_bytes(&mut b);
        Self(b)
    }

    /// Multiplies `self` by a `GF(256)` scalar (exact `GF(256)`-linear scaling).
    #[inline]
    pub const fn scale_gf256(self, c: u8) -> Self {
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            out[i] = gf256_mul_ct(self.0[i], c);
            i += 1;
        }
        Self(out)
    }

    /// Multiplies two `GF(2^128)` elements modulo `Y^16 + Y^3 + Y + 0x06`.
    #[inline]
    pub const fn mul_ct(self, rhs: Self) -> Self {
        let mut prod = [0u8; 31];
        let mut i = 0;
        while i < 16 {
            let mut j = 0;
            while j < 16 {
                prod[i + j] ^= gf256_mul_ct(self.0[i], rhs.0[j]);
                j += 1;
            }
            i += 1;
        }
        let mut k = 30;
        while k >= 16 {
            let c = prod[k];
            let s = k - 16;
            prod[s + 3] ^= c;
            prod[s + 1] ^= c;
            prod[s] ^= gf256_mul_ct(c, 0x06);
            k -= 1;
        }
        let mut out = [0u8; 16];
        let mut m = 0;
        while m < 16 {
            out[m] = prod[m];
            m += 1;
        }
        Self(out)
    }
}

impl Debug for Gf128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Gf128({:032x})", u128::from_le_bytes(self.0))
    }
}

impl BitXor for Gf128 {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            out[i] = self.0[i] ^ rhs.0[i];
            i += 1;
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
impl Mul for Gf128 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_ct(rhs)
    }
}
impl MulAssign for Gf128 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_ct(rhs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::test_rng;
    use rand::RngExt;

    #[test]
    fn gf256_field_axioms_and_tables() {
        for a in 0..=255u8 {
            if a != 0 {
                assert_eq!(gf256_mul_ct(a, gf256_inv_ct(a)), 1);
                assert_eq!(GF256_INV_TABLE[a as usize], gf256_inv_ct(a));
            }
            for b in (0..=255u8).step_by(17) {
                let p = gf256_mul_ct(a, b);
                let via_tbl = GF256_LO_TABLE[a as usize][(b & 0x0f) as usize]
                    ^ GF256_HI_TABLE[a as usize][(b >> 4) as usize];
                assert_eq!(p, via_tbl);
            }
        }
    }

    #[test]
    fn extension_fields_are_gf256_linear_and_associative() {
        let mut rng = test_rng();
        for _ in 0..32 {
            let c1: u8 = rng.random::<u8>();
            let c2: u8 = rng.random::<u8>();
            let a32 = Gf32::random(&mut rng);
            let b32 = Gf32::random(&mut rng);
            let d32 = Gf32::random(&mut rng);
            assert_eq!((a32 * b32) * d32, a32 * (b32 * d32));
            assert_eq!(a32 * (b32 ^ d32), (a32 * b32) ^ (a32 * d32));
            assert_eq!(
                a32.scale_gf256(gf256_mul_ct(c1, c2)),
                a32.scale_gf256(c1).scale_gf256(c2)
            );
            assert_eq!(
                a32.scale_gf256(c1 ^ c2),
                a32.scale_gf256(c1) ^ a32.scale_gf256(c2)
            );

            let a64 = Gf64::random(&mut rng);
            let b64 = Gf64::random(&mut rng);
            let d64 = Gf64::random(&mut rng);
            assert_eq!((a64 * b64) * d64, a64 * (b64 * d64));
            assert_eq!(a64 * (b64 ^ d64), (a64 * b64) ^ (a64 * d64));
            assert_eq!(
                a64.scale_gf256(gf256_mul_ct(c1, c2)),
                a64.scale_gf256(c1).scale_gf256(c2)
            );

            let a128 = Gf128::random(&mut rng);
            let b128 = Gf128::random(&mut rng);
            let d128 = Gf128::random(&mut rng);
            assert_eq!((a128 * b128) * d128, a128 * (b128 * d128));
            assert_eq!(a128 * (b128 ^ d128), (a128 * b128) ^ (a128 * d128));
            assert_eq!(
                a128.scale_gf256(gf256_mul_ct(c1, c2)),
                a128.scale_gf256(c1).scale_gf256(c2)
            );
        }
    }
}
