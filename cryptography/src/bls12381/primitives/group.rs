//! Group operations over the BLS12-381 scalar field.
//!
//! This crate implements basic group operations over BLS12-381 elements,
//! including point addition, scalar multiplication, and pairing operations.
//!
//! # Warning
//!
//! Points received from untrusted sources must be checked for membership in the correct subgroup
//! to prevent small-subgroup attacks. The [`Read`] implementations for [`G1`] and [`G2`] perform
//! this check and also reject the identity.
//!
//! [`G1`] and [`G2`] include the identity because group operations require it. Values produced by
//! group operations can still be the identity, so an API that treats it as invalid must reject it
//! at its own boundary.

use super::variant::Variant;
use crate::{Secret, secret::WipeOnDrop};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use blst::{
    BLS12_381_G1, BLS12_381_G2, BLST_ERROR, Pairing, blst_bendian_from_fp12,
    blst_bendian_from_scalar, blst_expand_message_xmd, blst_fp12, blst_fr, blst_fr_add,
    blst_fr_cneg, blst_fr_from_scalar, blst_fr_from_uint64, blst_fr_inverse, blst_fr_mul,
    blst_fr_rshift, blst_fr_sub, blst_hash_to_g1, blst_hash_to_g2, blst_keygen, blst_p1,
    blst_p1_add_or_double, blst_p1_affine, blst_p1_cneg, blst_p1_compress, blst_p1_double,
    blst_p1_from_affine, blst_p1_in_g1, blst_p1_is_inf, blst_p1_mult, blst_p1_to_affine,
    blst_p1_uncompress, blst_p1s_mult_pippenger, blst_p1s_mult_pippenger_scratch_sizeof,
    blst_p1s_tile_pippenger, blst_p1s_to_affine, blst_p2, blst_p2_add_or_double, blst_p2_affine,
    blst_p2_cneg, blst_p2_compress, blst_p2_double, blst_p2_from_affine, blst_p2_in_g2,
    blst_p2_is_inf, blst_p2_mult, blst_p2_to_affine, blst_p2_uncompress, blst_p2s_mult_pippenger,
    blst_p2s_mult_pippenger_scratch_sizeof, blst_p2s_tile_pippenger, blst_p2s_to_affine,
    blst_scalar, blst_scalar_fr_check, blst_scalar_from_be_bytes, blst_scalar_from_bendian,
    blst_scalar_from_fr,
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize,
    Error::{self, Invalid},
    FixedArray, FixedSize, Read, ReadExt, Write,
    util::at_least,
};
use commonware_formatting::Hex;
use commonware_math::algebra::{
    Additive, CryptoGroup, Field, FieldNTT, HashToGroup, Multiplicative, Object, Random, Ring,
    Space,
};
use commonware_parallel::{Grid, Strategy};
use commonware_utils::{Participant, Widen};
use core::{
    borrow::BorrowMut,
    fmt::{Debug, Display, Formatter},
    hash::{Hash, Hasher},
    iter,
    num::NonZeroUsize,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Range, Sub, SubAssign},
    ptr,
};
use ctutils::{Choice, CtEq};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing, optimization_barrier};

/// Returns the scalars of a tile as the null-terminated array that blst reads.
const fn scalar_pointers([first, second]: [&[u8]; 2]) -> [*const u8; 3] {
    let second = if second.is_empty() {
        ptr::null()
    } else {
        second.as_ptr()
    };
    [first.as_ptr(), second, ptr::null()]
}

fn all_zero(bytes: &[u8]) -> Choice {
    bytes
        .iter()
        .fold(Choice::TRUE, |acc, b| acc & b.ct_eq(&0u8))
}

/// The narrowest scalar window the tiled MSM offers the strategy.
const MIN_WINDOW: usize = 2;

/// The widest scalar window blst's tile routine reads correctly. It reads a digit from four
/// bytes starting at the byte holding the digit's first bit, so the digit's window, its carry
/// bit, and the up to seven bits of alignment before it must fit in 32 bits.
const MAX_WINDOW: usize = 24;

/// Tiled Pippenger MSM over strategy-supplied tiles, generic over the blst point types and
/// operations of either group. Returns the sum as a blst projective point.
///
/// The strategy picks the scalar window from one grid offered per window. A `window`-bit grid has
/// one row per window of the scalars, from the lowest bits, and one column per point. A tile
/// finishes by folding its `2^(window - 1)` buckets at about two additions per bucket.
///
/// Each tile sums one window over a contiguous range of points with blst's tile routine. The
/// tiles of a window are added, and the window sums are combined from the highest with `window`
/// doublings between them.
///
/// `compute_tile` takes the scalars of its points in one slice. The second slice is empty, unless the
/// tile has two points whose scalars are not adjacent. Each slice then holds one scalar.
///
/// `affine_points` must hold at least two points.
#[allow(clippy::too_many_arguments)]
fn msm_tiled<A, P>(
    affine_points: &[A],
    scalars: &[u8],
    nbits: usize,
    scratch_words: usize,
    strategy: &impl Strategy,
    compute_tile: impl Fn(&[A], [&[u8]; 2], &mut [u64], usize, usize) -> P + Sync,
    add: impl Fn(&P, &P) -> P + Sync,
    double: impl Fn(&P) -> P + Sync,
) -> P
where
    A: Copy + Sync,
    P: Default + Send,
{
    let npoints = affine_points.len();
    let nbytes = nbits.div_ceil(8);

    // Offer one grid per window up to the bit length of the point count. A wider window folds
    // more buckets than a pass over the points costs, so the serial estimate never picks it.
    let widest = MAX_WINDOW.min(Widen::widen(usize::BITS - npoints.leading_zeros()));
    let grids: Vec<Grid> = (MIN_WINDOW..=widest)
        .map(|window| Grid {
            // The windows end past the top bit, so the highest one absorbs the carry out of the
            // signed digits below it (blst gives a window that ends past `nbits` an extra bucket
            // bit).
            rows: nbits / window + 1,
            tile_cost: NonZeroUsize::new(1 << window).expect("tile cost must be nonzero"),
        })
        .collect();

    strategy.run_tiles(npoints, &grids, 1, |tiles| {
        let window = MIN_WINDOW + tiles.grid();
        let rows = grids[tiles.grid()].rows;

        // A tile's pieces arrive in column order, so each extends the tile's one range of points.
        // The tile's finish sums that range with scratch the worker reuses across its tiles.
        let partials = tiles.fill_collect_vec(
            || {
                (
                    vec![0u64; scratch_words << (window - 1)],
                    None::<Range<usize>>,
                )
            },
            |(_, columns), _, piece| {
                let start = columns
                    .as_ref()
                    .map_or(piece.start, |columns| columns.start);
                *columns = Some(start..piece.end);
            },
            |(scratch, columns), row| {
                let columns = columns.take().expect("a tile must have at least one piece");
                let points = &affine_points[columns.clone()];
                let scalars = &scalars[columns.start * nbytes..columns.end * nbytes];

                // blst's tile routine reads one point and scalar ahead, so it needs at least two
                // points. A one-point tile pads with a copy of its point under a zero scalar,
                // which adds nothing.
                let sum = if let [point] = points {
                    compute_tile(
                        &[*point; 2],
                        [scalars, &[0; SCALAR_LENGTH][..nbytes]],
                        scratch,
                        row * window,
                        window,
                    )
                } else {
                    compute_tile(points, [scalars, &[]], scratch, row * window, window)
                };
                (row, sum)
            },
        );

        // Sum each window's tiles, then combine the windows from the highest.
        let mut sums: Vec<Option<P>> = (0..rows).map(|_| None).collect();
        for (row, partial) in partials {
            sums[row] = Some(match sums[row].take() {
                Some(sum) => add(&sum, &partial),
                None => partial,
            });
        }
        let mut result = P::default();
        for (row, sum) in sums.into_iter().enumerate().rev() {
            if let Some(sum) = sum {
                result = add(&result, &sum);
            }
            if row > 0 {
                for _ in 0..window {
                    result = double(&result);
                }
            }
        }
        result
    })
}

/// Domain separation tag used when hashing a message to a curve (G1 or G2).
///
/// Reference: <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature-05#name-ciphersuites>
pub type DST = &'static [u8];

/// Configuration for [`Scalar`]'s [`Read`] implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarReadCfg {
    /// Accept any in-range scalar, including zero.
    AllowZero,
    /// Reject the zero scalar.
    RejectZero,
}

/// Wrapper around [blst_fr] that represents an element of the BLS12-381
/// scalar field `F_r`.
///
/// The new-type is marked `#[repr(transparent)]`, so it has exactly the same
/// memory layout as the underlying `blst_fr`, allowing safe passage across
/// the C FFI boundary without additional transmutation.
///
/// All arithmetic is performed modulo the prime
/// `r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`,
/// the order of the BLS12-381 G1/G2 groups.
#[derive(Clone, Eq, PartialEq)]
#[repr(transparent)]
pub struct Scalar(pub(crate) blst_fr);

#[cfg(any(test, feature = "arbitrary"))]
impl arbitrary::Arbitrary<'_> for Scalar {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut ikm = u.arbitrary::<[u8; IKM_LENGTH]>()?;
        let ikm = WipeOnDrop::new(&mut ikm);
        let mut out = Self::zero();
        out.set_from_ikm(&ikm);
        Ok(out)
    }
}

/// Number of bytes required to encode a scalar in its canonical
/// big-endian form (`32 * 8 = 256 bits`).
///
/// Because `r` is only 255 bits wide, the most-significant byte is always in
/// the range `0x00..=0x7f`, leaving the top bit clear.
pub const SCALAR_LENGTH: usize = 32;

/// Effective bit-length of the field modulus `r` (`ceil(log_2 r) = 255`).
///
/// Useful for constant-time exponentiation loops and for validating that a
/// decoded integer lies in the range `0 <= x < r`.
const SCALAR_BITS: usize = 255;

/// Number of scalar bits for SmallScalar (128 bits).
///
/// 128 bits provides a soundness error of at most 2^-128 for random
/// linear-combination checks while roughly halving MSM computation time.
const SMALL_SCALAR_BITS: usize = 128;

/// Number of bytes for SmallScalar (16 bytes = 128 bits).
const SMALL_SCALAR_LENGTH: usize = 16;

/// Number of bytes of input key material for BLS key generation.
const IKM_LENGTH: usize = 64;

/// A 128-bit scalar in `[0, 2^128)`.
///
/// Every `SmallScalar` can be converted to a valid [`Scalar`]. Its reduced width
/// roughly halves MSM computation time compared to full 255-bit scalars.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmallScalar {
    /// Stored as blst_scalar with only lower 128 bits populated.
    inner: blst_scalar,
}

impl SmallScalar {
    /// Generates a uniformly random scalar in `[0, 2^128)`.
    ///
    /// Zero is intentionally included. Predictable challenges are unsafe regardless of their value,
    /// but zero from uniform, independent sampling does not weaken the check. An invalid random
    /// linear-combination check has at least one non-zero error term. Fixing every other challenge
    /// leaves at most one value in this range for that term that can make the check pass, so the
    /// soundness error remains at most `2^-128`.
    pub fn random(mut rng: impl CryptoRng) -> Self {
        // blst_scalar is 32 bytes.
        let mut bytes = [0u8; SCALAR_LENGTH];
        // Fill the last 16 bytes (128 bits) with entropy.
        // In big-endian, bytes[16..32] are the least significant.
        // Leaving bytes[0..16] as zero ensures the scalar is < 2^128.
        rng.fill_bytes(&mut bytes[(SCALAR_LENGTH - SMALL_SCALAR_LENGTH)..]);

        let mut scalar = blst_scalar::default();
        // SAFETY: bytes is a valid 32-byte array.
        unsafe {
            blst_scalar_from_bendian(&mut scalar, bytes.as_ptr());
        }
        Self { inner: scalar }
    }

    pub const fn as_bytes(&self) -> &[u8] {
        self.inner.b.as_slice()
    }

    /// Returns the zero scalar.
    pub fn zero() -> Self {
        Self {
            inner: blst_scalar::default(),
        }
    }
}

impl From<SmallScalar> for Scalar {
    fn from(small: SmallScalar) -> Self {
        let mut out = Self::zero();
        // SAFETY: small.inner is a valid blst_scalar with only the lower 128 bits set,
        // which is well within the field modulus.
        unsafe {
            blst_fr_from_scalar(&mut out.0, &small.inner);
        }
        out
    }
}

/// This constant serves as the multiplicative identity (i.e., "one") in the
/// BLS12-381 finite field, ensuring that arithmetic is carried out within the
/// correct modulo.
///
/// `R = 2^256 mod q` in little-endian Montgomery form which is equivalent to 1 in little-endian
/// non-Montgomery form:
///
/// ```txt
/// mod(2^256, 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001) = 0x1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe
/// ```
///
/// Reference: <https://github.com/filecoin-project/blstrs/blob/ffbb41d1495d84e40a712583346439924603b49a/src/scalar.rs#L77-L89>
const BLST_FR_ONE: Scalar = Scalar(blst_fr {
    l: [
        0x0000_0001_ffff_fffe,
        0x5884_b7fa_0003_4802,
        0x998c_4fef_ecbc_4ff5,
        0x1824_b159_acc5_056f,
    ],
});

/// A primitive 2^32-th root of unity in the BLS12-381 scalar field.
///
/// This is GENERATOR^t where t * 2^32 + 1 = r, with GENERATOR = 7.
///
/// Reference: <https://github.com/zkcrypto/bls12_381/blob/main/src/scalar.rs>
const ROOT_OF_UNITY: Scalar = Scalar(blst_fr {
    l: [
        0xb9b5_8d8c_5f0e_466a,
        0x5b1b_4c80_1819_d7ec,
        0x0af5_3ae3_52a3_1e64,
        0x5bf3_adda_19e9_b27b,
    ],
});

/// An element which is not a power of any root of unity.
///
/// This is used for coset NTT operations. We use 7 (the multiplicative generator).
const COSET_SHIFT: Scalar = Scalar(blst_fr {
    l: [
        0x0000_000e_ffff_fff1,
        0x17e3_63d3_0018_9c0f,
        0xff9c_5787_6f84_57b0,
        0x3513_3220_8fc5_a8c4,
    ],
});

/// The inverse of [`COSET_SHIFT`] (i.e. 7^-1 mod r) in Montgomery form.
///
/// Computed via `COSET_SHIFT.inv()`.
const COSET_SHIFT_INV: Scalar = Scalar(blst_fr {
    l: [
        0xdb6d_b6da_db6d_b6dc,
        0xe6b5_824a_db6c_c6da,
        0xf8b3_56e0_0581_0db9,
        0x66d0_f1e6_60ec_4796,
    ],
});

/// Big-endian bytes of `(r - 1) / 2`. A scalar is "positive" (in the sense of
/// [`Scalar::is_positive`]) iff its canonical representative exceeds this value.
const HALF_MODULUS_BE: [u8; SCALAR_LENGTH] = [
    0x39, 0xf6, 0xd3, 0xa9, 0x94, 0xce, 0xbe, 0xa4, 0x19, 0x9c, 0xec, 0x04, 0x04, 0xd0, 0xec, 0x02,
    0xa9, 0xde, 0xd2, 0x01, 0x7f, 0xff, 0x2d, 0xff, 0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
];

/// Little-endian limbs of `(r - 1) / 2`, the exponent of the Legendre symbol
/// `s^((r-1)/2)` used by [`Scalar::is_square`].
const LEGENDRE_EXP: [u64; 4] = [
    0x7fff_ffff_8000_0000,
    0xa9de_d201_7fff_2dff,
    0x199c_ec04_04d0_ec02,
    0x39f6_d3a9_94ce_bea4,
];

/// Little-endian limbs of `(Q + 1) / 2`, where `r - 1 = Q * 2^32` with `Q` odd.
/// `s^((Q+1)/2)` is the initial Tonelli-Shanks candidate root in [`Scalar::sqrt`].
const SQRT_EXP: [u64; 4] = [
    0x7fff_2dff_8000_0000,
    0x04d0_ec02_a9de_d201,
    0x94ce_bea4_199c_ec04,
    0x0000_0000_39f6_d3a9,
];

/// A point on the BLS12-381 G1 curve.
#[derive(Clone, Copy, Eq, PartialEq, FixedArray)]
#[repr(transparent)]
pub struct G1(blst_p1);

/// The size in bytes of an encoded G1 element.
pub const G1_ELEMENT_BYTE_LENGTH: usize = 48;

/// Domain separation tag for hashing a proof of possession (compressed G2) to G1.
pub const G1_PROOF_OF_POSSESSION: DST = b"BLS_POP_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";

/// Domain separation tag for hashing a message to G1.
///
/// We use the `POP` scheme for hashing all messages because this crate is expected to be
/// used in a Byzantine environment (where any player may attempt a rogue key attack) and
/// any message could be aggregated into a multi-signature (which requires a proof-of-possession
/// to be safely deployed in this environment).
pub const G1_MESSAGE: DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";

#[cfg(any(test, feature = "arbitrary"))]
impl arbitrary::Arbitrary<'_> for G1 {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::generator() * &u.arbitrary::<Scalar>()?)
    }
}

/// A point on the BLS12-381 G2 curve.
#[derive(Clone, Copy, Eq, PartialEq, FixedArray)]
#[repr(transparent)]
pub struct G2(blst_p2);

/// The size in bytes of an encoded G2 element.
pub const G2_ELEMENT_BYTE_LENGTH: usize = 96;

/// Domain separation tag for hashing a proof of possession (compressed G1) to G2.
pub const G2_PROOF_OF_POSSESSION: DST = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Domain separation tag for hashing a message to G2.
///
/// We use the `POP` scheme for hashing all messages because this crate is expected to be
/// used in a Byzantine environment (where any player may attempt a rogue key attack) and
/// any message could be aggregated into a multi-signature (which requires a proof-of-possession
/// to be safely deployed in this environment).
pub const G2_MESSAGE: DST = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

#[cfg(any(test, feature = "arbitrary"))]
impl arbitrary::Arbitrary<'_> for G2 {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::generator() * &u.arbitrary::<Scalar>()?)
    }
}

/// The target group of the BLS12-381 pairing.
///
/// This is an element in the extension field `F_p^12` and is
/// produced as the result of a pairing operation.
#[derive(Debug, Clone, Eq, PartialEq, Copy)]
#[repr(transparent)]
pub struct GT(blst_fp12);

/// The size in bytes of an encoded GT element.
///
/// GT is a 12-tuple of Fp elements, each 48 bytes.
pub const GT_ELEMENT_BYTE_LENGTH: usize = 576;

impl GT {
    /// Returns an element for a pairing to overwrite.
    pub(crate) fn blank() -> Self {
        Self(blst_fp12::default())
    }

    /// Returns the raw element for a pairing to write.
    pub(crate) const fn as_blst_mut(&mut self) -> &mut blst_fp12 {
        &mut self.0
    }

    /// Converts the GT element to its canonical big-endian byte representation.
    pub fn as_slice(&self) -> [u8; GT_ELEMENT_BYTE_LENGTH] {
        let mut slice = [0u8; GT_ELEMENT_BYTE_LENGTH];
        self.write_slice(&mut slice);
        slice
    }

    /// Writes the bytes of [Self::as_slice] to `slice`.
    pub(crate) fn write_slice(&self, slice: &mut [u8; GT_ELEMENT_BYTE_LENGTH]) {
        // SAFETY: blst_bendian_from_fp12 writes exactly 576 bytes to a valid buffer.
        // Using the proper serialization function ensures portable, canonical encoding.
        unsafe {
            blst_bendian_from_fp12(slice.as_mut_ptr(), &self.0);
        }
    }
}

impl Zeroize for GT {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// The private key type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Private {
    scalar: Secret<Scalar>,
}

impl Private {
    /// Creates a new private key from a scalar.
    pub fn new(private: Scalar) -> Self {
        // Copy instead of a move, so that the parameter wipes itself on drop.
        Self::copy(&private)
    }

    /// Creates a new private key from a scalar that stays with the caller.
    pub(crate) fn copy(private: &Scalar) -> Self {
        let mut scalar = Secret::new(Scalar::zero());
        scalar.expose_mut(|scalar| scalar.0.clone_from(&private.0));
        Self { scalar }
    }

    /// Returns the sum of the scalars, which is computed in the storage of the result.
    #[cfg(feature = "std")]
    pub(crate) fn sum<'a>(scalars: impl IntoIterator<Item = &'a Scalar>) -> Self {
        let mut sum = Secret::new(Scalar::zero());
        sum.expose_mut(|sum| {
            for scalar in scalars {
                *sum += scalar;
            }
        });
        Self { scalar: sum }
    }

    /// Temporarily exposes the inner scalar to a closure.
    ///
    /// See [`Secret::expose`](crate::Secret::expose) for more details.
    pub fn expose<R>(&self, f: impl for<'a> FnOnce(&'a Scalar) -> R) -> R {
        self.scalar.expose(f)
    }

    /// Consumes the private key and returns the inner scalar.
    ///
    /// See [`Secret::expose_unwrap`](crate::Secret::expose_unwrap) for more details.
    pub fn expose_unwrap(self) -> Scalar {
        self.scalar.expose_unwrap()
    }
}

impl Write for Private {
    fn write(&self, buf: &mut impl BufMut) {
        self.expose(|scalar| scalar.write(buf));
    }
}

impl Read for Private {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let mut scalar = Secret::new(Scalar::zero());
        scalar.expose_mut(|scalar| scalar.decode_from(buf, &ScalarReadCfg::RejectZero))?;
        Ok(Self { scalar })
    }
}

impl FixedSize for Private {
    const SIZE: usize = PRIVATE_KEY_LENGTH;
}

impl Random for Private {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut scalar = Secret::new(Scalar::zero());
        scalar.expose_mut(|scalar| scalar.randomize(&mut rng));
        Self { scalar }
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Private {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::new(u.arbitrary::<Scalar>()?))
    }
}

/// The private key length.
pub const PRIVATE_KEY_LENGTH: usize = SCALAR_LENGTH;

impl Scalar {
    /// Replaces the value with a scalar from input key material.
    ///
    /// Uses IETF BLS KeyGen which loops internally until a non-zero value is produced.
    fn set_from_ikm(&mut self, ikm: &[u8; IKM_LENGTH]) {
        // The type of blst wipes itself on drop.
        let mut sc = blst_scalar::default();
        // SAFETY: ikm is a valid 64-byte buffer; blst_keygen handles null key_info.
        unsafe {
            blst_keygen(&mut sc, ikm.as_ptr(), ikm.len(), ptr::null(), 0);
            blst_fr_from_scalar(&mut self.0, &sc);
        }
    }

    /// Replaces the value with a random **non-zero** one.
    fn randomize(&mut self, rng: &mut impl CryptoRng) {
        let mut ikm = Zeroizing::new([0u8; IKM_LENGTH]);
        rng.fill_bytes(ikm.as_mut());
        self.set_from_ikm(&ikm);
    }

    /// Replaces the value with an encoded one, and leaves no copy of the encoding.
    ///
    /// If this fails, the value is unspecified.
    fn decode_from(&mut self, buf: &mut impl Buf, cfg: &ScalarReadCfg) -> Result<(), Error> {
        at_least(buf, Self::SIZE)?;
        let mut bytes = Zeroizing::new([0u8; Self::SIZE]);
        buf.copy_to_slice(bytes.as_mut());
        // SAFETY: bytes is a valid 32-byte array. blst_scalar_fr_check validates in-range.
        //
        // For private key material, callers pass `RejectZero` to preserve the
        // IETF BLS non-zero secret-key requirement:
        // * https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature-03#section-2.3
        // * https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature-04#section-2.3
        unsafe {
            let mut scalar = blst_scalar::default();
            blst_scalar_from_bendian(&mut scalar, bytes.as_ptr());
            if !blst_scalar_fr_check(&scalar) {
                return Err(Invalid("Scalar", "Invalid"));
            }
            blst_fr_from_scalar(&mut self.0, &scalar);
        }
        if *cfg == ScalarReadCfg::RejectZero && *self == Self::zero() {
            return Err(Invalid("Scalar", "Invalid"));
        }
        Ok(())
    }

    /// Maps arbitrary bytes to a scalar using RFC9380 hash-to-field.
    pub fn map(dst: &[u8], msg: &[u8]) -> Self {
        // The BLS12-381 scalar field has a modulus of approximately 255 bits.
        // According to RFC9380, when mapping to a field element, we need to
        // generate uniform bytes with length L = ceil((ceil(log2(p)) + k) / 8),
        // where p is the field modulus and k is the security parameter.
        //
        // For BLS12-381's scalar field:
        // - log2(p) is about 255 bits
        // - k = 128 bits (for 128-bit security)
        // - L = ceil((255 + 128) / 8) = ceil(383 / 8) = 48 bytes
        //
        // These 48 bytes provide sufficient entropy to ensure uniform distribution
        // in the scalar field after modular reduction, maintaining the security
        // properties required by the hash-to-field construction.
        const L: usize = 48;
        let mut uniform_bytes = Zeroizing::new([0u8; L]);
        // SAFETY: All buffers are valid with correct lengths; blst handles empty inputs.
        unsafe {
            blst_expand_message_xmd(
                uniform_bytes.as_mut_ptr(),
                L,
                msg.as_ptr(),
                msg.len(),
                dst.as_ptr(),
                dst.len(),
            );
        }

        // Transform expanded bytes with modular reduction
        let mut out = Self::zero();
        // SAFETY: uniform_bytes is a valid 48-byte buffer.
        unsafe {
            let mut scalar = blst_scalar::default();
            blst_scalar_from_be_bytes(&mut scalar, uniform_bytes.as_ptr(), L);
            blst_fr_from_scalar(&mut out.0, &scalar);
        }

        out
    }

    /// Creates a new scalar from the given limbs in little-endian representation.
    ///
    /// The limbs represent an integer `l[0] + l[1]*2^64 + l[2]*2^128 + l[3]*2^192`, which is then
    /// converted into [`blst_fr`]'s internal Montgomery form.
    ///
    /// The limbs can be secret, so this wipes its copy of them.
    pub fn from_limbs(mut limbs: [u64; 4]) -> Self {
        let limbs = WipeOnDrop::new(&mut limbs);
        Self::from_borrowed_limbs(&limbs)
    }

    /// Creates a new scalar from limbs that the caller keeps.
    fn from_borrowed_limbs(limbs: &[u64; 4]) -> Self {
        let mut ret = Self::zero();

        // SAFETY: blst_fr_from_uint64 reads exactly 4 u64 values from the buffer.
        //
        // Reference: https://github.com/supranational/blst/blob/415d4f0e2347a794091836a3065206edfd9c72f3/bindings/blst.h#L102
        unsafe { blst_fr_from_uint64(&mut ret.0, limbs.as_ptr()) };
        ret
    }

    /// Creates a new scalar from the provided integer.
    pub fn from_u64(i: u64) -> Self {
        Self::from_borrowed_limbs(&[i, 0, 0, 0])
    }

    /// Encodes the scalar into a byte array.
    fn as_slice(&self) -> Zeroizing<[u8; Self::SIZE]> {
        let mut slice = Zeroizing::new([0u8; Self::SIZE]);
        // SAFETY: All pointers valid; blst_bendian_from_scalar writes exactly 32 bytes.
        unsafe {
            let mut scalar = blst_scalar::default();
            blst_scalar_from_fr(&mut scalar, &self.0);
            blst_bendian_from_scalar(slice.as_mut_ptr(), &scalar);
        }
        slice
    }

    /// Converts the scalar to the raw `blst_scalar` type.
    pub(crate) fn as_blst_scalar(&self) -> blst_scalar {
        let mut scalar = blst_scalar::default();
        // SAFETY: Both pointers are valid and properly aligned.
        unsafe { blst_scalar_from_fr(&mut scalar, &self.0) };
        scalar
    }

    /// Returns the canonical sign of the scalar.
    ///
    /// The "positive" representative is the lexicographically largest one: this
    /// returns `true` iff the canonical representative is strictly greater than
    /// `(r-1)/2` (equivalently, `self > -self`).
    pub fn is_positive(&self) -> bool {
        // `as_slice` yields the canonical big-endian representation, so a
        // lexicographic byte comparison matches the numeric comparison.
        *self.as_slice() > HALF_MODULUS_BE
    }

    /// Returns `true` if the scalar is a non-zero quadratic residue.
    pub fn is_square(&self) -> bool {
        // Legendre symbol: `s^((r-1)/2)` is `1` for a non-zero square, `-1` for
        // a non-square, and `0` for `s = 0`.
        self.exp(&LEGENDRE_EXP) == Self::one()
    }

    /// Returns a square root of the scalar, or `None` if it is not a quadratic
    /// residue.
    ///
    /// Uses the Tonelli-Shanks algorithm, seeded by the field's primitive
    /// `2^MAX_LG_ROOT_ORDER`-th root of unity (the generator of the 2-Sylow
    /// subgroup).
    pub fn sqrt(&self) -> Option<Self> {
        let one = Self::one();

        // Zero is its own (only) square root; the loop below assumes a non-zero
        // element living in the multiplicative group.
        if *self == Self::zero() {
            return Some(Self::zero());
        }

        // `c` is a generator of the 2-Sylow subgroup (order `2^MAX_LG_ROOT_ORDER`).
        let mut c =
            Self::root_of_unity(Self::MAX_LG_ROOT_ORDER).expect("2-adic root of unity must exist");
        let mut m = u32::from(Self::MAX_LG_ROOT_ORDER);
        // `r = self^((Q+1)/2)` is the candidate root; `t = self^Q = r^2 / self`
        // lives in the 2-Sylow subgroup and is driven to `1` by the loop.
        let mut r = self.exp(&SQRT_EXP);
        let mut t = {
            let mut t = r.clone();
            t.square();
            t * &self.inv()
        };

        loop {
            if t == one {
                // `self` is a quadratic residue and `r` is its square root. The
                // check guards against a non-residue that still drives `t` to `1`
                // (it cannot, but verifying keeps callers honest).
                let mut check = r.clone();
                check.square();
                return (check == *self).then_some(r);
            }

            // Find the least `i` in `(0, m)` with `t^(2^i) == 1`.
            let mut i = 0u32;
            let mut t2i = t.clone();
            while t2i != one {
                t2i.square();
                i += 1;
                if i == m {
                    // `t` has order `2^m`, so `self` is not a quadratic residue.
                    return None;
                }
            }

            // `b = c^(2^(m - i - 1))`; halve the order of `t` each iteration.
            let mut b = c.clone();
            for _ in 0..(m - i - 1) {
                b.square();
            }
            m = i;
            c = {
                let mut c = b.clone();
                c.square();
                c
            };
            t *= &c;
            r *= &b;
        }
    }
}

impl Write for Scalar {
    fn write(&self, buf: &mut impl BufMut) {
        let slice = self.as_slice();
        buf.put_slice(slice.as_ref());
    }
}

impl Read for Scalar {
    type Cfg = ScalarReadCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &ScalarReadCfg) -> Result<Self, Error> {
        let mut out = Self::zero();
        out.decode_from(buf, cfg)?;
        Ok(out)
    }
}

impl FixedSize for Scalar {
    const SIZE: usize = SCALAR_LENGTH;
}

impl Hash for Scalar {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let slice = self.as_slice();
        state.write(slice.as_ref());
    }
}

impl CtEq for Scalar {
    fn ct_eq(&self, other: &Self) -> ctutils::Choice {
        self.0.l.ct_eq(&other.0.l)
    }
}

impl PartialOrd for Scalar {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Scalar {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(&other.as_slice())
    }
}

impl Debug for Scalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "Scalar([REDACTED])")
    }
}

impl Display for Scalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "[REDACTED]")
    }
}

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.l.zeroize();
    }
}

impl Drop for Scalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Scalar {}

impl Object for Scalar {}

impl From<u64> for Scalar {
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl<'a> AddAssign<&'a Self> for Scalar {
    fn add_assign(&mut self, rhs: &'a Self) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_fr_add supports in-place (ret==a). Raw pointer avoids aliased refs.
        unsafe {
            blst_fr_add(ptr, ptr, &rhs.0);
        }
    }
}

impl<'a> Add<&'a Self> for Scalar {
    type Output = Self;

    fn add(mut self, rhs: &'a Self) -> Self::Output {
        self += rhs;
        self
    }
}

impl<'a> SubAssign<&'a Self> for Scalar {
    fn sub_assign(&mut self, rhs: &'a Self) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_fr_sub supports in-place (ret==a). Raw pointer avoids aliased refs.
        unsafe { blst_fr_sub(ptr, ptr, &rhs.0) }
    }
}

impl<'a> Sub<&'a Self> for Scalar {
    type Output = Self;

    fn sub(mut self, rhs: &'a Self) -> Self::Output {
        self -= rhs;
        self
    }
}

impl Neg for Scalar {
    type Output = Self;

    fn neg(mut self) -> Self::Output {
        let ptr = &raw mut self.0;
        // SAFETY: blst_fr_cneg supports in-place (ret==a). Raw pointer avoids aliased refs.
        unsafe {
            blst_fr_cneg(ptr, ptr, true);
        }
        self
    }
}

impl Additive for Scalar {
    fn zero() -> Self {
        Self(blst_fr::default())
    }
}

impl<'a> MulAssign<&'a Self> for Scalar {
    fn mul_assign(&mut self, rhs: &'a Self) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_fr_mul supports in-place (ret==a). Raw pointer avoids aliased refs.
        unsafe {
            blst_fr_mul(ptr, ptr, &rhs.0);
        }
    }
}

impl<'a> Mul<&'a Self> for Scalar {
    type Output = Self;

    fn mul(mut self, rhs: &'a Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl Multiplicative for Scalar {}

impl Ring for Scalar {
    fn one() -> Self {
        BLST_FR_ONE
    }
}

impl Field for Scalar {
    fn inv(&self) -> Self {
        if *self == Self::zero() {
            return Self::zero();
        }
        let mut ret = Self::zero();
        // SAFETY: Input is non-zero (checked above); blst_fr_inverse is defined for non-zero.
        unsafe { blst_fr_inverse(&mut ret.0, &self.0) };
        ret
    }
}

impl Random for Scalar {
    /// Returns a random **non-zero** scalar.
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut out = Self::zero();
        out.randomize(&mut rng);
        out
    }
}

impl FieldNTT for Scalar {
    /// BLS12-381 scalar field has two-adicity of 32 (r-1 is divisible by 2^32).
    const MAX_LG_ROOT_ORDER: u8 = 32;

    fn root_of_unity(lg: u8) -> Option<Self> {
        if lg > Self::MAX_LG_ROOT_ORDER {
            return None;
        }
        let mut out = ROOT_OF_UNITY;
        for _ in 0..(Self::MAX_LG_ROOT_ORDER - lg) {
            out = out.clone() * &out;
        }
        Some(out)
    }

    fn coset_shift() -> Self {
        COSET_SHIFT
    }

    fn coset_shift_inv() -> Self {
        COSET_SHIFT_INV
    }

    fn div_2(&self) -> Self {
        let mut ret = Self::zero();
        // SAFETY: blst_fr_rshift supports in-place (ret==a). Both pointers valid.
        unsafe { blst_fr_rshift(&mut ret.0, &self.0, 1) };
        ret
    }
}

/// A share of a threshold signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// The share's index in the polynomial.
    pub index: Participant,
    /// The scalar corresponding to the share's secret.
    pub private: Private,
}

impl Share {
    /// Creates a new `Share` with the given index and private key.
    pub const fn new(index: Participant, private: Private) -> Self {
        Self { index, private }
    }

    /// Returns the public key corresponding to the share.
    ///
    /// This can be verified against the public polynomial.
    pub fn public<V: Variant>(&self) -> V::Public {
        self.private
            .expose(|private| V::Public::generator() * private)
    }
}

impl Write for Share {
    fn write(&self, buf: &mut impl BufMut) {
        self.index.write(buf);
        self.private.expose(|private| private.write(buf));
    }
}

impl Read for Share {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let index = Participant::read(buf)?;
        let private = Private::read(buf)?;
        Ok(Self { index, private })
    }
}

impl EncodeSize for Share {
    fn encode_size(&self) -> usize {
        self.index.encode_size() + self.private.expose(|private| private.encode_size())
    }
}

impl Display for Share {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Share {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let index = u.arbitrary()?;
        let private = u.arbitrary::<Private>()?;
        Ok(Self { index, private })
    }
}

impl G1 {
    /// Encodes the G1 element into a slice.
    fn as_slice(&self) -> [u8; Self::SIZE] {
        let mut slice = [0u8; Self::SIZE];
        // SAFETY: blst_p1_compress writes exactly 48 bytes to a valid buffer.
        unsafe {
            blst_p1_compress(slice.as_mut_ptr(), &self.0);
        }
        slice
    }

    /// Like [`std::ops::Neg::neg`], except operating in place.
    ///
    /// This function exists in order to avoid an extra copy when implement
    /// subtraction. Basically, the compiler (including LLVM) aren't smart
    /// enough to eliminate a copy that happens if you implement subtraction
    /// as `x += &-*rhs`. So, instead, we copy rhs, negate it in place, and then
    /// add it, to avoid a copy.
    fn neg_in_place(&mut self) {
        let ptr = &raw mut self.0;
        // SAFETY: ptr is valid.
        unsafe {
            blst_p1_cneg(ptr, true);
        }
    }

    /// Hashes the concatenation of `prefix` and `message` to the group without joining them.
    pub(crate) fn hash_with_prefix(dst: &[u8], prefix: &[u8], message: &[u8]) -> Self {
        let mut out = blst_p1::default();
        // SAFETY: Every pointer is valid for the length next to it, and blst handles empty data. It
        // hashes the augmentation, which is the prefix, before the message.
        unsafe {
            blst_hash_to_g1(
                &mut out,
                message.as_ptr(),
                message.len(),
                dst.as_ptr(),
                dst.len(),
                prefix.as_ptr(),
                prefix.len(),
            );
        }
        Self(out)
    }

    /// Converts the G1 point to its affine representation.
    pub(crate) fn as_blst_p1_affine(&self) -> blst_p1_affine {
        let mut affine = blst_p1_affine::default();
        self.write_blst_p1_affine(&mut affine);
        affine
    }

    /// Writes the affine representation to `affine`.
    pub(crate) fn write_blst_p1_affine(&self, affine: &mut blst_p1_affine) {
        // SAFETY: Both pointers are valid and properly aligned.
        unsafe { blst_p1_to_affine(affine, &self.0) };
    }

    /// Batch converts projective G1 points to affine.
    ///
    /// This uses Montgomery's trick to reduce n field inversions to 1,
    /// providing significant speedup over converting points individually.
    pub fn batch_to_affine(points: &[Self]) -> Vec<blst_p1_affine> {
        if points.is_empty() {
            return Vec::new();
        }

        let n = points.len();
        let mut out = vec![blst_p1_affine::default(); n];

        // SAFETY: blst_p1s_to_affine batch converts projective points to affine.
        // The function uses Montgomery's trick internally for efficiency.
        // All pointers are valid and point to properly sized arrays.
        unsafe {
            let points_ptr: Vec<*const blst_p1> = points.iter().map(|p| &p.0 as *const _).collect();
            blst_p1s_to_affine(out.as_mut_ptr(), points_ptr.as_ptr(), n);
        }

        out
    }

    /// Checks that `sum_i e(p1[i], p2[i]) + e(t1, t2) == 0`.
    ///
    /// `p1` and `p2` MUST have the same length.
    #[must_use]
    pub(crate) fn multi_pairing_check(p1: &[Self], p2: &[G2], t1: &Self, t2: &G2) -> bool {
        assert_eq!(p1.len(), p2.len());
        // We deal with group elements directly, so there's no need for hashing,
        // or a domain separation tag, hence `false`, `&[]`.
        let mut pairing = Pairing::new(false, &[]);
        let p1_affine = Self::batch_to_affine(p1);
        let p2_affine = G2::batch_to_affine(p2);
        for (p1, p2) in iter::once((&t1.as_blst_p1_affine(), &t2.as_blst_p2_affine()))
            .chain(p1_affine.iter().zip(p2_affine.iter()))
        {
            pairing.raw_aggregate(p2, p1);
        }

        // These final two steps check that the sum of the pairings is equal to 0.
        pairing.commit();
        // Passing `None` here indicates that our target is 0.
        pairing.finalverify(None)
    }

    fn msm_inner<'a>(
        iter: impl Iterator<Item = (&'a Self, &'a [u8])>,
        nbits: usize,
        strategy: &impl Strategy,
    ) -> Self {
        // Filter out zero points/scalars and convert to blst types.
        // `blst` does not filter out infinity, so we must ensure it is impossible.
        //
        // Sources:
        // * https://github.com/supranational/blst/blob/cbc7e166a10d7286b91a3a7bea341e708962db13/src/multi_scalar.c#L10-L12
        // * https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto/src/groups/bls12381.rs#L160-L194
        let nbytes = nbits.div_ceil(8);
        let (points_filtered, scalars_filtered): (Vec<_>, Vec<_>) = iter
            .filter_map(|(point, scalar)| {
                if *point == Self::zero() || all_zero(scalar).into() {
                    return None;
                }
                Some((point, scalar))
            })
            .unzip();

        // Flatten scalars into contiguous byte array
        let scalar_bytes: Vec<u8> = scalars_filtered
            .iter()
            .flat_map(|s| s[..nbytes].iter().copied())
            .collect();

        Self::msm_packed::<blst_p1>(&points_filtered, &scalar_bytes, nbits, strategy)
    }

    /// Multiplies points by adjacent scalars of `nbits` bits. No point may be at infinity.
    ///
    /// `P` holds the partial sums. blst zeroes its scratch before it returns.
    fn msm_packed<P>(
        points: &[Self],
        scalar_bytes: &[u8],
        nbits: usize,
        strategy: &impl Strategy,
    ) -> Self
    where
        P: Default + BorrowMut<blst_p1> + Send,
    {
        if points.is_empty() {
            return Self::zero();
        }
        let npoints = points.len();

        // Convert to affine points
        let affine_points = Self::batch_to_affine(points);

        // One point has no grid to tile, and blst multiplies it through a window table.
        if npoints == 1 {
            return Self::msm_sequential(&affine_points, scalar_bytes, nbits);
        }

        // blst's whole-input MSM multiplies a few points through per-point tables and more
        // through Pippenger buckets, so tiles only pay when they run in parallel. The strategy
        // takes them where that finishes first.
        strategy.run(
            npoints,
            || Self::msm_sequential(&affine_points, scalar_bytes, nbits),
            || Self::msm_parallel::<P>(&affine_points, scalar_bytes, nbits, strategy),
        )
    }

    /// Runs blst's whole-input MSM on the calling thread. blst picks the algorithm for the
    /// point count: per-point window tables for a few points and Pippenger buckets from 32.
    fn msm_sequential(affine_points: &[blst_p1_affine], scalars: &[u8], nbits: usize) -> Self {
        let npoints = affine_points.len();

        // SAFETY: blst_p1s_mult_pippenger_scratch_sizeof returns size in bytes for valid input.
        let scratch_size = unsafe { blst_p1s_mult_pippenger_scratch_sizeof(npoints) };
        assert_eq!(scratch_size % 8, 0, "scratch_size must be multiple of 8");
        let mut scratch = vec![0u64; scratch_size / 8];

        // blst uses null-terminated pointer arrays
        let p: [*const blst_p1_affine; 2] = [affine_points.as_ptr(), ptr::null()];
        let s: [*const u8; 2] = [scalars.as_ptr(), ptr::null()];

        let mut result = Self::zero();
        // SAFETY: All pointer arrays are valid and point to data that outlives this call.
        unsafe {
            blst_p1s_mult_pippenger(
                &mut result.0,
                p.as_ptr(),
                npoints,
                s.as_ptr(),
                nbits,
                scratch.as_mut_ptr(),
            );
        }
        result
    }

    /// Runs blst's Pippenger bucket method in tiles cut by `strategy`.
    fn msm_parallel<P>(
        affine_points: &[blst_p1_affine],
        scalars: &[u8],
        nbits: usize,
        strategy: &impl Strategy,
    ) -> Self
    where
        P: Default + BorrowMut<blst_p1> + Send,
    {
        // SAFETY: blst_p1s_mult_pippenger_scratch_sizeof(0) returns base scratch size.
        let scratch_size = unsafe { blst_p1s_mult_pippenger_scratch_sizeof(0) } / 8;

        let result: P = msm_tiled(
            affine_points,
            scalars,
            nbits,
            scratch_size,
            strategy,
            |points, scalars, scratch, bit0, window| {
                let mut result = P::default();
                // blst uses null-terminated pointer arrays
                let p: [*const blst_p1_affine; 2] = [points.as_ptr(), ptr::null()];
                let s = scalar_pointers(scalars);
                // SAFETY: `points` holds at least two points for the tile routine to read one
                // ahead. Either the second slice of `scalars` is empty and the first holds one
                // `nbits` scalar per point, or the tile has exactly two points and each slice holds
                // one scalar. Scratch is sized for `window`.
                unsafe {
                    blst_p1s_tile_pippenger(
                        result.borrow_mut(),
                        p.as_ptr(),
                        points.len(),
                        s.as_ptr(),
                        nbits,
                        scratch.as_mut_ptr(),
                        bit0,
                        window,
                    );
                }
                result
            },
            |a, b| {
                let mut result = P::default();
                // SAFETY: blst_p1_add_or_double is safe for valid blst_p1 points.
                unsafe { blst_p1_add_or_double(result.borrow_mut(), a.borrow(), b.borrow()) };
                result
            },
            |a| {
                let mut result = P::default();
                // SAFETY: blst_p1_double is safe for valid blst_p1 points.
                unsafe { blst_p1_double(result.borrow_mut(), a.borrow()) };
                result
            },
        );
        Self(*result.borrow())
    }
}

impl Write for G1 {
    fn write(&self, buf: &mut impl BufMut) {
        let slice = self.as_slice();
        buf.put_slice(&slice);
    }
}

impl Read for G1 {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let bytes = <[u8; Self::SIZE]>::read(buf)?;
        let mut ret = blst_p1::default();
        // SAFETY: bytes is a valid 48-byte array. blst_p1_uncompress validates encoding.
        // Additional checks for infinity and subgroup membership prevent small subgroup attacks.
        unsafe {
            let mut affine = blst_p1_affine::default();
            match blst_p1_uncompress(&mut affine, bytes.as_ptr()) {
                BLST_ERROR::BLST_SUCCESS => {}
                BLST_ERROR::BLST_BAD_ENCODING => return Err(Invalid("G1", "Bad encoding")),
                BLST_ERROR::BLST_POINT_NOT_ON_CURVE => return Err(Invalid("G1", "Not on curve")),
                BLST_ERROR::BLST_POINT_NOT_IN_GROUP => return Err(Invalid("G1", "Not in group")),
                BLST_ERROR::BLST_AGGR_TYPE_MISMATCH
                | BLST_ERROR::BLST_VERIFY_FAIL
                | BLST_ERROR::BLST_PK_IS_INFINITY
                | BLST_ERROR::BLST_BAD_SCALAR => {
                    return Err(Invalid("G1", "Unexpected uncompress error"));
                }
            }
            blst_p1_from_affine(&mut ret, &affine);

            // Verify that deserialized element isn't infinite
            if blst_p1_is_inf(&ret) {
                return Err(Invalid("G1", "Infinity"));
            }

            // Verify that the deserialized element is in G1
            if !blst_p1_in_g1(&ret) {
                return Err(Invalid("G1", "Outside G1"));
            }
        }
        Ok(Self(ret))
    }
}

impl FixedSize for G1 {
    const SIZE: usize = G1_ELEMENT_BYTE_LENGTH;
}

impl Hash for G1 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let slice = self.as_slice();
        state.write(&slice);
    }
}

impl PartialOrd for G1 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for G1 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(&other.as_slice())
    }
}

impl Debug for G1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.as_slice()))
    }
}

impl Display for G1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.as_slice()))
    }
}

impl Object for G1 {}

impl<'a> AddAssign<&'a Self> for G1 {
    fn add_assign(&mut self, rhs: &'a Self) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_p1_add_or_double supports in-place (ret==a). Raw pointer avoids aliased refs.
        unsafe {
            blst_p1_add_or_double(ptr, ptr, &rhs.0);
        }
    }
}

impl<'a> Add<&'a Self> for G1 {
    type Output = Self;

    fn add(mut self, rhs: &'a Self) -> Self::Output {
        self += rhs;
        self
    }
}

impl Neg for G1 {
    type Output = Self;

    fn neg(mut self) -> Self::Output {
        self.neg_in_place();
        self
    }
}

impl<'a> SubAssign<&'a Self> for G1 {
    fn sub_assign(&mut self, rhs: &'a Self) {
        let mut rhs_cp = *rhs;
        rhs_cp.neg_in_place();
        *self += &rhs_cp;
    }
}

impl<'a> Sub<&'a Self> for G1 {
    type Output = Self;

    fn sub(mut self, rhs: &'a Self) -> Self::Output {
        self -= rhs;
        self
    }
}

impl Additive for G1 {
    fn zero() -> Self {
        Self(blst_p1::default())
    }
}

impl<'a> MulAssign<&'a Scalar> for G1 {
    fn mul_assign(&mut self, rhs: &'a Scalar) {
        let ptr = &raw mut self.0;
        let mut scalar: blst_scalar = blst_scalar::default();
        // SAFETY: blst_p1_mult supports in-place (ret==a). Using SCALAR_BITS (255) ensures
        // constant-time execution. Raw pointer avoids aliased refs.
        unsafe {
            blst_scalar_from_fr(&mut scalar, &rhs.0);
            blst_p1_mult(ptr, ptr, scalar.b.as_ptr(), SCALAR_BITS);
        }
    }
}

impl<'a> Mul<&'a Scalar> for G1 {
    type Output = Self;

    fn mul(mut self, rhs: &'a Scalar) -> Self::Output {
        self *= rhs;
        self
    }
}

impl<'a> MulAssign<&'a SmallScalar> for G1 {
    fn mul_assign(&mut self, rhs: &'a SmallScalar) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_p1_mult supports in-place (ret==a). Using SMALL_SCALAR_BITS (128)
        // processes only the lower 128 bits of the scalar, halving computation time.
        unsafe {
            blst_p1_mult(ptr, ptr, rhs.inner.b.as_ptr(), SMALL_SCALAR_BITS);
        }
    }
}

impl<'a> Mul<&'a SmallScalar> for G1 {
    type Output = Self;

    fn mul(mut self, rhs: &'a SmallScalar) -> Self::Output {
        self *= rhs;
        self
    }
}

impl Space<Scalar> for G1 {
    fn msm(points: &[Self], scalars: &[Scalar], strategy: &impl Strategy) -> Self {
        assert_eq!(points.len(), scalars.len(), "mismatched lengths");
        let scalar_bytes: Vec<_> = scalars.iter().map(|s| s.as_blst_scalar()).collect();
        Self::msm_inner(
            points
                .iter()
                .zip(scalar_bytes.iter().map(|s| s.b.as_slice())),
            SCALAR_BITS,
            strategy,
        )
    }
}

impl Space<SmallScalar> for G1 {
    fn msm(points: &[Self], scalars: &[SmallScalar], strategy: &impl Strategy) -> Self {
        assert_eq!(points.len(), scalars.len(), "mismatched lengths");
        Self::msm_inner(
            points.iter().zip(scalars.iter().map(|s| s.as_bytes())),
            SMALL_SCALAR_BITS,
            strategy,
        )
    }
}

impl CryptoGroup for G1 {
    type Scalar = Scalar;

    fn generator() -> Self {
        let mut ret = blst_p1::default();
        // SAFETY: BLS12_381_G1 is a valid generator point constant.
        unsafe {
            blst_p1_from_affine(&mut ret, &BLS12_381_G1);
        }
        Self(ret)
    }
}

impl HashToGroup for G1 {
    fn hash_to_group(domain_separator: &[u8], message: &[u8]) -> Self {
        Self::hash_with_prefix(domain_separator, &[], message)
    }
}

impl G2 {
    /// Encodes the G2 element into a slice.
    fn as_slice(&self) -> [u8; Self::SIZE] {
        let mut slice = [0u8; Self::SIZE];
        // SAFETY: blst_p2_compress writes exactly 96 bytes to a valid buffer.
        unsafe {
            blst_p2_compress(slice.as_mut_ptr(), &self.0);
        }
        slice
    }

    /// c.f. [G1::neg_in_place].
    fn neg_in_place(&mut self) {
        let ptr = &raw mut self.0;
        // SAFETY: ptr is valid.
        unsafe {
            blst_p2_cneg(ptr, true);
        }
    }

    /// Hashes the concatenation of `prefix` and `message` to the group without joining them.
    pub(crate) fn hash_with_prefix(dst: &[u8], prefix: &[u8], message: &[u8]) -> Self {
        let mut out = blst_p2::default();
        // SAFETY: Every pointer is valid for the length next to it, and blst handles empty data. It
        // hashes the augmentation, which is the prefix, before the message.
        unsafe {
            blst_hash_to_g2(
                &mut out,
                message.as_ptr(),
                message.len(),
                dst.as_ptr(),
                dst.len(),
                prefix.as_ptr(),
                prefix.len(),
            );
        }
        Self(out)
    }

    /// Converts the G2 point to its affine representation.
    pub(crate) fn as_blst_p2_affine(&self) -> blst_p2_affine {
        let mut affine = blst_p2_affine::default();
        self.write_blst_p2_affine(&mut affine);
        affine
    }

    /// Writes the affine representation to `affine`.
    pub(crate) fn write_blst_p2_affine(&self, affine: &mut blst_p2_affine) {
        // SAFETY: Both pointers are valid and properly aligned.
        unsafe { blst_p2_to_affine(affine, &self.0) };
    }

    /// Batch converts projective G2 points to affine.
    ///
    /// This uses Montgomery's trick to reduce n field inversions to 1,
    /// providing significant speedup over converting points individually.
    pub fn batch_to_affine(points: &[Self]) -> Vec<blst_p2_affine> {
        if points.is_empty() {
            return Vec::new();
        }

        let n = points.len();
        let mut out = vec![blst_p2_affine::default(); n];

        // SAFETY: blst_p2s_to_affine batch converts projective points to affine.
        // The function uses Montgomery's trick internally for efficiency.
        // All pointers are valid and point to properly sized arrays.
        unsafe {
            let points_ptr: Vec<*const blst_p2> = points.iter().map(|p| &p.0 as *const _).collect();
            blst_p2s_to_affine(out.as_mut_ptr(), points_ptr.as_ptr(), n);
        }

        out
    }

    /// Checks that `sum_i e(p1[i], p2[i]) + e(t1, t2) == 0`.
    ///
    /// `p1` and `p2` MUST have the same length.
    #[must_use]
    pub(crate) fn multi_pairing_check(p1: &[Self], p2: &[G1], t1: &Self, t2: &G1) -> bool {
        G1::multi_pairing_check(p2, p1, t2, t1)
    }

    fn msm_inner<'a>(
        iter: impl Iterator<Item = (&'a Self, &'a [u8])>,
        nbits: usize,
        strategy: &impl Strategy,
    ) -> Self {
        // Filter out zero points/scalars and convert to blst types.
        // `blst` does not filter out infinity, so we must ensure it is impossible.
        //
        // Sources:
        // * https://github.com/supranational/blst/blob/cbc7e166a10d7286b91a3a7bea341e708962db13/src/multi_scalar.c#L10-L12
        // * https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto/src/groups/bls12381.rs#L160-L194
        let nbytes = nbits.div_ceil(8);
        let (points_filtered, scalars_filtered): (Vec<_>, Vec<_>) = iter
            .filter_map(|(point, scalar)| {
                if *point == Self::zero() || all_zero(scalar).into() {
                    return None;
                }
                Some((point, scalar))
            })
            .unzip();

        // Flatten scalars into contiguous byte array
        let scalar_bytes: Vec<u8> = scalars_filtered
            .iter()
            .flat_map(|s| s[..nbytes].iter().copied())
            .collect();

        Self::msm_packed::<blst_p2>(&points_filtered, &scalar_bytes, nbits, strategy)
    }

    /// Multiplies points by adjacent scalars of `nbits` bits. No point may be at infinity.
    ///
    /// `P` holds the partial sums. blst zeroes its scratch before it returns.
    fn msm_packed<P>(
        points: &[Self],
        scalar_bytes: &[u8],
        nbits: usize,
        strategy: &impl Strategy,
    ) -> Self
    where
        P: Default + BorrowMut<blst_p2> + Send,
    {
        if points.is_empty() {
            return Self::zero();
        }
        let npoints = points.len();

        // Convert to affine points
        let affine_points = Self::batch_to_affine(points);

        // One point has no grid to tile, and blst multiplies it through a window table.
        if npoints == 1 {
            return Self::msm_sequential(&affine_points, scalar_bytes, nbits);
        }

        // blst's whole-input MSM multiplies a few points through per-point tables and more
        // through Pippenger buckets, so tiles only pay when they run in parallel. The strategy
        // takes them where that finishes first.
        strategy.run(
            npoints,
            || Self::msm_sequential(&affine_points, scalar_bytes, nbits),
            || Self::msm_parallel::<P>(&affine_points, scalar_bytes, nbits, strategy),
        )
    }

    /// Runs blst's whole-input MSM on the calling thread. blst picks the algorithm for the
    /// point count: per-point window tables for a few points and Pippenger buckets from 32.
    fn msm_sequential(affine_points: &[blst_p2_affine], scalars: &[u8], nbits: usize) -> Self {
        let npoints = affine_points.len();

        // SAFETY: blst_p2s_mult_pippenger_scratch_sizeof returns size in bytes for valid input.
        let scratch_size = unsafe { blst_p2s_mult_pippenger_scratch_sizeof(npoints) };
        assert_eq!(scratch_size % 8, 0, "scratch_size must be multiple of 8");
        let mut scratch = vec![0u64; scratch_size / 8];

        // blst uses null-terminated pointer arrays
        let p: [*const blst_p2_affine; 2] = [affine_points.as_ptr(), ptr::null()];
        let s: [*const u8; 2] = [scalars.as_ptr(), ptr::null()];

        let mut result = Self::zero();
        // SAFETY: All pointer arrays are valid and point to data that outlives this call.
        unsafe {
            blst_p2s_mult_pippenger(
                &mut result.0,
                p.as_ptr(),
                npoints,
                s.as_ptr(),
                nbits,
                scratch.as_mut_ptr(),
            );
        }
        result
    }

    /// Runs blst's Pippenger bucket method in tiles cut by `strategy`.
    fn msm_parallel<P>(
        affine_points: &[blst_p2_affine],
        scalars: &[u8],
        nbits: usize,
        strategy: &impl Strategy,
    ) -> Self
    where
        P: Default + BorrowMut<blst_p2> + Send,
    {
        // SAFETY: blst_p2s_mult_pippenger_scratch_sizeof(0) returns base scratch size.
        let scratch_size = unsafe { blst_p2s_mult_pippenger_scratch_sizeof(0) } / 8;

        let result: P = msm_tiled(
            affine_points,
            scalars,
            nbits,
            scratch_size,
            strategy,
            |points, scalars, scratch, bit0, window| {
                let mut result = P::default();
                // blst uses null-terminated pointer arrays
                let p: [*const blst_p2_affine; 2] = [points.as_ptr(), ptr::null()];
                let s = scalar_pointers(scalars);
                // SAFETY: `points` holds at least two points for the tile routine to read one
                // ahead. Either the second slice of `scalars` is empty and the first holds one
                // `nbits` scalar per point, or the tile has exactly two points and each slice holds
                // one scalar. Scratch is sized for `window`.
                unsafe {
                    blst_p2s_tile_pippenger(
                        result.borrow_mut(),
                        p.as_ptr(),
                        points.len(),
                        s.as_ptr(),
                        nbits,
                        scratch.as_mut_ptr(),
                        bit0,
                        window,
                    );
                }
                result
            },
            |a, b| {
                let mut result = P::default();
                // SAFETY: blst_p2_add_or_double is safe for valid blst_p2 points.
                unsafe { blst_p2_add_or_double(result.borrow_mut(), a.borrow(), b.borrow()) };
                result
            },
            |a| {
                let mut result = P::default();
                // SAFETY: blst_p2_double is safe for valid blst_p2 points.
                unsafe { blst_p2_double(result.borrow_mut(), a.borrow()) };
                result
            },
        );
        Self(*result.borrow())
    }
}

impl Write for G2 {
    fn write(&self, buf: &mut impl BufMut) {
        let slice = self.as_slice();
        buf.put_slice(&slice);
    }
}

impl Read for G2 {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let bytes = <[u8; Self::SIZE]>::read(buf)?;
        let mut ret = blst_p2::default();
        // SAFETY: bytes is a valid 96-byte array. blst_p2_uncompress validates encoding.
        // Additional checks for infinity and subgroup membership prevent small subgroup attacks.
        unsafe {
            let mut affine = blst_p2_affine::default();
            match blst_p2_uncompress(&mut affine, bytes.as_ptr()) {
                BLST_ERROR::BLST_SUCCESS => {}
                BLST_ERROR::BLST_BAD_ENCODING => return Err(Invalid("G2", "Bad encoding")),
                BLST_ERROR::BLST_POINT_NOT_ON_CURVE => return Err(Invalid("G2", "Not on curve")),
                BLST_ERROR::BLST_POINT_NOT_IN_GROUP
                | BLST_ERROR::BLST_AGGR_TYPE_MISMATCH
                | BLST_ERROR::BLST_VERIFY_FAIL
                | BLST_ERROR::BLST_PK_IS_INFINITY
                | BLST_ERROR::BLST_BAD_SCALAR => {
                    return Err(Invalid("G2", "Unexpected uncompress error"));
                }
            }
            blst_p2_from_affine(&mut ret, &affine);

            // Verify that deserialized element isn't infinite
            if blst_p2_is_inf(&ret) {
                return Err(Invalid("G2", "Infinity"));
            }

            // Verify that the deserialized element is in G2
            if !blst_p2_in_g2(&ret) {
                return Err(Invalid("G2", "Outside G2"));
            }
        }
        Ok(Self(ret))
    }
}

impl FixedSize for G2 {
    const SIZE: usize = G2_ELEMENT_BYTE_LENGTH;
}

impl Hash for G2 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let slice = self.as_slice();
        state.write(&slice);
    }
}

impl PartialOrd for G2 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for G2 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(&other.as_slice())
    }
}

impl Debug for G2 {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.as_slice()))
    }
}

impl Display for G2 {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.as_slice()))
    }
}

impl Object for G2 {}

impl<'a> AddAssign<&'a Self> for G2 {
    fn add_assign(&mut self, rhs: &'a Self) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_p2_add_or_double supports in-place (ret==a). Raw pointer avoids aliased refs.
        unsafe {
            blst_p2_add_or_double(ptr, ptr, &rhs.0);
        }
    }
}

impl<'a> Add<&'a Self> for G2 {
    type Output = Self;

    fn add(mut self, rhs: &'a Self) -> Self::Output {
        self += rhs;
        self
    }
}

impl Neg for G2 {
    type Output = Self;

    fn neg(mut self) -> Self::Output {
        self.neg_in_place();
        self
    }
}

impl<'a> SubAssign<&'a Self> for G2 {
    fn sub_assign(&mut self, rhs: &'a Self) {
        let mut rhs_cp = *rhs;
        rhs_cp.neg_in_place();
        *self += &rhs_cp;
    }
}

impl<'a> Sub<&'a Self> for G2 {
    type Output = Self;

    fn sub(mut self, rhs: &'a Self) -> Self::Output {
        self -= rhs;
        self
    }
}

impl Additive for G2 {
    fn zero() -> Self {
        Self(blst_p2::default())
    }
}

impl<'a> MulAssign<&'a Scalar> for G2 {
    fn mul_assign(&mut self, rhs: &'a Scalar) {
        let mut scalar = blst_scalar::default();
        let ptr = &raw mut self.0;
        // SAFETY: blst_p2_mult supports in-place (ret==a). Using SCALAR_BITS (255) ensures
        // constant-time execution. Raw pointer avoids aliased refs.
        unsafe {
            blst_scalar_from_fr(&mut scalar, &rhs.0);
            blst_p2_mult(ptr, ptr, scalar.b.as_ptr(), SCALAR_BITS);
        }
    }
}

impl<'a> Mul<&'a Scalar> for G2 {
    type Output = Self;

    fn mul(mut self, rhs: &'a Scalar) -> Self::Output {
        self *= rhs;
        self
    }
}

impl<'a> MulAssign<&'a SmallScalar> for G2 {
    fn mul_assign(&mut self, rhs: &'a SmallScalar) {
        let ptr = &raw mut self.0;
        // SAFETY: blst_p2_mult supports in-place (ret==a). Using SMALL_SCALAR_BITS (128)
        // processes only the lower 128 bits of the scalar, halving computation time.
        unsafe {
            blst_p2_mult(ptr, ptr, rhs.inner.b.as_ptr(), SMALL_SCALAR_BITS);
        }
    }
}

impl<'a> Mul<&'a SmallScalar> for G2 {
    type Output = Self;

    fn mul(mut self, rhs: &'a SmallScalar) -> Self::Output {
        self *= rhs;
        self
    }
}

impl Space<Scalar> for G2 {
    fn msm(points: &[Self], scalars: &[Scalar], strategy: &impl Strategy) -> Self {
        assert_eq!(points.len(), scalars.len(), "mismatched lengths");
        let scalar_bytes: Vec<_> = scalars.iter().map(|s| s.as_blst_scalar()).collect();
        Self::msm_inner(
            points
                .iter()
                .zip(scalar_bytes.iter().map(|s| s.b.as_slice())),
            SCALAR_BITS,
            strategy,
        )
    }
}

impl Space<SmallScalar> for G2 {
    fn msm(points: &[Self], scalars: &[SmallScalar], strategy: &impl Strategy) -> Self {
        assert_eq!(points.len(), scalars.len(), "mismatched lengths");
        Self::msm_inner(
            points.iter().zip(scalars.iter().map(|s| s.as_bytes())),
            SMALL_SCALAR_BITS,
            strategy,
        )
    }
}

impl CryptoGroup for G2 {
    type Scalar = Scalar;

    fn generator() -> Self {
        let mut ret = blst_p2::default();
        // SAFETY: BLS12_381_G2 is a valid generator point constant.
        unsafe {
            blst_p2_from_affine(&mut ret, &BLS12_381_G2);
        }
        Self(ret)
    }
}

impl HashToGroup for G2 {
    fn hash_to_group(domain_separator: &[u8], message: &[u8]) -> Self {
        Self::hash_with_prefix(domain_separator, &[], message)
    }
}

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    use alloc::boxed::Box;
    use commonware_math::algebra::SecretSpace;
    use core::borrow::Borrow;

    /// A point on the heap that wipes itself on drop.
    ///
    /// A multi-scalar multiplication keeps its partial sums in it if the scalars are secret,
    /// because the strategy can move them between buffers.
    struct WipedPoint<P: Default>(Box<P>);

    impl<P: Default> Default for WipedPoint<P> {
        fn default() -> Self {
            Self(Box::default())
        }
    }

    impl<P: Default> Borrow<P> for WipedPoint<P> {
        fn borrow(&self) -> &P {
            &self.0
        }
    }

    impl<P: Default> BorrowMut<P> for WipedPoint<P> {
        fn borrow_mut(&mut self) -> &mut P {
            &mut self.0
        }
    }

    impl<P: Default> Drop for WipedPoint<P> {
        fn drop(&mut self) {
            // The default point is the one at infinity, which blst represents by zeros.
            *self.0 = P::default();
            optimization_barrier(&*self.0);
        }
    }

    /// Returns the points that are not at infinity, and their scalars as the adjacent little-endian
    /// integers that blst reads.
    ///
    /// blst cannot take a point at infinity. A scalar that is zero stays, because the points are
    /// not wiped and must not show which scalars are zero.
    fn pack_secret<G: Additive + Copy>(
        points: &[G],
        scalars: &[Scalar],
    ) -> (Vec<G>, Zeroizing<Vec<u8>>) {
        assert_eq!(points.len(), scalars.len(), "mismatched lengths");
        let mut kept = Vec::with_capacity(points.len());
        let mut packed = Zeroizing::new(Vec::with_capacity(points.len() * SCALAR_LENGTH));
        for (point, scalar) in points.iter().zip(scalars) {
            if *point == G::zero() {
                continue;
            }
            kept.push(*point);
            // The type of blst wipes itself on drop.
            packed.extend_from_slice(&scalar.as_blst_scalar().b);
        }
        (kept, packed)
    }

    impl SecretSpace<Scalar> for G1 {
        fn msm_secret(points: &[Self], scalars: &[Scalar], strategy: &impl Strategy) -> Self {
            let (points, scalars) = pack_secret(points, scalars);
            Self::msm_packed::<WipedPoint<blst_p1>>(&points, &scalars, SCALAR_BITS, strategy)
        }
    }

    impl SecretSpace<Scalar> for G2 {
        fn msm_secret(points: &[Self], scalars: &[Scalar], strategy: &impl Strategy) -> Self {
            let (points, scalars) = pack_secret(points, scalars);
            Self::msm_packed::<WipedPoint<blst_p2>>(&points, &scalars, SCALAR_BITS, strategy)
        }
    }
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls12381::primitives::group::Scalar;
    use commonware_codec::{Copying, Decode, DecodeExt, Encode, EncodeFixed};
    use commonware_invariants::minifuzz;
    use commonware_macros::test_group;
    use commonware_math::{
        algebra::{Random, test_suites},
        poly::Poly,
    };
    use commonware_parallel::{
        Rayon, Sequential,
        mocks::{Explorer, explore, pooled},
        rayon::ThreadPoolBuilder,
    };
    use commonware_utils::{NZUsize, sync::Mutex, test_rng};
    use rand_core::{TryCryptoRng, TryRng, utils::fill_bytes_via_next_word};
    use std::{
        collections::{BTreeSet, HashMap},
        convert::Infallible,
        num::NonZeroUsize,
    };

    #[test]
    fn test_scalar_as_field() {
        minifuzz::test(test_suites::fuzz_field::<Scalar>);
    }

    #[test]
    fn test_scalar_as_field_ntt() {
        minifuzz::test(test_suites::fuzz_field_ntt::<Scalar>);
    }

    #[test]
    fn test_g1_as_space() {
        minifuzz::test(test_suites::fuzz_space_ring::<Scalar, G1>);
    }

    #[test]
    fn test_g2_as_space() {
        minifuzz::test(test_suites::fuzz_space_ring::<Scalar, G2>);
    }

    #[test]
    fn test_hash_to_g1() {
        minifuzz::test(test_suites::fuzz_hash_to_group::<G1>);
    }

    #[test]
    fn test_hash_to_g2() {
        minifuzz::test(test_suites::fuzz_hash_to_group::<G2>);
    }

    #[test]
    fn basic_group() {
        // Reference: https://github.com/celo-org/celo-threshold-bls-rs/blob/b0ef82ff79769d085a5a7d3f4fe690b1c8fe6dc9/crates/threshold-bls/src/curve/bls12381.rs#L200-L220
        let s = Scalar::random(test_rng());
        let mut s2 = s.clone();
        s2.double();

        // p1 = s2 * G = (s+s)G
        let p1 = G1::generator() * &s2;

        // p2 = sG + sG = s2 * G
        let mut p2 = G1::generator() * &s;
        p2.double();
        assert_eq!(p1, p2);
    }

    #[test]
    fn test_scalar_codec() {
        let original = Scalar::random(test_rng());
        let mut encoded = original.encode();
        assert_eq!(encoded.len(), Scalar::SIZE);
        let decoded = Scalar::decode_cfg(&mut encoded, &ScalarReadCfg::RejectZero).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_scalar_codec_zero_cfg() {
        let encoded = Scalar::zero().encode();

        assert_eq!(
            Scalar::decode_cfg(encoded.clone(), &ScalarReadCfg::AllowZero).unwrap(),
            Scalar::zero()
        );
        assert!(Scalar::decode_cfg(encoded, &ScalarReadCfg::RejectZero).is_err());
    }

    #[test]
    fn test_private_decode_rejects_zero_scalar() {
        let encoded = Scalar::zero().encode();
        assert!(Private::decode(encoded).is_err());
    }

    #[test]
    fn test_scalar_sqrt() {
        // The square of any element is a quadratic residue whose root squares
        // back to it (up to sign).
        minifuzz::test(|u| {
            let mut sq: Scalar = u.arbitrary()?;
            sq.square();
            assert!(sq.is_square() || sq == Scalar::zero());
            let mut root = sq.sqrt().expect("a square must have a root");
            root.square();
            assert_eq!(root, sq);
            Ok(())
        });
    }

    #[test]
    fn test_scalar_sqrt_non_residue() {
        // Roughly half of all elements are non-residues; find one and confirm
        // both `is_square` and `sqrt` agree it has no root.
        let mut found = false;
        for i in 2u64..100 {
            let s = Scalar::from_u64(i);
            if !s.is_square() {
                assert!(s.sqrt().is_none());
                found = true;
                break;
            }
        }
        assert!(found, "expected to find a non-residue");
    }

    #[test]
    fn test_scalar_is_square_and_zero() {
        assert!(Scalar::one().is_square());
        assert_eq!(Scalar::zero().sqrt(), Some(Scalar::zero()));
        // Zero is not reported as a (non-zero) quadratic residue.
        assert!(!Scalar::zero().is_square());
    }

    #[test]
    fn test_scalar_is_positive() {
        // `1` is in the lower half, its negation in the upper half.
        assert!(!Scalar::one().is_positive());
        assert!((-Scalar::one()).is_positive());
        // Exactly one of `s` and `-s` is positive (for non-zero `s`).
        minifuzz::test(|u| {
            let s: Scalar = u.arbitrary()?;
            if s != Scalar::zero() {
                assert_ne!(s.is_positive(), (-s).is_positive());
            }
            Ok(())
        });
    }

    #[test]
    fn test_scalar_read_cfg_accepts_canonical_zero() {
        // Round-trips canonical encodings, including zero.
        let s = Scalar::random(test_rng());
        let bytes = s.encode_fixed::<{ Scalar::SIZE }>();
        assert_eq!(
            Scalar::decode_cfg(Copying(&bytes), &ScalarReadCfg::AllowZero).unwrap(),
            s
        );
        assert_eq!(
            Scalar::decode_cfg(Copying(&[0u8; Scalar::SIZE]), &ScalarReadCfg::AllowZero).unwrap(),
            Scalar::zero()
        );
        // Non-canonical encodings (>= r) are rejected.
        assert!(
            Scalar::decode_cfg(Copying(&[0xffu8; Scalar::SIZE]), &ScalarReadCfg::AllowZero)
                .is_err()
        );
    }

    #[test]
    fn test_g1_codec() {
        let original = G1::generator() * &Scalar::random(test_rng());
        let mut encoded = original.encode();
        assert_eq!(encoded.len(), G1::SIZE);
        let decoded = G1::decode(&mut encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_g1_codec_rejects_identity() {
        assert!(G1::decode(G1::zero().encode()).is_err());
    }

    #[test]
    fn test_g2_codec() {
        let original = G2::generator() * &Scalar::random(test_rng());
        let mut encoded = original.encode();
        assert_eq!(encoded.len(), G2::SIZE);
        let decoded = G2::decode(&mut encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_g2_codec_rejects_identity() {
        assert!(G2::decode(G2::zero().encode()).is_err());
    }

    /// Naive calculation of Multi-Scalar Multiplication: sum(scalar * point)
    fn naive_msm<P: Space<Scalar>>(points: &[P], scalars: &[Scalar]) -> P {
        assert_eq!(points.len(), scalars.len());
        let mut total = P::zero();
        for (point, scalar) in points.iter().zip(scalars.iter()) {
            // Skip identity points or zero scalars, similar to the optimized MSM
            if *point == P::zero() || *scalar == Scalar::zero() {
                continue;
            }
            let term = point.clone() * scalar;
            total += &term;
        }
        total
    }

    #[test]
    fn test_g1_msm() {
        let mut rng = test_rng();
        let n = 10; // Number of points/scalars

        // Case 1: Random points and scalars
        let points_g1: Vec<G1> = (0..n)
            .map(|_| G1::generator() * &Scalar::random(&mut rng))
            .collect();
        let scalars: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let expected_g1 = naive_msm(&points_g1, &scalars);
        let result_g1 = G1::msm(&points_g1, &scalars, &Sequential);
        assert_eq!(expected_g1, result_g1, "G1 MSM basic case failed");

        // Case 2: Include identity point
        let mut points_with_zero_g1 = points_g1.clone();
        points_with_zero_g1[n / 2] = G1::zero();
        let expected_zero_pt_g1 = naive_msm(&points_with_zero_g1, &scalars);
        let result_zero_pt_g1 = G1::msm(&points_with_zero_g1, &scalars, &Sequential);
        assert_eq!(
            expected_zero_pt_g1, result_zero_pt_g1,
            "G1 MSM with identity point failed"
        );

        // Case 3: Include zero scalar
        let mut scalars_with_zero = scalars.clone();
        scalars_with_zero[n / 2] = Scalar::zero();
        let expected_zero_sc_g1 = naive_msm(&points_g1, &scalars_with_zero);
        let result_zero_sc_g1 = G1::msm(&points_g1, &scalars_with_zero, &Sequential);
        assert_eq!(
            expected_zero_sc_g1, result_zero_sc_g1,
            "G1 MSM with zero scalar failed"
        );

        // Case 4: All points identity
        let zero_points_g1 = vec![G1::zero(); n];
        let expected_all_zero_pt_g1 = naive_msm(&zero_points_g1, &scalars);
        let result_all_zero_pt_g1 = G1::msm(&zero_points_g1, &scalars, &Sequential);
        assert_eq!(
            expected_all_zero_pt_g1,
            G1::zero(),
            "G1 MSM all identity points (naive) failed"
        );
        assert_eq!(
            result_all_zero_pt_g1,
            G1::zero(),
            "G1 MSM all identity points failed"
        );

        // Case 5: All scalars zero
        let zero_scalars = vec![Scalar::zero(); n];
        let expected_all_zero_sc_g1 = naive_msm(&points_g1, &zero_scalars);
        let result_all_zero_sc_g1 = G1::msm(&points_g1, &zero_scalars, &Sequential);
        assert_eq!(
            expected_all_zero_sc_g1,
            G1::zero(),
            "G1 MSM all zero scalars (naive) failed"
        );
        assert_eq!(
            result_all_zero_sc_g1,
            G1::zero(),
            "G1 MSM all zero scalars failed"
        );

        // Case 6: Single element
        let single_point_g1 = [points_g1[0]];
        let single_scalar = [scalars[0].clone()];
        let expected_single_g1 = naive_msm(&single_point_g1, &single_scalar);
        let result_single_g1 = G1::msm(&single_point_g1, &single_scalar, &Sequential);
        assert_eq!(
            expected_single_g1, result_single_g1,
            "G1 MSM single element failed"
        );

        // Case 7: Empty input
        let empty_points_g1: [G1; 0] = [];
        let empty_scalars: [Scalar; 0] = [];
        let expected_empty_g1 = naive_msm(&empty_points_g1, &empty_scalars);
        let result_empty_g1 = G1::msm(&empty_points_g1, &empty_scalars, &Sequential);
        assert_eq!(expected_empty_g1, G1::zero(), "G1 MSM empty (naive) failed");
        assert_eq!(result_empty_g1, G1::zero(), "G1 MSM empty failed");

        // Case 8: Random points and scalars (big)
        let points_g1: Vec<G1> = (0..50_000)
            .map(|_| G1::generator() * &Scalar::random(&mut rng))
            .collect();
        let scalars: Vec<Scalar> = (0..50_000).map(|_| Scalar::random(&mut rng)).collect();
        let expected_g1 = naive_msm(&points_g1, &scalars);
        let result_g1 = G1::msm(&points_g1, &scalars, &Sequential);
        assert_eq!(expected_g1, result_g1, "G1 MSM basic case failed");
    }

    #[test_group("slow")]
    #[test]
    fn test_g2_msm() {
        let mut rng = test_rng();
        let n = 10; // Number of points/scalars

        // Case 1: Random points and scalars
        let points_g2: Vec<G2> = (0..n)
            .map(|_| G2::generator() * &Scalar::random(&mut rng))
            .collect();
        let scalars: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let expected_g2 = naive_msm(&points_g2, &scalars);
        let result_g2 = G2::msm(&points_g2, &scalars, &Sequential);
        assert_eq!(expected_g2, result_g2, "G2 MSM basic case failed");

        // Case 2: Include identity point
        let mut points_with_zero_g2 = points_g2.clone();
        points_with_zero_g2[n / 2] = G2::zero();
        let expected_zero_pt_g2 = naive_msm(&points_with_zero_g2, &scalars);
        let result_zero_pt_g2 = G2::msm(&points_with_zero_g2, &scalars, &Sequential);
        assert_eq!(
            expected_zero_pt_g2, result_zero_pt_g2,
            "G2 MSM with identity point failed"
        );

        // Case 3: Include zero scalar
        let mut scalars_with_zero = scalars.clone();
        scalars_with_zero[n / 2] = Scalar::zero();
        let expected_zero_sc_g2 = naive_msm(&points_g2, &scalars_with_zero);
        let result_zero_sc_g2 = G2::msm(&points_g2, &scalars_with_zero, &Sequential);
        assert_eq!(
            expected_zero_sc_g2, result_zero_sc_g2,
            "G2 MSM with zero scalar failed"
        );

        // Case 4: All points identity
        let zero_points_g2 = vec![G2::zero(); n];
        let expected_all_zero_pt_g2 = naive_msm(&zero_points_g2, &scalars);
        let result_all_zero_pt_g2 = G2::msm(&zero_points_g2, &scalars, &Sequential);
        assert_eq!(
            expected_all_zero_pt_g2,
            G2::zero(),
            "G2 MSM all identity points (naive) failed"
        );
        assert_eq!(
            result_all_zero_pt_g2,
            G2::zero(),
            "G2 MSM all identity points failed"
        );

        // Case 5: All scalars zero
        let zero_scalars = vec![Scalar::zero(); n];
        let expected_all_zero_sc_g2 = naive_msm(&points_g2, &zero_scalars);
        let result_all_zero_sc_g2 = G2::msm(&points_g2, &zero_scalars, &Sequential);
        assert_eq!(
            expected_all_zero_sc_g2,
            G2::zero(),
            "G2 MSM all zero scalars (naive) failed"
        );
        assert_eq!(
            result_all_zero_sc_g2,
            G2::zero(),
            "G2 MSM all zero scalars failed"
        );

        // Case 6: Single element
        let single_point_g2 = [points_g2[0]];
        let single_scalar = [scalars[0].clone()];
        let expected_single_g2 = naive_msm(&single_point_g2, &single_scalar);
        let result_single_g2 = G2::msm(&single_point_g2, &single_scalar, &Sequential);
        assert_eq!(
            expected_single_g2, result_single_g2,
            "G2 MSM single element failed"
        );

        // Case 7: Empty input
        let empty_points_g2: [G2; 0] = [];
        let empty_scalars: [Scalar; 0] = [];
        let expected_empty_g2 = naive_msm(&empty_points_g2, &empty_scalars);
        let result_empty_g2 = G2::msm(&empty_points_g2, &empty_scalars, &Sequential);
        assert_eq!(expected_empty_g2, G2::zero(), "G2 MSM empty (naive) failed");
        assert_eq!(result_empty_g2, G2::zero(), "G2 MSM empty failed");

        // Case 8: Random points and scalars (big)
        let points_g2: Vec<G2> = (0..50_000)
            .map(|_| G2::generator() * &Scalar::random(&mut rng))
            .collect();
        let scalars: Vec<Scalar> = (0..50_000).map(|_| Scalar::random(&mut rng)).collect();
        let expected_g2 = naive_msm(&points_g2, &scalars);
        let result_g2 = G2::msm(&points_g2, &scalars, &Sequential);
        assert_eq!(expected_g2, result_g2, "G2 MSM basic case failed");
    }

    #[test]
    fn test_trait_implementations() {
        // Generate a set of unique items to test.
        let mut rng = test_rng();
        const NUM_ITEMS: usize = 10;
        let mut scalar_set = BTreeSet::new();
        let mut g1_set = BTreeSet::new();
        let mut g2_set = BTreeSet::new();
        while scalar_set.len() < NUM_ITEMS {
            let scalar = Scalar::random(&mut rng);
            let g1 = G1::generator() * &scalar;
            let g2 = G2::generator() * &scalar;

            scalar_set.insert(scalar);
            g1_set.insert(g1);
            g2_set.insert(g2);
        }

        // Verify that the sets contain the expected number of unique items.
        assert_eq!(scalar_set.len(), NUM_ITEMS);
        assert_eq!(g1_set.len(), NUM_ITEMS);
        assert_eq!(g2_set.len(), NUM_ITEMS);

        // Verify that `BTreeSet` iteration is sorted, which relies on `Ord`.
        assert!(scalar_set.iter().is_sorted());
        assert!(g1_set.iter().is_sorted());
        assert!(g2_set.iter().is_sorted());

        // Test that we can use these types as keys in hash maps, which relies on `Hash` and `Eq`.
        let scalar_map: HashMap<_, _> = scalar_set.iter().cloned().zip(0..).collect();
        let g1_map: HashMap<_, _> = g1_set.iter().cloned().zip(0..).collect();
        let g2_map: HashMap<_, _> = g2_set.iter().cloned().zip(0..).collect();

        // Verify that the maps contain the expected number of unique items.
        assert_eq!(scalar_map.len(), NUM_ITEMS);
        assert_eq!(g1_map.len(), NUM_ITEMS);
        assert_eq!(g2_map.len(), NUM_ITEMS);
    }

    #[test]
    fn test_scalar_map() {
        // Test 1: Basic functionality
        let msg = b"test message";
        let dst = b"TEST_DST";
        let scalar1 = Scalar::map(dst, msg);
        let scalar2 = Scalar::map(dst, msg);
        assert_eq!(scalar1, scalar2, "Same input should produce same output");

        // Test 2: Different messages produce different scalars
        let msg2 = b"different message";
        let scalar3 = Scalar::map(dst, msg2);
        assert_ne!(
            scalar1, scalar3,
            "Different messages should produce different scalars"
        );

        // Test 3: Different DSTs produce different scalars
        let dst2 = b"DIFFERENT_DST";
        let scalar4 = Scalar::map(dst2, msg);
        assert_ne!(
            scalar1, scalar4,
            "Different DSTs should produce different scalars"
        );

        // Test 4: Empty message
        let empty_msg = b"";
        let scalar_empty = Scalar::map(dst, empty_msg);
        assert_ne!(
            scalar_empty,
            Scalar::zero(),
            "Empty message should not produce zero"
        );

        // Test 5: Large message
        let large_msg = vec![0x42u8; 1000];
        let scalar_large = Scalar::map(dst, &large_msg);
        assert_ne!(
            scalar_large,
            Scalar::zero(),
            "Large message should not produce zero"
        );

        // Test 6: Verify the scalar is valid (not zero)
        assert_ne!(
            scalar1,
            Scalar::zero(),
            "Hash should not produce zero scalar"
        );
    }

    #[test]
    fn test_secret_scalar_equality() {
        let mut rng = test_rng();
        let scalar1 = Scalar::random(&mut rng);
        let scalar2 = scalar1.clone();
        let scalar3 = Scalar::random(&mut rng);

        let s1 = Secret::new(scalar1);
        let s2 = Secret::new(scalar2);
        let s3 = Secret::new(scalar3);

        // Same scalar should be equal
        assert_eq!(s1, s2);
        // Different scalars should (very likely) be different
        assert_ne!(s1, s3);
    }

    #[test]
    fn test_share_redacted() {
        let mut rng = test_rng();
        let share = Share::new(Participant::new(1), Private::random(&mut rng));
        let debug = format!("{:?}", share);
        let display = format!("{}", share);
        assert!(debug.contains("REDACTED"));
        assert!(display.contains("REDACTED"));
    }

    fn test_msm_parallel_impl<G>(points: Vec<G>, scalars: Vec<Scalar>)
    where
        G: SecretSpace<Scalar> + Space<SmallScalar> + Copy,
    {
        // Planning more workers than the pool has threads runs more tasks than threads. These
        // point counts are cut as whole rows, so threads that finish early claim pending rows.
        let shared = Explorer::parallel(&pooled(
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(32).unwrap(),
        ));

        // Every explored shape and the oversubscribed explorer must match the naive sum.
        let expected = points
            .iter()
            .zip(&scalars)
            .fold(G::zero(), |sum, (point, scalar)| sum + &(*point * scalar));
        assert_eq!(
            explore(|strategy| <G as Space<Scalar>>::msm(&points, &scalars, strategy)),
            expected
        );
        assert_eq!(
            <G as Space<Scalar>>::msm(&points, &scalars, &shared),
            expected
        );
        assert_eq!(
            explore(|strategy| <G as SecretSpace<Scalar>>::msm_secret(&points, &scalars, strategy)),
            expected
        );
        assert_eq!(
            <G as SecretSpace<Scalar>>::msm_secret(&points, &scalars, &shared),
            expected
        );

        // The same points with 128-bit scalars take the tiled path with fewer bits.
        let mut rng = test_rng();
        let small: Vec<SmallScalar> = (0..points.len())
            .map(|_| SmallScalar::random(&mut rng))
            .collect();
        let expected = points
            .iter()
            .zip(&small)
            .fold(G::zero(), |sum, (point, scalar)| {
                sum + &(*point * &Scalar::from(scalar.clone()))
            });
        assert_eq!(
            explore(|strategy| <G as Space<SmallScalar>>::msm(&points, &small, strategy)),
            expected
        );
        assert_eq!(
            <G as Space<SmallScalar>>::msm(&points, &small, &shared),
            expected
        );
    }

    /// However the strategy cuts the grid, every `(window, point)` cell reaches exactly one tile,
    /// and all tiles of a run share one window, with scratch sized for it. A one-point tile is
    /// padded to two points, since blst's tile routine reads one point ahead.
    #[test]
    fn msm_tiled_covers_every_window_of_every_point() {
        /// Returns the `(row, point)` cells the tiles of `strategy` process, the window they
        /// use, and the fewest points a tile held before padding.
        fn cells(
            strategy: &impl Strategy,
            nbits: usize,
            npoints: usize,
        ) -> (Vec<(usize, usize)>, usize, usize) {
            let nbytes = nbits.div_ceil(8);
            let points: Vec<usize> = (0..npoints).collect();

            // The index wraps modulo 256 on purpose, and the low bit keeps every scalar byte
            // nonzero so a padded scalar is told apart from a real one.
            let scalars: Vec<u8> = (0..npoints * nbytes).map(|i| i as u8 | 1).collect();
            let scratch_words = 3;
            let windows = Mutex::new(BTreeSet::new());
            let shortest = Mutex::new(usize::MAX);
            let cells = msm_tiled(
                &points,
                &scalars,
                nbits,
                scratch_words,
                strategy,
                |points, scalars, scratch, bit0, window| {
                    windows.lock().insert(window);
                    assert_eq!(scratch.len(), scratch_words << (window - 1));
                    assert_eq!(bit0 % window, 0);
                    let [scalars, padding] = scalars;
                    assert_eq!(scalars.len() + padding.len(), points.len() * nbytes);
                    let points = match points {
                        [point, copy] if point == copy => {
                            assert_eq!(padding, vec![0; nbytes]);
                            &points[..1]
                        }
                        [_, _, ..] => {
                            assert!(padding.is_empty());
                            points
                        }
                        _ => panic!("a tile must hold at least two points, got {}", points.len()),
                    };
                    let mut shortest = shortest.lock();
                    *shortest = (*shortest).min(points.len());
                    points
                        .iter()
                        .map(|&point| (bit0 / window, point))
                        .collect::<Vec<_>>()
                },
                |a, b| a.iter().chain(b).copied().collect(),
                |cells| cells.clone(),
            );
            let windows = windows.into_inner();
            assert_eq!(windows.len(), 1, "a run must use one window");
            let window = windows.into_iter().next().unwrap();
            (cells, window, shortest.into_inner())
        }

        /// Asserts that `cells` hold every point of every row of a `window`-bit grid over
        /// `nbits`, each exactly once, and returns the fewest points a tile held.
        fn assert_covers(
            (cells, window, shortest): (Vec<(usize, usize)>, usize, usize),
            nbits: usize,
            npoints: usize,
        ) -> usize {
            let rows = nbits / window + 1;
            assert_eq!(cells.len(), rows * npoints);
            let expected: BTreeSet<_> = (0..rows)
                .flat_map(|row| (0..npoints).map(move |point| (row, point)))
                .collect();
            assert_eq!(cells.into_iter().collect::<BTreeSet<_>>(), expected);
            shortest
        }

        let strategies = cutting_strategies();
        for (nbits, npoints) in [
            (255, 32),
            (255, 33),
            (255, 64),
            (255, 100),
            (255, 257),
            (128, 80),
        ] {
            explore(|strategy| {
                assert_covers(cells(strategy, nbits, npoints), nbits, npoints);
            });
            for strategy in &strategies {
                assert_covers(cells(strategy, nbits, npoints), nbits, npoints);
            }
        }

        // Three and seven planned workers cut rows of 257 points, and twelve leave a one-point
        // tile of 64. Shares start at fixed boundaries and steals only add cuts, so this holds
        // whatever the timing.
        let [three, seven, twelve, _] = strategies;
        for strategy in [&three, &seven] {
            let shortest = assert_covers(cells(strategy, 255, 257), 255, 257);
            assert!(
                shortest < 257,
                "rows of 257 points must be cut, got {shortest}"
            );
        }
        assert_eq!(assert_covers(cells(&twelve, 255, 64), 255, 64), 1);
    }

    /// Returns explorers that take the most parallel shape at every call while planning 3, 7, 12,
    /// and 32 workers on a four-thread pool.
    fn cutting_strategies() -> [Explorer; 4] {
        [3, 7, 12, 32].map(|workers| {
            Explorer::parallel(&pooled(
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(workers).unwrap(),
            ))
        })
    }

    /// The tiled MSM matches the naive sum through cut rows, tiles of several pieces, and a
    /// one-point tile. Under 3 and 7 planned workers, 257 points cut rows, and under 12 planned
    /// workers, 64 points leave a one-point tile.
    #[test]
    fn msm_matches_naive_sum_through_cut_and_padded_tiles() {
        let mut rng = test_rng();
        for npoints in [64, 257] {
            let points: Vec<G1> = (0..npoints)
                .map(|_| G1::generator() * &Scalar::random(&mut rng))
                .collect();
            let scalars: Vec<Scalar> = (0..npoints).map(|_| Scalar::random(&mut rng)).collect();
            let expected = points
                .iter()
                .zip(&scalars)
                .fold(G1::zero(), |sum, (point, scalar)| sum + &(*point * scalar));
            for strategy in &cutting_strategies() {
                assert_eq!(
                    <G1 as Space<Scalar>>::msm(&points, &scalars, strategy),
                    expected
                );
                assert_eq!(
                    <G1 as SecretSpace<Scalar>>::msm_secret(&points, &scalars, strategy),
                    expected
                );
            }
        }
    }

    /// A zero scalar stays in a secret sum. One point takes a table of its own, fewer than 32 take
    /// tables together, and more take buckets.
    #[test]
    fn msm_secret_accepts_zero_scalars() {
        fn check<G: CryptoGroup<Scalar = Scalar> + SecretSpace<Scalar> + Copy>() {
            let mut rng = test_rng();
            let strategies = cutting_strategies();
            assert_eq!(G::msm_secret(&[], &[], &Sequential), G::zero());
            for npoints in [1, 2, 5, 31, 32, 60] {
                let points: Vec<G> = (0..npoints)
                    .map(|_| G::generator() * &Scalar::random(&mut rng))
                    .collect();
                let zeros = vec![Scalar::zero(); npoints];
                let mut first = zeros.clone();
                first[0] = Scalar::random(&mut rng);
                let mut last = zeros.clone();
                last[npoints - 1] = Scalar::random(&mut rng);
                for scalars in [zeros, first, last] {
                    let expected = naive_msm(&points, &scalars);
                    assert_eq!(G::msm_secret(&points, &scalars, &Sequential), expected);
                    for strategy in &strategies {
                        assert_eq!(G::msm_secret(&points, &scalars, strategy), expected);
                    }
                }

                // Points at infinity leave the sum.
                let scalars: Vec<_> = (0..npoints).map(|_| Scalar::random(&mut rng)).collect();
                let mut points = points;
                points[0] = G::zero();
                assert_eq!(
                    G::msm_secret(&points, &scalars, &Sequential),
                    naive_msm(&points, &scalars)
                );
                let infinity = vec![G::zero(); npoints];
                assert_eq!(G::msm_secret(&infinity, &scalars, &Sequential), G::zero());
            }
        }
        check::<G1>();
        check::<G2>();
    }

    /// A polynomial frees its products with their contents, so it must not offer a secret sum.
    #[test]
    fn polynomials_have_no_secret_sum() {
        struct Check<T>(core::marker::PhantomData<T>);
        trait Otherwise {
            const SECRET_SUM: bool = false;
        }
        impl<T> Otherwise for Check<T> {}

        // The inherent constant wins wherever its bound holds.
        impl<T: SecretSpace<Scalar>> Check<T> {
            const SECRET_SUM: bool = true;
        }
        const {
            assert!(Check::<G1>::SECRET_SUM);
            assert!(Check::<G2>::SECRET_SUM);
            assert!(!Check::<Poly<G1>>::SECRET_SUM);
            assert!(!Check::<Poly<G2>>::SECRET_SUM);
        }
    }

    fn test_msm_parallel_edge_cases_impl<G>(
        points: Vec<G>,
        scalars: Vec<Scalar>,
        single_point: G,
        single_scalar: Scalar,
        idx: usize,
    ) where
        G: Space<Scalar> + Copy,
    {
        let par = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
        let n = points.len();

        // All zero scalars
        assert_eq!(G::msm(&points, &vec![Scalar::zero(); n], &par), G::zero());

        // All identity points
        assert_eq!(G::msm(&vec![G::zero(); n], &scalars, &par), G::zero());

        // Single nonzero among zeros
        let mut pts = vec![G::zero(); n];
        let mut scalars = vec![Scalar::zero(); n];
        pts[idx] = single_point;
        scalars[idx] = single_scalar.clone();
        assert_eq!(G::msm(&pts, &scalars, &par), single_point * &single_scalar);
    }

    #[test]
    fn test_msm_parallel_g1() {
        minifuzz::test(|u| {
            let n = u.int_in_range(2..=100)?;
            let points: Vec<G1> = (0..n)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let scalars: Vec<Scalar> = (0..n)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            test_msm_parallel_impl(points, scalars);
            Ok(())
        });
    }

    #[test]
    fn test_msm_parallel_g2() {
        minifuzz::test(|u| {
            let n = u.int_in_range(2..=100)?;
            let points: Vec<G2> = (0..n)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let scalars: Vec<Scalar> = (0..n)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            test_msm_parallel_impl(points, scalars);
            Ok(())
        });
    }

    #[test]
    fn test_msm_parallel_edge_cases_g1() {
        minifuzz::test(|u| {
            let points: Vec<G1> = (0..50)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let scalars: Vec<Scalar> = (0..50)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let single_point: G1 = u.arbitrary()?;
            let single_scalar: Scalar = u.arbitrary()?;
            let idx: usize = u.int_in_range(0..=49)?;
            test_msm_parallel_edge_cases_impl(points, scalars, single_point, single_scalar, idx);
            Ok(())
        });
    }

    #[test]
    fn test_msm_parallel_edge_cases_g2() {
        minifuzz::test(|u| {
            let points: Vec<G2> = (0..50)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let scalars: Vec<Scalar> = (0..50)
                .map(|_| u.arbitrary())
                .collect::<arbitrary::Result<_>>()?;
            let single_point: G2 = u.arbitrary()?;
            let single_scalar: Scalar = u.arbitrary()?;
            let idx: usize = u.int_in_range(0..=49)?;
            test_msm_parallel_edge_cases_impl(points, scalars, single_point, single_scalar, idx);
            Ok(())
        });
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<G1>,
            CodecConformance<G2>,
            CodecConformance<Private>,
            CodecConformance<Scalar>,
            CodecConformance<Share>
        }
    }

    #[test]
    fn test_small_scalar_to_scalar_preserves_bytes() {
        let small = SmallScalar::random(test_rng());
        let scalar = Scalar::from(small.clone());
        let round_tripped = scalar.as_blst_scalar();
        assert_eq!(small.as_bytes(), round_tripped.b.as_slice());
    }

    #[test]
    fn test_small_scalar_random_includes_zero() {
        struct ZeroOnce(bool);

        impl TryRng for ZeroOnce {
            type Error = Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(0)
            }

            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(u64::from(self.try_next_u32()?))
            }

            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                assert!(!self.0, "random sampled more than once");
                self.0 = true;
                fill_bytes_via_next_word(dst, || self.try_next_u64())
            }
        }

        impl TryCryptoRng for ZeroOnce {}

        let mut rng = ZeroOnce(false);
        let scalar = SmallScalar::random(&mut rng);

        assert!(rng.0);
        assert_eq!(scalar, SmallScalar::zero());
        assert_eq!(Scalar::from(scalar), Scalar::zero());
    }

    #[test]
    fn test_ntt_constants() {
        let root = Scalar::root_of_unity(32).unwrap();
        let root_pow_2_32 = root.exp(&[1u64 << 32]);
        assert_eq!(root_pow_2_32, Scalar::one(), "root^(2^32) should be 1");

        let coset = Scalar::coset_shift();
        let coset_inv = Scalar::coset_shift_inv();
        let product = coset * &coset_inv;
        assert_eq!(
            product,
            Scalar::one(),
            "coset_shift * coset_shift_inv should be 1"
        );

        let two = Scalar::from_u64(2);
        let half = Scalar::one().div_2();
        assert_eq!(two * &half, Scalar::one(), "2 * (1/2) should be 1");
    }
}
