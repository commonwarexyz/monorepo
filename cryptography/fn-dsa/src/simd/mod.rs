//! Integer-only FN-DSA key generation, signing and verification.
//!
//! The vector kernels must reproduce the scalar key and signature bytes. Arithmetic modulo `q` runs
//! in the selected `commonware-simd` target-feature scope so the compiler can vectorize the
//! butterflies.
//!
//! # Reusing the signing basis
//!
//! Key expansion saves two representations of the basis polynomials `f`, `g`, `F` and `G`. A fast
//! Fourier transform (FFT) supplies the sampling tree and the second basis column for each attempt.
//! A number-theoretic transform (NTT) prepares the polynomials for exact integer products. Each
//! attempt draws two polynomials `z0` and `z1` and reconstructs the signature components `s1` and
//! `s2`.
//!
//! ```text
//!                     saved with the key               per attempt
//!                  +-> FFT --> tree, column 2 -----> sample z0, z1
//!                  |                                      |
//! f, g, F, G ------+                                      v
//!                  +-> NTT --> g, G, f, F ---------> reconstruct s1, s2
//!                                                         |
//!                                                   norm and encoding
//! ```
//!
//! The sampler visits the right child first. Its result shifts the left child's target, so the
//! right child must return FFT values. At the root only the integer samples `z0` and `z1` are
//! needed. The sampler can skip merging FFT values along the path from the leftmost leaf to the
//! root without changing the order of random draws.
//!
//! Reconstruction splits each 16-bit sample into low and high bytes. In each pass the same two
//! forward transforms feed both sums, `z0*g + z1*G` and `z0*f + z1*F`. Each coefficient is a sum of
//! at most `2 * 1024` products of a byte and a basis coefficient of magnitude at most 127.
//!
//! The bound `2 * 1024 * 255 * 127` is below half the NTT prime. After the inverse transforms,
//! centering recovers each signed sum exactly. Recombining the bytes modulo `2^16` preserves the
//! coefficients used for the norm check.

pub(crate) mod flr;
pub(crate) mod fxp;
pub(crate) mod kgen;
pub(crate) mod mp31;
pub(crate) mod mq;
pub(crate) mod sign;
pub(crate) mod sign_poly;
pub(crate) mod vrfy;
pub(crate) mod zint31;

use zeroize::{Zeroize, optimization_barrier};

/// Working values that a kernel keeps in memory, such as the lanes of a vector.
///
/// The caller provides them blank and the kernel wipes them. One assignment and a barrier clear all of
/// them.
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct Buffer<T, const N: usize>(pub(crate) [T; N]);

impl<T: Copy + Default, const N: usize> Buffer<T, N> {
    /// The values before a kernel uses them.
    #[inline(always)]
    pub(crate) fn blank() -> Self {
        Self([T::default(); N])
    }
}

impl<T: Copy + Default, const N: usize> Zeroize for Buffer<T, N> {
    #[inline(always)]
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}
