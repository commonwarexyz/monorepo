//! X25519 scalar multiplication on the Montgomery form of curve25519.

use super::F;
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, optimization_barrier};

/// `(A - 2) / 4 = 121665`, where `A = 486662` is the coefficient of the Montgomery curve
/// `v^2 = u^3 + A*u^2 + u`.
const A24: F = F([121665, 0, 0, 0, 0]);

/// The X25519 function of [RFC 7748]: writes to `out` the u-coordinate of the point with
/// u-coordinate `u` multiplied by `scalar`.
///
/// The scalar is clamped before use, and bit 255 of `u` is ignored, both per the RFC. The output
/// is all zeros when the resulting point is the identity, which happens exactly when the input
/// point has low order.
///
/// The Montgomery ladder performs the same field operations for every scalar, selecting
/// values with masks rather than secret-dependent branches or indexing.
///
/// [RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748#section-5
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32], out: &mut [u8; 32]) {
    x25519_with(&mut { Ladder::ZERO }, scalar, u, out);
}

/// Field elements of [`x25519`] that depend on the scalar.
struct Ladder {
    x2: F,
    z2: F,
    x3: F,
    z3: F,
    a: F,
    aa: F,
    b: F,
    bb: F,
    e: F,
    da: F,
    cb: F,
}

impl Ladder {
    const ZERO: Self = Self {
        x2: F::ZERO,
        z2: F::ZERO,
        x3: F::ZERO,
        z3: F::ZERO,
        a: F::ZERO,
        aa: F::ZERO,
        b: F::ZERO,
        bb: F::ZERO,
        e: F::ZERO,
        da: F::ZERO,
        cb: F::ZERO,
    };
}

impl Zeroize for Ladder {
    fn zeroize(&mut self) {
        *self = Self::ZERO;
        optimization_barrier(self);
    }
}

/// Computes [`x25519`] with working values in `ladder`, and wipes them before it returns.
///
/// They are not wiped on unwind. Only an overflow check of the field arithmetic could unwind, and
/// the limb bounds of [`F`] rule that out. A guard would keep every value in memory at each of
/// these checks, which slows the ladder.
#[inline(always)]
fn x25519_with(ladder: &mut Ladder, scalar: &[u8; 32], u: &[u8; 32], out: &mut [u8; 32]) {
    let x1 = F::from_bytes(u);
    ladder.x2 = F::ONE;
    ladder.z2 = F::ZERO;
    ladder.x3 = x1;
    ladder.z3 = F::ONE;

    // Each step conditionally swaps (x2, z2) with (x3, z3) so that the pair holding k*P for the
    // scalar's processed prefix k is always the one the formulas expect. Tracking the XOR of
    // consecutive bits performs one swap per iteration instead of two.
    let mut swap = Choice::from(0);
    for t in (0..255).rev() {
        // Clamp the scalar here, so there is no copy of it to wipe. Clearing the three low bits
        // makes it a multiple of the cofactor, 8. Forcing bit 254 on and bit 255 off gives every
        // scalar the same bit length.
        let bit = Choice::from(match t {
            254 => 1,
            0..3 => 0,
            _ => (scalar[t / 8] >> (t % 8)) & 1,
        });
        swap ^= bit;
        F::conditional_swap(&mut ladder.x2, &mut ladder.x3, swap);
        F::conditional_swap(&mut ladder.z2, &mut ladder.z3, swap);
        swap = bit;

        // One combined doubling of (x2, z2) and differential addition of (x2, z2) and (x3, z3),
        // following the formulas of RFC 7748, section 5.
        ladder.a = ladder.x2.add(ladder.z2);
        ladder.aa = ladder.a.square();
        ladder.b = ladder.x2.sub(ladder.z2);
        ladder.bb = ladder.b.square();
        ladder.e = ladder.aa.sub(ladder.bb);
        ladder.da = ladder.x3.sub(ladder.z3).mul(ladder.a);
        ladder.cb = ladder.x3.add(ladder.z3).mul(ladder.b);
        ladder.x3 = ladder.da.add(ladder.cb).square();
        ladder.z3 = x1.mul(ladder.da.sub(ladder.cb).square());
        ladder.x2 = ladder.aa.mul(ladder.bb);
        ladder.z2 = ladder.e.mul(ladder.aa.add(A24.mul(ladder.e)));
    }

    F::conditional_swap(&mut ladder.x2, &mut ladder.x3, swap);
    F::conditional_swap(&mut ladder.z2, &mut ladder.z3, swap);
    // When the result is the identity, z2 is zero, and so is its "inverse" z2^(p - 2), making
    // the output all zeros.
    ladder.a = ladder.x2.mul(ladder.z2.invert());
    ladder.a.write_bytes(out);
    ladder.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_formatting::hex;

    #[test]
    fn rfc7748_iterated() {
        let mut k = hex!("0x0900000000000000000000000000000000000000000000000000000000000000");
        let mut u = k;
        for i in 1..=1000 {
            let mut next = [0; 32];
            x25519(&k, &u, &mut next);
            u = k;
            k = next;
            if i == 1 {
                let after_one =
                    hex!("0x422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
                assert_eq!(k, after_one);
            }
        }
        let after_thousand =
            hex!("0x684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
        assert_eq!(k, after_thousand);
    }

    #[test]
    fn ladder_wipes_its_working_values() {
        let one = F::ONE;
        let mut ladder = Ladder {
            x2: one,
            z2: one,
            x3: one,
            z3: one,
            a: one,
            aa: one,
            b: one,
            bb: one,
            e: one,
            da: one,
            cb: one,
        };
        let mut out = [0; 32];
        let mut basepoint = [0; 32];
        basepoint[0] = 9;
        x25519_with(&mut ladder, &[7; 32], &basepoint, &mut out);

        let mut expected = [0; 32];
        x25519(&[7; 32], &basepoint, &mut expected);
        assert_eq!(out, expected);

        let Ladder {
            x2,
            z2,
            x3,
            z3,
            a,
            aa,
            b,
            bb,
            e,
            da,
            cb,
        } = ladder;
        for value in [x2, z2, x3, z3, a, aa, b, bb, e, da, cb] {
            assert_eq!(value.0, F::ZERO.0);
        }
    }
}
