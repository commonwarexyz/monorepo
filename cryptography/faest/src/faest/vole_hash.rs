//! FAEST v3.0 VOLE universal hash (`vole_hash`) and QuickSilver ZK hashes (`ZkHash`, `ZkHash7`).

use super::{
    fields::{Bf128, Bf192, Bf256, BinaryField, Products},
    params::D_ZK,
};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{Operation, Simd, dispatch};
use zeroize::{Zeroize, optimization_barrier};

/// Number of points at which the rows are evaluated.
const POINTS: usize = 5;

/// Evaluations of the prover's rows, with the words of the last product. They are secret.
#[cfg_attr(test, derive(PartialEq))]
struct Evaluations<Bf> {
    bf_y: [Bf; POINTS],
    products: Products,
}

impl<Bf: BinaryField> Evaluations<Bf> {
    fn blank() -> Self {
        Self {
            bf_y: [Bf::zero(); POINTS],
            products: Products::blank(),
        }
    }
}

impl<Bf: BinaryField> Zeroize for Evaluations<Bf> {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// Generic `vole_hash` / `vole_hash_verifier` implementation over `Bf`. It leaves the evaluations
/// of the rows in `bf_y`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn vole_hash_impl<Bf: BinaryField, S: Simd, const VERIFIER: bool>(
    bf_y: &mut [Bf; POINTS],
    out: &mut [u8],
    sd: &[u8],
    x: &[u8],
    ell: usize,
    delta: &[u8],
    u_tilde: &[u8],
    p: &mut Products,
    simd: S,
) {
    let nb = Bf::NUM_BYTES;
    let ell_prime = ell + D_ZK - 1;

    // Derive four full-width evaluation points and a fifth from the short seed.
    let mut bf_s = [Bf::zero(); POINTS];
    for (i, s) in bf_s.iter_mut().enumerate().take(4) {
        *s = Bf::load(&sd[(4 + i) * nb..(5 + i) * nb]);
    }
    let mut t_padded = [0u8; 32];
    t_padded[..8].copy_from_slice(&sd[8 * nb..8 * nb + 8]);
    bf_s[4] = Bf::load(&t_padded[..nb]);

    // Evaluate the same input polynomial at all five points.
    *bf_y = [Bf::load(&x[..nb]); POINTS];

    for i in 1..ell_prime {
        let x0 = Bf::load(&x[i * nb..(i + 1) * nb]);
        for j in 0..POINTS {
            bf_y[j] = bf_y[j].mul(bf_s[j], p, simd).add(x0);
        }
    }

    // Combine the evaluations and include the consistency correction on the verifier side.
    let d = if VERIFIER {
        Bf::load(delta)
    } else {
        Bf::zero()
    };
    for i in 0..4 {
        let mut h = Bf::load(&sd[i * nb..(i + 1) * nb]).mul(bf_y[0], p, simd);
        h.add_assign(bf_y[i + 1]);
        h.add_assign(Bf::load(&x[(ell_prime + i) * nb..(ell_prime + i + 1) * nb]));
        if VERIFIER {
            let ut_i = Bf::load(&u_tilde[i * nb..(i + 1) * nb]);
            h.add_assign(ut_i.mul(d, p, simd));
        }
        h.store(&mut out[i * nb..(i + 1) * nb]);
    }
}

struct VoleHashOp<'a, Bf, const VERIFIER: bool> {
    bf_y: &'a mut [Bf; POINTS],
    p: &'a mut Products,
    out: &'a mut [u8],
    sd: &'a [u8],
    x: &'a [u8],
    ell: usize,
    delta: &'a [u8],
    u_tilde: &'a [u8],
}

impl<S: Simd, Bf: BinaryField, const VERIFIER: bool> Operation<S> for VoleHashOp<'_, Bf, VERIFIER> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        vole_hash_impl::<Bf, S, VERIFIER>(
            self.bf_y,
            self.out,
            self.sd,
            self.x,
            self.ell,
            self.delta,
            self.u_tilde,
            self.p,
            simd,
        );
    }
}

/// Computes `vole_hash` and wipes the evaluations on return and unwind.
fn vole_hash_with<Bf: BinaryField>(
    evaluations: &mut Evaluations<Bf>,
    out: &mut [u8],
    sd: &[u8],
    x: &[u8],
    ell: usize,
) {
    let mut evaluations = WipeOnDrop::new(evaluations);
    let Evaluations { bf_y, products } = &mut *evaluations;
    dispatch(VoleHashOp::<Bf, false> {
        bf_y,
        p: products,
        out,
        sd,
        x,
        ell,
        delta: &[],
        u_tilde: &[],
    });
}

/// Computes `vole_hash` (prover) inside a single SIMD dispatch.
pub(crate) fn vole_hash(out: &mut [u8], sd: &[u8], x: &[u8], ell: usize, lambda: usize) {
    match lambda {
        128 => vole_hash_with(&mut Evaluations::<Bf128>::blank(), out, sd, x, ell),
        192 => vole_hash_with(&mut Evaluations::<Bf192>::blank(), out, sd, x, ell),
        256 => vole_hash_with(&mut Evaluations::<Bf256>::blank(), out, sd, x, ell),
        _ => unreachable!(),
    }
}

/// Computes `vole_hash_verifier` inside a single SIMD dispatch.
pub(crate) fn vole_hash_verifier(
    out: &mut [u8],
    sd: &[u8],
    x: &[u8],
    delta: &[u8],
    u_tilde: &[u8],
    ell: usize,
    lambda: usize,
) {
    macro_rules! run {
        ($field:ty) => {
            dispatch(VoleHashOp::<$field, true> {
                bf_y: &mut [<$field>::zero(); POINTS],
                p: &mut Products::blank(),
                out,
                sd,
                x,
                ell,
                delta,
                u_tilde,
            })
        };
    }
    match lambda {
        128 => run!(Bf128),
        192 => run!(Bf192),
        256 => run!(Bf256),
        _ => unreachable!(),
    }
}

/// Verifier-side universal hash over degree-7 QuickSilver constraint evaluations.
pub(crate) struct ZkHash<Bf: BinaryField> {
    h0: Bf,
    h1: Bf,
    s: Bf,
    t: u64,
    r0: Bf,
    r1: Bf,
}

impl<Bf: BinaryField> ZkHash<Bf> {
    #[inline(always)]
    pub(crate) fn new(sd: &[u8]) -> Self {
        let nb = Bf::NUM_BYTES;
        Self {
            h0: Bf::zero(),
            h1: Bf::zero(),
            r0: Bf::load(&sd[0..nb]),
            r1: Bf::load(&sd[nb..2 * nb]),
            s: Bf::load(&sd[2 * nb..3 * nb]),
            t: u64::from_le_bytes(sd[3 * nb..3 * nb + 8].try_into().unwrap()),
        }
    }

    #[inline(always)]
    pub(crate) fn update<S: Simd>(&mut self, v: Bf, p: &mut Products, simd: S) {
        self.h0 = self.h0.mul(self.s, p, simd).add(v);
        self.h1 = self.h1.mul_64(self.t, p, simd).add(v);
    }

    #[inline(always)]
    pub(crate) fn finalize<S: Simd>(&self, x1: Bf, p: &mut Products, simd: S) -> Bf {
        self.r0
            .mul(self.h0, p, simd)
            .add(self.r1.mul(self.h1, p, simd))
            .add(x1)
    }
}

/// Prover-side universal hash over 7 polynomial coefficient streams of QuickSilver constraints.
///
/// The prover wipes it with its other working values.
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct ZkHash7<Bf: BinaryField> {
    h0: [Bf; D_ZK],
    h1: [Bf; D_ZK],
    s: Bf,
    t: u64,
    r0: Bf,
    r1: Bf,
}

impl<Bf: BinaryField> ZkHash7<Bf> {
    pub(crate) fn blank() -> Self {
        Self {
            h0: [Bf::zero(); D_ZK],
            h1: [Bf::zero(); D_ZK],
            s: Bf::zero(),
            t: 0,
            r0: Bf::zero(),
            r1: Bf::zero(),
        }
    }

    #[inline(always)]
    pub(crate) fn new(sd: &[u8]) -> Self {
        let nb = Bf::NUM_BYTES;
        Self {
            h0: [Bf::zero(); D_ZK],
            h1: [Bf::zero(); D_ZK],
            r0: Bf::load(&sd[0..nb]),
            r1: Bf::load(&sd[nb..2 * nb]),
            s: Bf::load(&sd[2 * nb..3 * nb]),
            t: u64::from_le_bytes(sd[3 * nb..3 * nb + 8].try_into().unwrap()),
        }
    }

    #[inline(always)]
    pub(crate) fn update<S: Simd>(&mut self, v: &[Bf; D_ZK], p: &mut Products, simd: S) {
        for d in 0..D_ZK {
            self.h0[d] = self.h0[d].mul(self.s, p, simd).add(v[d]);
            self.h1[d] = self.h1[d].mul_64(self.t, p, simd).add(v[d]);
        }
    }

    #[inline(always)]
    pub(crate) fn raise_and_update<S: Simd>(&mut self, v1: Bf, v2: Bf, p: &mut Products, simd: S) {
        for d in 0..D_ZK {
            self.h0[d] = self.h0[d].mul(self.s, p, simd);
            self.h1[d] = self.h1[d].mul_64(self.t, p, simd);
        }
        self.h0[5].add_assign(v1);
        self.h1[5].add_assign(v1);
        self.h0[6].add_assign(v2);
        self.h1[6].add_assign(v2);
    }

    #[inline(always)]
    pub(crate) fn finalize<S: Simd>(
        &self,
        a0: &mut [u8],
        a1toi: &mut [u8],
        x1: &[Bf; D_ZK],
        p: &mut Products,
        simd: S,
    ) {
        let nb = Bf::NUM_BYTES;
        let t0 = self
            .r0
            .mul(self.h0[0], p, simd)
            .add(self.r1.mul(self.h1[0], p, simd))
            .add(x1[0]);
        t0.store(&mut a0[..nb]);
        for i in 1..D_ZK {
            let ti = self
                .r0
                .mul(self.h0[i], p, simd)
                .add(self.r1.mul(self.h1[i], p, simd))
                .add(x1[i]);
            ti.store(&mut a1toi[(i - 1) * nb..i * nb]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// Rows that end too early stop the hash after it evaluated them.
    #[test]
    fn prover_wipes_its_evaluations() {
        fn check<Bf: BinaryField>() {
            let (ell, nb) = (8, Bf::NUM_BYTES);
            let rows = vec![0x5a; (ell + D_ZK + 3) * nb];
            for missing in [0, 1] {
                let mut evaluations = Evaluations::<Bf>::blank();
                let mut out = vec![0; 4 * nb];
                let rows = &rows[..rows.len() - missing];
                let result = catch_unwind(AssertUnwindSafe(|| {
                    vole_hash_with(&mut evaluations, &mut out, &[3; 264], rows, ell);
                }));
                assert_eq!(result.is_err(), missing == 1);
                assert!(out.iter().any(|&byte| byte != 0));
                assert!(evaluations == Evaluations::blank());
            }
        }
        check::<Bf128>();
        check::<Bf192>();
        check::<Bf256>();
    }
}
