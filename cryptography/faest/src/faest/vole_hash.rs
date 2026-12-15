//! FAEST v3.0 VOLE universal hash (`vole_hash`) and QuickSilver ZK hashes (`ZkHash`, `ZkHash7`).

use super::{
    fields::{Bf128, Bf192, Bf256, BinaryField, ClmulEngine, ClmulKernel, dispatch_clmul},
    params::D_ZK,
};
use zeroize::Zeroize;

/// Generic `vole_hash` / `vole_hash_verifier` implementation over `Bf`.
#[inline(always)]
fn vole_hash_impl<Bf: BinaryField, E: ClmulEngine>(
    out: &mut [u8],
    sd: &[u8],
    x: &[u8],
    ell: usize,
    delta: Option<Bf>,
    u_tilde: Option<&[u8]>,
    eng: E,
) {
    let nb = Bf::NUM_BYTES;
    let ell_prime = ell + D_ZK - 1;

    // Derive four full-width evaluation points and a fifth from the short seed.
    let mut bf_s = [Bf::zero(); 5];
    for (i, s) in bf_s.iter_mut().enumerate().take(4) {
        *s = Bf::load(&sd[(4 + i) * nb..(5 + i) * nb]);
    }
    let mut t_padded = [0u8; 32];
    t_padded[..8].copy_from_slice(&sd[8 * nb..8 * nb + 8]);
    bf_s[4] = Bf::load(&t_padded[..nb]);

    // Evaluate the same input polynomial at all five points.
    let first = Bf::load(&x[..nb]);
    let mut bf_y = [first; 5];

    for i in 1..ell_prime {
        let x0 = Bf::load(&x[i * nb..(i + 1) * nb]);
        for j in 0..5 {
            bf_y[j] = bf_y[j].mul(bf_s[j], eng).add(x0);
        }
    }

    // Combine the evaluations and include the consistency correction on the verifier side.
    for i in 0..4 {
        let mut h = Bf::load(&sd[i * nb..(i + 1) * nb]).mul(bf_y[0], eng);
        h.add_assign(bf_y[i + 1]);
        h.add_assign(Bf::load(&x[(ell_prime + i) * nb..(ell_prime + i + 1) * nb]));
        if let (Some(d), Some(ut)) = (delta, u_tilde) {
            let ut_i = Bf::load(&ut[i * nb..(i + 1) * nb]);
            h.add_assign(ut_i.mul(d, eng));
        }
        h.store(&mut out[i * nb..(i + 1) * nb]);
    }
    if delta.is_none() {
        bf_y.zeroize();
    }
}

/// Computes `vole_hash` (prover) inside a single SIMD dispatch.
pub(crate) fn vole_hash(out: &mut [u8], sd: &[u8], x: &[u8], ell: usize, lambda: usize) {
    vole_hash_dispatch(out, sd, x, ell, None, None, lambda);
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
    vole_hash_dispatch(out, sd, x, ell, Some(delta), Some(u_tilde), lambda);
}

fn vole_hash_dispatch(
    out: &mut [u8],
    sd: &[u8],
    x: &[u8],
    ell: usize,
    delta: Option<&[u8]>,
    u_tilde: Option<&[u8]>,
    lambda: usize,
) {
    struct VoleHashOp<'a> {
        out: &'a mut [u8],
        sd: &'a [u8],
        x: &'a [u8],
        ell: usize,
        delta: Option<&'a [u8]>,
        u_tilde: Option<&'a [u8]>,
        lambda: usize,
    }

    impl ClmulKernel for VoleHashOp<'_> {
        type Output = ();

        #[inline(always)]
        fn run<E: ClmulEngine>(self, eng: E) {
            match self.lambda {
                128 => vole_hash_impl::<Bf128, E>(
                    self.out,
                    self.sd,
                    self.x,
                    self.ell,
                    self.delta.map(Bf128::load),
                    self.u_tilde,
                    eng,
                ),
                192 => vole_hash_impl::<Bf192, E>(
                    self.out,
                    self.sd,
                    self.x,
                    self.ell,
                    self.delta.map(Bf192::load),
                    self.u_tilde,
                    eng,
                ),
                256 => vole_hash_impl::<Bf256, E>(
                    self.out,
                    self.sd,
                    self.x,
                    self.ell,
                    self.delta.map(Bf256::load),
                    self.u_tilde,
                    eng,
                ),
                _ => unreachable!(),
            }
        }
    }

    dispatch_clmul(VoleHashOp {
        out,
        sd,
        x,
        ell,
        delta,
        u_tilde,
        lambda,
    });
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
    pub(crate) fn update<E: ClmulEngine>(&mut self, v: Bf, eng: E) {
        self.h0 = self.h0.mul(self.s, eng).add(v);
        self.h1 = self.h1.mul_64(self.t, eng).add(v);
    }

    #[inline(always)]
    pub(crate) fn finalize<E: ClmulEngine>(&self, x1: Bf, eng: E) -> Bf {
        self.r0
            .mul(self.h0, eng)
            .add(self.r1.mul(self.h1, eng))
            .add(x1)
    }
}

/// Prover-side universal hash over 7 polynomial coefficient streams of QuickSilver constraints.
pub(crate) struct ZkHash7<Bf: BinaryField> {
    h0: [Bf; D_ZK],
    h1: [Bf; D_ZK],
    s: Bf,
    t: u64,
    r0: Bf,
    r1: Bf,
}

impl<Bf: BinaryField> ZkHash7<Bf> {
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
    pub(crate) fn update<E: ClmulEngine>(&mut self, v: &[Bf; D_ZK], eng: E) {
        for d in 0..D_ZK {
            self.h0[d] = self.h0[d].mul(self.s, eng).add(v[d]);
            self.h1[d] = self.h1[d].mul_64(self.t, eng).add(v[d]);
        }
    }

    #[inline(always)]
    pub(crate) fn raise_and_update<E: ClmulEngine>(&mut self, v1: Bf, v2: Bf, eng: E) {
        for d in 0..D_ZK {
            self.h0[d] = self.h0[d].mul(self.s, eng);
            self.h1[d] = self.h1[d].mul_64(self.t, eng);
        }
        self.h0[5].add_assign(v1);
        self.h1[5].add_assign(v1);
        self.h0[6].add_assign(v2);
        self.h1[6].add_assign(v2);
    }

    #[inline(always)]
    pub(crate) fn finalize<E: ClmulEngine>(
        &self,
        a0: &mut [u8],
        a1toi: &mut [u8],
        x1: &[Bf; D_ZK],
        eng: E,
    ) {
        let nb = Bf::NUM_BYTES;
        let t0 = self
            .r0
            .mul(self.h0[0], eng)
            .add(self.r1.mul(self.h1[0], eng))
            .add(x1[0]);
        t0.store(&mut a0[..nb]);
        for i in 1..D_ZK {
            let ti = self
                .r0
                .mul(self.h0[i], eng)
                .add(self.r1.mul(self.h1[i], eng))
                .add(x1[i]);
            ti.store(&mut a1toi[(i - 1) * nb..i * nb]);
        }
    }
}

impl<Bf: BinaryField> Drop for ZkHash7<Bf> {
    fn drop(&mut self) {
        self.h0.zeroize();
        self.h1.zeroize();
    }
}
