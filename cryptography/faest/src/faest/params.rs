//! FAEST v3.0 parameter sets (all 12 NIST Round 3 variants).

use super::tables::{
    TABLES_128F, TABLES_128S, TABLES_192F, TABLES_192S, TABLES_256F, TABLES_256S, TABLES_EM_192F,
    TABLES_EM_192S, Tables,
};

/// Degree of the QuickSilver constraint polynomials.
pub(crate) const D_ZK: usize = 7;

/// Number of VOLE masks.
pub(crate) const N_MASK: usize = 10;

/// Bytes per packed group of mask bits.
pub(crate) const N_MASK_BYTES: usize = N_MASK.div_ceil(8);

/// Size of the seed expansion IV in bytes.
pub(crate) const IV_SIZE: usize = 16;

/// Largest field element in bytes across the parameter sets.
pub(crate) const MAX_LAMBDA_BYTES: usize = 32;

/// Maximum number of trees in a commitment.
pub(crate) const MAX_TAU: usize = 33;

/// Internal FAEST v3.0 parameter set descriptor.
#[derive(Clone, Copy)]
pub struct Params {
    pub(crate) lambda: usize,
    pub(crate) tau: usize,
    pub(crate) w_grind: usize,
    pub(crate) t_open: usize,
    pub(crate) ell: usize,
    pub(crate) k: usize,
    pub(crate) tau1: usize,
    pub(crate) l: usize,
    pub(crate) n_st: usize,
    pub(crate) s_ke: usize,
    pub(crate) r: usize,
    pub(crate) beta: usize,
    pub(crate) l_ke: usize,
    pub(crate) l_enc: usize,
    pub(crate) sig_size: usize,
    pub(crate) pk_size: usize,
    pub(crate) sk_size: usize,
    pub(crate) owf_input_size: usize,
    pub(crate) owf_output_size: usize,
    pub(crate) n_mult: usize,
    pub(crate) is_em: bool,
    pub(crate) tables: &'static Tables,
}

impl Params {
    #[allow(clippy::too_many_arguments)]
    const fn new(
        lambda: usize,
        tau: usize,
        w_grind: usize,
        t_open: usize,
        ell: usize,
        n_st: usize,
        s_ke: usize,
        r: usize,
        beta: usize,
        l_ke: usize,
        l_enc: usize,
        sig_size: usize,
        pk_size: usize,
        sk_size: usize,
        owf_input_size: usize,
        owf_output_size: usize,
        n_mult: usize,
        is_em: bool,
        tables: &'static Tables,
    ) -> Self {
        // Distribute the challenge bits left after grinding across tau trees. The first tau1 trees
        // get one extra bit of depth.
        let tau1 = (lambda - w_grind) % tau;
        let tau0 = tau - tau1;
        let k = ((lambda - w_grind) / tau) + 1;
        let l = tau1 * (1 << k) + tau0 * (1 << (k - 1));
        Self {
            lambda,
            tau,
            w_grind,
            t_open,
            ell,
            k,
            tau1,
            l,
            n_st,
            s_ke,
            r,
            beta,
            l_ke,
            l_enc,
            sig_size,
            pk_size,
            sk_size,
            owf_input_size,
            owf_output_size,
            n_mult,
            is_em,
            tables,
        }
    }

    #[inline]
    pub(crate) const fn lambda_bytes(&self) -> usize {
        self.lambda / 8
    }

    #[inline]
    pub(crate) const fn ell_bytes(&self) -> usize {
        self.ell / 8
    }

    #[inline]
    pub(crate) const fn n_mult_bytes(&self) -> usize {
        self.n_mult.div_ceil(8)
    }

    #[inline]
    pub(crate) const fn c_mult_bytes(&self) -> usize {
        N_MASK * self.n_mult_bytes()
    }

    #[inline]
    pub(crate) const fn com_size(&self) -> usize {
        if self.is_em {
            2 * self.lambda_bytes()
        } else {
            3 * self.lambda_bytes()
        }
    }

    #[inline]
    pub(crate) const fn max_node_depth(&self, i: usize) -> usize {
        if i < self.tau1 { self.k } else { self.k - 1 }
    }

    #[inline]
    pub(crate) const fn max_node_index(&self, i: usize) -> usize {
        1usize << self.max_node_depth(i)
    }

    #[inline]
    pub(crate) const fn ell_hat(&self) -> usize {
        self.ell + N_MASK * self.max_node_depth(0)
    }

    #[inline]
    pub(crate) const fn ell_hat_bytes(&self) -> usize {
        self.ell_hat().div_ceil(8)
    }
}

/// Parameters for FAEST-128s.
pub(crate) const FAEST_128S: Params = Params::new(
    128,
    11,
    7,
    102,
    960,
    4,
    40,
    10,
    1,
    448,
    512,
    4066,
    32,
    32,
    16,
    16,
    312,
    false,
    &TABLES_128S,
);

/// Parameters for FAEST-128f.
pub(crate) const FAEST_128F: Params = Params::new(
    128,
    17,
    8,
    108,
    960,
    4,
    40,
    10,
    1,
    448,
    512,
    5170,
    32,
    32,
    16,
    16,
    312,
    false,
    &TABLES_128F,
);

/// Parameters for FAEST-EM-128s.
pub(crate) const FAEST_EM_128S: Params = Params::new(
    128,
    11,
    7,
    103,
    640,
    4,
    0,
    10,
    1,
    128,
    512,
    3466,
    32,
    32,
    16,
    16,
    312,
    true,
    &TABLES_128S,
);

/// Parameters for FAEST-EM-128f.
pub(crate) const FAEST_EM_128F: Params = Params::new(
    128,
    17,
    8,
    105,
    640,
    4,
    0,
    10,
    1,
    128,
    512,
    4170,
    32,
    32,
    16,
    16,
    312,
    true,
    &TABLES_128F,
);

/// Parameters for FAEST-192s.
pub(crate) const FAEST_192S: Params = Params::new(
    192,
    16,
    12,
    162,
    1728,
    4,
    32,
    12,
    2,
    448,
    640,
    9410,
    48,
    40,
    16,
    32,
    504,
    false,
    &TABLES_192S,
);

/// Parameters for FAEST-192f.
pub(crate) const FAEST_192F: Params = Params::new(
    192,
    24,
    8,
    163,
    1728,
    4,
    32,
    12,
    2,
    448,
    640,
    11738,
    48,
    40,
    16,
    32,
    504,
    false,
    &TABLES_192F,
);

/// Parameters for FAEST-EM-192s.
pub(crate) const FAEST_EM_192S: Params = Params::new(
    192,
    16,
    8,
    162,
    1152,
    6,
    0,
    12,
    1,
    192,
    960,
    7874,
    48,
    48,
    24,
    24,
    504,
    true,
    &TABLES_EM_192S,
);

/// Parameters for FAEST-EM-192f.
pub(crate) const FAEST_EM_192F: Params = Params::new(
    192,
    25,
    8,
    171,
    1152,
    6,
    0,
    12,
    1,
    192,
    960,
    9818,
    48,
    48,
    24,
    24,
    504,
    true,
    &TABLES_EM_192F,
);

/// Parameters for FAEST-256s.
pub(crate) const FAEST_256S: Params = Params::new(
    256,
    22,
    6,
    225,
    2208,
    4,
    52,
    14,
    2,
    672,
    768,
    16626,
    48,
    48,
    16,
    32,
    696,
    false,
    &TABLES_256S,
);

/// Parameters for FAEST-256f.
pub(crate) const FAEST_256F: Params = Params::new(
    256,
    33,
    8,
    229,
    2208,
    4,
    52,
    14,
    2,
    672,
    768,
    20856,
    48,
    48,
    16,
    32,
    704,
    false,
    &TABLES_256F,
);

/// Parameters for FAEST-EM-256s.
pub(crate) const FAEST_EM_256S: Params = Params::new(
    256,
    22,
    6,
    218,
    1792,
    8,
    0,
    14,
    1,
    256,
    1536,
    14554,
    64,
    64,
    32,
    32,
    696,
    true,
    &TABLES_256S,
);

/// Parameters for FAEST-EM-256f.
pub(crate) const FAEST_EM_256F: Params = Params::new(
    256,
    33,
    8,
    229,
    1792,
    8,
    0,
    14,
    1,
    256,
    1536,
    18084,
    64,
    64,
    32,
    32,
    704,
    true,
    &TABLES_256F,
);
