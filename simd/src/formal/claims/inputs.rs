//! Inputs quantified over by the SIMD equivalence claims.

/// Input for `xor_one_consistent`.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct XorOneConsistent {
    pub(crate) value: u32,
}
