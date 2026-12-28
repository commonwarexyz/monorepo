//! Inputs quantified over by the SIMD equivalence laws.

/// Input for `xor_one_consistent`.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct XorOneConsistent {
    pub(crate) value: u32,
}
