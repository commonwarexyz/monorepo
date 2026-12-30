//! Operations checked for equivalence across all five emulated SIMD backends.

use crate::{ArmV9, Neon, Operation, Simd, X86V4C};

/// Computes `value ^ 1` using `portable`, `x86_v4c` (`u32_ternary`), and `arm_v9`
/// (`u32_xor_rotate_right`) paths, returning lane 0.
#[derive(Clone, Copy)]
pub(crate) struct XorOne(pub(crate) u32);

impl XorOne {
    pub(crate) fn run_portable<S: Simd>(self, simd: S) -> u32 {
        let v = simd.u32_xor(simd.u32_splat(self.0), simd.u32_splat(1));
        let mut out = [0u32; 16];
        simd.u32_store(v, &mut out);
        out[0]
    }

    pub(crate) fn run_x86_v4c<S: X86V4C>(self, simd: S) -> u32 {
        let v =
            simd.u32_ternary::<0x96>(simd.u32_splat(self.0), simd.u32_splat(1), simd.u32_splat(0));
        let mut out = [0u32; 16];
        simd.u32_store(v, &mut out);
        out[0]
    }

    pub(crate) fn run_arm_v9<S: ArmV9>(self, simd: S) -> u32 {
        let v = simd.u32_xor_rotate_right::<0>(simd.u32_splat(self.0), simd.u32_splat(1));
        let mut out = [0u32; 16];
        simd.u32_store(v, &mut out);
        out[0]
    }

    pub(crate) fn run_neon<S: Neon>(self, simd: S) -> u32 {
        self.run_portable(simd)
    }
}

impl<S: Simd> Operation<S> for XorOne {
    type Output = u32;

    fn portable(self, simd: S) -> u32 {
        self.run_portable(simd)
    }

    fn x86_v4c(self, simd: S) -> u32
    where
        S: X86V4C,
    {
        self.run_x86_v4c(simd)
    }

    fn arm_v9(self, simd: S) -> u32
    where
        S: ArmV9,
    {
        self.run_arm_v9(simd)
    }

    fn neon(self, simd: S) -> u32
    where
        S: Neon,
    {
        self.run_neon(simd)
    }
}

/// Intended domain of `XorOne::run_portable` (total over all `u32` inputs).
pub(crate) const fn xor_one_domain(_input: &super::inputs::XorOneConsistent) -> bool {
    true
}

/// Independent functional specification for `XorOne::run_portable`: output equals `value ^ 1`.
pub(crate) const fn xor_one_allows(
    input: &super::inputs::XorOneConsistent,
    out: &u32,
) -> bool {
    *out == (input.value ^ 1)
}

/// Production execution under test for `XorOne::run_portable` on `EmulatedScalar`.
pub(crate) fn xor_one_run(input: &super::inputs::XorOneConsistent) -> u32 {
    XorOne(input.value).run_portable(crate::emulated::EmulatedScalar)
}

/// Method spec for public `dispatch(XorOne(value))`: returns `value ^ 1` on every `u32`.
pub(crate) fn contract_dispatch_xor_one(value: u32) -> bool {
    let out = crate::dispatch(XorOne(value));
    out == (value ^ 1)
}
