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

/// Unified functional specification and method contract for `XorOne::run_portable` on
/// `EmulatedScalar`: computes `value ^ 1` over the total `u32` domain.
/// Generates `xor_one_domain`, `xor_one_run`, `xor_one_allows`, and `contract_xor_one`
/// (auto-discovered by `cargo lawful audit --spec` without a `lawful.toml` entry).
#[commonware_macros::contract(
    spec = "full",
    law = "xor_one_functional_contract",
    requires = true,
    ensures = |out| *out == (input.value ^ 1),
)]
pub(crate) fn xor_one(input: &super::inputs::XorOneConsistent) -> u32 {
    XorOne(input.value).run_portable(crate::emulated::EmulatedScalar)
}

/// Method spec for public `dispatch(XorOne(value))`: returns `value ^ 1` on every `u32`.
#[commonware_macros::contract(
    ensures = |out| out == (value ^ 1),
)]
pub(crate) fn dispatch_xor_one(value: u32) -> u32 {
    crate::dispatch(XorOne(value))
}
