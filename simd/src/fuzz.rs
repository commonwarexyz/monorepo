//! Dispatch-selected native instruction and composition checks.

use crate::{
    ArmV9, Neon, Operation, Simd, X86V4C, dispatch,
    emulated::{EmulatedArmV9, EmulatedNeon, EmulatedX86V4C},
    native::fuzz as differential,
};
use arbitrary::{Arbitrary, Unstructured};

/// A dispatched native instruction or composition check.
#[derive(Clone, Copy, Debug, Arbitrary)]
pub enum Plan {
    /// Checks all common instructions against the selected profile's emulator.
    #[cfg(not(miri))]
    Common,
    /// Checks the selected profile's additional instructions.
    #[cfg(not(miri))]
    Profile,
    /// Checks unaligned loads against the selected profile's emulator.
    Load,
    /// Checks lane insertion into a broadcast vector, stored between sentinel words.
    Store,
    /// Checks broadcasts of arbitrary and boundary words.
    Splat,
    /// Checks wrapping addition of arbitrary and boundary words.
    Add,
    /// Checks rejection of short slices without modifying failed stores.
    #[cfg(test)]
    ShortMemory,
    /// Checks direct and nested execution, including writes by a portable leaf.
    Execute,
}

struct Instructions<'a, 'b>(Plan, &'a mut Unstructured<'b>);

impl<S: Simd> Operation<S> for Instructions<'_, '_> {
    type Output = arbitrary::Result<()>;

    // Portable execution does not validate native instructions or consume their inputs.
    fn portable(self, _: S) -> Self::Output {
        Ok(())
    }

    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        match self.0 {
            #[cfg(not(miri))]
            Plan::Common => differential::common(simd, EmulatedNeon, self.1),
            #[cfg(not(miri))]
            Plan::Profile => differential::neon(simd, EmulatedNeon, self.1),
            plan => memory(plan, simd, EmulatedNeon, self.1),
        }
    }

    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        match self.0 {
            #[cfg(not(miri))]
            Plan::Common => differential::common(simd, EmulatedX86V4C, self.1),
            #[cfg(not(miri))]
            Plan::Profile => differential::x86_v4c(simd, EmulatedX86V4C, self.1),
            plan => memory(plan, simd, EmulatedX86V4C, self.1),
        }
    }

    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        match self.0 {
            #[cfg(not(miri))]
            Plan::Common => differential::common(simd, EmulatedArmV9, self.1),
            #[cfg(not(miri))]
            Plan::Profile => {
                differential::neon(simd, EmulatedArmV9, self.1)?;
                differential::arm_v9(simd, EmulatedArmV9, self.1)
            }
            plan => memory(plan, simd, EmulatedArmV9, self.1),
        }
    }
}

const BOUNDARIES: [u64; 8] = [
    0,
    1,
    u64::MAX,
    u64::MAX - 1,
    1 << 63,
    (1 << 63) - 1,
    0xaaaa_aaaa_aaaa_aaaa,
    0x5555_5555_5555_5555,
];

fn word(u: &mut Unstructured<'_>) -> arbitrary::Result<u64> {
    if u.arbitrary()? {
        u.arbitrary()
    } else {
        Ok(BOUNDARIES[u.int_in_range(0..=BOUNDARIES.len() - 1)?])
    }
}

fn memory<N: Simd, E: Simd>(
    plan: Plan,
    n: N,
    e: E,
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<()> {
    assert_eq!(N::U64_LANES, E::U64_LANES);
    fn input<S: Simd>(u: &mut Unstructured<'_>) -> arbitrary::Result<[u64; 9]> {
        let mut values = [0; 9];
        for value in &mut values[1..1 + S::U64_LANES] {
            *value = word(u)?;
        }
        Ok(values)
    }
    let mut expected = [0xa5a5_a5a5_a5a5_a5a5; 10];
    match plan {
        Plan::Load => {
            let a = input::<N>(u)?;
            expected[1..1 + N::U64_LANES].copy_from_slice(&a[1..1 + N::U64_LANES]);
            assert_eq!(differential::longs(n, n.u64_load(&a[1..])), expected);
            assert_eq!(differential::longs(e, e.u64_load(&a[1..])), expected);
        }
        Plan::Store => {
            let a = word(u)?;
            let b = word(u)?;
            expected[1..1 + N::U64_LANES].fill(a);
            expected[2] = b;
            assert_eq!(
                differential::longs(n, n.u64_insert::<1>(n.u64_splat(a), b)),
                expected
            );
            assert_eq!(
                differential::longs(e, e.u64_insert::<1>(e.u64_splat(a), b)),
                expected
            );
        }
        Plan::Splat => {
            let a = word(u)?;
            expected[1..1 + N::U64_LANES].fill(a);
            assert_eq!(differential::longs(n, n.u64_splat(a)), expected);
            assert_eq!(differential::longs(e, e.u64_splat(a)), expected);
        }
        Plan::Add => {
            let a = input::<N>(u)?;
            let b = input::<N>(u)?;
            for i in 1..1 + N::U64_LANES {
                expected[i] = a[i].wrapping_add(b[i]);
            }
            assert_eq!(
                differential::longs(n, n.u64_add(n.u64_load(&a[1..]), n.u64_load(&b[1..]))),
                expected,
            );
            assert_eq!(
                differential::longs(e, e.u64_add(e.u64_load(&a[1..]), e.u64_load(&b[1..]))),
                expected,
            );
        }
        #[cfg(test)]
        Plan::ShortMemory => {
            let value = word(u)?;
            let len = u.int_in_range(0..=N::U64_LANES - 1)?;
            check_short(n, value, len);
            check_short(e, value, len);
        }
        _ => unreachable!("instruction check must select its differential helper"),
    }
    Ok(())
}

#[cfg(test)]
fn check_short<S: Simd>(simd: S, value: u64, len: usize) {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut memory = [value; 10];
    assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_load(&memory[1..1 + len]))).is_err());
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            simd.u64_store(simd.u64_splat(!value), &mut memory[1..1 + len]);
        }))
        .is_err()
    );
    assert_eq!(memory, [value; 10]);
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Path {
    Portable,
    X86V4C,
    ArmV9,
    Neon,
}

/// The portable path with one u64 lane, selected when no native backend is available.
const SCALAR: (Path, usize) = (Path::Portable, 1);

struct Leaf<'a>(&'a mut [u64; 8]);

impl<S: Simd> Operation<S> for Leaf<'_> {
    type Output = ();

    // Associated constants cannot be used as const generic chunk sizes.
    #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
    fn portable(self, simd: S) {
        for chunk in self.0.chunks_exact_mut(S::U64_LANES) {
            simd.u64_store(simd.u64_add(simd.u64_load(chunk), simd.u64_splat(1)), chunk);
        }
    }
}

struct Child<'a>(&'a mut [u64; 8]);

impl<S: Simd> Operation<S> for Child<'_> {
    type Output = (Path, usize);

    fn portable(self, simd: S) -> Self::Output {
        simd.execute(Leaf(self.0));
        (Path::Portable, S::U64_LANES)
    }

    fn neon(self, simd: S) -> Self::Output
    where
        S: Neon,
    {
        simd.execute(Leaf(self.0));
        (Path::Neon, S::U64_LANES)
    }

    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        simd.execute(Leaf(self.0));
        (Path::X86V4C, S::U64_LANES)
    }

    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        simd.execute(Leaf(self.0));
        (Path::ArmV9, S::U64_LANES)
    }
}

struct Parent<O>(O);

impl<S: Simd, O: Operation<S>> Operation<S> for Parent<O> {
    type Output = O::Output;

    fn portable(self, simd: S) -> Self::Output {
        execute_child(simd, self.0)
    }
}

// Keep a consumer frame outlined to test feature-scope reentry through execute.
#[inline(never)]
fn execute_child<S: Simd, O: Operation<S>>(simd: S, child: O) -> O::Output {
    simd.execute(child)
}

// On targets without runtime-detected backends the body is a constant.
#[allow(clippy::missing_const_for_fn)]
fn expected_backend() -> (Path, usize) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::native::NativeX86V4C::new().is_some() {
        return (Path::X86V4C, 8);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::native::NativeX86V3::new().is_some() {
        return (Path::Portable, 4);
    }
    #[cfg(target_arch = "aarch64")]
    if crate::native::NativeArmV9::new().is_some() {
        return (Path::ArmV9, 2);
    }
    #[cfg(target_arch = "aarch64")]
    if crate::native::NativeNeon::new().is_some() {
        return (Path::Neon, 2);
    }
    if cfg!(all(target_arch = "wasm32", target_feature = "simd128")) {
        return (Path::Portable, 2);
    }
    SCALAR
}

/// Check x86-64-v3 directly. Dispatch prefers x86v4c when available and skips
/// instruction checks on the portable path.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn x86_v3(plan: Plan, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    use crate::{emulated::EmulatedX86V3, native::NativeX86V3};
    let Some(simd) = NativeX86V3::new() else {
        return Ok(());
    };
    simd.execute(|simd: NativeX86V3| match plan {
        #[cfg(not(miri))]
        Plan::Common => differential::common(simd, EmulatedX86V3, u),
        // x86-64-v3 has no additional instructions.
        #[cfg(not(miri))]
        Plan::Profile => Ok(()),
        plan => memory(plan, simd, EmulatedX86V3, u),
    })
}

/// Check WebAssembly SIMD128 directly. Dispatch selects it but runs the portable
/// path, which skips instruction checks.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
fn wasm_simd128(plan: Plan, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    use crate::native::NativeWasmSimd128;
    // EmulatedNeon shares the 128-bit common-instruction semantics, and these checks
    // do not call execute.
    NativeWasmSimd128::new().execute(|simd: NativeWasmSimd128| match plan {
        #[cfg(not(miri))]
        Plan::Common => differential::common(simd, EmulatedNeon, u),
        // WebAssembly SIMD128 has no additional instructions.
        #[cfg(not(miri))]
        Plan::Profile => Ok(()),
        plan => memory(plan, simd, EmulatedNeon, u),
    })
}

impl Plan {
    /// Runs the selected check on the dispatched backend.
    ///
    /// Instruction checks compare the selected native backend with its emulator. The
    /// portable path skips them without consuming input. Separate checks cover
    /// x86-64-v3 whenever it is available, even if dispatch selects x86v4c, and
    /// WebAssembly SIMD128, which dispatch runs on the portable path.
    pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
        match self {
            Self::Execute => {
                let input: [u64; 8] = u.arbitrary()?;
                let expected = input.map(|v| v.wrapping_add(1));
                let backend = expected_backend();

                let mut direct = input;
                assert_eq!(dispatch(Child(&mut direct)), backend);
                assert_eq!(direct, expected);

                let mut nested = input;
                assert_eq!(dispatch(Parent(Parent(Child(&mut nested)))), backend);
                assert_eq!(nested, expected);

                let mut leaf = input;
                dispatch(Leaf(&mut leaf));
                assert_eq!(leaf, expected);
            }
            plan => {
                dispatch(Instructions(plan, &mut *u))?;
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                x86_v3(plan, u)?;
                #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
                wasm_simd128(plan, u)?;
            }
        }
        Ok(())
    }
}

#[test]
fn test_execute() {
    commonware_invariants::minifuzz::test(|u| Plan::Execute.run(u));
}

#[cfg(test)]
fn test_native(plan: Plan) {
    if expected_backend() == SCALAR {
        return;
    }
    commonware_invariants::minifuzz::test(|u| plan.run(u));
}

macro_rules! memory_test {
    ($name:ident, $plan:ident) => {
        #[test]
        fn $name() {
            test_native(Plan::$plan);
        }
    };
}
memory_test!(test_load, Load);
memory_test!(test_store, Store);
memory_test!(test_splat, Splat);
memory_test!(test_add, Add);

#[cfg_attr(not(panic = "unwind"), ignore)]
#[test]
fn test_short_memory() {
    test_native(Plan::ShortMemory);
}

#[cfg(not(miri))]
#[test]
fn test_common() {
    test_native(Plan::Common);
}

#[cfg(not(miri))]
#[test]
fn test_profile() {
    test_native(Plan::Profile);
}

#[test]
fn test_selected_profile() {
    let mut output = [0; 8];
    let selected = dispatch(Child(&mut output));
    assert_eq!(selected, expected_backend());
    assert_eq!(output, [1; 8]);
    std::eprintln!("instruction differential backend: {selected:?}");
    if let Ok(expected) = std::env::var("COMMONWARE_SIMD_EXPECT_BACKEND")
        && !expected.is_empty()
    {
        let backend = match expected.as_str() {
            "scalar" => SCALAR,
            "x86_v3" => (Path::Portable, 4),
            "x86_v4c" => (Path::X86V4C, 8),
            "neon" => (Path::Neon, 2),
            "arm_v9" => (Path::ArmV9, 2),
            "wasm_simd128" => (Path::Portable, 2),
            _ => panic!("unknown expected SIMD backend: {expected}"),
        };
        assert_eq!(selected, backend, "unexpected SIMD dispatch backend");
    }
    if selected == SCALAR {
        for plan in [
            Plan::Load,
            Plan::Store,
            Plan::Splat,
            Plan::Add,
            Plan::ShortMemory,
            #[cfg(not(miri))]
            Plan::Common,
            #[cfg(not(miri))]
            Plan::Profile,
        ] {
            for input in [&[][..], &[1; 32][..]] {
                let mut u = Unstructured::new(input);
                plan.run(&mut u).unwrap();
                assert_eq!(u.len(), input.len());
            }
        }
    }
}
