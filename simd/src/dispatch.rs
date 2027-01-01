//! Backend selection at the outer operation boundary.

commonware_macros::stability_scope!(ALPHA, cfg(all(target_arch = "wasm32", target_feature = "simd128")) {
    use crate::native::NativeWasmSimd128;
});
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use crate::native::{NativeArmV9, NativeNeon};
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use crate::native::{NativeX86V3, NativeX86V4C};
use crate::{Operation, Simd, emulated::EmulatedScalar};

/// Executes an operation once using the portable scalar backend on any host.
///
/// This provides a deterministic backend for consumer tests without CPU feature
/// detection. Child operations preserve the scalar backend selection. Specialized
/// instruction profiles are not exercised; use [`crate::check_consistent`] to
/// compare results across emulated profiles.
///
/// # Examples
///
/// ```
/// use commonware_simd::{Operation, Simd, test_dispatch};
///
/// struct Add(u64, u64);
/// impl<S: Simd> Operation<S> for Add {
///     type Output = u64;
///
///     fn portable(self, simd: S) -> u64 {
///         let sum = simd.u64_add(simd.u64_splat(self.0), simd.u64_splat(self.1));
///         simd.u64_extract::<0>(sum)
///     }
/// }
///
/// assert_eq!(test_dispatch(Add(u64::MAX, 1)), 0);
/// ```
#[cfg(any(test, feature = "test-utils"))]
#[commonware_macros::stability(ALPHA)]
#[inline]
pub fn test_dispatch<O, R>(operation: O) -> R
where
    O: Operation<EmulatedScalar, Output = R>,
{
    EmulatedScalar.execute(operation)
}

macro_rules! dispatch {
    (@fn [$($mode:tt)*] ($($native:ident),*)) => {
        /// Executes an operation using the best available backend.
        ///
        /// The operation must implement each candidate backend with the same output type.
        /// Normalize backend-specific registers inside the operation before dispatching.
        ///
        /// Dispatch tries the backends from left to right.
        ///
        /// ```text
        /// x86-64              x86v4c -> x86-64-v3 -> scalar
        /// AArch64             Armv9  -> NEON      -> scalar
        /// wasm32 (+simd128)   SIMD128
        /// other                                      scalar
        /// ```
        ///
        /// The x86-64-v3 backend runs [`Operation::portable`] with 256-bit vectors.
        /// It requires AVX2, SSE4.2, and PCLMULQDQ.
        ///
        /// On `wasm32`, a build with `simd128` always selects the WebAssembly SIMD128
        /// backend, which runs [`Operation::portable`] with 128-bit vectors.
        ///
        /// With `std`, x86-64 and AArch64 check CPU features at runtime. Otherwise they
        /// use the features enabled at compile time. Child operations that use the same
        /// token run on the same backend.
        ///
        /// # Examples
        ///
        /// ```
        /// use commonware_simd::{dispatch, Operation, Simd};
        ///
        /// struct Add(u64, u64);
        ///
        /// impl<S: Simd> Operation<S> for Add {
        ///     type Output = u64;
        ///
        ///     fn portable(self, simd: S) -> u64 {
        ///         let sum = simd.u64_add(simd.u64_splat(self.0), simd.u64_splat(self.1));
        ///         let mut output = vec![0; S::U64_LANES];
        ///         simd.u64_store(sum, &mut output);
        ///         output[0]
        ///     }
        /// }
        ///
        /// assert_eq!(dispatch(Add(u64::MAX, 1)), 0);
        /// ```
        #[inline]
        pub fn dispatch<O, R>(operation: O) -> R
        where
            O: Operation<EmulatedScalar, Output = R>
                $(+ Operation<$native, Output = R>)*,
        {
            dispatch!(@body $($mode)*, operation)
        }
    };
    // The body receives `operation` from `@fn` so it names the function parameter.
    (@body compile_time $native:ident, $operation:ident) => {
        $native::new().execute($operation)
    };
    (@body runtime [$($native:ident),*], $operation:ident) => {{
        $(
            // Cache both outcomes so later calls can skip the individual feature checks.
            #[cfg(feature = "std")]
            let token = {
                static TOKEN: std::sync::OnceLock<Option<$native>> = std::sync::OnceLock::new();
                *TOKEN.get_or_init($native::new)
            };
            #[cfg(not(feature = "std"))]
            let token = $native::new();

            if let Some(simd) = token {
                return simd.execute($operation);
            }
        )*
        EmulatedScalar.execute($operation)
    }};
    (compile_time $native:ident) => {
        dispatch!(@fn [compile_time $native] ($native));
    };
    ($($native:ident),* $(,)?) => {
        dispatch!(@fn [runtime [$($native),*]] ($($native),*));
    };
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
dispatch!(NativeX86V4C, NativeX86V3);
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
dispatch!(NativeArmV9, NativeNeon);
commonware_macros::stability_scope!(ALPHA, cfg(all(target_arch = "wasm32", target_feature = "simd128")) {
    dispatch!(compile_time NativeWasmSimd128);
});
#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon"),
    all(
        target_arch = "wasm32",
        target_feature = "simd128",
        not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED,
        ))
    )
)))]
dispatch!();
