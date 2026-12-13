//! Runtime backend selection at the outer operation boundary.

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
#[commonware_macros::stability(ALPHA)]
#[inline]
pub fn test_dispatch<O, R>(operation: O) -> R
where
    O: Operation<EmulatedScalar, Output = R>,
{
    EmulatedScalar.execute(operation)
}

macro_rules! dispatch {
    ($($native:ident),* $(,)?) => {
        /// Executes an operation using the best available backend.
        ///
        /// The operation must implement each candidate backend with the same output type.
        /// Normalize backend-specific registers inside the operation before dispatching.
        ///
        /// On x86-64, selects native x86v4c on supported CPUs and otherwise native x86-64-v3
        /// with AVX2, SSE4.2, and PCLMULQDQ. The x86-64-v3 backend executes
        /// [`Operation::portable`] with 256-bit vectors. On AArch64, selects Armv9 or NEON
        /// on supported CPUs. Every other case uses the portable scalar backend.
        ///
        /// With `std`, feature detection happens at this boundary. Without it, only
        /// compile-time CPU features permit native construction. Child operations executed
        /// with the supplied token preserve its backend selection.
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
            $(
                // A profile requires several feature bits. Cache the checked token so
                // short operations pay for one lookup per profile.
                #[cfg(feature = "std")]
                let token = {
                    static TOKEN: std::sync::OnceLock<Option<$native>> = std::sync::OnceLock::new();
                    *TOKEN.get_or_init($native::new)
                };
                #[cfg(not(feature = "std"))]
                let token = $native::new();

                if let Some(simd) = token {
                    return simd.execute(operation);
                }
            )*
            EmulatedScalar.execute(operation)
        }
    };
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
dispatch!(NativeX86V4C, NativeX86V3);
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
dispatch!(NativeArmV9, NativeNeon);
#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
)))]
dispatch!();
