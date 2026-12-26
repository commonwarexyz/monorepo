#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(test)]
extern crate std;

commonware_macros::stability_scope!(BETA {
    mod core;
    pub use core::{ArmV9, ClMul, Neon, Operation, Simd, X86V4C};
    #[cfg(not(lawful))]
    mod dispatch;
    #[cfg(not(lawful))]
    pub use dispatch::dispatch;
    /// `Simd::execute`, which Aeneas rejects in `Simd`: the trait and `Operation` would name each other.
    #[cfg(lawful)]
    pub trait Execute: Simd {
        fn execute<O: Operation<Self>>(self, operation: O) -> O::Output {
            operation.portable(self)
        }
    }
    #[cfg(lawful)]
    impl<S: Simd> Execute for S {}
    #[cfg(lawful)]
    #[inline]
    pub fn dispatch<O: Operation<emulated::EmulatedScalar>>(operation: O) -> O::Output {
        operation.portable(emulated::EmulatedScalar)
    }
    pub mod emulated;
    #[cfg(not(lawful))]
    pub mod native;
});

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(lawful))]
    mod consistency;
    pub mod transpose;
    #[cfg(not(lawful))]
    pub use consistency::{check_consistent, check_dispatch};
    #[cfg(not(lawful))]
    pub use dispatch::test_dispatch;
    #[cfg(any(test, feature = "fuzz"))]
    pub mod fuzz;
});

#[cfg(any(test, lawful))]
mod formal;
