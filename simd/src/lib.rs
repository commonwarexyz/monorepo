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
    pub use core::{ArmV9, ClMul, X86V4C, Neon, Operation, Simd};
    mod dispatch;
    pub use dispatch::dispatch;
    pub mod emulated;
    pub mod native;
});

commonware_macros::stability_scope!(ALPHA {
    mod consistency;
    pub use consistency::check_consistent;
    pub use dispatch::test_dispatch;
    #[cfg(any(test, feature = "fuzz"))]
    pub mod fuzz;
});
