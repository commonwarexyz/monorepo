//! BLAKE3 with a shared digest type for the platform and Commonware implementations.
//!
//! The `platform` feature provides `Blake3` using the `blake3` crate. Choose
//! `native::Blake3` for Commonware's scalar, SIMD and multithreaded hashing.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(BETA {
    #[cfg(all(not(feature = "std"), any(feature = "platform", not(commonware_stability_BETA))))]
    extern crate alloc;

    const DIGEST_LENGTH: usize = 32;

    commonware_cryptography_traits::define_digest!("BLAKE3", DIGEST_LENGTH, Blake3);
    #[cfg(feature = "platform")]
    mod platform;
    #[cfg(feature = "platform")]
    pub use platform::{Blake3, CoreBlake3};
    // The subtree scheduler is shared by both implementations.
    #[cfg(any(feature = "platform", not(commonware_stability_BETA)))]
    mod parallel;
});
commonware_macros::stability_mod!(ALPHA, pub mod native);
