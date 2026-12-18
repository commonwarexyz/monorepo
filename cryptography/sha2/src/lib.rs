//! SHA-256 and SHA-512.
//!
//! The `platform` feature provides `Sha256` and `Sha512` with RustCrypto and specialized
//! batch kernels. Choose `native::Sha256` or `native::Sha512` for Commonware throughout.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(BETA {
    #[cfg(all(not(feature = "std"), any(feature = "platform", not(commonware_stability_BETA))))]
    extern crate alloc;

    pub mod sha256;
    #[cfg(feature = "platform")]
    pub use sha256::{CoreSha256, Sha256};
});

commonware_macros::stability_scope!(ALPHA {
    pub mod native;
    pub mod sha512;
    #[cfg(feature = "platform")]
    pub use sha512::{CoreSha512, Sha512};
});
