//! Keccak-f[1600], SHAKE, SHA3-256, SHA3-512 and Keccak-256.
//!
//! Use `native::Sha3_256` for the FIPS 202 domain and `native::Keccak256` for the original
//! Keccak domain. The `platform` feature also provides RustCrypto's `Keccak256`.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    pub mod native;
    pub mod sha3_256;
    pub use sha3_256::{CoreSha3_256, Sha3_256};
    pub mod keccak256;
    #[cfg(feature = "platform")]
    pub use keccak256::{CoreKeccak256, Keccak256};
});
