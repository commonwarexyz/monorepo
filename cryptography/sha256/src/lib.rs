//! SHA-256 block compression (FIPS 180-4) for independent messages.
//!
//! Each call advances every state by one 64-byte block. Supply message words in big-endian
//! order and include any padding and length field in the blocks. Start each message with [IV].
//!
//! [compress_many] and [compress_many_x86_v4c] group the same word of each message in a vector.
//! [compress_neon] and [compress_sha_ni] group consecutive words of one message in a register.
//!
//! ```text
//!                     register 0          register 1
//!    compress_many    A0 A1 A2 A3 ...     B0 B1 B2 B3 ...
//!    hardware SHA     A0 B0 C0 D0         E0 F0 G0 H0
//! ```
//!
//! Select the compressor once per batch inside the backend's target-feature scope. When passing
//! it to a generic loop, use an `#[inline(always)]` closure so the rounds retain those features.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    mod compress;
    pub use compress::{IV, compress_many, compress_many_x86_v4c, compress_neon, compress_sha_ni};
});
