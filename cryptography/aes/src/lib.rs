//! Constant-time AES-128/192/256 (FIPS 197) and extended-block Rijndael-192/256 encryption.
//!
//! AES-128/192/256 encryption and tweaked AES-CTR batches are accelerated with 4-way VAES on
//! `x86v4c` via `commonware-simd`. All other targets (and extended-block Rijndael-192/256) run a
//! table-free bitsliced constant-time portable implementation.
//!
//! Cipher round-key schedules implement `ZeroizeOnDrop` and batch staging buffers are scrubbed on
//! return on a best-effort basis. Register contents and compiler stack spills are not guaranteed
//! to be erased.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_mod!(ALPHA, mod cipher);
commonware_macros::stability_mod!(ALPHA, pub mod rijndael);
commonware_macros::stability_mod!(ALPHA, mod simd);

commonware_macros::stability_scope!(ALPHA {
    pub use cipher::{
        AES_ROUNDS_128, AES_ROUNDS_192, AES_ROUNDS_256, Aes128, Aes192, Aes256, BLOCK_SIZE, RCON,
    };
    pub use simd::{
        TweakedCtr, ctr_le32_tweaked_batch_128, ctr_le32_tweaked_batch_192,
        ctr_le32_tweaked_batch_256,
    };
});
