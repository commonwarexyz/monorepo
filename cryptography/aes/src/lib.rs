//! Constant-time AES-128/192/256 (FIPS 197) and extended-block Rijndael-192/256 encryption.
//!
//! AES key expansion, encryption and tweaked CTR batches use VAES on `x86v4c` and
//! the Arm AES instructions on NEON and Armv9 through `commonware-simd`. Extended-block
//! Rijndael and the AES fallback use a table-free bitsliced implementation.
//!
//! Cipher objects erase their round keys on drop. Batch operations clear the byte buffers
//! used to gather keys and any schedules retained for reuse. Erasure is best effort.
//! Registers and compiler-generated copies may retain key material.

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
