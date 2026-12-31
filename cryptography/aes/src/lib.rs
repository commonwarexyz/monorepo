//! Constant-time AES-128/192/256 (FIPS 197) and extended-block Rijndael-192/256 encryption.
//!
//! AES key expansion, encryption and tweaked CTR batches use VAES on `x86v4c` and the Arm AES
//! instructions on NEON and Armv9 through `commonware-simd`. Extended-block Rijndael and the AES
//! fallback use a table-free bitsliced implementation.
//!
//! Cipher objects erase their round keys on drop. They hold the keys inline, so moving one leaves a
//! copy behind. Keep a cipher with a secret key in a `commonware_cryptography::Secret`, which moves
//! as a pointer. Batch operations clear the buffers that gather keys and store reusable schedules.
//! Registers and compiler-generated copies may retain key material.
//!
//! # Two counter blocks per key
//!
//! A 32-byte output needs two AES counter blocks under one key. In a full batch, the hardware
//! kernels feed each round key to both blocks as soon as the key schedule produces it. This avoids
//! storing the full schedule.
//!
//! ```text
//! block 0 ----> [K0] --> [K1] --> ... --> [KR] --> bytes 0..16
//!                 ^        ^                ^
//!                 |        |                |
//! stream key -> [       key expansion        ]
//!                 |        |                |
//!                 v        v                v
//! block 1 ----> [K0] --> [K1] --> ... --> [KR] --> bytes 16..32
//! ```
//!
//! `TweakedCtr` supplies the first counter block for each stream. The second increments the first
//! four bytes as a little-endian `u32` with wrapping. Both blocks use the initial key `K0` and one
//! key for each of the `R` rounds.
//!
//! VAES processes eight streams in two groups of four. Arm processes four streams at a time. Longer
//! outputs and partial groups use a stored schedule so later blocks can reuse it.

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
