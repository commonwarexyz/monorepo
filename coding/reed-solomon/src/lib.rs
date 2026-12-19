//! Systematic Reed-Solomon erasure coding over GF(2^16) with [commonware_simd].
//!
//! A codeword starts with `k` original shards followed by `m` recovery shards. Any `k` distinct
//! shards of a valid codeword determine the rest. [Plan::supports] checks whether the padded
//! layout fits in 65536 field points.
//!
//! [Plan] works with or without `std`. It produces the same recovery bytes as
//! `commonware_cryptography::reed_solomon`. Callers must authenticate raw shards and bound
//! their size. Each 64-byte block holds 32 low bytes followed by 32 high bytes. A shorter
//! final block splits into equal halves in the same order.
//!
//! With the default `std` feature, `ReedSolomon<H>` implements `commonware_coding::Scheme`
//! for up to 65535 total shards, subject to the field limit. For the same counts and hasher,
//! it produces the same serialized shards, proofs and commitment as `commonware_coding::ReedSolomon`.
//!
//! # Example
//!
//! Recover a message from one original and one recovery shard. The SIMD SHA-256
//! implementation produces the same digests as `commonware_cryptography::Sha256`.
//!
//! ```
//! # #[cfg(feature = "std")]
//! # {
//! use commonware_coding::{Config, Scheme};
//! use commonware_coding_reed_solomon::ReedSolomon;
//! use commonware_cryptography_sha2::Sha256;
//! use commonware_parallel::Sequential;
//! use commonware_utils::NZU16;
//!
//! type Code = ReedSolomon<Sha256>;
//! let config = Config { minimum_shards: NZU16!(2), extra_shards: NZU16!(1) };
//! let (root, shards) = Code::encode(&config, &b"example"[..], &Sequential)?;
//! let received = [(1, &shards[1]), (2, &shards[2])];
//! let checked = Code::check_many(&config, &root, &received, &Sequential)
//!     .into_iter()
//!     .collect::<Result<Vec<_>, _>>()?;
//! assert_eq!(Code::decode(&config, &root, checked.iter(), &Sequential)?, b"example");
//! # }
//! # Ok::<(), commonware_coding_reed_solomon::Error>(())
//! ```
//!
//! # Stripes and working space
//!
//! The additive fast Fourier transform (FFT) follows the Leopard construction used by
//! `reed-solomon-simd`. Each symbol column is independent. The scheme can divide wide shards
//! into stripes and have workers write disjoint ranges of each recovery shard. For example,
//! two workers can split 64 KiB shards on a 64-byte chunk boundary.
//!
//! ```text
//!              worker 0   worker 1
//! original 0  [ 32 KiB  | 32 KiB  ]
//! original 1  [ 32 KiB  | 32 KiB  ]
//!                  |         |
//!                 FFT       FFT
//!                  |         |
//! recovery 0  [ 32 KiB  | 32 KiB  ]
//! ```
//!
//! Each encoded shard owns its payload, so a queued shard keeps only its own bytes alive.
//! Workers reuse a thread-local [Workspace] for the transform. Raw [Plan::apply] results
//! borrow the caller's workspace instead. Neither path securely erases scratch memory.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    mod field;
    mod plan;
    pub use plan::{Error, Plan, Workspace};
    #[cfg(feature = "std")]
    mod scheme;
    #[cfg(feature = "std")]
    pub use scheme::{CheckedShard, ReedSolomon, Shard};
    mod simd;
    #[cfg(test)]
    mod tests;
});
