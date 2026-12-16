//! SHA-256 (FIPS 180-4) for messages, Merkle nodes and independent batches.
//!
//! [hash] and [hash_parts] hash a single message. [hash_pair_parts] and [hash_many] interleave
//! independent messages on one thread. Use [Hasher] when the input arrives in pieces.
//!
//! A message must fit the 64-bit length field, which counts bits. The hashing APIs panic
//! if a message reaches 2^61 bytes.
//!
//! ```
//! use commonware_cryptography_sha256::{hash, hash_many, hash_parts, Hasher};
//!
//! let mut h = Hasher::new();
//! h.update(b"ab").update(b"c");
//! assert_eq!(h.finalize(), hash_parts(&[b"a", b"bc"]));
//!
//! let mut out = [[0; 32]; 2];
//! hash_many(&[b"abc", b"xyz"], &mut out);
//! assert_eq!(out, [hash(b"abc"), hash(b"xyz")]);
//! ```
//!
//! # Block compression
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
    mod batch;
    mod compress;
    mod message;
    mod stream;

    pub use batch::hash_many;
    pub use compress::{IV, compress_many, compress_many_x86_v4c, compress_neon, compress_sha_ni};
    pub use message::{hash, hash_pair_parts, hash_parts};
    pub use stream::Hasher;

    #[inline]
    fn check_length(bytes: u64) {
        assert!(bytes <= u64::MAX / 8, "SHA-256 bit length exceeds u64");
    }
});
