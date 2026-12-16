//! `Keccak-f[1600]`, SHAKE128, SHAKE256, SHA3-256 and SHA3-512 (FIPS 202).
//!
//! Use [hash] for SHA3-256 over one slice, [hash_parts] for a message in pieces, or
//! [Hasher] to take a digest while keeping the stream open. [hash_pair_parts] and
//! [hash_many] hash independent messages.
//!
//! ```
//! use commonware_cryptography_keccak::{Hasher, hash, hash_many, hash_parts};
//!
//! let mut state = Hasher::new();
//! state.update(b"ab").update(b"c");
//! assert_eq!(state.finalize(), hash_parts(&[b"a", b"bc"]));
//!
//! let mut out = [[0; 32]; 2];
//! hash_many(&[b"abc", b"xyz"], &mut out);
//! assert_eq!(out, [hash(b"abc"), hash(b"xyz")]);
//! ```
//!
//! # Permutation
//!
//! Word `x + 5 * y` holds lane `(x, y)` in little-endian byte order. In a batch,
//! each SIMD lane holds one independent state. The raw permutation takes no padding.
//!
//! ```text
//!                SIMD lane 0   SIMD lane 1   ...
//! vectors[0]     state 0[0]    state 1[0]
//! vectors[1]     state 0[1]    state 1[1]
//!     ...            ...           ...
//! vectors[24]    state 0[24]   state 1[24]
//! ```

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    mod permutation;
    mod sha3_256;
    mod sponge;

    pub use sha3_256::{Hasher, hash, hash_many, hash_pair_parts};
    pub use sponge::sha3_256 as hash_parts;
    pub use sponge::{Permute, SHAKE128, SHAKE256, Sha3, Shake, Squeeze, sha3_256, shake256};
    pub use permutation::{WORDS, permute, permute_hybrid, permute_many, permute_three};
});
