//! `Keccak-f[1600]`, SHAKE128, SHAKE256, SHA3-256 and SHA3-512 (FIPS 202).
//!
//! Use [hash] for SHA3-256 over one slice, [hash_parts] for a message in pieces, or
//! [Hasher] to take a digest while keeping the stream open. [hash_pair_parts] and
//! [hash_many] hash independent messages. For Ethereum's Keccak-256, use
//! [Hasher::finalize_keccak256] or [keccak256_many]. [Sha3_256] and [Keccak256]
//! implement [commonware_cryptography::Hasher].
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
//! # Transcripts
//!
//! [Sha3_256] and [Keccak256] implement [commonware_cryptography::transcript::Hasher]. Each uses
//! its own digest for summaries and SHAKE256 for labeled noise. The first byte selects the
//! operation. `parent` is the 32-byte summary and `packet` appends the length in the chosen
//! framing.
//!
//! ```text
//! new      0 | packet(namespace) | ...
//! resume   1 | parent            | ...
//! fork     2 | parent            | packet(label) | ...
//! noise    3 | parent            | packet(label)
//! ```
//!
//! ```
//! use commonware_cryptography::transcript::{Transcript, Version};
//! use commonware_cryptography_keccak::Sha3_256;
//!
//! let mut t = Transcript::<Sha3_256>::new(b"example", Version::V1);
//! t.commit(b"message".as_slice());
//! let resumed = Transcript::<Sha3_256>::resume(t.summarize(), Version::V1);
//! assert_ne!(t.summarize(), resumed.summarize());
//! ```
//!
//! # Batching SHA3-256 messages of different lengths
//!
//! `hash_many` advances a group together while every message has a full 136-byte block. Longer
//! messages then absorb any extra full blocks on their own. All messages need one last permutation,
//! even when the input ends exactly on a block boundary.
//!
//! ```text
//!                   together          alone           together
//! A  136 bytes    [   136   ] --------------------> [ pad only ] --> digest A
//! B  200 bytes    [   136   ] --------------------> [ 64 | pad ] --> digest B
//! C  280 bytes    [   136   ] ---> [   136   ] ---> [  8 | pad ] --> digest C
//! ```
//!
//! Each row has its own state. Only C needs the middle permutation. Padding each tail separately
//! lets all three share the final permutation and keeps the digests in input order. SHA3-256 uses
//! the FIPS 202 suffix `0x06`. Ethereum's Keccak-256 uses a different suffix.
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
//!
//! ## Three states on Armv9
//!
//! The Armv9 backend packs two independent states into 25 vectors. A third state can advance in
//! integer registers while the vector pipeline works on the first two. Corresponding words stay
//! together through all 24 rounds.
//!
//! ```text
//!                      word i, for i = 0 to 24     24 rounds
//! states A and B --->  [ A[i] | B[i] ]  ---------> vector ----> A', B'
//! state C ---------->    C[i]           ---------> scalar ----> C'
//! ```
//!
//! `permute_three` loads three adjacent columns from one array. `permute_hybrid` takes a vector
//! pair and a separate scalar state. Both return the three results in the original layout.
//!
//! Most vector words use the XAR instruction to combine the column correction with a rotation. For
//! one destination row, a separate XOR and shifts let other pipelines share the work. On AArch64
//! the scalar words stay rotated between rounds so XOR and bit-clear instructions can absorb
//! rotations of their operands.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    mod keccak256;
    mod permutation;
    mod scheme;
    mod sha3_256;
    mod sponge;

    pub use keccak256::Keccak256;
    pub use commonware_cryptography::sha3_256::Digest as Sha3_256Digest;
    pub use scheme::Sha3_256;
    pub use sha3_256::{Hasher, hash, hash_many, hash_pair_parts, keccak256_many};
    pub use sponge::sha3_256 as hash_parts;
    pub use sponge::{
        Permute, PublicSha3, SHAKE128, SHAKE256, Sha3, Shake, Sponge, SpongeReader, Squeeze,
        sha3_256, shake256,
    };
    pub use permutation::{WORDS, permute, permute_hybrid, permute_many, permute_three};
});
