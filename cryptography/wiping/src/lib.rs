//! Checks that memory holds no secret when it is freed.
//!
//! The allocator of the test binary copies every block that it frees. A case runs with several
//! secrets, and a byte of a freed block that changes with the secret holds part of it. The
//! comparison needs no list of the values that a type derives from its secret.
//!
//! ```text
//!     run a case     secret 0    secret 1    ...
//!     freed block    00 00 aa    00 00 aa         no secret
//!     freed block    00 7f aa    00 31 aa         the second byte holds part of it
//! ```
//!
//! Run the checks with `just test -p commonware-cryptography-wiping`. A failure names the size of
//! each block and how many of its bytes hold a secret. To cover a type, add it to
//! `src/owners.rs`.
//!
//! # Rules for a case
//!
//! - A case must free its blocks on its own thread. The log leaves out what other threads free, so
//!   work that a case gives to a thread pool goes unchecked.
//! - A case must free the same blocks with the same contents each time it runs with one secret, and
//!   only addresses may differ. Otherwise it fails as inconclusive. The order of a `HashMap` and
//!   randomness that does not come from the seed break this rule.
//! - The public list of a case may hold only encodings that the protocol publishes, and what anyone
//!   can compute from them.
//!
//! # Limits
//!
//! - The checks do not see the stack, registers or memory that C code allocates.
//! - The eight secrets are fixed. A path that none of them takes goes unchecked, and so does a byte
//!   that happens to be the same for all of them. For a secret flag the chance is 1 in 128.
//! - A word that differs between two runs with one secret counts as an address if its value is in
//!   the range of addresses.
//! - A public value excuses every byte that matches it for all eight secrets, wherever the byte is.
//!   A match does not prove that the byte is a copy of the public value. A public position excuses
//!   nothing unless it has five different values, so a secret byte with at most four values, such
//!   as a flag, never passes this way. A uniformly random secret byte matches a given position with
//!   a chance of at most 1 in 2^40.
//!
//! To rule out these chances for a field with few values, assert the exact contents of its block,
//! as `src/secret.rs` does.
//!
//! This crate holds only tests, for Linux. Miri cannot run them, because it does not provide
//! `/proc/self/mem`.

#![cfg(all(test, target_os = "linux", not(miri)))]

mod owners;
mod recorder;
mod residue;
mod secret;
