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
//! The checks do not see the stack, registers or memory that C code allocates.
//!
//! This crate holds only tests, for Linux. Miri cannot run them, because it does not provide
//! `/proc/self/mem`.

#![cfg(all(test, target_os = "linux", not(miri)))]

mod owners;
mod recorder;
mod residue;
mod secret;
