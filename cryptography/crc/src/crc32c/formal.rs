//! Executable formal claims for `commonware-cryptography-crc`.
//!
//! Proves equivalence between the table-driven `portable` CRC-32C implementation
//! and the SIMD `full_words` kernel across all four non-scalar emulated SIMD backends.

#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[cfg(test)]
#[path = "formal/tests.rs"]
mod tests;
