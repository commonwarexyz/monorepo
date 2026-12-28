//! Executable lawful laws for `commonware-cryptography-crc`.
//!
//! Proves equivalence between the table-driven `portable` CRC-32C implementation
//! and the SIMD `full_words` kernel across all four non-scalar emulated SIMD backends.

#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;
