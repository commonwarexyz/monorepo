//! Cross-profile equivalence of `Operation<S>` over the emulated `Simd` backends.

#![cfg_attr(lawful, allow(dead_code))]

#[path = "formal/claims.rs"]
pub(crate) mod claims;
#[cfg(test)]
#[path = "formal/tests.rs"]
mod tests;
