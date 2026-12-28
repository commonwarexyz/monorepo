//! Cross-profile equivalence of `Operation<S>` over the emulated `Simd` backends.

#![cfg_attr(lawful, allow(dead_code))]

#[path = "lawful/laws.rs"]
pub(crate) mod laws;
#[cfg(test)]
#[path = "lawful/tests.rs"]
mod tests;
