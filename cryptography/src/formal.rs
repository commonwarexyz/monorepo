//! The hash model that formal modules across the workspace state their claims over.
//!
//! A claim about code that hashes assumes nothing about the hash: it holds for every [`Hash`](environment::Hash)
//! whose functions return, or exhibits a [`Collision`](environment::Collision). Each crate whose
//! formal module uses it reaches it at the same path, `crate::formal_hash`.
//!
//! The module holds no claims of its own, only the [`environment`] the claims of other formal
//! modules run on.

#[path = "formal/environment.rs"]
pub mod environment;
