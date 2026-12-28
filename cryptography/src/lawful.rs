//! The hash model that lawful modules across the workspace state their laws over.
//!
//! A law about code that hashes assumes nothing about the hash: it holds for every [`Hash`](environment::Hash)
//! whose functions return, or exhibits a [`Collision`](environment::Collision). Each crate whose
//! lawful module uses it reaches it at the same path, `crate::lawful_hash`.
//!
//! The module holds no laws of its own, only the [`environment`] the laws of other lawful
//! modules run on.

#[path = "lawful/environment.rs"]
pub mod environment;
