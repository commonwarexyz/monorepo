//! What the claims run on: the [`rules`] of the scheme, a model of production's over the trait
//! `Backend`; the [`model`] of that trait, which holds the assumptions; [`production`]'s hasher and
//! Merkle tree as an instance of it; and the [`harness`] that runs the rules for the claims.

#[path = "environment/harness.rs"]
pub(crate) mod harness;
#[path = "environment/model.rs"]
pub(crate) mod model;
#[path = "environment/production.rs"]
pub(crate) mod production;
#[path = "environment/rules.rs"]
pub(crate) mod rules;
