//! What the laws of [`super::laws`] run on: the honest structure they compare production
//! with ([`model`]), the reconstruction of a root that they are stated in ([`proof`]) and the searches
//! that find the collisions they report ([`extract`]).

#[path = "environment/extract.rs"]
pub(crate) mod extract;
#[path = "environment/model.rs"]
pub(crate) mod model;
#[path = "environment/proof.rs"]
pub(crate) mod proof;
