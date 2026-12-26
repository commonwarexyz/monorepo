//! Production's MMB as a family of the claims about Merkle proofs. It is not extracted: the claims of
//! this module say that it meets the assumptions.

use super::super::{super::Family, claims::terms};
use crate::merkle::{Location, Position, formal::environment::model::family::AssumedFamily};

impl AssumedFamily for Family {
    fn splits(position: Position<Self>, height: u32) -> bool {
        terms::splits(position, height)
    }

    fn node(start: Location<Self>, height: u32) -> Option<Position<Self>> {
        terms::node(start, height)
    }
}
