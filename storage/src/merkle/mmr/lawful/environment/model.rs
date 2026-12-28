//! Production's MMR as a family of the laws about Merkle proofs. It is not extracted: the laws of
//! this module say that it meets the assumptions.

use super::super::{super::Family, laws::terms};
use crate::merkle::{Location, Position, lawful::environment::model::family::AssumedFamily};

impl AssumedFamily for Family {
    fn splits(position: Position<Self>, height: u32) -> bool {
        terms::splits(position, height)
    }

    fn node(start: Location<Self>, height: u32) -> Option<Position<Self>> {
        terms::node(start, height)
    }
}
