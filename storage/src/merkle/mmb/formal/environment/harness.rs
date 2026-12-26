//! The peaks of production's MMB.

use super::super::super::{Family, iterator::PeakIterator};
use crate::merkle::{Family as _, Position};

/// The peaks of production's MMB at `size`, as `mmb::Family::peaks` gives them. Its first line
/// converts `size` with `Location::try_from`, whose error type Aeneas can not translate for the MMB, so
/// this one repeats the conversion. The test `mmb_peaks_match` compares the two.
pub(crate) fn peaks(size: Position<Family>) -> PeakIterator {
    assert!(*size <= *Family::MAX_NODES, "size overflow");
    match Family::position_to_location(size) {
        Some(leaves) => PeakIterator::of_leaves_for_formal(leaves),
        None => panic!("not a size"),
    }
}
