//! What the claims quantify over.

/// The input of `peaks_split`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PeaksSplit {
    /// A leaf count.
    pub leaves: u64,
    /// The index of a peak at that leaf count.
    pub index: usize,
}

/// The input of `children_split`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChildrenSplit {
    /// The position of a node.
    pub position: u64,
    /// The height of that node.
    pub height: u32,
}

/// The input of `peaks_tile`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PeaksTile {
    /// A leaf count.
    pub leaves: u64,
}

/// The input of `children_halve`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChildrenHalve {
    /// The location of the first leaf of a node.
    pub start: u64,
    /// The height of that node.
    pub height: u32,
}

/// The input of `nodes_differ`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct NodesDiffer {
    /// The location of the first leaf of a node.
    pub a: u64,
    /// The height of that node.
    pub height_a: u32,
    /// The location of the first leaf of another node.
    pub b: u64,
    /// The height of that node.
    pub height_b: u32,
}
