//! Operations on one request, its completion choices and the remaining requests.
//! Lean supplies the disk type and operations from PR 6129.

pub(crate) trait Completion<Disk> {
    fn well_formed(&self, disk: &Disk) -> bool;

    /// A successful open cannot give an outstanding write or resize a new handle.
    fn stays_within(&self, disk: &Disk) -> bool;

    /// Return the disk after completion, including a failed completion.
    fn complete(&self, disk: &Disk) -> Disk;

    /// Include this request alongside the others exactly when it is pending.
    fn crash_state(&self, disk: &Disk, pending: bool, candidate: &Disk) -> bool;
}
