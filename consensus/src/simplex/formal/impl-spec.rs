//! Executable obligations for applications that admit Simplex certificates.

/// A successful admission must bind the certificate to the epoch looked up
/// for the independently supplied block height. Rejections impose no obligation.
pub fn admission_binds_epoch(
    accepted: bool,
    block_epoch: Option<u64>,
    certificate_epoch: u64,
) -> bool {
    !accepted || matches!(block_epoch, Some(epoch) if epoch == certificate_epoch)
}

/// For a configured fixed epoch strategy, any admission satisfying the
/// implementor obligation assigns an accepted certificate to the height's quotient.
pub fn accepted_certificate_epoch(
    length: u64,
    height: u64,
    certificate_epoch: u64,
    accepted: bool,
) -> bool {
    if length <= 1 {
        return true;
    }
    let epoch = match crate::fixed_epoch::containing(length, height) {
        Some((epoch, _, _)) => Some(epoch),
        None => None,
    };
    !admission_binds_epoch(accepted, epoch, certificate_epoch)
        || !accepted
        || certificate_epoch == height / length
}
