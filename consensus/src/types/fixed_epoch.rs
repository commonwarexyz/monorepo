//! Shared arithmetic for the fixed epoch strategy.

/// Returns the inclusive bounds of a fixed epoch whose last height fits in a u64.
/// The caller supplies the fixed strategy's length, which exceeds one.
pub(crate) fn bounds(length: u64, epoch: u64) -> Option<(u64, u64)> {
    let Some(first) = epoch.checked_mul(length) else {
        return None;
    };
    let Some(last) = first.checked_add(length - 1) else {
        return None;
    };
    Some((first, last))
}

/// Returns the epoch and inclusive bounds for a height supported by the strategy.
pub(crate) fn containing(length: u64, height: u64) -> Option<(u64, u64, u64)> {
    let epoch = height / length;
    let Some((first, last)) = bounds(length, epoch) else {
        return None;
    };
    Some((epoch, first, last))
}
