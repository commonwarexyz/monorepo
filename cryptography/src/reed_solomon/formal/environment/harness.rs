//! Copies and places elements for the claims, and picks the low-rate erasure locator's path.

use super::{
    super::super::engine::{GfElement, tables::ExpLog},
    model::{
        fwht::{convolve, new_log_walsh},
        rate::Flags,
        schedule::{
            DIRECT_EVALUATION_LIMIT, Received as _, indicator_low, locator_direct, negate_logs,
        },
    },
};

/// The elementwise XOR of `a` and `b`, which must be as long as `a`.
pub fn xor_elements_high(a: &[GfElement], b: &[GfElement]) -> Vec<GfElement> {
    let mut sum = Vec::new();
    let mut i = 0;
    while i < a.len() {
        sum.push(a[i] ^ b[i]);
        i += 1;
    }
    sum
}

/// Puts the received shards of a high-rate codeword where `DecoderWork` puts them: recovery
/// element `i` at position `i` and original `j` at position `chunk_size + j`, for the positions
/// that `received` marks. Every other element of `shards` stays as it is. The originals are the
/// first elements of `originals`, which may hold more.
pub fn place_received_high(
    mut shards: Vec<GfElement>,
    originals: &[GfElement],
    recovery: &[GfElement],
    received: &Flags,
    original_count: usize,
    recovery_count: usize,
    chunk_size: usize,
) -> Vec<GfElement> {
    let end = chunk_size + original_count;
    let mut i = 0;
    while i < end {
        if received.received(i) {
            if i < recovery_count {
                let value = recovery[i];
                shards[i] = value;
            } else if i >= chunk_size {
                let value = originals[i - chunk_size];
                shards[i] = value;
            }
        }
        i += 1;
    }
    shards
}

/// The elementwise XOR of `a` and `b`, which must be as long as `a`.
pub fn xor_elements_low(a: &[GfElement], b: &[GfElement]) -> Vec<GfElement> {
    let mut sum = Vec::new();
    let mut i = 0;
    while i < a.len() {
        sum.push(a[i] ^ b[i]);
        i += 1;
    }
    sum
}

/// Puts the received shards of a low-rate codeword where `DecoderWork` puts them: original
/// `j` at position `j` and recovery element `i` at position `chunk_size + i`, for the positions
/// that `received` marks. Every other element of `shards` stays as it is. The originals are the
/// first elements of `originals`, which may hold more.
pub fn place_received_low(
    mut shards: Vec<GfElement>,
    originals: &[GfElement],
    recovery: &[GfElement],
    received: &Flags,
    original_count: usize,
    recovery_count: usize,
    chunk_size: usize,
) -> Vec<GfElement> {
    let end = chunk_size + recovery_count;
    let mut i = 0;
    while i < end {
        if received.received(i) {
            if i < original_count {
                let value = originals[i];
                shards[i] = value;
            } else if i >= chunk_size {
                let value = recovery[i - chunk_size];
                shards[i] = value;
            }
        }
        i += 1;
    }
    shards
}

/// The logarithms of the low-rate erasure locator at the positions below the domain end
/// `chunk_size + recovery_count`, by the path that corresponds to the one `rate_low::with_erasures`
/// takes for that end: `locator_direct` up to `DIRECT_EVALUATION_LIMIT`, and above it
/// `indicator_low`, `convolve` with the kernel of `new_log_walsh` for `size` positions, and
/// `negate_logs`. The second path leaves `size` entries, of which
/// the decoder reads those below the end.
pub fn erasures_low(
    original_count: usize,
    recovery_count: usize,
    chunk_size: usize,
    size: usize,
    received: &Flags,
    tables: &ExpLog,
) -> Vec<GfElement> {
    let end = chunk_size + recovery_count;
    if end <= DIRECT_EVALUATION_LIMIT {
        let mut erasures = vec![0; end];
        locator_direct(&mut erasures, original_count, received, &tables.log);
        erasures
    } else {
        let kernel = new_log_walsh(size, &tables.log);
        let mut erasures = vec![0; size];
        let end = indicator_low(&mut erasures, original_count, recovery_count, received);
        convolve(&mut erasures, end, &kernel);
        negate_logs(&mut erasures, end);
        erasures
    }
}
