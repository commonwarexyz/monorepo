//! Runs the public encoders and decoders of both rates on shards of bytes, and reads the elements
//! of a shard. It adds no assumption.

// Aeneas extracts a `match` and `%` as they are written, which the proofs follow.
#![allow(
    clippy::manual_is_multiple_of,
    clippy::manual_map,
    clippy::option_if_let_else
)]

use super::super::super::{
    DecoderResult, EncoderResult,
    engine::{GfElement, SHARD_CHUNK_BYTES, Scalar},
    rate::{
        HighRateDecoder, HighRateEncoder, LowRateDecoder, LowRateEncoder, RateDecoder as _,
        RateEncoder as _,
    },
};
use commonware_utils::MAX_ALLOCATION_BYTES;

/// What a decoder returned.
pub enum Decoded {
    /// A call returned an error.
    Error,
    /// Every original was received: there is nothing to restore.
    Complete,
    /// What the result holds for each original: the shard, if it was restored.
    Restored(Vec<Option<Vec<u8>>>),
}

/// Element `k` of a shard. A shard is a sequence of chunks of `SHARD_CHUNK_BYTES` bytes, the low
/// bytes of the elements of the chunk followed by their high bytes. The last chunk may be shorter.
pub fn shard_element(shard: &[u8], k: usize) -> GfElement {
    let start = k / (SHARD_CHUNK_BYTES / 2) * SHARD_CHUNK_BYTES;
    let i = k % (SHARD_CHUNK_BYTES / 2);
    let left = shard.len() - start;
    let half = if left < SHARD_CHUNK_BYTES {
        left / 2
    } else {
        SHARD_CHUNK_BYTES / 2
    };
    let low = shard[start + i];
    let high = shard[start + half + i];
    low as GfElement | ((high as GfElement) << 8)
}

/// Element `k` of every shard, then zeros up to `count` elements.
pub fn shard_elements(shards: &[Vec<u8>], k: usize, count: usize) -> Vec<GfElement> {
    let mut elements = Vec::new();
    let mut i = 0;
    while i < count {
        if i < shards.len() {
            elements.push(shard_element(&shards[i], k));
        } else {
            elements.push(0);
        }
        i += 1;
    }
    elements
}

/// Whether a codec accepts shards of `shard_bytes` bytes, of which it allocates `work_count`.
pub fn shard_size_fits(work_count: usize, shard_bytes: usize) -> bool {
    shard_bytes > 0
        && shard_bytes % 2 == 0
        && shard_bytes.div_ceil(SHARD_CHUNK_BYTES)
            <= MAX_ALLOCATION_BYTES / SHARD_CHUNK_BYTES / work_count
}

/// Whether every shard has `shard_bytes` bytes.
pub fn all_of_size(shards: &[Vec<u8>], shard_bytes: usize) -> bool {
    let mut i = 0;
    while i < shards.len() {
        if shards[i].len() != shard_bytes {
            return false;
        }
        i += 1;
    }
    true
}

/// The number of `true` entries.
pub fn count_received(received: &[bool]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < received.len() {
        if received[i] {
            count += 1;
        }
        i += 1;
    }
    count
}

/// A copy of recovery shard `i`.
fn recovery_shard(result: &EncoderResult<'_>, i: usize) -> Option<Vec<u8>> {
    match result.recovery(i) {
        Some(shard) => Some(shard.to_vec()),
        None => None,
    }
}

/// Copies the recovery shards out of the result. `None` if one is missing.
fn recovery_shards(result: &mut EncoderResult<'_>, recovery_count: usize) -> Option<Vec<Vec<u8>>> {
    let mut shards = Vec::new();
    let mut i = 0;
    while i < recovery_count {
        if let Some(shard) = recovery_shard(result, i) {
            shards.push(shard);
        }
        i += 1;
    }
    if shards.len() == recovery_count {
        Some(shards)
    } else {
        None
    }
}

/// A copy of original `i`, if it was restored.
fn restored_original(result: &DecoderResult<'_>, i: usize) -> Option<Vec<u8>> {
    match result.original(i) {
        Some(shard) => Some(shard.to_vec()),
        None => None,
    }
}

/// Copies what the result holds for each original.
fn restored_originals(
    result: &mut DecoderResult<'_>,
    original_count: usize,
) -> Vec<Option<Vec<u8>>> {
    let mut shards = Vec::new();
    let mut i = 0;
    while i < original_count {
        shards.push(restored_original(result, i));
        i += 1;
    }
    shards
}

/// Runs `HighRateEncoder` with the `Scalar` engine on `originals` and returns its recovery shards,
/// or `None` if a call returned an error.
pub fn encode_high_shards(
    originals: &[Vec<u8>],
    recovery_count: usize,
    shard_bytes: usize,
) -> Option<Vec<Vec<u8>>> {
    let encoder = HighRateEncoder::new(
        originals.len(),
        recovery_count,
        shard_bytes,
        Scalar::new(),
        None,
    );
    match encoder {
        Err(_) => None,
        Ok(mut encoder) => {
            if !add_originals_high(&mut encoder, originals) {
                None
            } else {
                match encoder.encode() {
                    Err(_) => None,
                    Ok(mut result) => recovery_shards(&mut result, recovery_count),
                }
            }
        }
    }
}

/// Adds every original. Returns whether each call succeeded.
fn add_originals_high(encoder: &mut HighRateEncoder<Scalar>, originals: &[Vec<u8>]) -> bool {
    let mut ok = true;
    let mut i = 0;
    while i < originals.len() {
        ok = ok && encoder.add_original_shard(originals[i].as_slice()).is_ok();
        i += 1;
    }
    ok
}

/// Runs `HighRateDecoder` with the `Scalar` engine on the shards that `received` marks: entry
/// `i` is for original `i`, and entry `originals.len() + i` for recovery shard `i`.
pub fn decode_high_shards(
    originals: &[Vec<u8>],
    recovery: &[Vec<u8>],
    shard_bytes: usize,
    received: &[bool],
    compute_recovery: bool,
) -> Decoded {
    let decoder = HighRateDecoder::new(
        originals.len(),
        recovery.len(),
        shard_bytes,
        Scalar::new(),
        None,
    );
    match decoder {
        Err(_) => Decoded::Error,
        Ok(mut decoder) => {
            if !add_received_high(&mut decoder, originals, recovery, received) {
                Decoded::Error
            } else {
                match decoder.decode(compute_recovery) {
                    Err(_) => Decoded::Error,
                    Ok(None) => Decoded::Complete,
                    Ok(Some(mut result)) => {
                        Decoded::Restored(restored_originals(&mut result, originals.len()))
                    }
                }
            }
        }
    }
}

/// Adds the shards that `received` marks. Returns whether each call succeeded.
fn add_received_high(
    decoder: &mut HighRateDecoder<Scalar>,
    originals: &[Vec<u8>],
    recovery: &[Vec<u8>],
    received: &[bool],
) -> bool {
    let mut ok = true;
    let mut i = 0;
    while i < originals.len() {
        if received[i] {
            ok = ok
                && decoder
                    .add_original_shard(i, originals[i].as_slice())
                    .is_ok();
        }
        i += 1;
    }
    let mut j = 0;
    while j < recovery.len() {
        if received[originals.len() + j] {
            ok = ok
                && decoder
                    .add_recovery_shard(j, recovery[j].as_slice())
                    .is_ok();
        }
        j += 1;
    }
    ok
}

/// Runs `LowRateEncoder` with the `Scalar` engine on `originals` and returns its recovery shards,
/// or `None` if a call returned an error.
pub fn encode_low_shards(
    originals: &[Vec<u8>],
    recovery_count: usize,
    shard_bytes: usize,
) -> Option<Vec<Vec<u8>>> {
    let encoder = LowRateEncoder::new(
        originals.len(),
        recovery_count,
        shard_bytes,
        Scalar::new(),
        None,
    );
    match encoder {
        Err(_) => None,
        Ok(mut encoder) => {
            if !add_originals_low(&mut encoder, originals) {
                None
            } else {
                match encoder.encode() {
                    Err(_) => None,
                    Ok(mut result) => recovery_shards(&mut result, recovery_count),
                }
            }
        }
    }
}

/// Adds every original. Returns whether each call succeeded.
fn add_originals_low(encoder: &mut LowRateEncoder<Scalar>, originals: &[Vec<u8>]) -> bool {
    let mut ok = true;
    let mut i = 0;
    while i < originals.len() {
        ok = ok && encoder.add_original_shard(originals[i].as_slice()).is_ok();
        i += 1;
    }
    ok
}

/// Runs `LowRateDecoder` with the `Scalar` engine on the shards that `received` marks: entry
/// `i` is for original `i`, and entry `originals.len() + i` for recovery shard `i`.
pub fn decode_low_shards(
    originals: &[Vec<u8>],
    recovery: &[Vec<u8>],
    shard_bytes: usize,
    received: &[bool],
    compute_recovery: bool,
) -> Decoded {
    let decoder = LowRateDecoder::new(
        originals.len(),
        recovery.len(),
        shard_bytes,
        Scalar::new(),
        None,
    );
    match decoder {
        Err(_) => Decoded::Error,
        Ok(mut decoder) => {
            if !add_received_low(&mut decoder, originals, recovery, received) {
                Decoded::Error
            } else {
                match decoder.decode(compute_recovery) {
                    Err(_) => Decoded::Error,
                    Ok(None) => Decoded::Complete,
                    Ok(Some(mut result)) => {
                        Decoded::Restored(restored_originals(&mut result, originals.len()))
                    }
                }
            }
        }
    }
}

/// Adds the shards that `received` marks. Returns whether each call succeeded.
fn add_received_low(
    decoder: &mut LowRateDecoder<Scalar>,
    originals: &[Vec<u8>],
    recovery: &[Vec<u8>],
    received: &[bool],
) -> bool {
    let mut ok = true;
    let mut i = 0;
    while i < originals.len() {
        if received[i] {
            ok = ok
                && decoder
                    .add_original_shard(i, originals[i].as_slice())
                    .is_ok();
        }
        i += 1;
    }
    let mut j = 0;
    while j < recovery.len() {
        if received[originals.len() + j] {
            ok = ok
                && decoder
                    .add_recovery_shard(j, recovery[j].as_slice())
                    .is_ok();
        }
        j += 1;
    }
    ok
}
