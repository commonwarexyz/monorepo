//! Schedules of the high-rate and low-rate encoders and decoders.
//!
//! The functions say which shards of a work buffer are zeroed, transformed, combined and
//! scaled, and in which order. They reach the shards only through [`Work`], which [`super::rate`]
//! implements on one element per shard. They are a model of `rate_high.rs` and `rate_low.rs`, which
//! do not call them.
use super::super::super::super::engine::{GF_MODULUS, GF_ORDER, GfElement, tables::Log};

/// Largest decoding domain that [`locator_direct`] evaluates, bounding the quadratic
/// calculation and its stack storage.
pub(crate) const DIRECT_EVALUATION_LIMIT: usize = 32;

/// A work buffer of shards, addressed by shard index.
///
/// The transforms have the contract of `Engine::fft` and `Engine::ifft`.
pub(crate) trait Work {
    /// Number of shards.
    fn shard_count(&self) -> usize;

    /// Zeroes shards `start..end`.
    fn zero(&mut self, start: usize, end: usize);

    /// Zeroes shard `i`.
    fn clear(&mut self, i: usize);

    /// Multiplies every element of shard `i` by the element with logarithm `log_m`.
    fn mul(&mut self, i: usize, log_m: GfElement);

    /// `data[x..x + count] ^= data[y..y + count]`, for disjoint ranges.
    fn xor_within(&mut self, x: usize, y: usize, count: usize);

    /// Copies shards `src..src + count` to `dest..dest + count`.
    fn copy_within(&mut self, src: usize, dest: usize, count: usize);

    /// FFT of shards `pos..pos + size`, producing the first `truncated_size` outputs.
    fn fft(&mut self, pos: usize, size: usize, truncated_size: usize, skew_delta: usize);

    /// IFFT of shards `pos..pos + size`, whose inputs from `truncated_size` on are zero.
    fn ifft(&mut self, pos: usize, size: usize, truncated_size: usize, skew_delta: usize);

    /// Formal derivative of all shards.
    fn formal_derivative(&mut self);
}

/// The set of work positions that hold a received shard.
pub(crate) trait Received {
    /// Whether position `i` holds a received shard. Positions past the end do not.
    fn received(&self, i: usize) -> bool;
}

/// Smallest power of two that is at least `n`.
///
/// `n` must not exceed the largest power of two of `usize`.
pub(crate) const fn next_power_of_two(n: usize) -> usize {
    let mut power = 1;
    while power < n {
        power <<= 1;
    }
    power
}

/// Smallest multiple of `chunk_size` that is at least `count`. `chunk_size` must not be zero.
const fn next_multiple_of(count: usize, chunk_size: usize) -> usize {
    let last_count = count % chunk_size;
    if last_count == 0 {
        count
    } else {
        count - last_count + chunk_size
    }
}

/// Whether the high-rate schedules take the counts: both are at least one, and the recovery
/// chunk of `next_power_of_two(recovery_count)` points and the originals fit the field.
pub(crate) const fn high_supports(original_count: usize, recovery_count: usize) -> bool {
    original_count > 0
        && recovery_count > 0
        && original_count < GF_ORDER
        && recovery_count < GF_ORDER
        && next_power_of_two(recovery_count) + original_count <= GF_ORDER
}

/// Number of shards of the high-rate encoder's work buffer: `original_count` rounded up to a
/// multiple of the chunk size `next_power_of_two(recovery_count)`.
///
/// The counts must be supported ([`high_supports`]).
pub(crate) const fn high_encoder_work_count(original_count: usize, recovery_count: usize) -> usize {
    next_multiple_of(original_count, next_power_of_two(recovery_count))
}

/// Number of shards of the high-rate decoder's work buffer, the size of its transforms:
/// `next_power_of_two(recovery_count) + original_count` rounded up to a power of two.
///
/// The counts must be supported ([`high_supports`]).
pub(crate) const fn high_decoder_work_count(original_count: usize, recovery_count: usize) -> usize {
    next_power_of_two(next_power_of_two(recovery_count) + original_count)
}

/// Whether the low-rate schedules take the counts: both are at least one, and the chunk of
/// `next_power_of_two(original_count)` points and the recovery shards fit the field.
pub(crate) const fn low_supports(original_count: usize, recovery_count: usize) -> bool {
    original_count > 0
        && recovery_count > 0
        && original_count < GF_ORDER
        && recovery_count < GF_ORDER
        && next_power_of_two(original_count) + recovery_count <= GF_ORDER
}

/// Number of shards of the low-rate encoder's work buffer: `recovery_count` rounded up to a
/// multiple of the chunk size `next_power_of_two(original_count)`.
///
/// The counts must be supported ([`low_supports`]).
pub(crate) const fn low_encoder_work_count(original_count: usize, recovery_count: usize) -> usize {
    next_multiple_of(recovery_count, next_power_of_two(original_count))
}

/// Number of shards of the low-rate decoder's work buffer, the size of its transforms:
/// `next_power_of_two(original_count) + recovery_count` rounded up to a power of two.
///
/// The counts must be supported ([`low_supports`]).
pub(crate) const fn low_decoder_work_count(original_count: usize, recovery_count: usize) -> usize {
    next_power_of_two(next_power_of_two(original_count) + recovery_count)
}

/// IFFTs every full chunk of originals after the first and XORs it into the first chunk.
///
/// Returns the start of the chunk after the last full one.
fn encode_high_full_chunks<W: Work>(
    work: &mut W,
    original_count: usize,
    chunk_size: usize,
) -> usize {
    let mut chunk_start = chunk_size;
    while chunk_start + chunk_size <= original_count {
        work.ifft(
            chunk_start,
            chunk_size,
            chunk_size,
            chunk_start + chunk_size,
        );
        work.xor_within(0, chunk_start, chunk_size);
        chunk_start += chunk_size;
    }
    chunk_start
}

/// High-rate encoding.
///
/// `work` holds the originals at `0..original_count` and has `original_count` rounded up to
/// a multiple of `chunk_size = next_power_of_two(recovery_count)` shards. On return the recovery
/// shards are at `0..recovery_count`.
pub(crate) fn encode_high<W: Work>(work: &mut W, original_count: usize, recovery_count: usize) {
    let chunk_size = next_power_of_two(recovery_count);

    // Zero-pad and IFFT the first chunk.
    let first_count = if original_count < chunk_size {
        original_count
    } else {
        chunk_size
    };
    work.zero(first_count, chunk_size);
    work.ifft(0, chunk_size, first_count, chunk_size);

    if original_count > chunk_size {
        // IFFT each remaining full chunk and XOR it into the first chunk.
        let chunk_start = encode_high_full_chunks(work, original_count, chunk_size);

        // Do the same for the final partial chunk.
        let last_count = original_count % chunk_size;
        if last_count > 0 {
            work.zero(chunk_start + last_count, work.shard_count());
            work.ifft(
                chunk_start,
                chunk_size,
                last_count,
                chunk_start + chunk_size,
            );
            work.xor_within(0, chunk_start, chunk_size);
        }
    }

    // FFT the first chunk to get the recovery shards.
    work.fft(0, chunk_size, recovery_count, 0);
}

/// Copies the first chunk into each later chunk that starts below `recovery_count`.
fn encode_low_copy_chunks<W: Work>(work: &mut W, chunk_size: usize, recovery_count: usize) {
    let mut chunk_start = chunk_size;
    while chunk_start < recovery_count {
        work.copy_within(0, chunk_start, chunk_size);
        chunk_start += chunk_size;
    }
}

/// FFTs every full chunk of recovery shards.
///
/// Returns the start of the chunk after the last full one.
fn encode_low_full_chunks<W: Work>(
    work: &mut W,
    chunk_size: usize,
    recovery_count: usize,
) -> usize {
    let mut chunk_start = 0;
    while chunk_start + chunk_size <= recovery_count {
        work.fft(
            chunk_start,
            chunk_size,
            chunk_size,
            chunk_start + chunk_size,
        );
        chunk_start += chunk_size;
    }
    chunk_start
}

/// Low-rate encoding.
///
/// `work` holds the originals at `0..original_count` and has `recovery_count` rounded up to
/// a multiple of `chunk_size = next_power_of_two(original_count)` shards. On return the recovery
/// shards are at `0..recovery_count`.
pub(crate) fn encode_low<W: Work>(work: &mut W, original_count: usize, recovery_count: usize) {
    let chunk_size = next_power_of_two(original_count);

    // Zero-pad the originals to `chunk_size` and IFFT them.
    work.zero(original_count, chunk_size);
    work.ifft(0, chunk_size, original_count, 0);

    // Copy the IFFT result into each remaining chunk.
    encode_low_copy_chunks(work, chunk_size, recovery_count);

    // FFT each full chunk.
    let chunk_start = encode_low_full_chunks(work, chunk_size, recovery_count);

    // FFT the final partial chunk.
    let last_count = recovery_count % chunk_size;
    if last_count > 0 {
        work.fft(
            chunk_start,
            chunk_size,
            last_count,
            chunk_start + chunk_size,
        );
    }
}

/// Multiplies each received shard in `start..end` by its erasure locator and zeroes the others.
fn scale_received<W: Work, R: Received>(
    work: &mut W,
    erasures: &[GfElement],
    received: &R,
    start: usize,
    end: usize,
) {
    let mut i = start;
    while i < end {
        if received.received(i) {
            work.mul(i, erasures[i]);
        } else {
            work.clear(i);
        }
        i += 1;
    }
}

/// Multiplies each missing shard in `start..end` by the inverse of its erasure locator.
fn reveal_missing<W: Work, R: Received>(
    work: &mut W,
    erasures: &[GfElement],
    received: &R,
    start: usize,
    end: usize,
) {
    let mut i = start;
    while i < end {
        if !received.received(i) {
            work.mul(i, GF_MODULUS - erasures[i]);
        }
        i += 1;
    }
}

/// Scales the received shards, zeroes every other shard and takes the formal derivative between
/// an IFFT and an FFT over the whole buffer.
///
/// The decoding domain is `0..end`: shards at `0..first_count` and `chunk_size..end`, with
/// zeros between and after.
fn decode_domain<W: Work, R: Received>(
    work: &mut W,
    erasures: &[GfElement],
    received: &R,
    first_count: usize,
    chunk_size: usize,
    end: usize,
) {
    let work_count = work.shard_count();

    // Multiply received shards by their erasure locators and zero everything else:
    //
    // work[            .. first_count] = shard * erasures
    // work[first_count .. chunk_size ] = 0
    // work[chunk_size  .. end        ] = shard * erasures
    // work[end         ..            ] = 0
    scale_received(work, erasures, received, 0, first_count);
    work.zero(first_count, chunk_size);
    scale_received(work, erasures, received, chunk_size, end);
    work.zero(end, work_count);

    // Take the formal derivative between an IFFT and an FFT.
    work.ifft(0, work_count, end, 0);
    work.formal_derivative();
    work.fft(0, work_count, end, 0);
}

/// High-rate decoding.
///
/// `work` holds the recovery shards at `0..recovery_count` and the originals at
/// `chunk_size..chunk_size + original_count`, where
/// `chunk_size = next_power_of_two(recovery_count)`, and has that end rounded up to a power of
/// two shards. `erasures` holds the logarithm of the erasure locator at each position below that
/// end. On return every missing original is restored, and so is every missing recovery shard if
/// `compute_recovery` is set.
pub(crate) fn decode_high<W: Work, R: Received>(
    work: &mut W,
    original_count: usize,
    recovery_count: usize,
    erasures: &[GfElement],
    received: &R,
    compute_recovery: bool,
) {
    let chunk_size = next_power_of_two(recovery_count);
    let original_end = chunk_size + original_count;

    decode_domain(
        work,
        erasures,
        received,
        recovery_count,
        chunk_size,
        original_end,
    );

    // Reveal the missing originals by scaling them by the inverse locator.
    reveal_missing(work, erasures, received, chunk_size, original_end);

    // Reveal the missing recovery shards the same way, so they hold the canonical recovery
    // values without a separate re-encode.
    if compute_recovery {
        reveal_missing(work, erasures, received, 0, recovery_count);
    }
}

/// Low-rate decoding.
///
/// `work` holds the originals at `0..original_count` and the recovery shards at
/// `chunk_size..chunk_size + recovery_count`, where
/// `chunk_size = next_power_of_two(original_count)`, and has that end rounded up to a power of
/// two shards. `erasures` holds the logarithm of the erasure locator at each position below that
/// end. On return every missing original is restored, and so is every missing recovery shard if
/// `compute_recovery` is set.
pub(crate) fn decode_low<W: Work, R: Received>(
    work: &mut W,
    original_count: usize,
    recovery_count: usize,
    erasures: &[GfElement],
    received: &R,
    compute_recovery: bool,
) {
    let chunk_size = next_power_of_two(original_count);
    let recovery_end = chunk_size + recovery_count;

    decode_domain(
        work,
        erasures,
        received,
        original_count,
        chunk_size,
        recovery_end,
    );

    // Reveal the missing originals by scaling them by the inverse locator.
    reveal_missing(work, erasures, received, 0, original_count);

    // Reveal the missing recovery shards the same way, so they hold the canonical recovery
    // values without a separate re-encode.
    if compute_recovery {
        reveal_missing(work, erasures, received, chunk_size, recovery_end);
    }
}

/// Sets `erasures[i] = 1` for each `i` in `start..end` that holds no received shard.
fn mark_missing<R: Received>(erasures: &mut [GfElement], received: &R, start: usize, end: usize) {
    let mut i = start;
    while i < end {
        if !received.received(i) {
            erasures[i] = 1;
        }
        i += 1;
    }
}

/// Sets `erasures[start..end]` to one.
const fn fill_ones(erasures: &mut [GfElement], start: usize, end: usize) {
    let mut i = start;
    while i < end {
        erasures[i] = 1;
        i += 1;
    }
}

/// Writes the indicator of the erased positions of the high-rate decoding domain.
///
/// Missing shards and the padding at `recovery_count..chunk_size` are erased, where
/// `chunk_size = next_power_of_two(recovery_count)`. `erasures` must be zeroed. Returns the
/// domain end `chunk_size + original_count`.
pub(crate) fn indicator_high<R: Received>(
    erasures: &mut [GfElement],
    original_count: usize,
    recovery_count: usize,
    received: &R,
) -> usize {
    let chunk_size = next_power_of_two(recovery_count);
    let end = chunk_size + original_count;
    mark_missing(erasures, received, 0, recovery_count);
    fill_ones(erasures, recovery_count, chunk_size);
    mark_missing(erasures, received, chunk_size, end);
    end
}

/// Writes the indicator of the known positions of the low-rate decoding domain.
///
/// Received shards and the padding at `original_count..chunk_size` are known, where
/// `chunk_size = next_power_of_two(original_count)`. `erasures` must be zeroed. Returns the
/// domain end `chunk_size + recovery_count`.
pub(crate) fn indicator_low<R: Received>(
    erasures: &mut [GfElement],
    original_count: usize,
    recovery_count: usize,
    received: &R,
) -> usize {
    let chunk_size = next_power_of_two(original_count);
    let end = chunk_size + recovery_count;
    let mut i = 0;
    while i < end {
        // Padded original positions are known zeros, even though no shard was received.
        if received.received(i) || (original_count <= i && i < chunk_size) {
            erasures[i] = 1;
        }
        i += 1;
    }
    end
}

/// Replaces each of `logs[..end]` by the logarithm of its inverse.
///
/// # Panics
///
/// If `end > logs.len()`.
pub(crate) fn negate_logs(logs: &mut [GfElement], end: usize) {
    assert!(end <= logs.len());
    let mut i = 0;
    while i < end {
        let value = logs[i];
        logs[i] = GF_MODULUS - value;
        i += 1;
    }
}

/// Lists the known positions below `end` in `known` and returns how many there are.
fn known_positions<R: Received>(
    known: &mut [usize; DIRECT_EVALUATION_LIMIT],
    end: usize,
    original_count: usize,
    chunk_size: usize,
    received: &R,
) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < end {
        // Padded original positions are known zeros, even though no shard was received.
        if received.received(i) || (original_count <= i && i < chunk_size) {
            known[count] = i;
            count += 1;
        }
        i += 1;
    }
    count
}

/// Sets `erasures[i]` to the negated sum of `log[i ^ j]` over the known positions `j`.
const fn direct_sums(erasures: &mut [GfElement], known: &[usize], log: &Log) {
    let mut i = 0;
    while i < erasures.len() {
        // At most DIRECT_EVALUATION_LIMIT terms fit comfortably in u32.
        let mut sum = 0u32;
        let mut k = 0;
        while k < known.len() {
            // log[0] is GF_MODULUS, so the self term vanishes modulo GF_MODULUS.
            sum += log[i ^ known[k]] as u32;
            k += 1;
        }
        erasures[i] = GF_MODULUS - (sum % GF_MODULUS as u32) as GfElement;
        i += 1;
    }
}

/// Computes the logarithms of the erasure locator of a small low-rate decoding domain directly
/// from the known positions, without Walsh transforms.
///
/// `erasures.len()` is the domain end `next_power_of_two(original_count) + recovery_count` and
/// must not exceed [`DIRECT_EVALUATION_LIMIT`].
pub(crate) fn locator_direct<R: Received>(
    erasures: &mut [GfElement],
    original_count: usize,
    received: &R,
    log: &Log,
) {
    let chunk_size = next_power_of_two(original_count);
    let mut known = [0; DIRECT_EVALUATION_LIMIT];
    let count = known_positions(
        &mut known,
        erasures.len(),
        original_count,
        chunk_size,
        received,
    );

    // The product over the nonzero field elements is one. The erased-position
    // product is therefore the reciprocal of the known-position product.
    direct_sums(erasures, &known[..count], log);
}
