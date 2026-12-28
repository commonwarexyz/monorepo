//! Runs the laws under a fuzzer.
//!
//! [`Law`] holds the input of one law and [`check`] runs that law on it, so a fuzzer
//! drives every law through the entry point that Lean proves. The fuzz targets
//! `reed_solomon_engine` and `reed_solomon_rate` call [`fuzz_engine_laws`] and
//! [`fuzz_rate_laws`]. [`engine_laws`] and
//! [`rate_laws`] draw inputs of bounded size, and give the rate laws the codeword polynomials
//! of their originals, which [`high_coefficients`] and [`low_coefficients`] build with
//! production's transforms, so that the hypotheses of those laws hold.

use super::{
    environment::model::{
        elements::Elements, rate::ElementWork, schedule::encode_high, transform::ifft,
    },
    laws::{self, inputs},
};
use crate::reed_solomon::engine::{
    GfElement, SHARD_CHUNK_BYTES,
    tables::{get_exp_log, get_skew},
};
use arbitrary::Unstructured;

/// The input of one law.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Law {
    /// The input of [`laws::mul_is_polynomial_mul`].
    MulIsPolynomialMul(inputs::MulIsPolynomialMul),
    /// The input of [`laws::chunk_mul_is_elementwise`].
    ChunkMulIsElementwise(inputs::ChunkMulIsElementwise),
    /// The input of [`laws::chunk_mul_add_is_elementwise`].
    ChunkMulAddIsElementwise(inputs::ChunkMulAddIsElementwise),
    /// The input of [`laws::encode_high_evaluates_codeword_polynomial`].
    EncodeHighEvaluatesCodewordPolynomial(inputs::EncodeHighEvaluatesCodewordPolynomial),
    /// The input of [`laws::encode_high_is_linear`].
    EncodeHighIsLinear(inputs::EncodeHighIsLinear),
    /// The input of [`laws::decode_high_restores_erasures`].
    DecodeHighRestoresErasures(inputs::DecodeHighRestoresErasures),
    /// The input of [`laws::encode_low_evaluates_codeword_polynomial`].
    EncodeLowEvaluatesCodewordPolynomial(inputs::EncodeLowEvaluatesCodewordPolynomial),
    /// The input of [`laws::encode_low_is_linear`].
    EncodeLowIsLinear(inputs::EncodeLowIsLinear),
    /// The input of [`laws::decode_low_restores_erasures`].
    DecodeLowRestoresErasures(inputs::DecodeLowRestoresErasures),
    /// The input of [`laws::high_rate_encoder_matches_schedule`].
    HighRateEncoderMatchesSchedule(inputs::HighRateEncoderMatchesSchedule),
    /// The input of [`laws::high_rate_restores_originals`].
    HighRateRestoresOriginals(inputs::HighRateRestoresOriginals),
    /// The input of [`laws::low_rate_encoder_matches_schedule`].
    LowRateEncoderMatchesSchedule(inputs::LowRateEncoderMatchesSchedule),
    /// The input of [`laws::low_rate_restores_originals`].
    LowRateRestoresOriginals(inputs::LowRateRestoresOriginals),
    /// The input of [`laws::scalar_mul_is_elementwise`].
    ScalarMulIsElementwise(inputs::ScalarMulIsElementwise),
}

/// Runs the law that `law` holds the input of.
pub fn check(law: &Law) -> bool {
    match law {
        Law::MulIsPolynomialMul(input) => laws::mul_is_polynomial_mul(input),
        Law::ChunkMulIsElementwise(input) => laws::chunk_mul_is_elementwise(input),
        Law::ChunkMulAddIsElementwise(input) => laws::chunk_mul_add_is_elementwise(input),
        Law::EncodeHighEvaluatesCodewordPolynomial(input) => {
            laws::encode_high_evaluates_codeword_polynomial(input)
        }
        Law::EncodeHighIsLinear(input) => laws::encode_high_is_linear(input),
        Law::DecodeHighRestoresErasures(input) => laws::decode_high_restores_erasures(input),
        Law::EncodeLowEvaluatesCodewordPolynomial(input) => {
            laws::encode_low_evaluates_codeword_polynomial(input)
        }
        Law::EncodeLowIsLinear(input) => laws::encode_low_is_linear(input),
        Law::DecodeLowRestoresErasures(input) => laws::decode_low_restores_erasures(input),
        Law::HighRateEncoderMatchesSchedule(input) => {
            laws::high_rate_encoder_matches_schedule(input)
        }
        Law::HighRateRestoresOriginals(input) => laws::high_rate_restores_originals(input),
        Law::LowRateEncoderMatchesSchedule(input) => laws::low_rate_encoder_matches_schedule(input),
        Law::LowRateRestoresOriginals(input) => laws::low_rate_restores_originals(input),
        Law::ScalarMulIsElementwise(input) => laws::scalar_mul_is_elementwise(input),
    }
}

/// Draws the inputs of the laws about `mul` and the `Scalar` engine from `u`, and asserts that
/// each law returns `true` on them.
pub fn fuzz_engine_laws(u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    for law in &engine_laws(u)? {
        assert!(check(law));
    }
    Ok(())
}

/// Draws the inputs of the laws about the rate schedules from `u`, and asserts that each
/// law returns `true` on them.
pub fn fuzz_rate_laws(u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    for law in &rate_laws(u)? {
        assert!(check(law));
    }
    Ok(())
}

/// `len` values drawn from `u`.
fn values<T: for<'a> arbitrary::Arbitrary<'a>>(
    u: &mut Unstructured<'_>,
    len: usize,
) -> arbitrary::Result<Vec<T>> {
    (0..len).map(|_| u.arbitrary()).collect()
}

/// Inputs of the laws about `mul`, `Scalar::mul` and the model's chunk operations.
pub fn engine_laws(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<Law>> {
    let a: GfElement = u.arbitrary()?;
    let log_m: GfElement = u.arbitrary()?;
    let x: [u8; SHARD_CHUNK_BYTES] = u.arbitrary()?;
    let y: [u8; SHARD_CHUNK_BYTES] = u.arbitrary()?;
    let i = u.int_in_range(0..=SHARD_CHUNK_BYTES)?;
    Ok(vec![
        Law::MulIsPolynomialMul(inputs::MulIsPolynomialMul { a, log_m }),
        Law::ChunkMulIsElementwise(inputs::ChunkMulIsElementwise { chunk: x, log_m, i }),
        Law::ChunkMulAddIsElementwise(inputs::ChunkMulAddIsElementwise { x, y, log_m, i }),
        Law::ScalarMulIsElementwise(inputs::ScalarMulIsElementwise {
            chunks: vec![x, y],
            log_m,
            c: u.int_in_range(0..=2)?,
            i,
        }),
    ])
}

/// Inputs of the laws about the rate schedules, with the codeword polynomial of the
/// originals, at sizes that keep each run to a few transforms of up to 64 shards. Low-rate
/// domains above 32 positions take the Walsh path of the erasure locator, smaller ones the direct
/// path.
pub fn rate_laws(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<Law>> {
    let original_count = u.int_in_range(0..=12)?;
    let recovery_count = u.int_in_range(0..=8)?;
    let (chunk_size, size) = high_layout(original_count, recovery_count);
    let work: Vec<GfElement> = values(u, original_count.next_multiple_of(chunk_size))?;
    let other = values(u, work.len())?;
    let received = values(u, size)?;
    let shards = values(u, size)?;
    let coefficients = if original_count > 0 && recovery_count > 0 {
        high_coefficients(&work, original_count, recovery_count)
    } else {
        Vec::new()
    };
    let i = u.int_in_range(0..=size)?;
    let compute_recovery = u.arbitrary()?;
    let mut laws = vec![
        Law::EncodeHighEvaluatesCodewordPolynomial(inputs::EncodeHighEvaluatesCodewordPolynomial {
            work: work.clone(),
            original_count,
            recovery_count,
            coefficients,
            i,
        }),
        Law::EncodeHighIsLinear(inputs::EncodeHighIsLinear {
            a: work.clone(),
            b: other,
            original_count,
            recovery_count,
            i,
        }),
        Law::DecodeHighRestoresErasures(inputs::DecodeHighRestoresErasures {
            work,
            original_count,
            recovery_count,
            received,
            shards,
            compute_recovery,
            i,
        }),
    ];

    let original_count = u.int_in_range(0..=12)?;
    let recovery_count = u.int_in_range(0..=24)?;
    let (chunk_size, size) = low_layout(original_count, recovery_count);
    let work: Vec<GfElement> = values(u, recovery_count.next_multiple_of(chunk_size))?;
    let other = values(u, work.len())?;
    let received = values(u, size)?;
    let shards = values(u, size)?;
    let coefficients = if original_count > 0 && recovery_count > 0 {
        low_coefficients(&work, original_count)
    } else {
        Vec::new()
    };
    let i = u.int_in_range(0..=size)?;
    let compute_recovery = u.arbitrary()?;
    laws.extend([
        Law::EncodeLowEvaluatesCodewordPolynomial(inputs::EncodeLowEvaluatesCodewordPolynomial {
            work: work.clone(),
            original_count,
            recovery_count,
            coefficients,
            i,
        }),
        Law::EncodeLowIsLinear(inputs::EncodeLowIsLinear {
            a: work.clone(),
            b: other,
            original_count,
            recovery_count,
            i,
        }),
        Law::DecodeLowRestoresErasures(inputs::DecodeLowRestoresErasures {
            work,
            original_count,
            recovery_count,
            received,
            shards,
            compute_recovery,
            i,
        }),
    ]);
    laws.extend(codec_laws(u)?);
    Ok(laws)
}

/// Inputs of the laws about the public encoders and decoders, on shards of up to two chunks and
/// a partial one. Both rates get the same shards.
fn codec_laws(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<Law>> {
    let original_count = u.int_in_range(0..=9)?;
    let recovery_count = u.int_in_range(0..=9)?;
    let shard_bytes = u.int_in_range(0..=70)? * 2;
    let mut originals: Vec<Vec<u8>> = Vec::new();
    for _ in 0..original_count {
        originals.push(values(u, shard_bytes)?);
    }
    let received: Vec<bool> = values(u, original_count + recovery_count)?;
    let compute_recovery = u.arbitrary()?;
    let i = u.int_in_range(0..=9)?;
    let k = u.int_in_range(0..=70)?;
    Ok(vec![
        Law::HighRateEncoderMatchesSchedule(inputs::HighRateEncoderMatchesSchedule {
            originals: originals.clone(),
            recovery_count,
            shard_bytes,
            i,
            k,
        }),
        Law::LowRateEncoderMatchesSchedule(inputs::LowRateEncoderMatchesSchedule {
            originals: originals.clone(),
            recovery_count,
            shard_bytes,
            i,
            k,
        }),
        Law::HighRateRestoresOriginals(inputs::HighRateRestoresOriginals {
            originals: originals.clone(),
            recovery_count,
            shard_bytes,
            received: received.clone(),
            compute_recovery,
            i,
        }),
        Law::LowRateRestoresOriginals(inputs::LowRateRestoresOriginals {
            originals,
            recovery_count,
            shard_bytes,
            received,
            compute_recovery,
            i,
        }),
    ])
}

/// The chunk size and the number of decoding points of the high-rate codec.
pub fn high_layout(original_count: usize, recovery_count: usize) -> (usize, usize) {
    let chunk_size = recovery_count.next_power_of_two();
    (
        chunk_size,
        (chunk_size + original_count).next_power_of_two(),
    )
}

/// The coefficients in the novel basis of the polynomial through the high-rate codeword of the
/// originals in `work` and through zero at the remaining points below the number of decoding
/// points, by production's IFFT.
pub fn high_coefficients(
    work: &[GfElement],
    original_count: usize,
    recovery_count: usize,
) -> Vec<GfElement> {
    let tables = get_exp_log();
    let (chunk_size, size) = high_layout(original_count, recovery_count);

    // The values at all points: a whole chunk of recovery elements, the originals, zeros.
    let mut encoder = ElementWork {
        elements: Elements {
            data: work.to_vec(),
            exp: &tables.exp,
            log: &tables.log,
        },
        skew: get_skew(),
    };
    encode_high(&mut encoder, original_count, chunk_size);
    let mut values = encoder.elements.data[..chunk_size].to_vec();
    values.extend_from_slice(&work[..original_count]);
    values.resize(size, 0);

    let mut shards = Elements {
        data: values,
        exp: &tables.exp,
        log: &tables.log,
    };
    ifft(&mut shards, get_skew(), 0, size, size, 0);

    // The polynomial has degree below `size - chunk_size`.
    assert!(shards.data[size - chunk_size..].iter().all(|c| *c == 0));
    shards.data.truncate(size - chunk_size);
    shards.data
}

/// The chunk size and the number of decoding points of the low-rate codec.
pub fn low_layout(original_count: usize, recovery_count: usize) -> (usize, usize) {
    let chunk_size = original_count.next_power_of_two();
    (
        chunk_size,
        (chunk_size + recovery_count).next_power_of_two(),
    )
}

/// The coefficients in the novel basis of the polynomial through the originals in `work` and
/// through zero at the remaining points below the chunk size, by production's IFFT.
pub fn low_coefficients(work: &[GfElement], original_count: usize) -> Vec<GfElement> {
    let tables = get_exp_log();
    let chunk_size = original_count.next_power_of_two();
    let mut values = work[..original_count].to_vec();
    values.resize(chunk_size, 0);
    let mut shards = Elements {
        data: values,
        exp: &tables.exp,
        log: &tables.log,
    };
    ifft(&mut shards, get_skew(), 0, chunk_size, chunk_size, 0);
    shards.data
}
