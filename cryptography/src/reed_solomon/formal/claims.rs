//! The claims: each function returns `true` on every input.
//!
//! An element of the field is a `u16` of coordinates in the Cantor basis, and
//! [`cantor_to_polynomial`] gives the polynomial over GF(2) it stands for. Production multiplies
//! an element by the element with a given logarithm, so the claims quantify over logarithms:
//! every element but zero has one (`TableSpec` in Lean).
//!
//! The claims about `mul`, `Scalar::mul` and the encoders and decoders of both rates
//! (`*_matches_schedule`, `*_restores_originals`) call the public API of
//! `commonware_cryptography::reed_solomon`. The other claims are about the model of
//! [`super::environment::model`]: its table builders, chunk operations and schedules, on one element
//! per shard. `high_rate_encoder_matches_schedule` and `low_rate_encoder_matches_schedule` link the
//! encoding schedules to production.
//!
//! Each claim takes the struct of [`inputs`] named for it, and its doc comment names the fields
//! of that struct in backticks.

// Aeneas extracts a `match` as it is written, which the proofs follow.
#![allow(clippy::option_if_let_else)]

#[path = "claims/inputs.rs"]
pub mod inputs;

use super::{
    super::engine::{
        Engine as _, GfElement, SHARD_CHUNK_BYTES, Scalar,
        tables::{get_exp_log, mul},
    },
    environment::{
        codec::{
            Decoded, all_of_size, count_received, decode_high_shards, decode_low_shards,
            encode_high_shards, encode_low_shards, shard_element, shard_elements, shard_size_fits,
        },
        harness::{
            erasures_low, place_received_high, place_received_low, xor_elements_high,
            xor_elements_low,
        },
        model::{
            fwht::{convolve, new_log_walsh},
            rate::{ElementWork, Flags},
            reference::{
                cantor_to_polynomial, is_codeword_polynomial_high, is_codeword_polynomial_low,
                novel_basis_eval, polynomial_mul, received_count_high, received_count_low,
            },
            schedule::{
                Received as _, decode_high, decode_low, encode_high, encode_low,
                high_decoder_work_count, high_encoder_work_count, high_supports, indicator_high,
                low_decoder_work_count, low_encoder_work_count, low_supports, next_power_of_two,
            },
            tables::{element, mul16_add_chunk, mul16_chunk, mul16_entry, new_exp_log, new_skew},
        },
    },
};

/// **`mul` is the field product.** (Safety.) For every element `a` and every logarithm `log_m`,
/// including `0` and `GF_MODULUS`, which both name one, the polynomial of `mul(a, log_m)` is the
/// product modulo `GF_POLYNOMIAL` of the polynomials of `a` and of `exp[log_m]`, on the tables of
/// `get_exp_log`. The `Scalar` engine multiplies through lookups proved equal to `mul`
/// (`scalar_mul_is_elementwise`), so a wrong product here would corrupt recovery shards without
/// any error. It compares production with `polynomial_mul`, which uses no table, and covers zero,
/// which has no logarithm and which `mul` handles apart.
/// Link to production: calls `reed_solomon::engine::tables::get_exp_log`, `reed_solomon::engine::tables::mul`.
/// Depends 40% on formal code (statement 8%, assumptions 32%, plumbing 0%) of 108 lines.
pub fn mul_is_polynomial_mul(input: &inputs::MulIsPolynomialMul) -> bool {
    let a = input.a;
    let log_m = input.log_m;
    let tables = get_exp_log();
    let m = tables.exp[log_m as usize];
    let product = mul(a, log_m, &tables.exp, &tables.log);
    cantor_to_polynomial(product)
        == polynomial_mul(cantor_to_polynomial(a), cantor_to_polynomial(m))
}

/// **The model multiplies a chunk element by element.** (Safety.) For every `chunk`,
/// logarithm `log_m` and `i` below `SHARD_CHUNK_BYTES / 2`, element `i` of the result of
/// `mul16_chunk` is `mul` of element `i` of `chunk`, whatever the other elements are. An element is
/// split between byte `i` and byte `i + SHARD_CHUNK_BYTES / 2`, so a layout bug would mix
/// neighbouring elements. `mul16_chunk` and the nibble tables `mul16_entry` are the model's;
/// `scalar_mul_is_elementwise` states the same of production's `Scalar` engine.
/// Link to production: calls `reed_solomon::engine::tables::mul`; `<Scalar as Engine>::mul` TESTED ONLY.
/// Depends 84% on formal code (statement 12%, assumptions 72%, plumbing 0%) of 122 lines.
pub fn chunk_mul_is_elementwise(input: &inputs::ChunkMulIsElementwise) -> bool {
    let chunk = input.chunk;
    let log_m = input.log_m;
    let i = input.i;
    if i >= SHARD_CHUNK_BYTES / 2 {
        true
    } else {
        let tables = new_exp_log();
        let lut = mul16_entry(log_m, &tables.exp, &tables.log);
        let mut product = chunk;
        mul16_chunk(&lut, &mut product);
        element(&product, i) == mul(element(&chunk, i), log_m, &tables.exp, &tables.log)
    }
}

/// **The model's multiply-and-add works element by element.** (Safety.) For all chunks
/// `x` and `y`, logarithm `log_m` and `i` below `SHARD_CHUNK_BYTES / 2`, element `i` of `x` after
/// `mul16_add_chunk` is element `i` of `x` plus `mul` of element `i` of `y`, whatever the other
/// elements are. It is the multiplying step of a butterfly on chunks. As in
/// `chunk_mul_is_elementwise`, the split of each element across two bytes rules out a layout that
/// mixes neighbours.
/// `mul16_add_chunk` is the model's; `high_rate_encoder_matches_schedule` and
/// `low_rate_encoder_matches_schedule` run the butterflies of production's `Scalar` engine.
/// Link to production: calls `reed_solomon::engine::tables::mul`; `mul16_add_chunk` MODEL ONLY.
/// Depends 84% on formal code (statement 12%, assumptions 72%, plumbing 0%) of 128 lines.
pub fn chunk_mul_add_is_elementwise(input: &inputs::ChunkMulAddIsElementwise) -> bool {
    let x = input.x;
    let y = input.y;
    let log_m = input.log_m;
    let i = input.i;
    if i >= SHARD_CHUNK_BYTES / 2 {
        true
    } else {
        let tables = new_exp_log();
        let lut = mul16_entry(log_m, &tables.exp, &tables.log);
        let mut sum = x;
        mul16_add_chunk(&lut, &mut sum, &y);
        let product = mul(element(&y, i), log_m, &tables.exp, &tables.log);
        element(&sum, i) == element(&x, i) ^ product
    }
}

/// **The model's high-rate encoder evaluates the codeword polynomial.** (Safety.) For counts that
/// `high_supports` accepts, which is written as `HighRate::supports` is, the model gives the chunk
/// size `chunk_size` (`next_power_of_two` of `recovery_count`) and the number `size` of decoding
/// points (`high_decoder_work_count`). `work` is the encoder's work buffer of
/// `high_encoder_work_count` shards: the originals at `0..original_count`, then anything. For every
/// polynomial of degree below `size - chunk_size`, given by its `coefficients` in the novel basis,
/// whose value at the point `chunk_size + j` is original `j` and which is zero at the points from
/// `chunk_size + original_count` up to `size`: the schedule `encode_high` leaves in shard `i` below
/// `recovery_count` the value of that polynomial at the point `i`. Stated on one element per shard.
/// It rules out recovery shards that are not values of the codeword, such as a missed chunk of
/// originals or a wrong offset, and garbage after the originals cannot change them. Exactly one
/// such polynomial exists (`codeword_exists` and `codeword_unique` in Lean), so the hypothesis
/// holds for every input and the claim fixes each recovery shard.
/// `high_rate_encoder_matches_schedule` carries it to every element of the shards of
/// `HighRateEncoder`.
/// Link to production: `<HighRateEncoder as RateEncoder>::encode` proved (`high_rate_encoder_matches_schedule`).
/// Depends 97% on formal code (statement 5%, assumptions 92%, plumbing 0%) of 678 lines.
pub fn encode_high_evaluates_codeword_polynomial(
    input: &inputs::EncodeHighEvaluatesCodewordPolynomial,
) -> bool {
    let work = &input.work;
    let original_count = input.original_count;
    let recovery_count = input.recovery_count;
    let coefficients = &input.coefficients;
    let i = input.i;
    let fits = high_supports(original_count, recovery_count)
        && work.len() == high_encoder_work_count(original_count, recovery_count)
        && i < recovery_count;
    if !fits {
        true
    } else {
        let chunk_size = next_power_of_two(recovery_count);
        let size = high_decoder_work_count(original_count, recovery_count);
        let tables = new_exp_log();
        let skew = new_skew(&tables.exp, &tables.log);
        if !is_codeword_polynomial_high(
            coefficients,
            work,
            original_count,
            chunk_size,
            size,
            &tables.exp,
            &tables.log,
        ) {
            true
        } else {
            let mut work = ElementWork::new(work.clone(), &tables, &skew);
            encode_high(&mut work, original_count, recovery_count);
            let x = i as GfElement;
            work.elements.data[i] == novel_basis_eval(coefficients, x, &tables.exp, &tables.log)
        }
    }
}

/// **The model's high-rate encoder is linear.** (Safety.) For counts that `high_supports`
/// accepts, recovery element `i` of the XOR of two work buffers `a` and `b` is the XOR of their
/// recovery elements `i`. Each buffer holds its originals at `0..original_count`, then anything
/// up to `high_encoder_work_count` shards. Recovery shards must be linear in the
/// originals for the code to be the linear code
/// that the decoders invert. `encode_high_evaluates_codeword_polynomial` implies it only together
/// with the existence of a codeword polynomial for every input, which is a Lean theorem and not a
/// claim; this claim states linearity on the encoder's outputs with no codeword hypothesis, so an
/// encoder that added a constant or depended on its inputs in any nonlinear way would fail it.
/// `high_rate_encoder_matches_schedule` carries it to every element of the shards of
/// `HighRateEncoder`.
/// Link to production: `<HighRateEncoder as RateEncoder>::encode` proved (`high_rate_encoder_matches_schedule`).
/// Depends 97% on formal code (statement 4%, assumptions 91%, plumbing 2%) of 614 lines.
pub fn encode_high_is_linear(input: &inputs::EncodeHighIsLinear) -> bool {
    let a = &input.a;
    let b = &input.b;
    let original_count = input.original_count;
    let recovery_count = input.recovery_count;
    let i = input.i;
    let fits = high_supports(original_count, recovery_count)
        && a.len() == high_encoder_work_count(original_count, recovery_count)
        && b.len() == a.len()
        && i < recovery_count;
    if !fits {
        true
    } else {
        let tables = new_exp_log();
        let skew = new_skew(&tables.exp, &tables.log);
        let sum = xor_elements_high(a, b);
        let mut work_a = ElementWork::new(a.clone(), &tables, &skew);
        encode_high(&mut work_a, original_count, recovery_count);
        let mut work_b = ElementWork::new(b.clone(), &tables, &skew);
        encode_high(&mut work_b, original_count, recovery_count);
        let mut work_sum = ElementWork::new(sum, &tables, &skew);
        encode_high(&mut work_sum, original_count, recovery_count);
        work_sum.elements.data[i] == work_a.elements.data[i] ^ work_b.elements.data[i]
    }
}

/// **The model's high-rate decoder restores every erased shard from any `original_count` shards of a
/// codeword.** (Safety.)
///
/// `work` is the encoder's work buffer as in `encode_high_evaluates_codeword_polynomial`, and the
/// codeword is its originals with the recovery elements that the schedule `encode_high` computes.
/// `received` marks the positions of the decoder's work buffer that hold a shard: recovery element
/// `i` goes to position `i` and original `j` to position `chunk_size + j`. `shards` is the
/// decoder's work buffer, of the `size` shards that `high_decoder_work_count` gives,
/// before the received shards are put in, so every other position holds anything. If at least
/// `original_count` shards are received, then after the erasure locator (`indicator_high` and
/// `convolve`, on the kernel of `new_log_walsh` for `size` positions) and the schedule
/// `decode_high`, every position of
/// a missing original holds that original, and with `compute_recovery` every position of a
/// missing recovery shard holds that recovery element.
/// Stated on one element per shard, for position `i`.
///
/// This is the MDS property: no choice of `original_count` received shards, and no leftover
/// contents of the buffer, makes the decoder return a wrong original. Every honest run with enough
/// shards meets the hypothesis, and the claim fixes each restored value.
/// It is about the model's decoder. `high_rate_restores_originals` states that production's
/// `HighRateDecoder` restores the originals, byte for byte; no claim states the restored recovery
/// shards of production.
/// Link to production: `<HighRateEncoder as RateEncoder>::encode` proved (`high_rate_encoder_matches_schedule`); `<HighRateDecoder as RateDecoder>::decode` TESTED ONLY.
/// Depends 92% on formal code (statement 7%, assumptions 82%, plumbing 3%) of 926 lines.
pub fn decode_high_restores_erasures(input: &inputs::DecodeHighRestoresErasures) -> bool {
    let work = &input.work;
    let original_count = input.original_count;
    let recovery_count = input.recovery_count;
    let shards = &input.shards;
    let compute_recovery = input.compute_recovery;
    let i = input.i;
    let fits = high_supports(original_count, recovery_count)
        && work.len() == high_encoder_work_count(original_count, recovery_count)
        && shards.len() == high_decoder_work_count(original_count, recovery_count);
    if !fits {
        true
    } else {
        let chunk_size = next_power_of_two(recovery_count);
        let size = shards.len();
        let received = Flags {
            data: input.received.clone(),
        };
        let count = received_count_high(&received, original_count, recovery_count, chunk_size);
        if count < original_count || received.received(i) {
            true
        } else {
            let tables = new_exp_log();
            let skew = new_skew(&tables.exp, &tables.log);

            // The codeword.
            let mut encoder = ElementWork::new(work.clone(), &tables, &skew);
            encode_high(&mut encoder, original_count, recovery_count);

            // The decoder's work buffer and erasure locator.
            let shards = place_received_high(
                shards.clone(),
                work,
                &encoder.elements.data,
                &received,
                original_count,
                recovery_count,
                chunk_size,
            );
            let kernel = new_log_walsh(size, &tables.log);
            let mut erasures = vec![0; size];
            let end = indicator_high(&mut erasures, original_count, recovery_count, &received);
            convolve(&mut erasures, end, &kernel);

            let mut decoder = ElementWork::new(shards, &tables, &skew);
            decode_high(
                &mut decoder,
                original_count,
                recovery_count,
                &erasures,
                &received,
                compute_recovery,
            );
            if i < recovery_count {
                !compute_recovery || decoder.elements.data[i] == encoder.elements.data[i]
            } else if i < chunk_size || i >= chunk_size + original_count {
                true
            } else {
                decoder.elements.data[i] == work[i - chunk_size]
            }
        }
    }
}

/// **The model's low-rate encoder evaluates the codeword polynomial.** (Safety.) For counts that
/// `low_supports` accepts, which is written as `LowRate::supports` is, the model gives the chunk
/// size `chunk_size` (`next_power_of_two` of `original_count`). `work` is the encoder's work buffer
/// of `low_encoder_work_count` shards: the originals at `0..original_count`, then anything. For
/// every polynomial of degree below
/// `chunk_size`, given by its `coefficients` in the novel basis, whose value at the point `j` is
/// original `j` and which is zero at the points from `original_count` up to `chunk_size`:
/// the schedule `encode_low` leaves in shard `i` below `recovery_count` the value of that
/// polynomial at the point `chunk_size + i`. Stated on one element per shard. It rules out recovery
/// shards that are not values of the codeword, such as a wrong chunk offset or unzeroed padding.
/// Exactly one such polynomial exists (`codeword_exists` and `codeword_unique` in Lean), so the
/// hypothesis holds for every input and the claim fixes each recovery shard.
/// `low_rate_encoder_matches_schedule` carries it to every element of the shards of
/// `LowRateEncoder`.
/// Link to production: `<LowRateEncoder as RateEncoder>::encode` proved (`low_rate_encoder_matches_schedule`).
/// Depends 97% on formal code (statement 5%, assumptions 92%, plumbing 0%) of 668 lines.
pub fn encode_low_evaluates_codeword_polynomial(
    input: &inputs::EncodeLowEvaluatesCodewordPolynomial,
) -> bool {
    let work = &input.work;
    let original_count = input.original_count;
    let recovery_count = input.recovery_count;
    let coefficients = &input.coefficients;
    let i = input.i;
    let fits = low_supports(original_count, recovery_count)
        && work.len() == low_encoder_work_count(original_count, recovery_count)
        && i < recovery_count;
    if !fits {
        true
    } else {
        let chunk_size = next_power_of_two(original_count);
        let tables = new_exp_log();
        let skew = new_skew(&tables.exp, &tables.log);
        if !is_codeword_polynomial_low(
            coefficients,
            work,
            original_count,
            chunk_size,
            &tables.exp,
            &tables.log,
        ) {
            true
        } else {
            let mut work = ElementWork::new(work.clone(), &tables, &skew);
            encode_low(&mut work, original_count, recovery_count);
            let x = (chunk_size + i) as GfElement;
            work.elements.data[i] == novel_basis_eval(coefficients, x, &tables.exp, &tables.log)
        }
    }
}

/// **The model's low-rate encoder is linear.** (Safety.) For counts that `low_supports`
/// accepts, recovery element `i` of the XOR of two work buffers `a` and `b` is the XOR of their
/// recovery elements `i`. Each buffer holds its originals at `0..original_count`, then anything
/// up to `low_encoder_work_count` shards. Recovery shards must be linear in the
/// originals for the code to be the linear code
/// that the decoders invert. `encode_low_evaluates_codeword_polynomial` implies it only together
/// with the existence of a codeword polynomial for every input, which is a Lean theorem and not a
/// claim; this claim states linearity on the encoder's outputs with no codeword hypothesis, so an
/// encoder that added a constant or depended on its inputs in any nonlinear way would fail it.
/// `low_rate_encoder_matches_schedule` carries it to every element of the shards of
/// `LowRateEncoder`.
/// Link to production: `<LowRateEncoder as RateEncoder>::encode` proved (`low_rate_encoder_matches_schedule`).
/// Depends 97% on formal code (statement 4%, assumptions 91%, plumbing 2%) of 611 lines.
pub fn encode_low_is_linear(input: &inputs::EncodeLowIsLinear) -> bool {
    let a = &input.a;
    let b = &input.b;
    let original_count = input.original_count;
    let recovery_count = input.recovery_count;
    let i = input.i;
    let fits = low_supports(original_count, recovery_count)
        && a.len() == low_encoder_work_count(original_count, recovery_count)
        && b.len() == a.len()
        && i < recovery_count;
    if !fits {
        true
    } else {
        let tables = new_exp_log();
        let skew = new_skew(&tables.exp, &tables.log);
        let sum = xor_elements_low(a, b);
        let mut work_a = ElementWork::new(a.clone(), &tables, &skew);
        encode_low(&mut work_a, original_count, recovery_count);
        let mut work_b = ElementWork::new(b.clone(), &tables, &skew);
        encode_low(&mut work_b, original_count, recovery_count);
        let mut work_sum = ElementWork::new(sum, &tables, &skew);
        encode_low(&mut work_sum, original_count, recovery_count);
        work_sum.elements.data[i] == work_a.elements.data[i] ^ work_b.elements.data[i]
    }
}

/// **The model's low-rate decoder restores every erased shard from any `original_count` shards of a
/// codeword.** (Safety.)
///
/// `work` is the encoder's work buffer as in `encode_low_evaluates_codeword_polynomial`, and the
/// codeword is its originals with the recovery elements that the schedule `encode_low` computes.
/// `received` marks the positions of the decoder's work buffer that hold a shard: original `j` goes
/// to position `j` and recovery element `i` to position `chunk_size + i`. `shards` is the decoder's
/// work buffer, of the `size` shards that `low_decoder_work_count` gives, before the
/// received shards are put in, so every other position holds anything. If at
/// least `original_count` shards are received, then after the erasure locator (`erasures_low`:
/// `locator_direct` for a domain of at most `DIRECT_EVALUATION_LIMIT` positions, else
/// `indicator_low`, `convolve` on the kernel of `new_log_walsh` for `size` positions and
/// `negate_logs`) and the schedule `decode_low`, every position of a missing original holds that original, and with
/// `compute_recovery` every position of a missing recovery shard holds that recovery element.
/// Stated on one element per shard, for position `i`.
///
/// This is the MDS property: no choice of `original_count` received shards, and no leftover
/// contents of the buffer, makes the decoder return a wrong original. Every honest run with enough
/// shards meets the hypothesis, it covers both paths of the erasure locator, and the claim fixes
/// each restored value.
/// It is about the model's decoder. `low_rate_restores_originals` states that production's
/// `LowRateDecoder` restores the originals, byte for byte; no claim states the restored recovery
/// shards of production.
/// Link to production: `<LowRateEncoder as RateEncoder>::encode` proved (`low_rate_encoder_matches_schedule`); `<LowRateDecoder as RateDecoder>::decode` TESTED ONLY.
/// Depends 93% on formal code (statement 7%, assumptions 81%, plumbing 5%) of 1003 lines.
pub fn decode_low_restores_erasures(input: &inputs::DecodeLowRestoresErasures) -> bool {
    let work = &input.work;
    let original_count = input.original_count;
    let recovery_count = input.recovery_count;
    let shards = &input.shards;
    let compute_recovery = input.compute_recovery;
    let i = input.i;
    let fits = low_supports(original_count, recovery_count)
        && work.len() == low_encoder_work_count(original_count, recovery_count)
        && shards.len() == low_decoder_work_count(original_count, recovery_count);
    if !fits {
        true
    } else {
        let chunk_size = next_power_of_two(original_count);
        let size = shards.len();
        let received = Flags {
            data: input.received.clone(),
        };
        let count = received_count_low(&received, original_count, recovery_count, chunk_size);
        if count < original_count || received.received(i) {
            true
        } else {
            let tables = new_exp_log();
            let skew = new_skew(&tables.exp, &tables.log);

            // The codeword.
            let mut encoder = ElementWork::new(work.clone(), &tables, &skew);
            encode_low(&mut encoder, original_count, recovery_count);

            // The decoder's work buffer and erasure locator.
            let shards = place_received_low(
                shards.clone(),
                work,
                &encoder.elements.data,
                &received,
                original_count,
                recovery_count,
                chunk_size,
            );
            let erasures = erasures_low(
                original_count,
                recovery_count,
                chunk_size,
                size,
                &received,
                &tables,
            );

            let mut decoder = ElementWork::new(shards, &tables, &skew);
            decode_low(
                &mut decoder,
                original_count,
                recovery_count,
                &erasures,
                &received,
                compute_recovery,
            );
            if i < original_count {
                decoder.elements.data[i] == work[i]
            } else if i < chunk_size || i >= chunk_size + recovery_count {
                true
            } else {
                !compute_recovery
                    || decoder.elements.data[i] == encoder.elements.data[i - chunk_size]
            }
        }
    }
}

/// **`HighRateEncoder` runs the schedule `encode_high` on every element of its shards.** (Safety and
/// liveness.) For all `originals`, `recovery_count` and `shard_bytes` that the encoder accepts,
/// which are supported counts and shards of one even, nonzero size whose work buffer fits in an
/// allocation: creating the encoder with the `Scalar` engine, adding the originals and encoding
/// succeeds, and element `k` of recovery shard `i` is what the schedule computes on element `k` of
/// each original. With `encode_high_evaluates_codeword_polynomial`, recovery shards hold the values
/// of the codeword polynomials of the elements. An encoder that mixed elements, misplaced the bytes
/// of a partial last chunk or ran another schedule would break it.
/// Link to production: calls `<HighRateEncoder as RateEncoder>::add_original_shard`, `<HighRateEncoder as RateEncoder>::encode`, `<HighRateEncoder as RateEncoder>::new`, `EncoderResult::recovery`, `Scalar::new`.
/// Depends 43% on formal code (statement 2%, assumptions 35%, plumbing 6%) of 1616 lines.
pub fn high_rate_encoder_matches_schedule(input: &inputs::HighRateEncoderMatchesSchedule) -> bool {
    let originals = input.originals.as_slice();
    let recovery_count = input.recovery_count;
    let shard_bytes = input.shard_bytes;
    let original_count = originals.len();
    if !high_supports(original_count, recovery_count) || !all_of_size(originals, shard_bytes) {
        return true;
    }
    let work_count = high_encoder_work_count(original_count, recovery_count);
    if !shard_size_fits(work_count, shard_bytes) {
        return true;
    }
    match encode_high_shards(originals, recovery_count, shard_bytes) {
        None => false,
        Some(recovery) => {
            if input.i >= recovery_count || input.k >= shard_bytes / 2 {
                true
            } else {
                let tables = new_exp_log();
                let skew = new_skew(&tables.exp, &tables.log);
                let elements = shard_elements(originals, input.k, work_count);
                let mut work = ElementWork::new(elements, &tables, &skew);
                encode_high(&mut work, original_count, recovery_count);
                shard_element(&recovery[input.i], input.k) == work.elements.data[input.i]
            }
        }
    }
}

/// **`HighRateDecoder` restores the originals from any `original_count` shards.** (Safety and
/// liveness.) Take any `originals`, `recovery_count` and `shard_bytes` that `HighRateEncoder`
/// accepts and whose decoder's work buffer fits in an allocation, the recovery shards that it
/// computes, and any subset `received` of the shards. If the subset has at least as many shards as
/// there are originals, the decoder with the `Scalar` engine succeeds and its result holds every
/// missing original, byte for byte. Otherwise it returns an error. It reports that there is nothing
/// to restore only if every original was received. This is the promise of the codec, stated on the
/// bytes a caller holds: no choice of received shards makes the decoder return a wrong original.
/// It says nothing about restored recovery shards, which `input.compute_recovery` asks for.
/// Link to production: calls `<HighRateDecoder as RateDecoder>::add_original_shard`, `<HighRateDecoder as RateDecoder>::add_recovery_shard`, `<HighRateDecoder as RateDecoder>::decode`, `<HighRateDecoder as RateDecoder>::new`, `<HighRateEncoder as RateEncoder>::add_original_shard`, `<HighRateEncoder as RateEncoder>::encode`, `<HighRateEncoder as RateEncoder>::new`, `DecoderResult::original`, `EncoderResult::recovery`, `Scalar::new`.
/// Depends 13% on formal code (statement 3%, assumptions 1%, plumbing 9%) of 1655 lines.
pub fn high_rate_restores_originals(input: &inputs::HighRateRestoresOriginals) -> bool {
    let originals = input.originals.as_slice();
    let recovery_count = input.recovery_count;
    let shard_bytes = input.shard_bytes;
    let original_count = originals.len();
    if !high_supports(original_count, recovery_count)
        || input.received.len() != original_count + recovery_count
        || !shard_size_fits(
            high_decoder_work_count(original_count, recovery_count),
            shard_bytes,
        )
    {
        return true;
    }
    match encode_high_shards(originals, recovery_count, shard_bytes) {
        None => true,
        Some(recovery) => {
            let received = input.received.as_slice();
            let enough = count_received(received) >= original_count;
            let decoded = decode_high_shards(
                originals,
                &recovery,
                shard_bytes,
                received,
                input.compute_recovery,
            );
            match decoded {
                Decoded::Error => !enough,
                Decoded::Complete => input.i >= original_count || received[input.i],
                Decoded::Restored(restored) => {
                    if !enough {
                        false
                    } else if input.i >= original_count || received[input.i] {
                        true
                    } else {
                        match &restored[input.i] {
                            None => false,
                            Some(shard) => *shard == originals[input.i],
                        }
                    }
                }
            }
        }
    }
}

/// **`LowRateEncoder` runs the schedule `encode_low` on every element of its shards.** (Safety and
/// liveness.) For all `originals`, `recovery_count` and `shard_bytes` that the encoder accepts,
/// which are supported counts and shards of one even, nonzero size whose work buffer fits in an
/// allocation: creating the encoder with the `Scalar` engine, adding the originals and encoding
/// succeeds, and element `k` of recovery shard `i` is what the schedule computes on element `k` of
/// each original. With `encode_low_evaluates_codeword_polynomial`, recovery shards hold the values
/// of the codeword polynomials of the elements. An encoder that mixed elements, misplaced the bytes
/// of a partial last chunk or ran another schedule would break it.
/// Link to production: calls `<LowRateEncoder as RateEncoder>::add_original_shard`, `<LowRateEncoder as RateEncoder>::encode`, `<LowRateEncoder as RateEncoder>::new`, `EncoderResult::recovery`, `Scalar::new`.
/// Depends 42% on formal code (statement 2%, assumptions 34%, plumbing 6%) of 1619 lines.
pub fn low_rate_encoder_matches_schedule(input: &inputs::LowRateEncoderMatchesSchedule) -> bool {
    let originals = input.originals.as_slice();
    let recovery_count = input.recovery_count;
    let shard_bytes = input.shard_bytes;
    let original_count = originals.len();
    if !low_supports(original_count, recovery_count) || !all_of_size(originals, shard_bytes) {
        return true;
    }
    let work_count = low_encoder_work_count(original_count, recovery_count);
    if !shard_size_fits(work_count, shard_bytes) {
        return true;
    }
    match encode_low_shards(originals, recovery_count, shard_bytes) {
        None => false,
        Some(recovery) => {
            if input.i >= recovery_count || input.k >= shard_bytes / 2 {
                true
            } else {
                let tables = new_exp_log();
                let skew = new_skew(&tables.exp, &tables.log);
                let elements = shard_elements(originals, input.k, work_count);
                let mut work = ElementWork::new(elements, &tables, &skew);
                encode_low(&mut work, original_count, recovery_count);
                shard_element(&recovery[input.i], input.k) == work.elements.data[input.i]
            }
        }
    }
}

/// **`LowRateDecoder` restores the originals from any `original_count` shards.** (Safety and
/// liveness.) Take any `originals`, `recovery_count` and `shard_bytes` that `LowRateEncoder`
/// accepts and whose decoder's work buffer fits in an allocation, the recovery shards that it
/// computes, and any subset `received` of the shards. If the subset has at least as many shards as
/// there are originals, the decoder with the `Scalar` engine succeeds and its result holds every
/// missing original, byte for byte. Otherwise it returns an error. It reports that there is nothing
/// to restore only if every original was received. This is the promise of the codec, stated on the
/// bytes a caller holds: no choice of received shards makes the decoder return a wrong original.
/// It says nothing about restored recovery shards, which `input.compute_recovery` asks for.
/// Link to production: calls `<LowRateDecoder as RateDecoder>::add_original_shard`, `<LowRateDecoder as RateDecoder>::add_recovery_shard`, `<LowRateDecoder as RateDecoder>::decode`, `<LowRateDecoder as RateDecoder>::new`, `<LowRateEncoder as RateEncoder>::add_original_shard`, `<LowRateEncoder as RateEncoder>::encode`, `<LowRateEncoder as RateEncoder>::new`, `DecoderResult::original`, `EncoderResult::recovery`, `Scalar::new`.
/// Depends 13% on formal code (statement 3%, assumptions 1%, plumbing 9%) of 1678 lines.
pub fn low_rate_restores_originals(input: &inputs::LowRateRestoresOriginals) -> bool {
    let originals = input.originals.as_slice();
    let recovery_count = input.recovery_count;
    let shard_bytes = input.shard_bytes;
    let original_count = originals.len();
    if !low_supports(original_count, recovery_count)
        || input.received.len() != original_count + recovery_count
        || !shard_size_fits(
            low_decoder_work_count(original_count, recovery_count),
            shard_bytes,
        )
    {
        return true;
    }
    match encode_low_shards(originals, recovery_count, shard_bytes) {
        None => true,
        Some(recovery) => {
            let received = input.received.as_slice();
            let enough = count_received(received) >= original_count;
            let decoded = decode_low_shards(
                originals,
                &recovery,
                shard_bytes,
                received,
                input.compute_recovery,
            );
            match decoded {
                Decoded::Error => !enough,
                Decoded::Complete => input.i >= original_count || received[input.i],
                Decoded::Restored(restored) => {
                    if !enough {
                        false
                    } else if input.i >= original_count || received[input.i] {
                        true
                    } else {
                        match &restored[input.i] {
                            None => false,
                            Some(shard) => *shard == originals[input.i],
                        }
                    }
                }
            }
        }
    }
}

/// **`Scalar::mul` multiplies every element of its chunks.** (Safety.) For all `chunks`, logarithm
/// `log_m`, `c` below the number of chunks and `i` below `SHARD_CHUNK_BYTES / 2`, element `i` of
/// chunk `c` after `Scalar::mul` is `mul` of element `i` of chunk `c`, whatever the other elements
/// are. The decoders scale the received shards and reveal the missing ones with it, so a product that
/// mixed elements or read the wrong table would corrupt restored shards.
/// Link to production: calls `<Scalar as Engine>::mul`, `Scalar::new`, `reed_solomon::engine::tables::get_exp_log`, `reed_solomon::engine::tables::mul`.
/// Depends 11% on formal code (statement 10%, assumptions 1%, plumbing 0%) of 200 lines.
pub fn scalar_mul_is_elementwise(input: &inputs::ScalarMulIsElementwise) -> bool {
    let log_m = input.log_m;
    let c = input.c;
    let i = input.i;
    if c >= input.chunks.len() || i >= SHARD_CHUNK_BYTES / 2 {
        true
    } else {
        let tables = get_exp_log();
        let mut chunks = input.chunks.clone();
        Scalar::new().mul(&mut chunks, log_m);
        element(&chunks[c], i)
            == mul(
                element(&input.chunks[c], i),
                log_m,
                &tables.exp,
                &tables.log,
            )
    }
}
