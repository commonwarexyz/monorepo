//! Runs every claim, and compares the model with production.

use super::{
    claims::{self, inputs},
    environment::model::{
        elements::Elements,
        fwht::{self, new_log_walsh},
        reference::novel_basis_eval,
        tables::{element, mul16_chunk, mul16_entry, new_exp_log, new_skew},
        transform::{fft, fft_radix2, formal_derivative, ifft, ifft_radix2},
    },
    fuzz,
};
use crate::reed_solomon::engine::{
    self, Engine, GF_BITS, GF_MODULUS, GF_ORDER, GfElement, Naive, SHARD_CHUNK_BYTES, Scalar,
    ShardsRefMut,
    tables::{get_exp_log, get_log_walsh, get_mul16, get_short_log_walsh, get_skew},
    utils::eval_poly_short,
};
use commonware_invariants::minifuzz;
use commonware_utils::test_rng;
use rand::{Rng as _, RngExt as _};

/// Values at the edges of the field and of the tables.
const EDGES: [GfElement; 10] = [
    0,
    1,
    2,
    3,
    15,
    16,
    0x00FF,
    0x8000,
    GF_MODULUS - 1,
    GF_MODULUS,
];

/// Calls `check` on the edges and on random values.
fn each_value(mut check: impl FnMut(GfElement)) {
    let mut rng = test_rng();
    for value in EDGES {
        check(value);
    }
    for _ in 0..16 {
        check(rng.random());
    }
}

#[test]
fn mul_is_field_multiplication() {
    each_value(|a| {
        each_value(|log_m| {
            assert!(claims::mul_is_polynomial_mul(&inputs::MulIsPolynomialMul {
                a,
                log_m
            }));
        });
    });
}

#[test]
fn chunk_operations_are_elementwise() {
    let mut rng = test_rng();
    for log_m in [0, 1, 0x8000, GF_MODULUS - 1, GF_MODULUS, rng.random()] {
        let mut x = [0; SHARD_CHUNK_BYTES];
        let mut y = [0; SHARD_CHUNK_BYTES];
        rng.fill_bytes(&mut x);
        rng.fill_bytes(&mut y);
        for i in [0, 1, 15, 31, 32, usize::MAX] {
            assert!(claims::chunk_mul_is_elementwise(
                &inputs::ChunkMulIsElementwise { chunk: x, log_m, i }
            ));
            assert!(claims::chunk_mul_add_is_elementwise(
                &inputs::ChunkMulAddIsElementwise { x, y, log_m, i }
            ));
        }
    }
}

/// The public `Scalar` engine multiplies each chunk as the model's `mul16_chunk` does.
#[test]
fn scalar_engine_uses_the_proved_chunk_multiplication() {
    let mut rng = test_rng();
    let tables = new_exp_log();
    for log_m in [0, 1, 0x8000, GF_MODULUS, rng.random()] {
        let mut chunks = [[0; SHARD_CHUNK_BYTES]; 3];
        for chunk in &mut chunks {
            rng.fill_bytes(chunk);
        }
        let mut expected = chunks;
        let lut = mul16_entry(log_m, &tables.exp, &tables.log);
        for chunk in &mut expected {
            mul16_chunk(&lut, chunk);
        }
        Scalar::new().mul(&mut chunks, log_m);
        assert_eq!(chunks, expected);
    }
}

/// The tables that the model builds are the ones behind production's statics.
#[test]
fn tables_are_generated() {
    let tables = new_exp_log();
    let production = get_exp_log();
    assert_eq!(tables.exp, production.exp);
    assert_eq!(tables.log, production.log);
    assert_eq!(new_skew(&tables.exp, &tables.log).as_slice(), get_skew());
    for (log_m, entry) in (0..=GF_MODULUS).zip(get_mul16()) {
        assert_eq!(&mul16_entry(log_m, &tables.exp, &tables.log), entry);
    }
}

/// Every entry of the lazily initialized skew table is what Lean proves of the model's builder
/// `new_skew` (`Skew.lean`): the butterfly coefficient of layer `m` for a block at offset `j`, a
/// multiple of `2^(m + 1)`, is the element `j >> m`. That is the value at the point `j` of the
/// polynomial vanishing on the span of the first `m` basis elements (`W_eq_shift` in Lean), which
/// the additive FFT calls for.
#[test]
fn skew_table_holds_shifted_offsets() {
    let log = &get_exp_log().log;
    let skew = get_skew();
    let mut checked = 0;
    for m in 0..GF_BITS {
        for j in (0..GF_ORDER - (1 << m)).step_by(1 << (m + 1)) {
            assert_eq!(skew[j + (1 << m) - 1], log[j >> m], "m={m} j={j}");
            checked += 1;
        }
    }
    assert_eq!(checked, skew.len());
}

/// The kernels behind production's statics are the ones the model builds.
#[test]
fn walsh_kernels_are_generated() {
    let tables = new_exp_log();
    assert_eq!(new_log_walsh(GF_ORDER, &tables.log), get_log_walsh());
    for level in 0..GF_BITS {
        let n = 1 << level;
        assert_eq!(new_log_walsh(n, &tables.log), get_short_log_walsh(n));
    }
}

/// The model's FFT schedule evaluates in the novel basis on sizes up to 64, with every
/// kind of truncation, at aligned offsets up to the end of the skew table, on production's
/// tables: what `fft.spec` in Lean proves for the tables that `new_exp_log` and `new_skew` build.
#[test]
fn fft_evaluates_novel_basis() {
    let mut rng = test_rng();
    let (skew, tables) = (get_skew(), get_exp_log());
    let (exp, log) = (&tables.exp, &tables.log);
    for size_log2 in 0..=6 {
        let size = 1usize << size_log2;
        for skew_delta in [0, size, 3 * size, GF_ORDER - size] {
            for truncated_size in [0, 1, size / 2, size - 1, size] {
                let pos = rng.random_range(0..3);
                let data: Vec<GfElement> = (0..pos + size + 2).map(|_| rng.random()).collect();
                let mut shards = Elements {
                    data: data.clone(),
                    exp,
                    log,
                };
                fft(&mut shards, skew, pos, size, truncated_size, skew_delta);
                for t in 0..truncated_size {
                    let x = (skew_delta + t) as GfElement;
                    let value = novel_basis_eval(&data[pos..pos + size], x, exp, log);
                    assert_eq!(shards.data[pos + t], value);
                }
            }
        }
    }
}

/// Runs every claim on inputs the fuzzer chooses, as the fuzz targets do.
#[test]
fn claims_hold_minifuzz() {
    minifuzz::test(|u| {
        fuzz::fuzz_engine_claims(u)?;
        fuzz::fuzz_rate_claims(u)
    });
}

/// Element `k` of the chunks of every shard, as one element per shard.
fn elements_at(
    chunks: &[[u8; SHARD_CHUNK_BYTES]],
    shard_chunks: usize,
    k: usize,
) -> Vec<GfElement> {
    let (chunk, i) = (k / (SHARD_CHUNK_BYTES / 2), k % (SHARD_CHUNK_BYTES / 2));
    chunks
        .chunks(shard_chunks)
        .map(|shard| element(&shard[chunk], i))
        .collect()
}

/// Runs `on_chunks` on shards of two random chunks and `on_elements` on each of their 64
/// elements per shard, and checks that every element of every shard agrees.
fn agree_elementwise(
    shard_count: usize,
    zero_from: usize,
    on_chunks: impl Fn(&mut ShardsRefMut<'_>),
    on_elements: impl Fn(&mut Elements<'_>),
) {
    const SHARD_CHUNKS: usize = 2;
    let mut rng = test_rng();
    let tables = get_exp_log();
    let mut chunks = vec![[0; SHARD_CHUNK_BYTES]; shard_count * SHARD_CHUNKS];
    for chunk in &mut chunks[..zero_from.min(shard_count) * SHARD_CHUNKS] {
        rng.fill_bytes(chunk);
    }
    let before = chunks.clone();
    on_chunks(&mut ShardsRefMut::new(
        shard_count,
        SHARD_CHUNKS,
        &mut chunks,
    ));
    for k in 0..SHARD_CHUNKS * SHARD_CHUNK_BYTES / 2 {
        let mut elements = Elements {
            data: elements_at(&before, SHARD_CHUNKS, k),
            exp: &tables.exp,
            log: &tables.log,
        };
        on_elements(&mut elements);
        assert_eq!(
            elements.data,
            elements_at(&chunks, SHARD_CHUNKS, k),
            "k={k}"
        );
    }
}

/// The schedules of `model/transform.rs` do to one element per shard what the `Scalar` and
/// `Naive` engines do to every element of their chunks.
#[test]
fn transforms_agree_on_elements_and_chunks() {
    let skew = get_skew();
    let (scalar, naive) = (Scalar::new(), Naive::new());
    for size in [1, 2, 4, 8, 16, 32, 64] {
        for pos in [0, 1, 5] {
            for truncated_size in [0, 1, size / 2, size - 1, size] {
                for skew_delta in [0, size, pos + size, 3 * size, GF_ORDER - size] {
                    let end = pos + size;
                    let count = end + 2;
                    agree_elementwise(
                        count,
                        count,
                        |shards| scalar.fft(shards, pos, size, truncated_size, skew_delta),
                        |elements| fft(elements, skew, pos, size, truncated_size, skew_delta),
                    );
                    agree_elementwise(
                        count,
                        count,
                        |shards| naive.fft(shards, pos, size, truncated_size, skew_delta),
                        |elements| {
                            fft_radix2(elements, skew, pos, size, truncated_size, skew_delta)
                        },
                    );

                    // The inputs of an inverse transform at and after `truncated_size` are zero.
                    agree_elementwise(
                        end,
                        pos + truncated_size,
                        |shards| scalar.ifft(shards, pos, size, truncated_size, skew_delta),
                        |elements| ifft(elements, skew, pos, size, truncated_size, skew_delta),
                    );
                    agree_elementwise(
                        end,
                        pos + truncated_size,
                        |shards| naive.ifft(shards, pos, size, truncated_size, skew_delta),
                        |elements| {
                            ifft_radix2(elements, skew, pos, size, truncated_size, skew_delta)
                        },
                    );
                }
            }
        }
    }
}

/// The schedule of the formal derivative does to one element per shard what production does to
/// every element of its chunks, and both match the reference passes.
#[test]
fn formal_derivative_agrees_on_elements_and_chunks() {
    for count in 0..=70 {
        agree_elementwise(count, count, engine::formal_derivative, |elements| {
            let mut expected = elements.data.clone();
            for i in 1..count {
                let width = 1 << i.trailing_zeros();
                for j in 0..width.min(count - i) {
                    expected[i - width + j] ^= expected[i + j];
                }
            }
            formal_derivative(elements, 0);
            assert_eq!(elements.data, expected);
        });
    }
}

/// `fwht::convolve` is what the public `eval_poly` and `eval_poly_short` run, and it
/// XOR-convolves its input with the logarithm table modulo `GF_MODULUS`.
#[test]
fn convolve_is_eval_poly() {
    let mut rng = test_rng();
    let log = &get_exp_log().log;
    let modulus = u64::from(GF_MODULUS);
    for (n, truncated_size) in [
        (1, 1),
        (2, 1),
        (8, 8),
        (64, 40),
        (512, 512),
        (GF_ORDER, 300),
    ] {
        let mut input = vec![0; n];
        for value in &mut input[..truncated_size] {
            *value = rng.random();
        }

        let mut core = input.clone();
        let mut public = input.clone();
        if n == GF_ORDER {
            fwht::convolve(&mut core, truncated_size, get_log_walsh());
            Scalar::eval_poly((&mut public[..]).try_into().unwrap(), truncated_size);
        } else {
            fwht::convolve(&mut core, truncated_size, get_short_log_walsh(n));
            eval_poly_short(&mut public, truncated_size);
        }
        assert_eq!(core, public, "n={n}");

        for i in (0..n).step_by(n.div_ceil(64)) {
            let mut sum = 0;
            for (j, value) in input.iter().enumerate().take(truncated_size) {
                if j != i {
                    sum += u64::from(*value) * u64::from(log[i ^ j]);
                }
            }
            assert_eq!(u64::from(core[i]) % modulus, sum % modulus, "n={n} i={i}");
        }
    }
}

/// The rate schedules on one element per shard against the public encoders and decoders.
mod rate_schedules {
    use super::super::environment::model::{
        elements::Elements,
        fwht,
        rate::{ElementWork, Flags},
        schedule,
    };
    use crate::reed_solomon::{
        decoder_result::RecoveryDecoderResult,
        engine::{
            DefaultEngine, Engine, GF_MODULUS, GF_ORDER, GfElement, Naive, SHARD_CHUNK_BYTES,
            Scalar,
            tables::{get_exp_log, get_log_walsh, get_short_log_walsh, get_skew},
        },
        rate::{
            HighRate, LowRate, Rate, RateDecoder as _, RateEncoder as _, rate_high::eval_erasures,
            rate_low::with_erasures,
        },
    };
    use commonware_utils::test_rng;
    use fixedbitset::FixedBitSet;
    use rand::{Rng, RngExt as _};

    /// The bytes of a shard that holds `elements`: chunks of low bytes followed by their high bytes,
    /// the last of which may be partial.
    fn shard_of(elements: &[GfElement]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for chunk in elements.chunks(SHARD_CHUNK_BYTES / 2) {
            bytes.extend(chunk.iter().map(|element| *element as u8));
            bytes.extend(chunk.iter().map(|element| (*element >> 8) as u8));
        }
        bytes
    }

    /// The elements of a shard, inverting [`shard_of`].
    fn elements_of(shard: &[u8]) -> Vec<GfElement> {
        let mut elements = Vec::new();
        for chunk in shard.chunks(SHARD_CHUNK_BYTES) {
            let (low, high) = chunk.split_at(chunk.len() / 2);
            for (low, high) in low.iter().zip(high) {
                elements.push(GfElement::from(*low) | (GfElement::from(*high) << 8));
            }
        }
        elements
    }

    /// A random subset of `0..n` with `count` members, in ascending order.
    fn random_subset(rng: &mut impl Rng, n: usize, count: usize) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..n).collect();
        for i in 0..count {
            let j = rng.random_range(i..n);
            indices.swap(i, j);
        }
        indices.truncate(count);
        indices.sort_unstable();
        indices
    }

    /// Random shards of one element each with `known` written over them, as a work buffer.
    fn element_work<'a>(
        rng: &mut impl Rng,
        work_count: usize,
        known: impl Iterator<Item = (usize, GfElement)>,
    ) -> ElementWork<'a> {
        let tables = get_exp_log();
        let mut data: Vec<GfElement> = (0..work_count).map(|_| rng.random()).collect();
        for (position, element) in known {
            data[position] = element;
        }
        ElementWork {
            elements: Elements {
                data,
                exp: &tables.exp,
                log: &tables.log,
            },
            skew: get_skew(),
        }
    }

    /// Encodes and decodes random shards of `shard_elements` elements with the encoder and decoder
    /// of rate `R`, and checks that the schedules of `model/schedule.rs` compute the same recovery
    /// shards and restore the same shards on each element of the shards on its own.
    ///
    /// Also checks that the model's erasure locators are production's.
    fn rate_agrees_with_schedules<R: Rate<E>, E: Engine>(
        high: bool,
        new_engine: fn() -> E,
        original_count: usize,
        recovery_count: usize,
        shard_elements: usize,
    ) {
        let mut rng = test_rng();
        let tables = get_exp_log();
        let shard_bytes = 2 * shard_elements;
        let originals: Vec<Vec<GfElement>> = (0..original_count)
            .map(|_| (0..shard_elements).map(|_| rng.random()).collect())
            .collect();

        // Encoding.
        let mut encoder = R::encoder(
            original_count,
            recovery_count,
            shard_bytes,
            new_engine(),
            None,
        )
        .unwrap();
        for original in &originals {
            encoder.add_original_shard(shard_of(original)).unwrap();
        }
        let encoded = encoder.encode().unwrap();
        let recovery: Vec<Vec<GfElement>> = (0..recovery_count)
            .map(|i| elements_of(encoded.recovery(i).unwrap()))
            .collect();
        let chunk_size = if high {
            recovery_count.next_power_of_two()
        } else {
            original_count.next_power_of_two()
        };
        let work_count = if high {
            original_count.next_multiple_of(chunk_size)
        } else {
            recovery_count.next_multiple_of(chunk_size)
        };
        for k in 0..shard_elements {
            let known = originals.iter().map(|original| original[k]).enumerate();
            let mut work = element_work(&mut rng, work_count, known);
            if high {
                schedule::encode_high(&mut work, original_count, recovery_count);
            } else {
                schedule::encode_low(&mut work, original_count, recovery_count);
            }
            for (i, shard) in recovery.iter().enumerate() {
                assert_eq!(work.elements.data[i], shard[k], "recovery {i} element {k}");
            }
        }

        // Decoding.
        let (original_base, recovery_base, end) = if high {
            (chunk_size, 0, chunk_size + original_count)
        } else {
            (0, chunk_size, chunk_size + recovery_count)
        };
        let work_count = end.next_power_of_two();
        let max_missing = original_count.min(recovery_count);
        for pattern in 0..6 {
            // Lose one original, as many as can be restored, or some number between. Receive just
            // enough recovery shards, all of them, or some number between.
            let missing = match pattern {
                0 => 1,
                1 => max_missing,
                _ => rng.random_range(1..=max_missing),
            };
            let received_recovery = match pattern {
                0 | 2 => missing,
                1 | 3 => recovery_count,
                _ => rng.random_range(missing..=recovery_count),
            };
            let original_indices =
                random_subset(&mut rng, original_count, original_count - missing);
            let recovery_indices = random_subset(&mut rng, recovery_count, received_recovery);
            let compute_recovery = pattern % 2 == 1 || pattern == 4;

            let mut decoder = R::decoder(
                original_count,
                recovery_count,
                shard_bytes,
                new_engine(),
                None,
            )
            .unwrap();
            let mut flags = Flags {
                data: vec![false; work_count],
            };
            let mut received = FixedBitSet::with_capacity(work_count);
            let mut known = Vec::new();
            for &i in &original_indices {
                decoder
                    .add_original_shard(i, shard_of(&originals[i]))
                    .unwrap();
                known.push((original_base + i, &originals[i]));
            }
            for &i in &recovery_indices {
                decoder
                    .add_recovery_shard(i, shard_of(&recovery[i]))
                    .unwrap();
                known.push((recovery_base + i, &recovery[i]));
            }
            for (position, _) in &known {
                flags.data[*position] = true;
                received.insert(*position);
            }

            // The restored shards by work position.
            let decoded = decoder.decode(compute_recovery).unwrap().unwrap();
            let mut restored = Vec::new();
            for (i, original) in originals.iter().enumerate() {
                if !flags.data[original_base + i] {
                    let shard = elements_of(decoded.original(i).unwrap());
                    assert_eq!(&shard, original, "original {i}");
                    restored.push((original_base + i, shard));
                }
            }
            if compute_recovery {
                let decoded = RecoveryDecoderResult::new(decoded);
                for (i, recovery) in recovery.iter().enumerate() {
                    if !flags.data[recovery_base + i] {
                        let shard = elements_of(decoded.recovery(i).unwrap());
                        assert_eq!(&shard, recovery, "recovery {i}");
                        restored.push((recovery_base + i, shard));
                    }
                }
            }

            // The erasure locators: the indicator convolved with the kernel for the domain.
            let mut erasures = vec![0; work_count];
            let kernel: &[GfElement] = if work_count == GF_ORDER {
                get_log_walsh()
            } else {
                get_short_log_walsh(work_count)
            };
            let expected = if high {
                let stop =
                    schedule::indicator_high(&mut erasures, original_count, recovery_count, &flags);
                fwht::convolve(&mut erasures, stop, kernel);
                let mut expected = vec![0; work_count];
                eval_erasures::<E>(&mut expected, original_count, recovery_count, &received);
                expected.truncate(end);
                expected
            } else {
                let stop =
                    schedule::indicator_low(&mut erasures, original_count, recovery_count, &flags);
                fwht::convolve(&mut erasures, stop, kernel);
                schedule::negate_logs(&mut erasures, stop);
                let expected =
                    with_erasures::<E, _>(original_count, recovery_count, &received, <[_]>::to_vec);
                if end <= schedule::DIRECT_EVALUATION_LIMIT {
                    let mut direct = vec![0; end];
                    schedule::locator_direct(&mut direct, original_count, &flags, &tables.log);
                    assert_eq!(direct, expected);
                }
                expected
            };
            for i in 0..end {
                assert_eq!(
                    erasures[i] % GF_MODULUS,
                    expected[i] % GF_MODULUS,
                    "locator {i}"
                );
            }

            for k in 0..shard_elements {
                let known = known.iter().map(|(position, shard)| (*position, shard[k]));
                let mut work = element_work(&mut rng, work_count, known);
                if high {
                    schedule::decode_high(
                        &mut work,
                        original_count,
                        recovery_count,
                        &erasures,
                        &flags,
                        compute_recovery,
                    );
                } else {
                    schedule::decode_low(
                        &mut work,
                        original_count,
                        recovery_count,
                        &erasures,
                        &flags,
                        compute_recovery,
                    );
                }
                for (position, shard) in &restored {
                    assert_eq!(
                        work.elements.data[*position], shard[k],
                        "position {position} element {k}"
                    );
                }
            }
        }
    }

    /// Runs [`rate_agrees_with_schedules`] for both rates with engine `E`.
    fn rates_agree_with_schedules<E: Engine>(
        new_engine: fn() -> E,
        original_count: usize,
        recovery_count: usize,
        shard_elements: usize,
    ) {
        rate_agrees_with_schedules::<HighRate<E>, E>(
            true,
            new_engine,
            original_count,
            recovery_count,
            shard_elements,
        );
        rate_agrees_with_schedules::<LowRate<E>, E>(
            false,
            new_engine,
            original_count,
            recovery_count,
            shard_elements,
        );
    }

    /// The schedules of `model/schedule.rs` on one element per shard compute what the public
    /// encoders and decoders of both rates compute on every element of their shards, for every
    /// engine of this machine.
    #[test]
    fn rates_agree_on_elements_and_shards() {
        // One whole chunk and a partial one.
        const SHARD_ELEMENTS: usize = 35;
        for (original_count, recovery_count) in [
            (1, 1),
            (1, 2),
            (2, 1),
            (2, 2),
            (3, 2),
            (2, 3),
            (3, 3),
            (4, 4),
            // More than one chunk, with and without a partial last chunk.
            (5, 2),
            (2, 5),
            (7, 1),
            (1, 7),
            (8, 3),
            (3, 8),
            (9, 3),
            (3, 9),
            (13, 4),
            (4, 13),
            (16, 4),
            (4, 16),
            (17, 6),
            (6, 17),
            (5, 5),
            (16, 16),
            (20, 31),
            (31, 20),
            (33, 33),
            (64, 64),
            (100, 37),
            (37, 100),
        ] {
            rates_agree_with_schedules(
                DefaultEngine::new,
                original_count,
                recovery_count,
                SHARD_ELEMENTS,
            );
            rates_agree_with_schedules(Scalar::new, original_count, recovery_count, SHARD_ELEMENTS);
            rates_agree_with_schedules(Naive::new, original_count, recovery_count, SHARD_ELEMENTS);
        }
    }

    /// [`rates_agree_on_elements_and_shards`] on a decoding domain that spans the whole field, where
    /// production evaluates the erasure locator with `Engine::eval_poly`.
    #[test]
    fn rates_agree_on_the_whole_field() {
        rate_agrees_with_schedules::<HighRate<DefaultEngine>, _>(
            true,
            DefaultEngine::new,
            32768,
            3,
            1,
        );
        rate_agrees_with_schedules::<LowRate<DefaultEngine>, _>(
            false,
            DefaultEngine::new,
            3,
            32768,
            1,
        );
        rate_agrees_with_schedules::<HighRate<Scalar>, _>(true, Scalar::new, 40000, 2, 1);
        rate_agrees_with_schedules::<LowRate<Scalar>, _>(false, Scalar::new, 2, 40000, 1);
    }
}

/// The claims about the high-rate schedules.
mod high_rate_claims {
    use super::super::{
        claims::{self, inputs},
        environment::model::reference::is_codeword_polynomial_high,
        fuzz::{high_coefficients as coefficients_of, high_layout as layout},
    };
    use crate::reed_solomon::engine::{GfElement, tables::get_exp_log};
    use commonware_utils::test_rng;
    use rand::{Rng, RngExt as _};

    /// A random work buffer of the high-rate encoder.
    fn random_work(rng: &mut impl Rng, original_count: usize, chunk_size: usize) -> Vec<GfElement> {
        (0..original_count.next_multiple_of(chunk_size))
            .map(|_| rng.random())
            .collect()
    }

    #[test]
    fn encoder_evaluates_the_codeword_polynomial_and_is_linear() {
        let mut rng = test_rng();
        let tables = get_exp_log();
        for (original_count, recovery_count) in [
            (1, 1),
            (1, 3),
            (2, 1),
            (3, 2),
            (4, 4),
            (5, 3),
            (7, 2),
            (8, 4),
            (9, 4),
            (13, 5),
            (6, 8),
        ] {
            let (chunk_size, size) = layout(original_count, recovery_count);
            let work = random_work(&mut rng, original_count, chunk_size);
            let other = random_work(&mut rng, original_count, chunk_size);
            let coefficients = coefficients_of(&work, original_count, recovery_count);
            assert!(is_codeword_polynomial_high(
                &coefficients,
                &work,
                original_count,
                chunk_size,
                size,
                &tables.exp,
                &tables.log,
            ));
            for i in 0..=recovery_count {
                assert!(claims::encode_high_evaluates_codeword_polynomial(
                    &inputs::EncodeHighEvaluatesCodewordPolynomial {
                        work: work.clone(),
                        original_count,
                        recovery_count,
                        coefficients: coefficients.clone(),
                        i
                    }
                ));
                assert!(claims::encode_high_is_linear(&inputs::EncodeHighIsLinear {
                    a: work.clone(),
                    b: other.clone(),
                    original_count,
                    recovery_count,
                    i
                }));
            }
        }
    }

    #[test]
    fn decoder_restores_erasures() {
        let mut rng = test_rng();
        for (original_count, recovery_count) in [
            (1, 1),
            (1, 3),
            (2, 1),
            (3, 2),
            (4, 4),
            (5, 3),
            (7, 2),
            (9, 4),
            (6, 8),
        ] {
            let (chunk_size, size) = layout(original_count, recovery_count);
            let work = random_work(&mut rng, original_count, chunk_size);
            for round in 0..6 {
                // Exactly enough shards, then more, in random positions.
                let wanted = (original_count + round / 2).min(original_count + recovery_count);
                let mut received = vec![false; size];
                let mut count = 0;
                while count < wanted {
                    let shard = rng.random_range(0..original_count + recovery_count);
                    let position = if shard < recovery_count {
                        shard
                    } else {
                        chunk_size + shard - recovery_count
                    };
                    if !received[position] {
                        received[position] = true;
                        count += 1;
                    }
                }
                let shards: Vec<GfElement> = (0..size).map(|_| rng.random()).collect();
                for i in 0..=size {
                    assert!(claims::decode_high_restores_erasures(
                        &inputs::DecodeHighRestoresErasures {
                            work: work.clone(),
                            original_count,
                            recovery_count,
                            received: received.clone(),
                            shards: shards.clone(),
                            compute_recovery: round % 2 == 0,
                            i
                        }
                    ));
                }
            }
        }
    }
}

/// The claims about the low-rate schedules.
mod low_rate_claims {
    use super::super::{
        claims::{self, inputs},
        environment::model::{
            reference::is_codeword_polynomial_low, schedule::DIRECT_EVALUATION_LIMIT,
        },
        fuzz::{low_coefficients as coefficients_of, low_layout as layout},
    };
    use crate::reed_solomon::engine::{GfElement, tables::get_exp_log};
    use commonware_utils::test_rng;
    use rand::{Rng, RngExt as _};

    /// A random work buffer of the low-rate encoder.
    fn random_work(rng: &mut impl Rng, recovery_count: usize, chunk_size: usize) -> Vec<GfElement> {
        (0..recovery_count.next_multiple_of(chunk_size))
            .map(|_| rng.random())
            .collect()
    }

    #[test]
    fn encoder_evaluates_the_codeword_polynomial_and_is_linear() {
        let mut rng = test_rng();
        let tables = get_exp_log();
        for (original_count, recovery_count) in [
            (1, 1),
            (3, 1),
            (1, 2),
            (2, 3),
            (4, 4),
            (3, 5),
            (2, 7),
            (4, 8),
            (4, 9),
            (5, 13),
            (8, 6),
        ] {
            let (chunk_size, _) = layout(original_count, recovery_count);
            let work = random_work(&mut rng, recovery_count, chunk_size);
            let other = random_work(&mut rng, recovery_count, chunk_size);
            let coefficients = coefficients_of(&work, original_count);
            assert!(is_codeword_polynomial_low(
                &coefficients,
                &work,
                original_count,
                chunk_size,
                &tables.exp,
                &tables.log,
            ));
            for i in 0..=recovery_count {
                assert!(claims::encode_low_evaluates_codeword_polynomial(
                    &inputs::EncodeLowEvaluatesCodewordPolynomial {
                        work: work.clone(),
                        original_count,
                        recovery_count,
                        coefficients: coefficients.clone(),
                        i
                    }
                ));
                assert!(claims::encode_low_is_linear(&inputs::EncodeLowIsLinear {
                    a: work.clone(),
                    b: other.clone(),
                    original_count,
                    recovery_count,
                    i
                }));
            }
        }
    }

    #[test]
    fn decoder_restores_erasures() {
        let mut rng = test_rng();
        let mut walsh = 0;
        let mut direct = 0;
        for (original_count, recovery_count) in [
            (1, 1),
            (3, 1),
            (1, 2),
            (2, 3),
            (4, 4),
            (3, 5),
            (2, 7),
            (4, 9),
            (8, 6),
            // Domains that end at, just above and well above the limit of the direct locator.
            (8, 24),
            (8, 25),
            (5, 30),
            (20, 31),
            (33, 3),
        ] {
            let (chunk_size, size) = layout(original_count, recovery_count);
            if chunk_size + recovery_count <= DIRECT_EVALUATION_LIMIT {
                direct += 1;
            } else {
                walsh += 1;
            }
            let work = random_work(&mut rng, recovery_count, chunk_size);
            for round in 0..6 {
                // Exactly enough shards, then more, in random positions.
                let wanted = (original_count + round / 2).min(original_count + recovery_count);
                let mut received = vec![false; size];
                let mut count = 0;
                while count < wanted {
                    let shard = rng.random_range(0..original_count + recovery_count);
                    let position = if shard < original_count {
                        shard
                    } else {
                        chunk_size + shard - original_count
                    };
                    if !received[position] {
                        received[position] = true;
                        count += 1;
                    }
                }
                let shards: Vec<GfElement> = (0..size).map(|_| rng.random()).collect();
                for i in 0..=size {
                    assert!(claims::decode_low_restores_erasures(
                        &inputs::DecodeLowRestoresErasures {
                            work: work.clone(),
                            original_count,
                            recovery_count,
                            received: received.clone(),
                            shards: shards.clone(),
                            compute_recovery: round % 2 == 0,
                            i
                        }
                    ));
                }
            }
        }
        assert!(walsh > 0 && direct > 0);
    }
}

/// The claims about the public encoders and decoders.
mod codec_claims {
    use super::super::{
        claims::{self, inputs},
        environment::codec::{Decoded, decode_high_shards, encode_high_shards},
    };
    use commonware_utils::test_rng;
    use rand::{Rng as _, RngExt as _};

    #[test]
    fn encoders_match_schedules_and_decoders_restore_originals() {
        let mut rng = test_rng();
        for (original_count, recovery_count) in [
            (1, 1),
            (1, 3),
            (3, 1),
            (2, 3),
            (5, 2),
            (2, 5),
            (4, 4),
            (7, 6),
            (20, 17),
        ] {
            for shard_bytes in [2, 6, 64, 70, 128, 130] {
                let originals: Vec<Vec<u8>> = (0..original_count)
                    .map(|_| {
                        let mut shard = vec![0; shard_bytes];
                        rng.fill_bytes(&mut shard);
                        shard
                    })
                    .collect();
                for i in 0..=recovery_count {
                    for k in [
                        0,
                        shard_bytes / 2 - 1,
                        shard_bytes / 2,
                        rng.random_range(0..65),
                    ] {
                        assert!(claims::high_rate_encoder_matches_schedule(
                            &inputs::HighRateEncoderMatchesSchedule {
                                originals: originals.clone(),
                                recovery_count,
                                shard_bytes,
                                i,
                                k,
                            }
                        ));
                        assert!(claims::low_rate_encoder_matches_schedule(
                            &inputs::LowRateEncoderMatchesSchedule {
                                originals: originals.clone(),
                                recovery_count,
                                shard_bytes,
                                i,
                                k,
                            }
                        ));
                    }
                }
                for round in 0..4 {
                    let received: Vec<bool> = (0..original_count + recovery_count)
                        .map(|_| rng.random_range(0..4) >= round)
                        .collect();
                    for i in 0..=original_count {
                        assert!(claims::high_rate_restores_originals(
                            &inputs::HighRateRestoresOriginals {
                                originals: originals.clone(),
                                recovery_count,
                                shard_bytes,
                                received: received.clone(),
                                compute_recovery: round % 2 == 0,
                                i,
                            }
                        ));
                        assert!(claims::low_rate_restores_originals(
                            &inputs::LowRateRestoresOriginals {
                                originals: originals.clone(),
                                recovery_count,
                                shard_bytes,
                                received: received.clone(),
                                compute_recovery: round % 2 == 0,
                                i,
                            }
                        ));
                    }
                }
            }
        }
    }

    /// The codec runs behind the claims: a decode that restores, one with nothing to restore, and
    /// one that lacks shards.
    #[test]
    fn decoder_reaches_every_outcome() {
        let originals = vec![vec![1, 2], vec![3, 4]];
        let recovery = encode_high_shards(&originals, 1, 2).unwrap();
        let decode =
            |received: &[bool]| decode_high_shards(&originals, &recovery, 2, received, false);
        match decode(&[true, false, true]) {
            Decoded::Restored(shards) => assert_eq!(shards, vec![None, Some(vec![3, 4])]),
            _ => panic!("restores the second original"),
        }
        assert!(matches!(decode(&[true, true, false]), Decoded::Complete));
        assert!(matches!(decode(&[true, false, false]), Decoded::Error));
    }

    #[test]
    fn scalar_multiplies_elementwise() {
        let mut rng = test_rng();
        let mut chunks = vec![[0; 64]; 3];
        for chunk in &mut chunks {
            rng.fill_bytes(chunk);
        }
        for log_m in [0, 1, 0x8000, 65534, 65535] {
            for c in 0..=3 {
                for i in 0..=32 {
                    assert!(claims::scalar_mul_is_elementwise(
                        &inputs::ScalarMulIsElementwise {
                            chunks: chunks.clone(),
                            log_m,
                            c,
                            i,
                        }
                    ));
                }
            }
        }
    }
}
