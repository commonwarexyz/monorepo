use aws_lc_rs::digest as aws;
use commonware_cryptography::{Hasher, Sha256 as Asm, sha256::Digest};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::NZUsize;
use rayon::prelude::*;
use ring::digest as ring_sha;
use serde_json::{Value, json};
use sha2::Digest as _;
use std::{
    fmt::Debug,
    hint::black_box,
    time::{Duration, Instant},
};

const METHODS: [&str; 5] = ["native", "assembly", "sha2", "ring", "aws_lc"];

use commonware_parallel::Strategy;
use core::num::NonZeroUsize;

pub(crate) fn hash_batches<D, M>(
    messages: &[M],
    lanes: usize,
    strategy: &impl Strategy,
    hash: impl Fn(&[M]) -> Vec<D> + Sync,
) -> Vec<D>
where
    D: Clone + Send,
    M: AsRef<[u8]> + Sync,
{
    if messages.is_empty() {
        return Vec::new();
    }
    let units = messages.len().div_ceil(lanes);
    let bytes = messages.iter().fold(0usize, |bytes, message| {
        bytes.saturating_add(message.as_ref().len())
    });
    strategy.run_batches(units, NonZeroUsize::MIN, bytes.div_ceil(units), |batches| {
        // A serial run hashes the whole input as one batch, whose digests need no copy.
        if batches.is_whole() {
            return hash(messages);
        }
        batches
            .map_collect_vec(
                |ranges| {
                    ranges.into_iter().map(|range| {
                        let end = range.end.saturating_mul(lanes).min(messages.len());
                        &messages[range.start * lanes..end]
                    })
                },
                &hash,
            )
            .concat()
    })
}

use commonware_cryptography_sha2::sha256 as cw;
use commonware_simd::{Operation, Simd, dispatch};

struct Width;
impl<S: Simd> Operation<S> for Width {
    type Output = usize;
    fn portable(self, _: S) -> usize {
        S::U32_LANES
    }
}
fn native_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
    hash_batches(messages, dispatch(Width), strategy, |part| {
        let mut out = vec![[0; 32]; part.len()];
        cw::hash_many(part, &mut out);
        out.into_iter().map(Digest).collect()
    })
}

struct Bench {
    rounds: usize,
    duration: Duration,
    filter: String,
    rows: Vec<Value>,
}

impl Bench {
    // Amortize reading the clock over a group of calls for small inputs.
    fn time<T>(&self, bytes: usize, run: &impl Fn() -> T) -> f64 {
        let group = (65_536 / bytes).clamp(1, 128);
        let mut calls = 0;
        let start = Instant::now();
        loop {
            for _ in 0..group {
                black_box(run());
            }
            calls += group;
            let elapsed = start.elapsed();
            if calls >= 5 && elapsed >= self.duration {
                return elapsed.as_secs_f64() * 1e9 / calls as f64;
            }
        }
    }

    fn compare<T: Debug + Eq>(
        &mut self,
        name: &str,
        len: usize,
        count: usize,
        native: impl Fn() -> T,
        assembly: impl Fn() -> T,
        sha2: impl Fn() -> T,
        ring: impl Fn() -> T,
        aws: impl Fn() -> T,
    ) {
        // Check all outputs before timing the complete operation.
        if !self.filter.is_empty() && !self.filter.split(',').any(|p| name.contains(p)) {
            return;
        }
        let expected = sha2();
        assert_eq!(native(), expected, "native {name}");
        assert_eq!(assembly(), expected, "assembly {name}");
        assert_eq!(ring(), expected, "ring {name}");
        assert_eq!(aws(), expected, "AWS-LC {name}");

        // Rotate the first method on each pass. Keep every sample for paired comparisons.
        let mut ns = serde_json::Map::new();
        for key in METHODS {
            ns.insert(key.to_owned(), json!([]));
        }
        let bytes = len * count;
        for round in 0..self.rounds {
            for step in 0..METHODS.len() {
                let i = (step + round) % METHODS.len();
                let value = match i {
                    0 => self.time(bytes, &native),
                    1 => self.time(bytes, &assembly),
                    2 => self.time(bytes, &sha2),
                    3 => self.time(bytes, &ring),
                    _ => self.time(bytes, &aws),
                };
                ns.get_mut(METHODS[i])
                    .unwrap()
                    .as_array_mut()
                    .unwrap()
                    .push(json!(value));
            }
        }
        self.rows
            .push(json!({"name":name,"len":len,"count":count,"ns":ns}));
    }

    fn single(&mut self, len: usize) {
        let data = pattern(len, 0);
        self.compare(
            &format!("hash/{len}"),
            len,
            1,
            || Digest(cw::hash(black_box(&data))),
            || Asm::hash(&[black_box(&data)]),
            || rustcrypto(black_box(&data)),
            || ring(black_box(&data)),
            || aws_lc(black_box(&data)),
        );
    }

    fn fragmented(&mut self, name: &str, left: &[&[u8]], right: &[&[u8]]) {
        // Retain identical part boundaries for each implementation.
        let len = left.iter().map(|x| x.len()).sum();
        self.compare(
            &format!("parts/{name}"),
            len,
            1,
            || Digest(cw::hash_parts(black_box(left))),
            || Asm::hash(black_box(left)),
            || rustcrypto_parts(black_box(left)),
            || ring_parts(black_box(left)),
            || aws_parts(black_box(left)),
        );

        // Both messages of a pair are independent Merkle parents.
        if name.contains("node") {
            self.compare(
                &format!("pair/{name}"),
                len,
                2,
                || {
                    let (a, b) = cw::hash_pair_parts(black_box(left), black_box(right));
                    (Digest(a), Digest(b))
                },
                || Asm::hash_pair(black_box(left), black_box(right), &Sequential),
                || {
                    (
                        rustcrypto_parts(black_box(left)),
                        rustcrypto_parts(black_box(right)),
                    )
                },
                || (ring_parts(black_box(left)), ring_parts(black_box(right))),
                || (aws_parts(black_box(left)), aws_parts(black_box(right))),
            );
        }
    }

    fn many<M: AsRef<[u8]> + Sync>(&mut self, name: &str, messages: &[M]) {
        // All methods return an owned vector of 64 digests in input order.
        self.compare(
            name,
            messages[0].as_ref().len(),
            messages.len(),
            || native_many(black_box(messages), &Sequential),
            || Asm::hash_many(black_box(messages), &Sequential),
            || {
                black_box(messages)
                    .iter()
                    .map(|m| rustcrypto(m.as_ref()))
                    .collect()
            },
            || {
                black_box(messages)
                    .iter()
                    .map(|m| ring(m.as_ref()))
                    .collect()
            },
            || {
                black_box(messages)
                    .iter()
                    .map(|m| aws_lc(m.as_ref()))
                    .collect()
            },
        );
    }

    fn parallel(&mut self) {
        // SHA-256 chains blocks serially even when a worker pool is available.
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
        for len in [131_072, 262_144, 1_048_576, 16_777_216] {
            let data = pattern(len, 0);
            self.compare(
                &format!("across/{len}"),
                len,
                1,
                || Digest(cw::hash(black_box(&data))),
                || Asm::hash_across(&[black_box(&data)], &strategy),
                || rustcrypto(black_box(&data)),
                || ring(black_box(&data)),
                || aws_lc(black_box(&data)),
            );
        }

        // None of the three reference crates supplies a parallel digest batch API.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .unwrap();
        for len in [64, 4096] {
            let messages: Vec<_> = (0..128).map(|i| pattern(len, i)).collect();
            self.compare(
                &format!("parallel/{len}"),
                len,
                messages.len(),
                || native_many(black_box(&messages), &strategy),
                || Asm::hash_many(black_box(&messages), &strategy),
                || {
                    pool.install(|| {
                        black_box(&messages)
                            .par_iter()
                            .map(|m| rustcrypto(m))
                            .collect()
                    })
                },
                || pool.install(|| black_box(&messages).par_iter().map(|m| ring(m)).collect()),
                || pool.install(|| black_box(&messages).par_iter().map(|m| aws_lc(m)).collect()),
            );
        }
    }

    fn sequential(&mut self) {
        // Use the BLAKE3 single-message size ladder.
        for len in [
            32, 64, 256, 1024, 4096, 8192, 16384, 32768, 65536, 262144, 1048576, 16777216,
        ] {
            self.single(len);
        }

        // Include both fixed QMDB operation encodings for 32-byte keys and values.
        for (name, lens) in [
            ("bmt_leaf_36", &[4, 32][..]),
            ("mmr_leaf_40", &[8, 32]),
            ("bmt_node_64", &[32, 32]),
            ("mmr_node_72", &[8, 32, 32]),
            ("unordered_73", &[8, 65]),
            ("ordered_105", &[8, 97]),
            ("split_119", &[8, 111]),
            ("split_120", &[8, 112]),
        ] {
            let left = pattern(120, 1);
            let right = pattern(120, 2);
            self.fragmented(name, &split(&left, lens), &split(&right, lens));
        }

        // Compare packed arrays and independently allocated inputs.
        let packed: [[u8; 32]; 64] =
            std::array::from_fn(|i| pattern(32, i as u8).try_into().unwrap());
        self.many("packed/32", &packed);
        for len in [32, 40, 64, 72, 73, 105, 256, 4096] {
            let messages: Vec<_> = (0..64).map(|i| pattern(len, i)).collect();
            self.many(&format!("batch/{len}"), &messages);
        }
        let parents: [[u8; 64]; 64] =
            std::array::from_fn(|i| pattern(64, i as u8).try_into().unwrap());
        self.many("packed/64", &parents);
    }
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(37)
                .wrapping_add((i >> 8) as u8)
                .wrapping_add(13)
                .wrapping_add(salt)
        })
        .collect()
}

fn split<'a>(mut data: &'a [u8], lens: &[usize]) -> Vec<&'a [u8]> {
    lens.iter()
        .map(|&n| {
            let (part, rest) = data.split_at(n);
            data = rest;
            part
        })
        .collect()
}

fn rustcrypto(data: &[u8]) -> Digest {
    Digest(sha2::Sha256::digest(data).into())
}

fn ring(data: &[u8]) -> Digest {
    Digest(
        ring_sha::digest(&ring_sha::SHA256, data)
            .as_ref()
            .try_into()
            .unwrap(),
    )
}

fn aws_lc(data: &[u8]) -> Digest {
    Digest(aws::digest(&aws::SHA256, data).as_ref().try_into().unwrap())
}

fn rustcrypto_parts(parts: &[&[u8]]) -> Digest {
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    Digest(h.finalize().into())
}

fn ring_parts(parts: &[&[u8]]) -> Digest {
    let mut h = ring_sha::Context::new(&ring_sha::SHA256);
    for p in parts {
        h.update(p);
    }
    Digest(h.finish().as_ref().try_into().unwrap())
}

fn aws_parts(parts: &[&[u8]]) -> Digest {
    let mut h = aws::Context::new(&aws::SHA256);
    for p in parts {
        h.update(p);
    }
    Digest(h.finish().as_ref().try_into().unwrap())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "single".to_owned());
    let mut bench = Bench {
        rounds: args.next().map_or(5, |v| v.parse().unwrap()),
        duration: Duration::from_millis(args.next().map_or(150, |v| v.parse().unwrap())),
        filter: args.next().unwrap_or_default(),
        rows: Vec::new(),
    };
    match mode.as_str() {
        "single" => bench.sequential(),
        "parallel" => bench.parallel(),
        _ => panic!("expected single or parallel"),
    }
    assert!(!bench.rows.is_empty());
    println!("{}", serde_json::to_string_pretty(&bench.rows).unwrap());
}
