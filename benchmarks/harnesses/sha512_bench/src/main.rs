use aws_lc_rs::digest::{Context, SHA512, digest};
use commonware_cryptography::{Hasher as _, Sha512 as Builtin};
use commonware_cryptography_sha2::{sha256, sha512 as cw};
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_simd::{Operation, Simd, dispatch};
use commonware_utils::NZUsize;
use rayon::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha512};
use std::{
    fmt::Debug,
    hint::black_box,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

const METHODS: [&str; 4] = ["commonware", "rustcrypto", "aws_lc", "builtin"];
type Hash = [u8; 64];

struct Backend;
impl<S: Simd> Operation<S> for Backend {
    type Output = (&'static str, usize);
    fn portable(self, _: S) -> Self::Output {
        (std::any::type_name::<S>(), S::U64_LANES)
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

fn rust(input: &[u8]) -> Hash {
    Sha512::digest(input).into()
}

fn aws(input: &[u8]) -> Hash {
    digest(&SHA512, input).as_ref().try_into().unwrap()
}

fn rust_parts(input: &[&[u8]]) -> Hash {
    let mut h = Sha512::new();
    for part in input {
        h.update(part);
    }
    h.finalize().into()
}

fn aws_parts(input: &[&[u8]]) -> Hash {
    let mut h = Context::new(&SHA512);
    for part in input {
        h.update(part);
    }
    h.finish().as_ref().try_into().unwrap()
}

fn many<M: AsRef<[u8]>>(messages: &[M]) -> Vec<Hash> {
    let mut out = vec![[0; 64]; messages.len()];
    cw::hash_many(messages, &mut out);
    out
}

fn batch_in_pool(messages: &[Vec<u8>], strategy: &impl Strategy) -> Vec<Hash> {
    // Match the built-in hasher's unit of work. Strategy chooses all worker boundaries.
    let width = dispatch(Backend).1;
    let units = messages.len().div_ceil(width);
    let bytes: usize = messages.iter().map(Vec::len).sum();
    strategy.run_batches(units, NonZeroUsize::MIN, bytes.div_ceil(units), |batches| {
        if batches.is_whole() {
            return many(messages);
        }
        batches
            .map_collect_vec(
                |ranges| {
                    ranges
                        .into_iter()
                        .map(|r| &messages[r.start * width..(r.end * width).min(messages.len())])
                },
                many,
            )
            .concat()
    })
}

fn cpu_ns() -> u64 {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|entry| {
            let text = std::fs::read_to_string(entry.ok()?.path().join("schedstat")).ok()?;
            text.split_whitespace().next()?.parse::<u64>().ok()
        })
        .sum()
}

struct Bench {
    rounds: usize,
    duration: Duration,
    filter: String,
    rows: Vec<Value>,
}

impl Bench {
    fn time<T>(&self, bytes: usize, run: &impl Fn() -> T) -> f64 {
        let group = (65_536 / bytes.max(1)).clamp(1, 128);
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
        reference: impl Fn() -> T,
        aws_lc: impl Fn() -> T,
        builtin: impl Fn() -> T,
    ) {
        if !self.filter.is_empty() && !self.filter.split(',').any(|p| name.contains(p)) {
            return;
        }

        // Check complete outputs before timing, including unused tail lanes.
        let expected = reference();
        assert_eq!(native(), expected, "Commonware {name}");
        assert_eq!(aws_lc(), expected, "AWS-LC {name}");
        assert_eq!(builtin(), expected, "built-in {name}");

        // Rotate the starting implementation on each pass.
        let mut ns = serde_json::Map::new();
        for key in METHODS {
            ns.insert(key.to_owned(), json!([]));
        }
        for round in 0..self.rounds {
            for step in 0..METHODS.len() {
                let i = (step + round) % METHODS.len();
                let activity = name
                    .starts_with("parallel/")
                    .then(|| (cpu_ns(), Instant::now()));
                let elapsed = match i {
                    0 => self.time(len * count, &native),
                    1 => self.time(len * count, &reference),
                    2 => self.time(len * count, &aws_lc),
                    _ => self.time(len * count, &builtin),
                };
                if let Some((cpu, start)) = activity {
                    let wall = start.elapsed().as_nanos() as f64;
                    let ratio = cpu_ns().saturating_sub(cpu) as f64 / wall;
                    eprintln!("{name} {} {} cpu/wall {ratio:.3}", round + 1, METHODS[i]);
                }
                ns.get_mut(METHODS[i])
                    .unwrap()
                    .as_array_mut()
                    .unwrap()
                    .push(json!(elapsed));
            }
        }
        self.rows
            .push(json!({"name":name,"len":len,"count":count,"ns":ns}));
    }

    fn single(&mut self, name: &str, len: usize) {
        let bytes = pattern(len, 0);
        self.compare(
            name,
            len,
            1,
            || cw::hash(black_box(&bytes)),
            || rust(black_box(&bytes)),
            || aws(black_box(&bytes)),
            || Builtin::hash(&[black_box(&bytes)]).0,
        );
    }

    fn fragmented(&mut self, name: &str, left: &[&[u8]], right: &[&[u8]]) {
        let len = left.iter().map(|x| x.len()).sum();
        self.compare(
            &format!("parts/{name}"),
            len,
            1,
            || cw::hash_parts(black_box(left)),
            || rust_parts(black_box(left)),
            || aws_parts(black_box(left)),
            || Builtin::hash(black_box(left)).0,
        );
        if name.contains("node") {
            self.compare(
                &format!("pair/{name}"),
                len,
                2,
                || cw::hash_pair_parts(black_box(left), black_box(right)),
                || (rust_parts(black_box(left)), rust_parts(black_box(right))),
                || (aws_parts(black_box(left)), aws_parts(black_box(right))),
                || {
                    let (l, r) = Builtin::hash_pair(black_box(left), black_box(right), &Sequential);
                    (l.0, r.0)
                },
            );
        }
    }

    fn batch<M: AsRef<[u8]> + Sync>(&mut self, name: &str, messages: &[M]) {
        // All four allocate the returned vector and preserve message order.
        self.compare(
            name,
            messages[0].as_ref().len(),
            messages.len(),
            || many(black_box(messages)),
            || {
                black_box(messages)
                    .iter()
                    .map(|m| rust(m.as_ref()))
                    .collect()
            },
            || {
                black_box(messages)
                    .iter()
                    .map(|m| aws(m.as_ref()))
                    .collect()
            },
            || {
                Builtin::hash_many(black_box(messages), &Sequential)
                    .into_iter()
                    .map(|d| d.0)
                    .collect()
            },
        );
    }

    fn cached(&mut self, n: usize) {
        // A padded public seed is one full block. Reuse it when hashing 64 Merkle parents.
        let mut seed = [0; 128];
        seed[..n].copy_from_slice(&pattern(n, 43));
        let inputs: Vec<_> = (0..64).map(|i| pattern(22 + 2 * n, i)).collect();
        let mut prefix = cw::Hasher::new();
        prefix.update(&seed);
        let mut rc = Sha512::new();
        rc.update(seed);
        let mut other = Context::new(&SHA512);
        other.update(&seed);
        let mut old = commonware_cryptography::CoreSha512::new();
        old.update(seed);
        self.compare(
            &format!("prefix/{}", 22 + 2 * n),
            22 + 2 * n,
            inputs.len(),
            || {
                let mut out = vec![[0; 64]; inputs.len()];
                prefix.finalize_many(black_box(&inputs), &mut out);
                out
            },
            || {
                black_box(&inputs)
                    .iter()
                    .map(|m| {
                        let mut h = rc.clone();
                        h.update(m);
                        h.finalize().into()
                    })
                    .collect()
            },
            || {
                black_box(&inputs)
                    .iter()
                    .map(|m| {
                        let mut h = other.clone();
                        h.update(m);
                        h.finish().as_ref().try_into().unwrap()
                    })
                    .collect()
            },
            || {
                black_box(&inputs)
                    .iter()
                    .map(|m| {
                        let mut h = old.clone();
                        h.update(m);
                        h.finalize().into()
                    })
                    .collect()
            },
        );
    }

    fn sequential(&mut self) {
        for len in [
            32, 64, 111, 112, 127, 128, 129, 256, 1024, 4096, 8192, 16384, 32768, 65536, 262144,
            1048576, 16777216,
        ] {
            self.single(&format!("hash/{len}"), len);
        }
        let data = pattern(4096, 37);
        let parts: Vec<_> = data.chunks(73).collect();
        self.compare(
            "stream/4096",
            4096,
            1,
            || {
                let mut h = cw::Hasher::new();
                for part in black_box(&parts) {
                    h.update(part);
                }
                h.finalize()
            },
            || rust_parts(black_box(&parts)),
            || aws_parts(black_box(&parts)),
            || {
                let mut h = Builtin::default();
                for part in black_box(&parts) {
                    h.update(part);
                }
                h.finalize().1.0
            },
        );
        for (name, lens) in [
            ("bmt_leaf_36", &[4, 32][..]),
            ("mmr_leaf_40", &[8, 32]),
            ("bmt_node_64", &[32, 32]),
            ("mmr_node_72", &[8, 32, 32]),
            ("unordered_73", &[8, 65]),
            ("ordered_105", &[8, 97]),
            ("split_119", &[8, 111]),
            ("split_120", &[8, 112]),
            ("bmt_node_128", &[64, 64]),
            ("mmr_node_136", &[8, 64, 64]),
        ] {
            let a = pattern(136, 1);
            let b = pattern(136, 2);
            self.fragmented(name, &split(&a, lens), &split(&b, lens));
        }
        let packed: [[u8; 32]; 64] =
            std::array::from_fn(|i| pattern(32, i as u8).try_into().unwrap());
        self.batch("packed/32", &packed);
        for len in [32, 40, 64, 72, 73, 105, 256, 4096] {
            let inputs: Vec<_> = (0..64).map(|i| pattern(len, i)).collect();
            self.batch(&format!("batch/{len}"), &inputs);
        }
        let parents: [[u8; 64]; 64] =
            std::array::from_fn(|i| pattern(64, i as u8).try_into().unwrap());
        self.batch("packed/64", &parents);
        self.cached(24);
        self.cached(32);
    }

    fn parallel(&mut self) {
        // A single SHA-512 stream is sequential for every implementation.
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
        for len in [131_072, 262_144, 1_048_576, 16_777_216] {
            let data = pattern(len, 0);
            self.compare(
                &format!("across/{len}"),
                len,
                1,
                || cw::hash(black_box(&data)),
                || rust(black_box(&data)),
                || aws(black_box(&data)),
                || Builtin::hash_across(&[black_box(&data)], &strategy).0,
            );
        }

        // Use the same worker budget as the earlier standalone hash campaigns.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .unwrap();
        for len in [64, 4096] {
            let inputs: Vec<_> = (0..128).map(|i| pattern(len, i)).collect();
            self.compare(
                &format!("parallel/{len}"),
                len,
                inputs.len(),
                || batch_in_pool(black_box(&inputs), &strategy),
                || pool.install(|| black_box(&inputs).par_iter().map(|m| rust(m)).collect()),
                || pool.install(|| black_box(&inputs).par_iter().map(|m| aws(m)).collect()),
                || {
                    Builtin::hash_many(black_box(&inputs), &strategy)
                        .into_iter()
                        .map(|d| d.0)
                        .collect()
                },
            );
        }
    }
}

fn verify() {
    // Include all padding residues, nonuniform batches, repeated snapshots and overlapping inputs.
    let data = pattern(8192, 13);
    for len in (0..=768).chain([1023, 1024, 1025, 2049, 4095, 4096, 4097, 8192]) {
        let m = &data[..len];
        let expected_256: [u8; 32] = sha2::Sha256::digest(m).into();
        assert_eq!(sha256::hash(m), expected_256);
        assert_eq!(digest(&aws_lc_rs::digest::SHA256, m).as_ref(), expected_256);
        let expected = rust(m);
        assert_eq!(cw::hash(m), expected);
        assert_eq!(aws(m), expected);
        let mut h = cw::Hasher::new();
        let prefix = len / 2;
        h.update(&m[..prefix]);
        assert_eq!(h.finalize(), rust(&m[..prefix]));
        h.update(&m[prefix..]);
        assert_eq!(h.finalize(), expected);
        for mid in [0, 1, 8, 63, 64, 111, 112, 127, 128, 129, len / 2, len] {
            let i = mid.min(len);
            let parts = [&m[..i], &[][..], &m[i..]];
            assert_eq!(cw::hash_parts(&parts), expected);
            assert_eq!(
                cw::hash_pair_parts(&parts, &[&m[i..]]),
                (expected, rust(&m[i..]))
            );
        }

        // Every tail width, with and without an aligned prefix.
        let inputs: Vec<_> = (0..19)
            .map(|i| &data[i..][..len.min(data.len() - i)])
            .collect();
        for n in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 19] {
            let input = &inputs[..n];
            let mut out = vec![[0; 64]; n];
            cw::hash_many(input, &mut out);
            for (m, d) in input.iter().zip(&out) {
                assert_eq!(*d, rust(m));
            }
            for k in [127, 128] {
                let mut h = cw::Hasher::new();
                h.update(&data[..k]);
                h.finalize_many(input, &mut out);
                for (m, d) in input.iter().zip(&out) {
                    assert_eq!(*d, rust_parts(&[&data[..k], m]));
                }
            }
        }
    }
    eprintln!("Complete outputs match the references.");
}

fn main() {
    eprintln!("Commonware backend {:?}", dispatch(Backend));
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "single".to_owned());
    let mut bench = Bench {
        rounds: args.next().map_or(8, |v| v.parse().unwrap()),
        duration: Duration::from_millis(args.next().map_or(150, |v| v.parse().unwrap())),
        filter: args.next().unwrap_or_default(),
        rows: Vec::new(),
    };
    match mode.as_str() {
        "single" => bench.sequential(),
        "parallel" => bench.parallel(),
        "verify" => return verify(),
        _ => panic!("expected single, parallel, or verify"),
    }
    assert!(!bench.rows.is_empty());
    println!("{}", serde_json::to_string_pretty(&bench.rows).unwrap());
}
