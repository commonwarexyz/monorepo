use commonware_cryptography::{Hasher, Sha3_256 as Native, sha3_256::Digest};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::NZUsize;
use rayon::prelude::*;
use serde_json::{Value, json};
use sha3::Digest as _;
use std::{
    fmt::Debug,
    hint::black_box,
    time::{Duration, Instant},
};
use tiny_keccak::{Hasher as _, Sha3 as Tiny};

const METHODS: [&str; 3] = ["commonware", "sha3", "tiny_keccak"];

struct Backend;

impl<S: commonware_simd::Simd> commonware_simd::Operation<S> for Backend {
    type Output = &'static str;

    fn portable(self, _: S) -> Self::Output {
        std::any::type_name::<S>()
    }
}

// Read aggregate thread CPU time outside the timed interval to observe pool activity.
fn cpu_ns() -> u64 {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .map(|entry| {
            let stat = std::fs::read_to_string(entry.unwrap().path().join("schedstat")).unwrap();
            stat.split_whitespace()
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        })
        .sum()
}

impl keccak::BackendClosure for Backend {
    fn call_once<B: keccak::Backend>(self) {
        eprintln!("RustCrypto backend: {}", std::any::type_name::<B>());
    }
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
        sha3: impl Fn() -> T,
        tiny: impl Fn() -> T,
    ) {
        // Check all outputs before timing the complete operation.
        if !self.filter.is_empty() && !self.filter.split(',').any(|p| name.contains(p)) {
            return;
        }
        let expected = sha3();
        assert_eq!(native(), expected, "native {name}");
        assert_eq!(tiny(), expected, "tiny {name}");

        // Rotate the first method on each pass. Keep every sample for paired comparisons.
        let mut ns = serde_json::Map::new();
        for key in METHODS {
            ns.insert(key.to_owned(), json!([]));
        }
        let bytes = len * count;
        for round in 0..self.rounds {
            for step in 0..METHODS.len() {
                let i = (step + round) % METHODS.len();
                let activity = name
                    .starts_with("parallel/")
                    .then(|| (cpu_ns(), Instant::now()));
                let value = match i {
                    0 => self.time(bytes, &native),
                    1 => self.time(bytes, &sha3),
                    _ => self.time(bytes, &tiny),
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
            || Digest(commonware_cryptography_keccak::hash(black_box(&data))),
            || rustcrypto(black_box(&data)),
            || tiny(black_box(&data)),
        );
    }

    fn fragmented(&mut self, name: &str, left: &[&[u8]], right: &[&[u8]]) {
        // Retain identical part boundaries for each implementation.
        let len = left.iter().map(|x| x.len()).sum();
        self.compare(
            &format!("parts/{name}"),
            len,
            1,
            || Native::hash(black_box(left)),
            || rustcrypto_parts(black_box(left)),
            || tiny_parts(black_box(left)),
        );

        // Both messages of a pair are independent Merkle parents.
        if name.contains("node") {
            self.compare(
                &format!("pair/{name}"),
                len,
                2,
                || Native::hash_pair(black_box(left), black_box(right), &Sequential),
                || {
                    (
                        rustcrypto_parts(black_box(left)),
                        rustcrypto_parts(black_box(right)),
                    )
                },
                || (tiny_parts(black_box(left)), tiny_parts(black_box(right))),
            );
        }
    }

    fn many<M: AsRef<[u8]> + Sync>(&mut self, name: &str, messages: &[M]) {
        // All methods return one owned vector of digests in input order.
        self.compare(
            name,
            messages[0].as_ref().len(),
            messages.len(),
            || Native::hash_many(black_box(messages), &Sequential),
            || {
                black_box(messages)
                    .iter()
                    .map(|m| rustcrypto(m.as_ref()))
                    .collect()
            },
            || {
                black_box(messages)
                    .iter()
                    .map(|m| tiny(m.as_ref()))
                    .collect()
            },
        );
    }

    fn parallel(&mut self) {
        // Each message needs its preceding sponge state, even with a worker pool.
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
        for len in [131_072, 262_144, 1_048_576, 16_777_216] {
            let data = pattern(len, 0);
            self.compare(
                &format!("across/{len}"),
                len,
                1,
                || Native::hash_across(&[black_box(&data)], &strategy),
                || rustcrypto(black_box(&data)),
                || tiny(black_box(&data)),
            );
        }

        // Both reference crates expose independent digests. Run them on an eight-worker pool.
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
                || Native::hash_many(black_box(&messages), &strategy),
                || {
                    pool.install(|| {
                        black_box(&messages)
                            .par_iter()
                            .map(|m| rustcrypto(m))
                            .collect()
                    })
                },
                || pool.install(|| black_box(&messages).par_iter().map(|m| tiny(m)).collect()),
            );
        }
    }

    fn control(&mut self, pooled: bool) {
        // Reuse the short parallel workload to isolate the effect of scheduling.
        let messages: Vec<_> = (0..128).map(|i| pattern(64, i)).collect();
        if !pooled {
            return self.many("control_serial/64", &messages);
        }

        // Run the three single-message APIs on the same indexed parallel iterator.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .unwrap();
        self.compare(
            "parallel/control",
            64,
            messages.len(),
            || {
                pool.install(|| {
                    black_box(&messages)
                        .par_iter()
                        .map(|m| Native::hash(&[m]))
                        .collect::<Vec<_>>()
                })
            },
            || {
                pool.install(|| {
                    black_box(&messages)
                        .par_iter()
                        .map(|m| rustcrypto(m))
                        .collect()
                })
            },
            || pool.install(|| black_box(&messages).par_iter().map(|m| tiny(m)).collect()),
        );
    }

    fn sequential(&mut self) {
        // Use the BLAKE3 single-message size ladder.
        for len in [
            32, 64, 135, 136, 137, 256, 1024, 4096, 8192, 16384, 32768, 65536, 262144, 1048576,
            16777216,
        ] {
            self.single(len);
        }

        // Stream 4 KiB with updates that cross the 136-byte rate boundary.
        let bytes = pattern(4096, 37);
        let parts: Vec<_> = bytes.chunks(73).collect();
        self.compare(
            "stream/4096",
            bytes.len(),
            1,
            || {
                let mut h = Native::default();
                for part in black_box(&parts) {
                    h.update(part);
                }
                h.finalize().1
            },
            || rustcrypto_parts(black_box(&parts)),
            || tiny_parts(black_box(&parts)),
        );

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
    Digest(sha3::Sha3_256::digest(data).into())
}

fn tiny(data: &[u8]) -> Digest {
    let mut h = Tiny::v256();
    h.update(data);
    let mut out = [0; 32];
    h.finalize(&mut out);
    Digest(out)
}

fn rustcrypto_parts(parts: &[&[u8]]) -> Digest {
    let mut h = sha3::Sha3_256::new();
    for part in parts {
        h.update(part);
    }
    Digest(h.finalize().into())
}

fn tiny_parts(parts: &[&[u8]]) -> Digest {
    let mut h = Tiny::v256();
    for part in parts {
        h.update(part);
    }
    let mut out = [0; 32];
    h.finalize(&mut out);
    Digest(out)
}

fn main() {
    eprintln!("Commonware backend: {}", commonware_simd::dispatch(Backend));
    keccak::Keccak::new().with_backend(Backend);
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "single".to_owned());
    let mut bench = Bench {
        rounds: args.next().map_or(6, |v| v.parse().unwrap()),
        duration: Duration::from_millis(args.next().map_or(150, |v| v.parse().unwrap())),
        filter: args.next().unwrap_or_default(),
        rows: Vec::new(),
    };
    match mode.as_str() {
        "single" => bench.sequential(),
        "parallel" => bench.parallel(),
        "serial-control" => bench.control(false),
        "rayon-control" => bench.control(true),
        _ => panic!("expected single, parallel, serial-control or rayon-control"),
    }
    assert!(!bench.rows.is_empty());
    println!("{}", serde_json::to_string_pretty(&bench.rows).unwrap());
}
