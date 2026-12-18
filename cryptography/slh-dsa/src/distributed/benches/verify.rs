//! Verification of whole signatures against the checks a single verifier runs after a split.
//! Each iteration covers every fixture signature. The throughput counts verifications (whole
//! signatures or verifier components), so the time per element is the cost of one.

use crate::{Fixture, NAMESPACE, committees, enabled, for_each_variant};
use commonware_cryptography::Verifier as _;
use commonware_cryptography_slh_dsa::{
    Variant,
    distributed::{Assignment, Header},
};
use criterion::{Criterion, Throughput, criterion_group};
use std::{hint::black_box, time::Instant};

/// Median time in nanoseconds of the check of part `j` alone, over all signatures.
fn part_time<V: Variant>(
    fx: &Fixture<V>,
    single: &Assignment<V>,
    splits: &[(Header<V>, Vec<Vec<u8>>)],
    j: usize,
) -> u64 {
    let mut samples: Vec<u64> = (0..21)
        .map(|_| {
            let start = Instant::now();
            assert!(black_box(fx.verify(single, splits, j)));
            start.elapsed().as_nanos() as u64
        })
        .collect();
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn bench_variant<V: Variant>(variant: &str, c: &mut Criterion) {
    if !enabled(variant) {
        return;
    }
    let fx = Fixture::<V>::new();
    let sigs = fx.len();
    let parts = Assignment::<V>::PARTS;
    let name = |rest: String| format!("variant={variant} sigs={sigs} {rest}");
    let mut group = c.benchmark_group(module_path!());

    // Ordinary verification of the whole signature.
    group.throughput(Throughput::Elements(sigs as u64));
    group.bench_function(name("scope=full".into()), |b| {
        b.iter(|| {
            for (m, s) in fx.messages.iter().zip(&fx.signatures) {
                assert!(black_box(fx.public_key.verify(NAMESPACE, m, s)));
            }
        })
    });

    // With one verifier per part, verifier j checks part j alone: FORS for j = 0, XMSS above.
    let single = Assignment::<V>::cyclic(parts, parts).unwrap();
    let splits = fx.split(&single);
    group.throughput(Throughput::Elements(sigs as u64));
    group.bench_function(name("scope=fors".into()), |b| {
        b.iter(|| assert!(black_box(fx.verify(&single, &splits, 0))))
    });
    group.throughput(Throughput::Elements((sigs * (parts - 1)) as u64));
    group.bench_function(name("scope=xmss".into()), |b| {
        b.iter(|| {
            for j in 1..parts {
                assert!(black_box(fx.verify(&single, &splits, j)));
            }
        })
    });

    // Measured part costs balance time and locate the slowest verifier.
    let weights: Vec<u64> = (0..parts)
        .map(|j| part_time(&fx, &single, &splits, j))
        .collect();
    for &(n, t) in committees() {
        // All n verifiers. Balancing changes who checks what, not the total work.
        let by_size = Assignment::<V>::by_size(n, t).unwrap();
        let splits = fx.split(&by_size);
        group.throughput(Throughput::Elements((sigs * n) as u64));
        group.bench_function(name(format!("scope=verifier_avg n={n} t={t}")), |b| {
            b.iter(|| {
                for i in 0..n {
                    assert!(black_box(fx.verify(&by_size, &splits, i)));
                }
            })
        });

        // The verifier with the largest measured load under each balancing rule.
        let by_time = Assignment::<V>::balanced(n, t, |j| weights[j]).unwrap();
        for (balance, assignment) in [("size", &by_size), ("time", &by_time)] {
            let splits = fx.split(assignment);
            let load = |i: usize| assignment.parts(i).iter().map(|&j| weights[j]).sum::<u64>();
            let peak = (0..n).max_by_key(|&i| load(i)).unwrap();
            group.throughput(Throughput::Elements(sigs as u64));
            group.bench_function(
                name(format!("scope=verifier_peak n={n} t={t} balance={balance}")),
                |b| b.iter(|| assert!(black_box(fx.verify(assignment, &splits, peak)))),
            );
        }
    }
    group.finish();
}

fn bench_all(c: &mut Criterion) {
    for_each_variant!(bench_variant, c);
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_all,
}
