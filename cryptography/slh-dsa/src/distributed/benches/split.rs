//! Splitting a signature: ordinary verification that keeps the intermediate roots, followed by
//! copying each verifier's parts into its component.

use crate::{Fixture, NAMESPACE, committees, enabled, for_each_variant};
use commonware_cryptography_slh_dsa::{
    Variant,
    distributed::{self, Assignment},
};
use criterion::{Criterion, Throughput, criterion_group};
use std::hint::black_box;

fn bench_variant<V: Variant>(variant: &str, c: &mut Criterion) {
    if !enabled(variant) {
        return;
    }
    let fx = Fixture::<V>::new();
    let sigs = fx.len();
    let mut group = c.benchmark_group(module_path!());
    group.throughput(Throughput::Elements(sigs as u64));
    for &(n, t) in committees() {
        let assignment = Assignment::<V>::by_size(n, t).unwrap();
        group.bench_function(format!("variant={variant} sigs={sigs} n={n} t={t}"), |b| {
            b.iter(|| {
                for (m, s) in fx.messages.iter().zip(&fx.signatures) {
                    black_box(
                        distributed::split(&fx.public_key, NAMESPACE, m, s, &assignment).unwrap(),
                    );
                }
            })
        });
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
