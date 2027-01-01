use commonware_bench::Inputs;
use commonware_cryptography_quasi::rs::{self, DIGEST_LEN};
use commonware_utils::{NZU32, NZUsize};
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

/// Benchmarks Reed-Solomon encoding of a digest across the full evaluation domain.
fn bench_rs_encode_all(c: &mut Criterion) {
    let digest = [0x5au8; DIGEST_LEN];
    let cases = match Inputs::current() {
        Inputs::Smoke => &[(NZU32!(100), NZUsize!(1))][..],
        Inputs::Standard | Inputs::Full => &[
            (NZU32!(100), NZUsize!(1)),
            (NZU32!(46), NZUsize!(2)),
            (NZU32!(256), NZUsize!(1)),
        ][..],
    };

    for &(n, d) in cases {
        let mut out = vec![0u8; d.get() * rs::domain_size(n).get()];
        c.bench_function(
            &format!("{}/n={} d={}", module_path!(), n.get(), d.get()),
            |b| {
                b.iter(|| rs::encode_all(black_box(&digest), n, d, black_box(&mut out)));
            },
        );
    }
}

criterion_group!(benches, bench_rs_encode_all);
