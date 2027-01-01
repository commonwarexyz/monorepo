use commonware_cryptography::{BloomFilter, sha256::Sha256};
use commonware_utils::{NZUsize, rational::BigRationalExt};
use criterion::{Criterion, criterion_group};
use num_rational::BigRational;
use std::hint::black_box;

fn benchmark_with_rate(c: &mut Criterion) {
    for num_items in [100, 10_000] {
        for (fp_rate, fp_label) in [
            (BigRational::from_frac_u64(1, 10), "10%"),
            (BigRational::from_frac_u64(1, 1000), "0.1%"),
            (BigRational::from_frac_u64(1, 10_000), "0.01%"),
        ] {
            c.bench_function(
                &format!("{}/items={num_items} fp_rate={fp_label}", module_path!()),
                |b| {
                    b.iter(|| {
                        BloomFilter::<Sha256>::with_rate(
                            NZUsize!(black_box(num_items)),
                            black_box(&fp_rate).clone(),
                        )
                    });
                },
            );
        }
    }
}

criterion_group!(benches, benchmark_with_rate);
