use commonware_allocator::mimalloc;
use commonware_math::{fields::goldilocks::F, poly::Interpolator};
use commonware_utils::{Faults, N3f1, TryFromIterator, ordered::BiMap};
use core::num::NonZeroU32;
use criterion::{Criterion, criterion_group, criterion_main};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

fn bench_interpolator_creation(c: &mut Criterion) {
    for &n in &[4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096] {
        let total = NonZeroU32::new(n).unwrap();
        let t = N3f1::quorum(total);
        let points = BiMap::try_from_iter((0..t).map(|i| (i, i + 1)))
            .expect("points should be in bijection");

        let label = format!(
            "{module}::interpolator_creation/n={n}",
            module = module_path!()
        );
        c.bench_function(&label, |b| {
            b.iter(|| {
                let _: Interpolator<u32, F> = Interpolator::roots_of_unity(total, points.clone());
            });
        });
    }
}

criterion_group!(benches, bench_interpolator_creation,);

criterion_main!(benches);
