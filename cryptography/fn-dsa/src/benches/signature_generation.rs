use commonware_cryptography::Signer as _;
use commonware_cryptography_fn_dsa::{FnDsa512, FnDsa1024, PrivateKey, Variant};
use commonware_math::algebra::Random;
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

fn bench_variant<V: Variant>(c: &mut Criterion, name: &str) {
    let mut rng = test_rng();
    let namespace = b"namespace";
    let msg = [0x42u8; 32];
    let private_key = PrivateKey::<V>::random(&mut rng);
    c.bench_function(
        &format!(
            "{}/variant={} ns_len={} msg_len={}",
            module_path!(),
            name,
            namespace.len(),
            msg.len()
        ),
        |b| {
            b.iter(|| black_box(private_key.sign(namespace, &msg)));
        },
    );
}

fn bench_signature_generation(c: &mut Criterion) {
    bench_variant::<FnDsa512>(c, "fn_dsa_512");
    #[cfg(commonware_stability_WIP)]
    bench_variant::<commonware_cryptography_fn_dsa::native::FnDsa512>(c, "native_fn_dsa_512");
    bench_variant::<FnDsa1024>(c, "fn_dsa_1024");
    #[cfg(commonware_stability_WIP)]
    bench_variant::<commonware_cryptography_fn_dsa::native::FnDsa1024>(c, "native_fn_dsa_1024");
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(20);
    targets = bench_signature_generation
}
