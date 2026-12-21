use commonware_cryptography::{Hasher, Sha256, StridedLayout};
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use rand::Rng;
use std::hint::black_box;

/// Messages hashed per iteration.
const COUNT: usize = 256;

/// The length of the position ahead of a Merkle leaf's element.
const POSITION_LEN: usize = 8;

fn bench_hash_strided(c: &mut Criterion) {
    let mut sampler = test_rng();

    // Merkle leaf messages of one to four blocks, packed back to back.
    for len in [40, 73, 105, 150, 200] {
        let mut messages = vec![0u8; COUNT * len];
        sampler.fill_bytes(&mut messages);
        let mut out = vec![Sha256::hash(&[]); COUNT];

        // Each message hashed alone, in the parts a Merkle hasher gives it.
        c.bench_function(
            &format!("{}::individual/len={len} count={COUNT}", module_path!()),
            |b| {
                b.iter(|| {
                    for (message, digest) in messages.chunks_exact(len).zip(out.iter_mut()) {
                        let (position, element) = black_box(message).split_at(POSITION_LEN);
                        *digest = Sha256::hash(&[position, element]);
                    }
                    black_box(&out);
                })
            },
        );

        // Each message copied into its slot, then all of them hashed together.
        let stride = Sha256::strided_layout(len).map_or(len, StridedLayout::stride);
        let mut buffer = vec![0u8; COUNT * stride];
        c.bench_function(
            &format!("{}::strided/len={len} count={COUNT}", module_path!()),
            |b| {
                b.iter(|| {
                    let slots = buffer.chunks_exact_mut(stride);
                    for (message, slot) in messages.chunks_exact(len).zip(slots) {
                        slot[..len].copy_from_slice(black_box(message));
                    }
                    Sha256::hash_strided(&mut buffer, stride, len, &mut out);
                    black_box(&out);
                })
            },
        );
    }
}

criterion_group!(benches, bench_hash_strided);
