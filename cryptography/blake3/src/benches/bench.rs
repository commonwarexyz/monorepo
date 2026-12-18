use commonware_allocator::mimalloc;
use commonware_cryptography_blake3::native::{
    Hasher, hash, hash_chains, hash_many, hash_many_packed_32, hash_pairs, hash_parts,
};
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group, criterion_main};
use rand::Rng as _;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

fn bench_blake3(c: &mut Criterion) {
    let mut rng = test_rng();

    for len in [
        32usize, 64, 256, 1024, 4096, 16_384, 32_768, 65_536, 262_144, 1_048_576,
    ] {
        let mut msg = vec![0u8; len];
        rng.fill_bytes(&mut msg);
        c.bench_function(&format!("{}::hash/len={len}", module_path!()), |b| {
            b.iter(|| black_box(hash(black_box(&msg))));
        });
    }

    let mut qmdb_buf = [0u8; 72];
    rng.fill_bytes(&mut qmdb_buf);
    for (shape, parts) in [
        ("bmt_leaf", vec![&qmdb_buf[..4], &qmdb_buf[4..36]]),
        ("mmr_leaf", vec![&qmdb_buf[..8], &qmdb_buf[8..40]]),
        ("bmt_node", vec![&qmdb_buf[..32], &qmdb_buf[32..64]]),
        (
            "mmr_node",
            vec![&qmdb_buf[..8], &qmdb_buf[8..40], &qmdb_buf[40..72]],
        ),
    ] {
        c.bench_function(
            &format!("{}::hash_parts/shape={shape}", module_path!()),
            |b| {
                b.iter(|| black_box(hash_parts(black_box(&parts))));
            },
        );
    }

    for len in [40usize, 64, 72, 256] {
        let msgs: Vec<Vec<u8>> = (0..64)
            .map(|_| {
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                v
            })
            .collect();
        let mut outs = vec![[0u8; 32]; 64];
        c.bench_function(
            &format!("{}::hash_many/count=64 len={len}", module_path!()),
            |b| {
                b.iter(|| {
                    hash_many(black_box(&msgs), black_box(&mut outs));
                });
            },
        );
    }

    let packed32: Vec<[u8; 32]> = (0..64)
        .map(|_| {
            let mut p = [0u8; 32];
            rng.fill_bytes(&mut p);
            p
        })
        .collect();
    let mut packed_outs = vec![[0u8; 32]; 64];
    c.bench_function(
        &format!("{}::hash_many_packed_32/count=64", module_path!()),
        |b| {
            b.iter(|| hash_many_packed_32(black_box(&packed32), black_box(&mut packed_outs)));
        },
    );

    let pairs: Vec<[u8; 64]> = (0..64)
        .map(|_| {
            let mut p = [0u8; 64];
            rng.fill_bytes(&mut p);
            p
        })
        .collect();
    let mut pair_outs = vec![[0u8; 32]; 64];
    c.bench_function(&format!("{}::hash_pairs/count=64", module_path!()), |b| {
        b.iter(|| hash_pairs(black_box(&pairs), black_box(&mut pair_outs)));
    });

    let mut prefix = [0u8; 16];
    rng.fill_bytes(&mut prefix);
    let mut adrs = vec![[0u8; 32]; 16];
    let mut vals = vec![[0u8; 16]; 16];
    for a in &mut adrs {
        rng.fill_bytes(a);
    }
    for v in &mut vals {
        rng.fill_bytes(v);
    }
    c.bench_function(
        &format!("{}::hash_chains/count=16 steps=16", module_path!()),
        |b| {
            b.iter(|| {
                hash_chains(
                    black_box(&prefix),
                    black_box(&mut adrs),
                    black_box(&mut vals),
                    0,
                    16,
                );
            });
        },
    );

    let mut h = Hasher::new();
    h.update(&qmdb_buf);
    let mut xof_buf = vec![0u8; 16_384];
    c.bench_function(&format!("{}::xof/len=16384", module_path!()), |b| {
        b.iter(|| {
            let mut r = h.finalize_xof();
            r.fill(black_box(&mut xof_buf));
        });
    });
}

criterion_group!(benches, bench_blake3);
criterion_main!(benches);
