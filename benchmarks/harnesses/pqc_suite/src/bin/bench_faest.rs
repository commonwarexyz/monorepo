use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_faest::*;
use commonware_math::algebra::Random;
use commonware_utils::test_rng;
use std::hint::black_box;
use std::time::Instant;

fn make_msgs() -> [[u8; 32]; 16] {
    let mut msgs = [[0u8; 32]; 16];
    for i in 0..16 {
        for j in 0..32 {
            msgs[i][j] = ((i * 37 + j * 13 + 7) & 0xFF) as u8;
        }
    }
    msgs
}

fn measure_per_op(mut f: impl FnMut(), ops_per_call: usize, min_calls: usize, min_us: f64) -> f64 {
    for _ in 0..2 {
        f();
    }
    let mut r = Vec::new();
    for _ in 0..5 {
        let mut calls = 0usize;
        let t0 = Instant::now();
        while calls < min_calls || (t0.elapsed().as_secs_f64() * 1e6) < min_us {
            f();
            calls += 1;
        }
        r.push(t0.elapsed().as_secs_f64() * 1e6 / ((calls * ops_per_call) as f64));
    }
    r.sort_by(|a, b| a.total_cmp(b));
    r[2]
}

fn bench_variant<V: Variant>(name: &str) -> serde_json::Value {
    let mut rng = test_rng();
    let msgs = make_msgs();
    let sk = PrivateKey::<V>::random(&mut rng);
    let pk = sk.public_key();
    let sigs: Vec<_> = msgs.iter().map(|m| sk.sign(b"", m)).collect();
    for (m, s) in msgs.iter().zip(sigs.iter()) {
        assert!(pk.verify(b"", m, s));
    }
    let kg = measure_per_op(
        || {
            black_box(PrivateKey::<V>::random(&mut rng));
        },
        1,
        50,
        150_000.0,
    );
    let sn = measure_per_op(
        || {
            for m in &msgs {
                black_box(sk.sign(b"", m));
            }
        },
        16,
        1,
        250_000.0,
    );
    let vf = measure_per_op(
        || {
            for (m, s) in msgs.iter().zip(sigs.iter()) {
                assert!(black_box(pk.verify(b"", m, s)));
            }
        },
        16,
        1,
        250_000.0,
    );
    serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf })
}

fn main() {
    let out = serde_json::json!([
        bench_variant::<Faest128f>("faest_128f"),
        bench_variant::<FaestEm128f>("faest_em_128f"),
        bench_variant::<Faest128s>("faest_128s"),
        bench_variant::<FaestEm128s>("faest_em_128s"),
        bench_variant::<Faest192f>("faest_192f"),
        bench_variant::<FaestEm192f>("faest_em_192f"),
        bench_variant::<Faest192s>("faest_192s"),
        bench_variant::<FaestEm192s>("faest_em_192s"),
        bench_variant::<Faest256f>("faest_256f"),
        bench_variant::<FaestEm256f>("faest_em_256f"),
        bench_variant::<Faest256s>("faest_256s"),
        bench_variant::<FaestEm256s>("faest_em_256s"),
    ]);
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
