use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, PrivateKey, Variant,
    native::{MlDsa44 as Native44, MlDsa65 as Native65, MlDsa87 as Native87},
};
use commonware_math::algebra::Random;
use commonware_utils::test_rng;
use ml_dsa::{B32, Keypair, MlDsa44 as Rc44, MlDsa65 as Rc65, MlDsa87 as Rc87, SigningKey};
use std::hint::black_box;
use std::time::Instant;

fn make_msgs() -> [[u8; 32]; 64] {
    let mut msgs = [[0u8; 32]; 64];
    for i in 0..64 {
        for j in 0..32 {
            msgs[i][j] = ((i * 37 + j * 13 + 7) & 0xFF) as u8;
        }
    }
    msgs
}

fn measure_per_op(mut f: impl FnMut(), ops_per_call: usize, min_calls: usize, min_us: f64) -> f64 {
    for _ in 0..3 {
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

fn bench_cw<V: Variant>(name: &str) -> serde_json::Value {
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
        200_000.0,
    );
    let sn = measure_per_op(
        || {
            for m in &msgs {
                black_box(sk.sign(b"", m));
            }
        },
        64,
        2,
        250_000.0,
    );
    let vf = measure_per_op(
        || {
            for (m, s) in msgs.iter().zip(sigs.iter()) {
                assert!(black_box(pk.verify(b"", m, s)));
            }
        },
        64,
        2,
        200_000.0,
    );
    serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf })
}

#[allow(deprecated)]
fn bench_rc<P: ml_dsa::MlDsaParams>(name: &str) -> serde_json::Value {
    let msgs = make_msgs();
    let seed = B32::from([0x11u8; 32]);
    let kp = SigningKey::<P>::from_seed(&seed);
    let sk = kp.expanded_key();
    let vk = kp.verifying_key();
    let sigs: Vec<_> = msgs
        .iter()
        .map(|m| sk.sign_deterministic(m, &[]).unwrap())
        .collect();
    for (m, s) in msgs.iter().zip(sigs.iter()) {
        assert!(vk.verify_with_context(m, &[], s));
    }
    let mut counter = 0u8;
    let kg = measure_per_op(
        || {
            counter = counter.wrapping_add(1);
            let s = B32::from([counter; 32]);
            black_box(SigningKey::<P>::from_seed(&s));
        },
        1,
        50,
        200_000.0,
    );
    let sn = measure_per_op(
        || {
            for m in &msgs {
                black_box(sk.sign_deterministic(m, &[]).unwrap());
            }
        },
        64,
        2,
        250_000.0,
    );
    let vf = measure_per_op(
        || {
            for (m, s) in msgs.iter().zip(sigs.iter()) {
                assert!(black_box(vk.verify_with_context(m, &[], s)));
            }
        },
        64,
        2,
        200_000.0,
    );
    serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf })
}

fn main() {
    let out = serde_json::json!({
        "primitive": "ML-DSA",
        "commonware": [bench_cw::<Native44>("ml_dsa_44"), bench_cw::<Native65>("ml_dsa_65"), bench_cw::<Native87>("ml_dsa_87")],
        "aws_lc_rs":  [bench_cw::<MlDsa44>("ml_dsa_44"), bench_cw::<MlDsa65>("ml_dsa_65"), bench_cw::<MlDsa87>("ml_dsa_87")],
        "rustcrypto": [bench_rc::<Rc44>("ml_dsa_44"), bench_rc::<Rc65>("ml_dsa_65"), bench_rc::<Rc87>("ml_dsa_87")],
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
