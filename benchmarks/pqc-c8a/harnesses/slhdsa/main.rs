use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_slh_dsa::{
    PrivateKey, SlhDsaBlake3_128f, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaShake128f, Variant,
};
use commonware_math::algebra::Random;
use commonware_utils::test_rng;
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s, Shake128f, SigningKey as RcSk, VerifyingKey as RcVk};
use signature::{Signer as RcSigner, Verifier as RcVerifier};
use std::hint::black_box;
use std::time::Instant;

fn measure(mut f: impl FnMut(), min_it: usize, min_us: f64) -> (f64, Vec<f64>) {
    for _ in 0..2 { f(); }
    let mut r = Vec::new();
    for _ in 0..5 {
        let mut it = 0usize;
        let t0 = Instant::now();
        while it < min_it || (t0.elapsed().as_secs_f64() * 1e6) < min_us {
            f();
            it += 1;
        }
        r.push(t0.elapsed().as_secs_f64() * 1e6 / (it as f64));
    }
    let mut s = r.clone();
    s.sort_by(|a, b| a.total_cmp(b));
    (s[2], r)
}

fn bench_cw<V: Variant>(name: &str) -> serde_json::Value {
    let mut rng = test_rng();
    let msg = [0x42u8; 32];
    let sk = PrivateKey::<V>::random(&mut rng);
    let pk = sk.public_key();
    let sig = sk.sign(b"", &msg);
    assert!(pk.verify(b"", &msg, &sig));
    let (kg, r_kg) = measure(|| { black_box(PrivateKey::<V>::random(&mut rng)); }, 3, 200_000.0);
    let (sn, r_sn) = measure(|| { black_box(sk.sign(b"", &msg)); }, 3, 250_000.0);
    let (vf, r_vf) = measure(|| { assert!(black_box(pk.verify(b"", &msg, &sig))); }, 5, 200_000.0);
    serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf, "rounds_kg": r_kg, "rounds_sn": r_sn, "rounds_vf": r_vf })
}

fn bench_rc<P: ParameterSet>(name: &str) -> serde_json::Value {
    let mut rng = test_rng();
    let msg = [0x42u8; 32];
    let sk = RcSk::<P>::new(&mut rng);
    let vk: RcVk<P> = sk.as_ref().clone();
    let sig = sk.sign(&msg);
    assert!(vk.verify(&msg, &sig).is_ok());
    let (kg, r_kg) = measure(|| { black_box(RcSk::<P>::new(&mut rng)); }, 3, 200_000.0);
    let (sn, r_sn) = measure(|| { black_box(sk.sign(&msg)); }, 3, 250_000.0);
    let (vf, r_vf) = measure(|| { assert!(black_box(vk.verify(&msg, &sig)).is_ok()); }, 5, 200_000.0);
    serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf, "rounds_kg": r_kg, "rounds_sn": r_sn, "rounds_vf": r_vf })
}

fn main() {
    let cw = serde_json::json!([
        bench_cw::<SlhDsaSha2_128f>("sha2_128f"),
        bench_cw::<SlhDsaShake128f>("shake_128f"),
        bench_cw::<SlhDsaSha2_128s>("sha2_128s"),
        bench_cw::<SlhDsaBlake3_128f>("blake3_128f"),
    ]);
    let rc = serde_json::json!([
        bench_rc::<Sha2_128f>("sha2_128f"),
        bench_rc::<Shake128f>("shake_128f"),
        bench_rc::<Sha2_128s>("sha2_128s"),
    ]);
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "commonware": cw, "rustcrypto": rc })).unwrap());
}
