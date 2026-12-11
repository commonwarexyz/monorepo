use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_faest::{Faest128f, Faest128s, FaestEm128f, PrivateKey, Variant};
use commonware_math::algebra::Random;
use commonware_utils::test_rng;
use std::hint::black_box;
use std::time::Instant;

fn bench_variant<V: Variant>(name: &str) -> serde_json::Value {
    let mut rng = test_rng();
    let ns = b"";
    let msg = [0x42u8; 32];
    let sk = PrivateKey::<V>::random(&mut rng);
    let pk = sk.public_key();
    let sig = sk.sign(ns, &msg);
    assert!(pk.verify(ns, &msg, &sig));

    let measure = |mut f: Box<dyn FnMut()>, min_us: f64| -> (f64, Vec<f64>) {
        for _ in 0..3 { f(); }
        let mut r = Vec::new();
        for _ in 0..5 {
            let mut it = 0usize;
            let t0 = Instant::now();
            while it < 5 || (t0.elapsed().as_secs_f64() * 1e6) < min_us {
                f();
                it += 1;
            }
            r.push(t0.elapsed().as_secs_f64() * 1e6 / (it as f64));
        }
        let mut s = r.clone();
        s.sort_by(|a, b| a.total_cmp(b));
        (s[2], r)
    };

    let (kg, r_kg) = measure(Box::new(|| { black_box(PrivateKey::<V>::random(&mut rng)); }), 200_000.0);
    let (sn, r_sn) = measure(Box::new(|| { black_box(sk.sign(ns, &msg)); }), 250_000.0);
    let (vf, r_vf) = measure(Box::new(|| { assert!(black_box(pk.verify(ns, &msg, &sig))); }), 250_000.0);
    serde_json::json!({
        "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf,
        "rounds_kg": r_kg, "rounds_sn": r_sn, "rounds_vf": r_vf
    })
}

fn main() {
    let out = serde_json::json!([
        bench_variant::<Faest128f>("faest_128f"),
        bench_variant::<FaestEm128f>("faest_em_128f"),
        bench_variant::<Faest128s>("faest_128s"),
    ]);
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
