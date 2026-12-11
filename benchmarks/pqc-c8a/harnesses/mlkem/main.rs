use commonware_cryptography_ml_kem::{
    MlKem512, MlKem768, MlKem1024, Variant,
    native::{MlKem512 as Native512, MlKem768 as Native768, MlKem1024 as Native1024},
};
use commonware_utils::test_rng;
use ml_kem::{
    KemCore, MlKem512 as Rc512, MlKem768 as Rc768, MlKem1024 as Rc1024,
    kem::{Decapsulate, Encapsulate},
};
use std::hint::black_box;
use std::time::Instant;

fn measure(mut f: impl FnMut(), min_it: usize, min_us: f64) -> (f64, Vec<f64>) {
    for _ in 0..50 { f(); }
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
    let (dk, ek) = V::generate(&mut rng);
    let (ct, ss1) = V::encapsulate(&mut rng, &ek).unwrap();
    let ss2 = V::decapsulate(dk, &ct).unwrap();
    ss1.expose(|a| ss2.expose(|b| assert_eq!(a, b)));

    let (kg, r_kg) = measure(|| { black_box(V::generate(&mut rng)); }, 500, 250_000.0);
    let (en, r_en) = measure(|| { black_box(V::encapsulate(&mut rng, &ek).unwrap()); }, 500, 250_000.0);

    let mut r_de = Vec::new();
    let batch = 512usize;
    for _ in 0..5 {
        let mut total_us = 0.0f64;
        let mut total_it = 0usize;
        while total_us < 250_000.0 {
            let mut items = Vec::with_capacity(batch);
            for _ in 0..batch {
                let (d, e) = V::generate(&mut rng);
                let (c, _) = V::encapsulate(&mut rng, &e).unwrap();
                items.push((d, c));
            }
            let t0 = Instant::now();
            for (d, c) in items {
                black_box(V::decapsulate(d, &c).unwrap());
            }
            total_us += t0.elapsed().as_secs_f64() * 1e6;
            total_it += batch;
        }
        r_de.push(total_us / (total_it as f64));
    }
    let mut s_de = r_de.clone();
    s_de.sort_by(|a, b| a.total_cmp(b));
    let de = s_de[2];

    serde_json::json!({ "variant": name, "keygen_us": kg, "encaps_us": en, "decaps_us": de, "rounds_kg": r_kg, "rounds_en": r_en, "rounds_de": r_de })
}

struct DetRng(u64);
impl rand_core_06::RngCore for DetRng {
    fn next_u32(&mut self) -> u32 { self.next_u64() as u32 }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for c in dest.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            c.copy_from_slice(&b[..c.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> { self.fill_bytes(dest); Ok(()) }
}
impl rand_core_06::CryptoRng for DetRng {}

fn bench_rc<K: KemCore>(name: &str) -> serde_json::Value {
    let mut rng = DetRng(13);
    let (dk, ek) = K::generate(&mut rng);
    let (ct, ss1) = ek.encapsulate(&mut rng).unwrap();
    let ss2 = dk.decapsulate(&ct).unwrap();
    assert_eq!(ss1, ss2);
    let (kg, r_kg) = measure(|| { black_box(K::generate(&mut rng)); }, 500, 250_000.0);
    let (en, r_en) = measure(|| { black_box(ek.encapsulate(&mut rng).unwrap()); }, 500, 250_000.0);
    let (de, r_de) = measure(|| { black_box(dk.decapsulate(&ct).unwrap()); }, 500, 250_000.0);
    serde_json::json!({ "variant": name, "keygen_us": kg, "encaps_us": en, "decaps_us": de, "rounds_kg": r_kg, "rounds_en": r_en, "rounds_de": r_de })
}

fn main() {
    let out = serde_json::json!({
        "primitive": "ML-KEM",
        "commonware_native": [
            bench_cw::<Native512>("ml_kem_512"),
            bench_cw::<Native768>("ml_kem_768"),
            bench_cw::<Native1024>("ml_kem_1024"),
        ],
        "aws_lc_rs": [
            bench_cw::<MlKem512>("ml_kem_512"),
            bench_cw::<MlKem768>("ml_kem_768"),
            bench_cw::<MlKem1024>("ml_kem_1024"),
        ],
        "rustcrypto": [
            bench_rc::<Rc512>("ml_kem_512"),
            bench_rc::<Rc768>("ml_kem_768"),
            bench_rc::<Rc1024>("ml_kem_1024"),
        ],
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
