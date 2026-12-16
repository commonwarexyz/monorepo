use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_fn_dsa::{FnDsa512, FnDsa1024, PrivateKey, Variant};
use commonware_math::algebra::Random;
use commonware_utils::test_rng;
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator,
    KeyPairGenerator512, KeyPairGenerator1024, SigningKey, SigningKey512, SigningKey1024,
    VerifyingKey, VerifyingKey512, VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use std::hint::black_box;
use std::time::Instant;

struct DetRng(u64);
impl rand_core_06::RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for c in dest.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            c.copy_from_slice(&b[..c.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core_06::CryptoRng for DetRng {}

fn measure(mut f: impl FnMut(), min_it: usize, min_us: f64) -> f64 {
    for _ in 0..3 {
        f();
    }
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
    r.sort_by(|a, b| a.total_cmp(b));
    r[2]
}

fn bench_cw<V: Variant>(name: &str) -> serde_json::Value {
    let mut rng = test_rng();
    let msg = [0x42u8; 32];
    let sk = PrivateKey::<V>::random(&mut rng);
    let pk = sk.public_key();
    let sig = sk.sign(b"", &msg);
    assert!(pk.verify(b"", &msg, &sig));
    let kg = measure(
        || {
            black_box(PrivateKey::<V>::random(&mut rng));
        },
        5,
        250_000.0,
    );
    let sn = measure(
        || {
            black_box(sk.sign(b"", &msg));
        },
        20,
        250_000.0,
    );
    let vf = measure(
        || {
            assert!(black_box(pk.verify(b"", &msg, &sig)));
        },
        200,
        200_000.0,
    );
    serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf })
}

fn bench_upstream(logn: u32, name: &str) -> serde_json::Value {
    let mut rng = DetRng(99);
    let msg = [0x42u8; 32];
    let mut sk_bytes = vec![0u8; sign_key_size(logn)];
    let mut vk_bytes = vec![0u8; vrfy_key_size(logn)];
    let mut sig = vec![0u8; signature_size(logn)];
    if logn == FN_DSA_LOGN_512 {
        let mut kgen = KeyPairGenerator512::default();
        kgen.keygen(logn, &mut rng, &mut sk_bytes, &mut vk_bytes);
        let mut sk = SigningKey512::decode(&sk_bytes).unwrap();
        let vk = VerifyingKey512::decode(&vk_bytes).unwrap();
        sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
        assert!(vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg));
        let kg = measure(
            || {
                kgen.keygen(logn, &mut rng, &mut sk_bytes, &mut vk_bytes);
                black_box(&sk_bytes);
            },
            5,
            250_000.0,
        );
        let sn = measure(
            || {
                sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
                black_box(&sig);
            },
            20,
            250_000.0,
        );
        let vf = measure(
            || {
                assert!(black_box(vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg)));
            },
            200,
            200_000.0,
        );
        serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf })
    } else {
        let mut kgen = KeyPairGenerator1024::default();
        kgen.keygen(logn, &mut rng, &mut sk_bytes, &mut vk_bytes);
        let mut sk = SigningKey1024::decode(&sk_bytes).unwrap();
        let vk = VerifyingKey1024::decode(&vk_bytes).unwrap();
        sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
        assert!(vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg));
        let kg = measure(
            || {
                kgen.keygen(logn, &mut rng, &mut sk_bytes, &mut vk_bytes);
                black_box(&sk_bytes);
            },
            5,
            250_000.0,
        );
        let sn = measure(
            || {
                sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
                black_box(&sig);
            },
            20,
            250_000.0,
        );
        let vf = measure(
            || {
                assert!(black_box(vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg)));
            },
            200,
            200_000.0,
        );
        serde_json::json!({ "variant": name, "keygen_us": kg, "sign_us": sn, "verify_us": vf })
    }
}

fn main() {
    let out = serde_json::json!({
        "commonware": [bench_cw::<FnDsa512>("falcon_512"), bench_cw::<FnDsa1024>("falcon_1024")],
        "fn_dsa": [bench_upstream(FN_DSA_LOGN_512, "falcon_512"), bench_upstream(FN_DSA_LOGN_1024, "falcon_1024")],
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
