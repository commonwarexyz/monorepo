use commonware_cryptography_wots_c::{
    BatchItem, PreparedKey, Variant,
    WotsCBlake3W16, WotsCBlake3W256, WotsCBlake3W512,
    WotsCSha256W16, WotsCSha256W256, WotsCSha256W512,
    WotsCSha3W16, WotsCSha3W256, WotsCSha3W512,
    verify_batch,
};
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
    for _ in 0..3 { f(); }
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

fn bench_variant<V: Variant>(profile: &str) -> serde_json::Value {
    // This fixed key is disposable. Reusing it across messages isolates signing cost and would
    // compromise a real one-time key.
    let seed = [0x42u8; 32];
    let label = [0x11u8; 16];
    let msgs = make_msgs();
    let key = PreparedKey::<V>::generate(&seed, label, 0);
    let pk = key.public_key();
    let sigs: Vec<_> = msgs.iter().map(|m| key.sign(b"", m)).collect();
    for (m, s) in msgs.iter().zip(sigs.iter()) {
        assert!(pk.verify(label, 0, b"", m, s));
    }

    // Give each batch entry its own counter and check every result before timing.
    let keys64: Vec<_> = (0..64u64).map(|c| PreparedKey::<V>::generate(&seed, label, c)).collect();
    let pks64: Vec<_> = keys64.iter().map(|k| k.public_key()).collect();
    let sigs64: Vec<_> = keys64.iter().enumerate().map(|(i, k)| k.sign(b"", &msgs[i & 15])).collect();
    let items64: Vec<_> = (0..64).map(|i| BatchItem {
        public_key: &pks64[i],
        label,
        counter: i as u64,
        namespace: b"",
        message: &msgs[i & 15],
        signature: &sigs64[i],
    }).collect();
    assert!(verify_batch::<V>(&items64).into_iter().all(|v| v));

    // Measure key preparation separately from signing with a prepared key.
    let mut ctr = 100u64;
    let kg = measure_per_op(|| {
        ctr = ctr.wrapping_add(1);
        black_box(PreparedKey::<V>::generate(&seed, label, ctr));
    }, 1, 10, 200_000.0);
    let sn = measure_per_op(|| {
        for m in &msgs { black_box(key.sign(b"", m)); }
    }, 16, 2, 250_000.0);
    let vf = measure_per_op(|| {
        for (m, s) in msgs.iter().zip(sigs.iter()) { assert!(black_box(pk.verify(label, 0, b"", m, s))); }
    }, 16, 5, 200_000.0);
    let bv = measure_per_op(|| {
        black_box(verify_batch::<V>(&items64));
    }, 64, 2, 200_000.0);

    serde_json::json!({
        "variant": profile,
        "keygen_us": kg,
        "sign_us": sn,
        "verify_us": vf,
        "batch_verify_per_sig_us": bv,
    })
}

fn main() {
    let out = serde_json::json!({
        "primitive": "WOTS+C",
        "blake3": [
            bench_variant::<WotsCBlake3W16>("w16"),
            bench_variant::<WotsCBlake3W256>("w256"),
            bench_variant::<WotsCBlake3W512>("w512"),
        ],
        "sha256": [
            bench_variant::<WotsCSha256W16>("w16"),
            bench_variant::<WotsCSha256W256>("w256"),
            bench_variant::<WotsCSha256W512>("w512"),
        ],
        "sha3": [
            bench_variant::<WotsCSha3W16>("w16"),
            bench_variant::<WotsCSha3W256>("w256"),
            bench_variant::<WotsCSha3W512>("w512"),
        ],
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
