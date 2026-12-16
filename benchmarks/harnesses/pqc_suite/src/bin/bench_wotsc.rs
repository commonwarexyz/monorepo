use commonware_cryptography_wots_c::*;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn make_msgs() -> [[u8; 32]; 16] {
    let mut msgs = [[0u8; 32]; 16];
    for i in 0..16 {
        for j in 0..32 {
            msgs[i][j] = ((i * 37 + j * 13 + 7) & 0xFF) as u8;
        }
    }
    msgs
}

fn measure_per_op<T>(
    mut prepare: impl FnMut() -> T,
    mut run: impl FnMut(T),
    ops_per_call: usize,
    min_calls: usize,
    min_us: f64,
) -> f64 {
    // Warm up with the same preparation and ownership as the timed calls.
    for _ in 0..3 {
        run(prepare());
    }

    // Only the operation counts toward the time budget.
    let mut samples = Vec::new();
    for _ in 0..5 {
        let mut calls = 0;
        let mut elapsed = Duration::ZERO;
        while calls < min_calls
            || (elapsed.as_secs_f64() * 1e6 < min_us && (ops_per_call != 16 || calls < 64))
        {
            let input = prepare();
            let start = Instant::now();
            run(input);
            elapsed += start.elapsed();
            calls += 1;
        }
        samples.push(elapsed.as_secs_f64() * 1e6 / (calls * ops_per_call) as f64);
    }
    samples.sort_by(f64::total_cmp);
    samples[2]
}

fn bench_variant<V: Variant>(profile: &str) -> serde_json::Value {
    // Give each hash family and parameter profile its own reproducible test seed.
    let mut seed = [V::Hash::ID; 32];
    seed[..4].copy_from_slice(&V::TARGET_SUM.to_le_bytes());
    let label = [0x11u8; 16];
    let msgs = make_msgs();

    // Build both verification workloads from the same 64 independent keys.
    let (pks, sigs): (Vec<_>, Vec<_>) = (0..64)
        .map(|i| {
            let key = PreparedKey::<V>::generate(&seed, label, i as u64);
            (key.public_key(), key.sign(b"", &msgs[i % msgs.len()]))
        })
        .unzip();
    let items: Vec<_> = (0..pks.len())
        .map(|i| BatchItem {
            public_key: &pks[i],
            label,
            counter: i as u64,
            namespace: b"",
            message: &msgs[i % msgs.len()],
            signature: &sigs[i],
        })
        .collect();
    assert!(verify_batch::<V>(&items).into_iter().all(|v| v));

    // Give key generation a separate label so its sample count cannot affect signing inputs.
    let mut ctr = 0;
    let kg = measure_per_op(
        || {
            ctr += 1;
            ctr
        },
        |counter| {
            black_box(PreparedKey::<V>::generate(&seed, [0x12; 16], counter));
        },
        1,
        10,
        200_000.0,
    );

    // Exclude table preparation and consume a fresh key for each message.
    let mut next = items.len() as u64;
    let sn = measure_per_op(
        || {
            msgs.map(|_| {
                let key = PreparedKey::<V>::generate(&seed, label, next);
                next += 1;
                key
            })
        },
        |keys| {
            for (key, msg) in keys.into_iter().zip(&msgs) {
                black_box(key.sign(b"", msg));
            }
        },
        msgs.len(),
        2,
        250_000.0,
    );

    // Verify one signature per message, then time all 64 signatures as a batch.
    let vf = measure_per_op(
        || &items[..msgs.len()],
        |entries| {
            for item in entries {
                assert!(black_box(item.public_key.verify(
                    item.label,
                    item.counter,
                    item.namespace,
                    item.message,
                    item.signature,
                )));
            }
        },
        msgs.len(),
        5,
        200_000.0,
    );
    let bv = measure_per_op(
        || items.as_slice(),
        |entries| {
            black_box(verify_batch::<V>(entries));
        },
        items.len(),
        2,
        200_000.0,
    );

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
            bench_variant::<WotsCBlake3W256Balanced>("w256_balanced"),
            bench_variant::<WotsCBlake3_192>("w256_192"),
            bench_variant::<WotsCBlake3_256>("w256_256"),
        ],
        "sha256": [
            bench_variant::<WotsCSha256W16>("w16"),
            bench_variant::<WotsCSha256W256>("w256"),
            bench_variant::<WotsCSha256W512>("w512"),
            bench_variant::<WotsCSha256W256Balanced>("w256_balanced"),
            bench_variant::<WotsCSha256_192>("w256_192"),
            bench_variant::<WotsCSha256_256>("w256_256"),
        ],
        "sha3": [
            bench_variant::<WotsCSha3W16>("w16"),
            bench_variant::<WotsCSha3W256>("w256"),
            bench_variant::<WotsCSha3W512>("w512"),
            bench_variant::<WotsCSha3W256Balanced>("w256_balanced"),
            bench_variant::<WotsCSha3_192>("w256_192"),
            bench_variant::<WotsCSha3_256>("w256_256"),
        ],
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
