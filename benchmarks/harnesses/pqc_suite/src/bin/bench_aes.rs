use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use commonware_cryptography_aes::{
    Aes128, Aes256, TweakedCtr, ctr_le32_tweaked_batch_128, ctr_le32_tweaked_batch_256,
};
use std::hint::black_box;
use std::time::Instant;

type Aes128Ctr32LE = ctr::Ctr32LE<aes::Aes128>;
type Aes256Ctr32LE = ctr::Ctr32LE<aes::Aes256>;

fn measure_us(mut f: impl FnMut(), min_iters: usize, min_secs: f64) -> f64 {
    for _ in 0..min_iters.max(20) { f(); }
    let mut rounds = Vec::new();
    for _ in 0..5 {
        let mut iters = 0usize;
        let t0 = Instant::now();
        while iters < min_iters || t0.elapsed().as_secs_f64() < min_secs {
            f();
            iters += 1;
        }
        rounds.push(t0.elapsed().as_secs_f64() * 1e6 / (iters as f64));
    }
    rounds.sort_by(|a, b| a.total_cmp(b));
    rounds[2]
}

fn main() {
    let key128 = [0x42u8; 16];
    let key256 = [0x42u8; 32];
    let iv = [0x11u8; 16];

    let cw128 = Aes128::new(&key128);
    let rc128 = aes::Aes128::new(&key128.into());
    let mut cw_blocks = vec![[0x5Au8; 16]; 4096];
    let mut rc_blocks = vec![aes::Block::from([0x5Au8; 16]); 4096];

    let cw_ecb128 = measure_us(|| { cw128.encrypt_blocks(black_box(&mut cw_blocks)); }, 200, 0.25);
    let rc_ecb128 = measure_us(|| { rc128.encrypt_blocks(black_box(&mut rc_blocks)); }, 200, 0.25);

    let cw256 = Aes256::new(&key256);
    let rc256 = aes::Aes256::new(&key256.into());
    let cw_ecb256 = measure_us(|| { cw256.encrypt_blocks(black_box(&mut cw_blocks)); }, 200, 0.25);
    let rc_ecb256 = measure_us(|| { rc256.encrypt_blocks(black_box(&mut rc_blocks)); }, 200, 0.25);

    let mut ctr_out = vec![0u8; 65536];
    let cw_ctr128 = measure_us(|| {
        ctr_le32_tweaked_batch_128(black_box(&key128), 0, TweakedCtr { iv, base_tweak: 0, tweak_step: 0 }, black_box(&mut ctr_out), 65536, 1);
    }, 200, 0.25);
    let rc_ctr128 = measure_us(|| {
        let mut c = Aes128Ctr32LE::new(&key128.into(), &iv.into());
        c.apply_keystream(black_box(&mut ctr_out));
    }, 200, 0.25);

    let cw_ctr256 = measure_us(|| {
        ctr_le32_tweaked_batch_256(black_box(&key256), 0, TweakedCtr { iv, base_tweak: 0, tweak_step: 0 }, black_box(&mut ctr_out), 65536, 1);
    }, 200, 0.25);
    let rc_ctr256 = measure_us(|| {
        let mut c = Aes256Ctr32LE::new(&key256.into(), &iv.into());
        c.apply_keystream(black_box(&mut ctr_out));
    }, 200, 0.25);

    let batch_keys128: Vec<u8> = (0..(256 * 16)).map(|i| (i as u8).wrapping_mul(31)).collect();
    let batch_keys256: Vec<u8> = (0..(256 * 32)).map(|i| (i as u8).wrapping_mul(31)).collect();
    let mut batch_out = vec![0u8; 256 * 128];

    let cw_batch128 = measure_us(|| {
        ctr_le32_tweaked_batch_128(black_box(&batch_keys128), 16, TweakedCtr { iv, base_tweak: 0, tweak_step: 1 }, black_box(&mut batch_out), 128, 256);
    }, 100, 0.25);
    let rc_batch128 = measure_us(|| {
        for i in 0..256usize {
            let mut iv_i = iv;
            let tw = u32::from_le_bytes(iv[12..16].try_into().unwrap()).wrapping_add(i as u32);
            iv_i[12..16].copy_from_slice(&tw.to_le_bytes());
            let mut c = Aes128Ctr32LE::new(batch_keys128[i * 16..(i + 1) * 16].into(), (&iv_i).into());
            c.apply_keystream(black_box(&mut batch_out[i * 128..(i + 1) * 128]));
        }
    }, 100, 0.25);

    let cw_batch256 = measure_us(|| {
        ctr_le32_tweaked_batch_256(black_box(&batch_keys256), 32, TweakedCtr { iv, base_tweak: 0, tweak_step: 1 }, black_box(&mut batch_out), 128, 256);
    }, 100, 0.25);
    let rc_batch256 = measure_us(|| {
        for i in 0..256usize {
            let mut iv_i = iv;
            let tw = u32::from_le_bytes(iv[12..16].try_into().unwrap()).wrapping_add(i as u32);
            iv_i[12..16].copy_from_slice(&tw.to_le_bytes());
            let mut c = Aes256Ctr32LE::new(batch_keys256[i * 32..(i + 1) * 32].into(), (&iv_i).into());
            c.apply_keystream(black_box(&mut batch_out[i * 128..(i + 1) * 128]));
        }
    }, 100, 0.25);

    let res = serde_json::json!({
        "aes128_ecb_64kb_us": { "commonware": cw_ecb128, "rustcrypto": rc_ecb128 },
        "aes256_ecb_64kb_us": { "commonware": cw_ecb256, "rustcrypto": rc_ecb256 },
        "aes128_ctr_64kb_us": { "commonware": cw_ctr128, "rustcrypto": rc_ctr128 },
        "aes256_ctr_64kb_us": { "commonware": cw_ctr256, "rustcrypto": rc_ctr256 },
        "aes128_batch256x128b_us": { "commonware": cw_batch128, "rustcrypto": rc_batch128 },
        "aes256_batch256x128b_us": { "commonware": cw_batch256, "rustcrypto": rc_batch256 },
    });
    println!("{}", serde_json::to_string_pretty(&res).unwrap());
}
