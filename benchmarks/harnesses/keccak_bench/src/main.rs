use commonware_cryptography_keccak::{self as cw, Permute, SHAKE128, Shake, WORDS};
use commonware_simd::{ArmV9, Operation, Simd, dispatch};
use serde_json::{Value, json};
use sha3::{Digest as _, Sha3_256, Sha3_512};
use shake::{ExtendableOutput as _, Shake128, Shake256, Update as _, XofReader as _};
use std::{array, hint::black_box, time::Instant};

fn measure(mut op: impl FnMut()) -> f64 {
    for _ in 0..128 {
        op();
    }
    let mut rounds = [0.0f64; 5];
    for sample in &mut rounds {
        let started = Instant::now();
        let mut n = 0;
        loop {
            for _ in 0..128 {
                op();
            }
            n += 128;
            if started.elapsed().as_millis() >= 200 {
                break;
            }
        }
        *sample = started.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(n);
    }
    rounds.sort_by(f64::total_cmp);
    rounds[2]
}

fn compare(
    name: &str,
    bytes: usize,
    size: usize,
    a: impl Fn(&[u8], &mut [u8]),
    b: impl Fn(&[u8], &mut [u8]),
) -> Value {
    let input: Vec<u8> = (0..bytes).map(|i| (i * 37 + 13) as u8).collect();
    let mut dest = vec![0u8; size];
    let mut expected = vec![0u8; size];
    a(&input, &mut dest);
    b(&input, &mut expected);
    assert_eq!(dest, expected);
    let commonware = measure(|| a(black_box(&input), black_box(&mut dest)));
    let rustcrypto = measure(|| b(black_box(&input), black_box(&mut dest)));
    let output: String = expected.iter().map(|b| format!("{b:02x}")).collect();
    json!({"algorithm":name, "input":bytes, "output":size, "commonware_us":commonware, "rustcrypto_us":rustcrypto, "hex":output})
}

struct Widths;

fn packed<S: Simd>(
    s: S,
    mut f: impl FnMut(&mut [S::U64; WORDS], &mut [u64; WORDS]),
    hybrid: bool,
) -> Value {
    let lanes = S::U64_LANES;
    let words: [[u64; 8]; WORDS] = array::from_fn(|i| array::from_fn(|j| (i + j * WORDS) as u64));
    let mut vectors = words.map(|r| s.u64_load(&r));
    let mut extra = array::from_fn(|i| (i + 8 * WORDS) as u64);
    let mut reference = extra;
    f(&mut vectors, &mut extra);
    if hybrid {
        cw::permute(&mut reference);
        assert_eq!(reference, extra);
    }
    let mut output = [[0; 8]; WORDS];
    for (row, word) in output.iter_mut().zip(vectors) {
        s.u64_store(word, row);
    }
    for j in 0..lanes {
        let mut expected = words.map(|w| w[j]);
        cw::permute(&mut expected);
        assert_eq!(expected, output.map(|w| w[j]));
    }
    let us = measure(|| f(black_box(&mut vectors), black_box(&mut extra)));
    let width = lanes + usize::from(hybrid);
    json!({"states":width,"time_us":us,"per_state_us":us / width as f64})
}

impl<S: Simd> Operation<S> for Widths {
    type Output = Value;
    #[inline(always)]
    fn portable(self, s: S) -> Value {
        let grouped = packed(s, |a, _| cw::permute_many(s, a), false);
        json!({"vector":grouped})
    }
    #[inline(always)]
    fn arm_v9(self, s: S) -> Value
    where
        S: ArmV9,
    {
        let grouped = packed(s, |a, _| cw::permute_many(s, a), false);
        let hybrid = packed(s, |a, b| cw::permute_hybrid(s, a, b), true);
        json!({"vector":grouped,"hybrid":hybrid})
    }
}

fn main() {
    let mut state = [0u64; WORDS];
    let mut check = state;
    cw::permute(&mut state);
    dispatch(Permute(&mut check));
    assert_eq!(state, check);
    assert_eq!(state[0], 0xf125_8f79_40e1_dde7);
    let single = measure(|| dispatch(Permute(black_box(&mut state))));
    let plain = measure(|| cw::permute(black_box(&mut state)));
    let mut permutation = dispatch(Widths);
    permutation["scalar_us"] = json!(plain);
    permutation["one_us"] = json!(single);
    let mut rows = vec![];
    for n in [32, 136, 4096] {
        rows.push(compare(
            "SHA3-256",
            n,
            32,
            |msg, out| out.copy_from_slice(&cw::sha3_256(&[msg])),
            |msg, out| out.copy_from_slice(&Sha3_256::digest(msg)),
        ));
    }
    for n in [32, 72, 4096] {
        rows.push(compare(
            "SHA3-512",
            n,
            64,
            |msg, out| {
                let output: &mut [u8; 64] = out.try_into().unwrap();
                dispatch(cw::Sha3::<64> {
                    parts: &[msg],
                    output,
                })
            },
            |msg, out| out.copy_from_slice(&Sha3_512::digest(msg)),
        ));
    }
    for (n, k) in [(32, 32), (32, 1024), (4096, 32)] {
        rows.push(compare(
            "SHAKE128",
            n,
            k,
            |msg, out| {
                let mut h = Shake::<SHAKE128>::new();
                h.update(msg);
                h.finish().read(out);
            },
            |msg, out| {
                let mut h = Shake128::default();
                h.update(msg);
                h.finalize_xof().read(out);
            },
        ));
        rows.push(compare(
            "SHAKE256",
            n,
            k,
            |msg, out| cw::shake256(&[msg], out),
            |msg, out| {
                let mut h = Shake256::default();
                h.update(msg);
                h.finalize_xof().read(out);
            },
        ));
    }
    println!("{}", json!({"hashes":rows, "permutation":permutation}));
}
