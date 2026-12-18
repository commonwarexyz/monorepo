#![no_main]

//! Checks AES-128/192/256 and Rijndael-192/256 through their public API: key schedules against the
//! FIPS 197 expansion rule, round traces against plain encryption and against the spread of a
//! one-byte plaintext difference, ECB batches against single blocks, and tweaked CTR batches
//! against counter blocks built from the documented [TweakedCtr] layout and encrypted one stream
//! at a time.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography_aes::{
    Aes128, Aes192, Aes256, BLOCK_SIZE, TweakedCtr, ctr_le32_tweaked_batch_128,
    ctr_le32_tweaked_batch_192, ctr_le32_tweaked_batch_256,
    rijndael::{Rijndael192, Rijndael256},
};
use commonware_utils::{FuzzRng, TestRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;

const MAX_INPUT_BYTES: usize = 256;
const STREAM_BYTES: usize = 256;
/// Enough blocks for the widest ECB kernel (16 blocks) followed by every narrower remainder.
const MAX_ECB_BLOCKS: usize = 40;
/// Enough streams for two full groups of eight plus a partial group.
const MAX_STREAMS: usize = 20;
/// Enough for the widest single-stream CTR loop (16 blocks), then 4-block, 1-block and partial
/// remainders.
const MAX_OUT_STRIDE: usize = 352;
const SMALL_OUT_STRIDE: usize = 100;
const MAX_KEY_GAP: usize = 8;
const MAX_SLACK: usize = 17;
/// A first counter word this close to `u32::MAX` wraps within one output stride.
const WRAP_WINDOW: u32 = 7;
/// The output stride that the batch kernels special-case: two counter blocks per stream.
const TWO_BLOCKS: usize = 2 * BLOCK_SIZE;

#[derive(Clone, Copy, Debug)]
enum Cipher {
    Aes128,
    Aes192,
    Aes256,
    Rijndael192,
    Rijndael256,
}

#[derive(Clone, Copy, Debug)]
enum AesKind {
    Aes128,
    Aes192,
    Aes256,
}

#[derive(Debug)]
enum Scenario {
    /// One key: its schedule, one block, and the round traces of that block and of the block with
    /// `delta` XORed into byte `byte`.
    Block {
        cipher: Cipher,
        key: [u8; 32],
        plaintext: [u8; 32],
        byte: usize,
        delta: u8,
    },
    /// Blocks encrypted in place as one batch match each block encrypted alone.
    Ecb {
        kind: AesKind,
        key: [u8; 32],
        blocks: usize,
        seed: u64,
    },
    /// A tweaked CTR batch matches its counter blocks encrypted stream by stream.
    Ctr {
        kind: AesKind,
        count: usize,
        key_stride: usize,
        out_stride: usize,
        ctr: TweakedCtr,
        key_slack: usize,
        out_slack: usize,
        seed: u64,
    },
}

#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
}

fn aes_kind(u: &mut Unstructured<'_>) -> arbitrary::Result<AesKind> {
    Ok(match u.int_in_range(0..=2u8)? {
        0 => AesKind::Aes128,
        1 => AesKind::Aes192,
        _ => AesKind::Aes256,
    })
}

const fn key_len(kind: AesKind) -> usize {
    match kind {
        AesKind::Aes128 => Aes128::KEY_SIZE,
        AesKind::Aes192 => Aes192::KEY_SIZE,
        AesKind::Aes256 => Aes256::KEY_SIZE,
    }
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw = u.bytes(u.len().min(MAX_INPUT_BYTES))?.to_vec();
        let mut stream = raw.clone();
        if stream.len() < STREAM_BYTES {
            let mut tail = vec![0; STREAM_BYTES - stream.len()];
            FuzzRng::new(raw).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let mut u = Unstructured::new(&stream);
        let scenario = match u.int_in_range(0..=2u8)? {
            0 => Scenario::Block {
                cipher: match u.int_in_range(0..=4u8)? {
                    0 => Cipher::Aes128,
                    1 => Cipher::Aes192,
                    2 => Cipher::Aes256,
                    3 => Cipher::Rijndael192,
                    _ => Cipher::Rijndael256,
                },
                key: u.arbitrary()?,
                plaintext: u.arbitrary()?,
                byte: u.int_in_range(0..=Rijndael256::BLOCK_SIZE - 1)?,
                delta: u.int_in_range(1..=u8::MAX)?,
            },
            1 => Scenario::Ecb {
                kind: aes_kind(&mut u)?,
                key: u.arbitrary()?,
                blocks: u.int_in_range(0..=MAX_ECB_BLOCKS)?,
                seed: u.arbitrary()?,
            },
            _ => {
                let kind = aes_kind(&mut u)?;
                let key = key_len(kind);
                let count = u.int_in_range(0..=MAX_STREAMS)?;
                // Shared, packed, spaced and overlapping keys.
                let key_stride = match u.int_in_range(0..=3u8)? {
                    0 => 0,
                    1 => key,
                    2 => key + u.int_in_range(1..=MAX_KEY_GAP)?,
                    _ => u.int_in_range(1..=key - 1)?,
                };
                let out_stride = match u.int_in_range(0..=3u8)? {
                    0 => TWO_BLOCKS,
                    1 => BLOCK_SIZE * u.int_in_range(1..=MAX_OUT_STRIDE / BLOCK_SIZE)?,
                    2 => u.int_in_range(0..=SMALL_OUT_STRIDE)?,
                    _ => u.int_in_range(0..=MAX_OUT_STRIDE)?,
                };
                let mut iv: [u8; BLOCK_SIZE] = u.arbitrary()?;
                if u.arbitrary()? {
                    let first = u32::MAX - u.int_in_range(0..=WRAP_WINDOW)?;
                    iv[..4].copy_from_slice(&first.to_le_bytes());
                }
                let base_tweak = u.arbitrary()?;
                let tweak_step = match u.int_in_range(0..=2u8)? {
                    0 => 0,
                    1 => 1,
                    _ => u.arbitrary()?,
                };
                Scenario::Ctr {
                    kind,
                    count,
                    key_stride,
                    out_stride,
                    ctr: TweakedCtr {
                        iv,
                        base_tweak,
                        tweak_step,
                    },
                    key_slack: u.int_in_range(0..=MAX_SLACK)?,
                    out_slack: u.int_in_range(0..=MAX_SLACK)?,
                    seed: u.arbitrary()?,
                }
            }
        };
        Ok(Self { scenario })
    }
}

/// The FIPS 197 key expansion rule that needs no S-box: the first `Nk` words are the key, and each
/// later word whose index is not a multiple of `Nk` (nor, for 8-word keys, 4 more than a multiple)
/// is the word `Nk` positions back XORed with the word just before it.
fn check_schedule<const COLUMNS: usize>(key: &[u8], round_keys: &[[u32; COLUMNS]]) {
    let nk = key.len() / 4;
    let words: Vec<u32> = round_keys.iter().flatten().copied().collect();
    for (i, word) in words.iter().enumerate() {
        if i < nk {
            let expected = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
            assert_eq!(*word, expected, "round key word {i} must be key word {i}");
        } else if i % nk != 0 && !(nk > 6 && i % nk == 4) {
            assert_eq!(
                *word,
                words[i - nk] ^ words[i - 1],
                "round key word {i} breaks the linear expansion step"
            );
        }
    }
}

trait Aes: Sized {
    const KEY: usize;
    const TRACE: usize;

    fn create(key: &[u8]) -> Self;
    fn schedule(&self) -> &[[u32; 4]];
    fn block(&self, block: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE];
    fn blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]);
    fn trace(&self, block: &[u8; BLOCK_SIZE], states: &mut [u8]) -> [u8; BLOCK_SIZE];
    fn batch(
        keys: &[u8],
        key_stride: usize,
        ctr: TweakedCtr,
        outs: &mut [u8],
        out_stride: usize,
        count: usize,
    );
}

macro_rules! aes {
    ($cipher:ty, $batch:path) => {
        impl Aes for $cipher {
            const KEY: usize = <$cipher>::KEY_SIZE;
            // The trace records rounds 2, 4, ..., ROUNDS - 2.
            const TRACE: usize = (<$cipher>::ROUNDS - 2) / 2 * BLOCK_SIZE;

            fn create(key: &[u8]) -> Self {
                Self::new(key.try_into().unwrap())
            }

            fn schedule(&self) -> &[[u32; 4]] {
                self.round_keys()
            }

            fn block(&self, block: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
                self.encrypt_block(block)
            }

            fn blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                self.encrypt_blocks(blocks);
            }

            fn trace(&self, block: &[u8; BLOCK_SIZE], states: &mut [u8]) -> [u8; BLOCK_SIZE] {
                self.trace_even_shift_rows(block, states.try_into().unwrap())
            }

            fn batch(
                keys: &[u8],
                key_stride: usize,
                ctr: TweakedCtr,
                outs: &mut [u8],
                out_stride: usize,
                count: usize,
            ) {
                $batch(keys, key_stride, ctr, outs, out_stride, count);
            }
        }
    };
}

aes!(Aes128, ctr_le32_tweaked_batch_128);
aes!(Aes192, ctr_le32_tweaked_batch_192);
aes!(Aes256, ctr_le32_tweaked_batch_256);

/// The state bytes that differ after round 2 `ShiftRows` when only plaintext byte `byte` differs,
/// for a block of `columns` 4-byte columns stored column by column. Round 1 `ShiftRows` moves the
/// byte along its row, `MixColumns` spreads a one-byte difference over all four bytes of that
/// column, and round 2 `ShiftRows` moves each of them along its row. `SubBytes` and `AddRoundKey`
/// keep every byte difference zero or nonzero.
fn round_two_spread(columns: usize, byte: usize) -> [usize; 4] {
    // Rijndael row offsets: 256-bit blocks shift rows 2 and 3 one further.
    let shift = |row: usize| {
        if columns == 8 && row > 1 {
            row + 1
        } else {
            row
        }
    };
    let (row, column) = (byte % 4, byte / 4);
    let column = (column + columns - shift(row)) % columns;
    core::array::from_fn(|row| (column + columns - shift(row)) % columns * 4 + row)
}

/// Checks a traced encryption of `plaintext` and of `plaintext` with `delta` XORed into `byte`.
fn check_trace<const BLOCK: usize>(
    encrypt: impl Fn(&[u8; BLOCK]) -> [u8; BLOCK],
    trace: impl Fn(&[u8; BLOCK], &mut [u8]) -> [u8; BLOCK],
    trace_len: usize,
    plaintext: &[u8; BLOCK],
    byte: usize,
    delta: u8,
) {
    // Every trace byte is written, whatever the buffer held before.
    let ciphertext = encrypt(plaintext);
    let mut states = vec![0x00; trace_len];
    let mut filled = vec![0xff; trace_len];
    assert_eq!(
        trace(plaintext, &mut states),
        ciphertext,
        "a traced encryption must return the plain ciphertext"
    );
    assert_eq!(trace(plaintext, &mut filled), ciphertext);
    assert_eq!(states, filled, "the trace must not depend on the buffer");

    let byte = byte % BLOCK;
    let mut other = *plaintext;
    other[byte] ^= delta;
    let mut other_states = vec![0; trace_len];
    let other_ciphertext = trace(&other, &mut other_states);
    assert_eq!(other_ciphertext, encrypt(&other));
    assert_ne!(
        other_ciphertext, ciphertext,
        "encryption must be a permutation"
    );
    let differing: Vec<usize> = (0..BLOCK)
        .filter(|&i| states[i] != other_states[i])
        .collect();
    let mut expected = round_two_spread(BLOCK / 4, byte);
    expected.sort_unstable();
    assert_eq!(
        differing, expected,
        "the round 2 trace of a one-byte difference in byte {byte}"
    );

    // With the key fixed, the state at every round is a permutation of the plaintext.
    for (round, (state, other_state)) in states
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .zip(other_states.as_chunks::<BLOCK>().0)
        .enumerate()
    {
        assert_ne!(
            state,
            other_state,
            "the trace of round {} must depend on the plaintext",
            2 * round + 2
        );
    }
}

fn check_aes_block<A: Aes>(key: &[u8; 32], plaintext: &[u8; 32], byte: usize, delta: u8) {
    let key = &key[..A::KEY];
    let block: &[u8; BLOCK_SIZE] = plaintext[..BLOCK_SIZE].try_into().unwrap();
    let cipher = A::create(key);
    check_schedule(key, cipher.schedule());
    check_trace(
        |block| cipher.block(block),
        |block, states| cipher.trace(block, states),
        A::TRACE,
        block,
        byte,
        delta,
    );
}

fn check_rijndael_block(
    cipher: Cipher,
    key: &[u8; 32],
    plaintext: &[u8; 32],
    byte: usize,
    delta: u8,
) {
    match cipher {
        Cipher::Rijndael192 => {
            const BLOCK: usize = Rijndael192::BLOCK_SIZE;
            let key: &[u8; BLOCK] = key[..BLOCK].try_into().unwrap();
            let cipher = Rijndael192::new(key);
            check_schedule(key, cipher.round_keys());
            check_trace(
                |block| cipher.encrypt_block(block),
                |block, states| cipher.trace_even_shift_rows(block, states.try_into().unwrap()),
                (Rijndael192::ROUNDS - 2) / 2 * BLOCK,
                plaintext[..BLOCK].try_into().unwrap(),
                byte,
                delta,
            );
        }
        Cipher::Rijndael256 => {
            const BLOCK: usize = Rijndael256::BLOCK_SIZE;
            let cipher = Rijndael256::new(key);
            check_schedule(key, cipher.round_keys());
            check_trace(
                |block| cipher.encrypt_block(block),
                |block, states| cipher.trace_even_shift_rows(block, states.try_into().unwrap()),
                (Rijndael256::ROUNDS - 2) / 2 * BLOCK,
                plaintext,
                byte,
                delta,
            );
        }
        _ => unreachable!("only Rijndael ciphers reach this check"),
    }
}

fn check_ecb<A: Aes>(key: &[u8; 32], count: usize, seed: u64) {
    let cipher = A::create(&key[..A::KEY]);
    let mut blocks = vec![[0u8; BLOCK_SIZE]; count];
    TestRng::new(seed).fill_bytes(blocks.as_flattened_mut());
    let expected: Vec<_> = blocks.iter().map(|block| cipher.block(block)).collect();
    cipher.blocks(&mut blocks);
    assert_eq!(blocks, expected, "a batch must match its blocks one by one");
}

/// The first counter block of entry `index`: the tweak is added to the last little-endian word.
fn first_counter(ctr: &TweakedCtr, index: usize) -> [u8; BLOCK_SIZE] {
    let tweak = ctr
        .base_tweak
        .wrapping_add((index as u32).wrapping_mul(ctr.tweak_step));
    let mut block = ctr.iv;
    let last = u32::from_le_bytes(block[12..].try_into().unwrap()).wrapping_add(tweak);
    block[12..].copy_from_slice(&last.to_le_bytes());
    block
}

/// Block `offset` of a stream adds `offset` to the first little-endian word.
fn counter_block(first: [u8; BLOCK_SIZE], offset: usize) -> [u8; BLOCK_SIZE] {
    let mut block = first;
    let word = u32::from_le_bytes(block[..4].try_into().unwrap()).wrapping_add(offset as u32);
    block[..4].copy_from_slice(&word.to_le_bytes());
    block
}

#[allow(clippy::too_many_arguments)]
fn check_ctr<A: Aes>(
    count: usize,
    key_stride: usize,
    out_stride: usize,
    ctr: TweakedCtr,
    key_slack: usize,
    out_slack: usize,
    seed: u64,
) {
    let mut rng = TestRng::new(seed);
    let key_bytes = match count {
        0 => 0,
        _ => (count - 1) * key_stride + A::KEY,
    };
    let mut keys = vec![0; key_bytes + key_slack];
    rng.fill_bytes(&mut keys);
    let used = count * out_stride;
    let mut outs = vec![0; used + out_slack];
    rng.fill_bytes(&mut outs);
    let before = outs.clone();

    A::batch(&keys, key_stride, ctr, &mut outs, out_stride, count);
    assert_eq!(
        outs[used..],
        before[used..],
        "a batch must not write past count * out_stride"
    );

    for (index, out) in outs[..used].chunks_exact(out_stride.max(1)).enumerate() {
        let key = &keys[index * key_stride..index * key_stride + A::KEY];
        let first = first_counter(&ctr, index);
        let mut blocks: Vec<_> = (0..out_stride.div_ceil(BLOCK_SIZE))
            .map(|offset| counter_block(first, offset))
            .collect();
        A::create(key).blocks(&mut blocks);
        assert_eq!(
            out,
            &blocks.as_flattened()[..out_stride],
            "stream {index} must be its encrypted counter blocks"
        );
    }
}

fn fuzz(input: FuzzInput) {
    match input.scenario {
        Scenario::Block {
            cipher,
            key,
            plaintext,
            byte,
            delta,
        } => match cipher {
            Cipher::Aes128 => check_aes_block::<Aes128>(&key, &plaintext, byte, delta),
            Cipher::Aes192 => check_aes_block::<Aes192>(&key, &plaintext, byte, delta),
            Cipher::Aes256 => check_aes_block::<Aes256>(&key, &plaintext, byte, delta),
            Cipher::Rijndael192 | Cipher::Rijndael256 => {
                check_rijndael_block(cipher, &key, &plaintext, byte, delta)
            }
        },
        Scenario::Ecb {
            kind,
            key,
            blocks,
            seed,
        } => match kind {
            AesKind::Aes128 => check_ecb::<Aes128>(&key, blocks, seed),
            AesKind::Aes192 => check_ecb::<Aes192>(&key, blocks, seed),
            AesKind::Aes256 => check_ecb::<Aes256>(&key, blocks, seed),
        },
        Scenario::Ctr {
            kind,
            count,
            key_stride,
            out_stride,
            ctr,
            key_slack,
            out_slack,
            seed,
        } => {
            let check = match kind {
                AesKind::Aes128 => check_ctr::<Aes128>,
                AesKind::Aes192 => check_ctr::<Aes192>,
                AesKind::Aes256 => check_ctr::<Aes256>,
            };
            check(
                count, key_stride, out_stride, ctr, key_slack, out_slack, seed,
            );
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
