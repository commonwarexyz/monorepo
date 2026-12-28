#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{
    Error,
    codec::{EncodeSize, Read, Write},
};
use commonware_utils::{
    bitmap::{Atomic, Readable},
    sync::Mutex,
};
use libfuzzer_sys::fuzz_target;
use std::{
    cell::Cell,
    panic,
    sync::{
        Arc, LazyLock,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

const MAX_SIZE: usize = 100_000;
/// Maximum number of threads setting bits of an [Atomic] bitmap.
const MAX_ATOMIC_THREADS: u8 = 4;

// Alias to avoid having to specify the chunk size in every test case.
type BitMap = commonware_utils::bitmap::BitMap;

#[derive(Arbitrary, Debug)]
enum FuzzInput {
    New,
    WithCapacity(usize),
    Zeroes(u64),
    Ones(u64),
    FromBools(Vec<bool>),
    Push(Vec<bool>, bool),
    Pop(Vec<bool>),
    Iter(Vec<bool>),
    Get(Vec<bool>, u64),
    Set(Vec<bool>, u64),
    Clear(Vec<bool>, u64),
    Flip(Vec<bool>, u64),
    FlipAll(Vec<bool>),
    SetTo(Vec<bool>, u64, bool),
    SetAll(Vec<bool>, bool),
    And(Vec<bool>, Vec<bool>),
    Or(Vec<bool>, Vec<bool>),
    Xor(Vec<bool>, Vec<bool>),
    Default,
    FromSliceBool(Vec<bool>),
    FromVecBool(Vec<bool>),
    BoolInto(Vec<bool>),
    FromArrayBool(FixedBoolArray),
    FromRefArrayBool(FixedBoolArray),
    ToVecBool(Vec<bool>),
    Debug(Vec<bool>),
    Index(Vec<bool>, u64),
    BitAndOp(Vec<bool>, Vec<bool>),
    BitOrOp(Vec<bool>, Vec<bool>),
    BitXorOp(Vec<bool>, Vec<bool>),
    Codec(Vec<bool>),
    IteratorOps(Vec<bool>),
    /// Extend the bitmap to a new length and check the result against a
    /// `Vec<bool>` model plus the trailing-bits-zero invariant.
    ExtendTo(Vec<bool>, u64),
    /// Truncate the bitmap to a new length and check the model + trailing bits.
    Truncate(Vec<bool>, u64),
    /// Push a chunk to the end (only valid when `len % CHUNK_SIZE_BITS == 0`).
    PushChunk(Vec<bool>, [u8; 8]),
    /// Verify `ones_iter` enumerates exactly the indices set to true.
    OnesIter(Vec<bool>),
    /// Verify `is_unset(range)` matches the model.
    IsUnset(Vec<bool>, u64, u64),
    /// Exercise the `Readable` trait accessors against a `Vec<bool>` model.
    Readable(Vec<bool>, u64),
    /// Exercise `BitMap`'s own `arbitrary` impl and basic invariants on it.
    ArbitraryBitMap(BitMap),
    /// Set bits (taken modulo the length) of an `Atomic` bitmap of the given length from up to
    /// `MAX_ATOMIC_THREADS` threads, and check the converted bitmap against a `Vec<bool>` model.
    Atomic(u16, u8, Vec<u64>),
}

#[derive(Debug)]
enum FixedBoolArray {
    V0([bool; 0]),
    V1([bool; 1]),
    V2([bool; 2]),
    V7([bool; 7]),
    V8([bool; 8]),
    V9([bool; 9]),
    V15([bool; 15]),
    V16([bool; 16]),
    V17([bool; 17]),
    V31([bool; 31]),
    V32([bool; 32]),
    V33([bool; 33]),
    V63([bool; 63]),
    V64([bool; 64]),
    V65([bool; 65]),
    V127([bool; 127]),
    V128([bool; 128]),
    V129([bool; 129]),
    V255([bool; 255]),
    V256([bool; 256]),
    V257([bool; 257]),
}

fn gen_array<const N: usize>(u: &mut Unstructured) -> arbitrary::Result<[bool; N]> {
    let mut arr = [false; N];
    for e in &mut arr {
        let b: u8 = Arbitrary::arbitrary(u)?;
        *e = (b & 1) != 0;
    }
    Ok(arr)
}

impl<'a> Arbitrary<'a> for FixedBoolArray {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        const COUNT: usize = 21;
        let idx = u.choose_index(COUNT)?;
        Ok(match idx {
            0 => Self::V0(gen_array::<0>(u)?),
            1 => Self::V1(gen_array::<1>(u)?),
            2 => Self::V2(gen_array::<2>(u)?),
            3 => Self::V7(gen_array::<7>(u)?),
            4 => Self::V8(gen_array::<8>(u)?),
            5 => Self::V9(gen_array::<9>(u)?),
            6 => Self::V15(gen_array::<15>(u)?),
            7 => Self::V16(gen_array::<16>(u)?),
            8 => Self::V17(gen_array::<17>(u)?),
            9 => Self::V31(gen_array::<31>(u)?),
            10 => Self::V32(gen_array::<32>(u)?),
            11 => Self::V33(gen_array::<33>(u)?),
            12 => Self::V63(gen_array::<63>(u)?),
            13 => Self::V64(gen_array::<64>(u)?),
            14 => Self::V65(gen_array::<65>(u)?),
            15 => Self::V127(gen_array::<127>(u)?),
            16 => Self::V128(gen_array::<128>(u)?),
            17 => Self::V129(gen_array::<129>(u)?),
            18 => Self::V255(gen_array::<255>(u)?),
            19 => Self::V256(gen_array::<256>(u)?),
            20 => Self::V257(gen_array::<257>(u)?),
            _ => unreachable!(),
        })
    }
}

fn check_from_array<const N: usize>(arr: [bool; N]) {
    let bv_a: BitMap = arr.into();
    let bv_b: BitMap = <BitMap as From<&[bool; N]>>::from(&arr);
    let bv_c = BitMap::from(&arr);
    assert_eq!(bv_a.len(), N as u64);
    assert_eq!(bv_a, bv_b);
    assert_eq!(bv_a, bv_c);

    for (i, &b) in arr.iter().enumerate() {
        let i = i as u64;
        assert_eq!(bv_a.get(i), b);
        assert_eq!(bv_b.get(i), b);
    }

    let round_a: Vec<bool> = bv_a.into();
    assert_eq!(round_a.as_slice(), &arr);

    let round_b: Vec<bool> = bv_b.into();
    assert_eq!(round_b.as_slice(), &arr);
}

fn fuzz(input: Vec<FuzzInput>) {
    for op in input {
        match op {
            FuzzInput::New => {
                let v = BitMap::new();
                assert!(v.is_empty());
                assert_eq!(v.len(), 0);
            }

            FuzzInput::WithCapacity(cap) => {
                let bv = BitMap::with_capacity(cap.min(MAX_SIZE) as u64);
                assert!(bv.is_empty());
                assert_eq!(bv.len(), 0);
            }

            FuzzInput::Zeroes(size) => {
                let size = size.min(MAX_SIZE as u64);
                let v = BitMap::zeroes(size);
                assert_eq!(v.len(), size);
                assert_eq!(v.count_zeros(), size);
                assert_eq!(v.count_ones(), 0);

                for i in 0..size {
                    assert!(!v.get(i));
                }
            }

            FuzzInput::Ones(size) => {
                let size = size.min(MAX_SIZE as u64);
                let v = BitMap::ones(size);
                assert_eq!(v.len(), size);
                assert_eq!(v.count_ones(), size);
                assert_eq!(v.count_zeros(), 0);

                for i in 0..size {
                    assert!(v.get(i));
                }
            }

            FuzzInput::FromBools(bools) => {
                let v = BitMap::from(&bools);
                assert_eq!(v.len(), bools.len() as u64);

                for (i, &b) in bools.iter().enumerate() {
                    assert_eq!(v.get(i as u64), b);
                }
            }

            FuzzInput::Push(bools, value) => {
                let mut v = BitMap::from(&bools);
                let old_len = v.len();
                v.push(value);
                assert_eq!(v.len(), old_len + 1);
                assert_eq!(v.get(old_len), value);
            }

            FuzzInput::Pop(bools) => {
                let mut v = BitMap::from(&bools);
                let old_len = v.len();
                if old_len == 0 {
                    return;
                }
                let popped = v.pop();
                assert_eq!(v.len(), old_len - 1);
                assert_eq!(popped, bools[old_len as usize - 1]);
            }

            FuzzInput::Iter(bools) => {
                let v = BitMap::from(&bools);
                let i = v.iter();
                assert_eq!(v.len(), i.len() as u64);
            }

            FuzzInput::Get(bools, bit) => {
                let v = BitMap::from(&bools);
                let v_len = v.len();

                if bit >= v_len {
                    return;
                }

                let result = v.get(bit);
                assert_eq!(result, bools[bit as usize]);
            }

            FuzzInput::Set(bools, bit) => {
                let mut v = BitMap::from(&bools);
                if bit < v.len() {
                    v.set(bit, true);
                    assert!(v.get(bit));
                }
            }

            FuzzInput::Clear(bools, bit) => {
                let mut v = BitMap::from(&bools);
                if bit < v.len() {
                    v.set(bit, false);
                    assert!(!v.get(bit));
                }
            }

            FuzzInput::Flip(bools, bit) => {
                let mut v = BitMap::from(&bools);
                if bit < v.len() {
                    let old_value = v.get(bit);
                    v.flip(bit);
                    assert_eq!(v.get(bit), !old_value);
                }
            }

            FuzzInput::SetTo(bools, bit, value) => {
                let mut v = BitMap::from(&bools);
                if bit < v.len() {
                    v.set(bit, value);
                    assert_eq!(v.get(bit), value);
                }
            }

            FuzzInput::SetAll(bools, value) => {
                let mut v = BitMap::from(&bools);
                v.set_all(value);
                assert_eq!(v.count_zeros(), if value { 0 } else { v.len() });
                assert_eq!(v.count_ones(), if value { v.len() } else { 0 });
            }

            FuzzInput::And(bools1, bools2) => {
                if bools1.len() != bools2.len() {
                    return;
                }
                let mut v1 = BitMap::from(&bools1);
                let v2 = BitMap::from(&bools2);
                let old_len = v1.len();
                v1.and(&v2);

                assert_eq!(v1.len(), old_len);
            }

            FuzzInput::Or(bools1, bools2) => {
                if bools1.len() != bools2.len() {
                    return;
                }
                let mut v1 = BitMap::from(&bools1);
                let v2 = BitMap::from(&bools2);
                let old_len = v1.len();
                v1.or(&v2);

                assert_eq!(v1.len(), old_len);
            }

            FuzzInput::Xor(bools1, bools2) => {
                if bools1.len() != bools2.len() {
                    return;
                }
                let mut v1 = BitMap::from(&bools1);
                let v2 = BitMap::from(&bools2);
                let old_len = v1.len();
                v1.xor(&v2);

                assert_eq!(v1.len(), old_len);
            }

            FuzzInput::FlipAll(bools) => {
                let mut v = BitMap::from(&bools);
                let old_ones = v.count_ones();
                let old_zeros = v.count_zeros();
                let old_len = v.len();
                v.flip_all();

                assert_eq!(v.len(), old_len);
                assert_eq!(v.count_ones(), old_zeros);
                assert_eq!(v.count_zeros(), old_ones);
            }

            FuzzInput::Default => {
                let v = BitMap::default();
                assert!(v.is_empty());
                assert_eq!(v.len(), 0);
            }

            FuzzInput::FromSliceBool(bools) => {
                let v: BitMap = bools.as_slice().into();
                assert_eq!(v.len(), bools.len() as u64);
                for (i, &b) in bools.iter().enumerate() {
                    assert_eq!(v.get(i as u64), b);
                }
            }

            FuzzInput::FromVecBool(bools) => {
                let ln = bools.len();
                let v = BitMap::from(bools);
                assert_eq!(v.len(), ln as u64);
            }

            FuzzInput::BoolInto(bools) => {
                let v: BitMap = bools.clone().into();
                assert_eq!(v.len(), bools.len() as u64);
                for (i, &b) in bools.iter().enumerate() {
                    assert_eq!(v.get(i as u64), b);
                }
            }

            FuzzInput::FromArrayBool(case) => match case {
                FixedBoolArray::V0(arr) => check_from_array::<0>(arr),
                FixedBoolArray::V1(arr) => check_from_array::<1>(arr),
                FixedBoolArray::V2(arr) => check_from_array::<2>(arr),
                FixedBoolArray::V7(arr) => check_from_array::<7>(arr),
                FixedBoolArray::V8(arr) => check_from_array::<8>(arr),
                FixedBoolArray::V9(arr) => check_from_array::<9>(arr),
                FixedBoolArray::V15(arr) => check_from_array::<15>(arr),
                FixedBoolArray::V16(arr) => check_from_array::<16>(arr),
                FixedBoolArray::V17(arr) => check_from_array::<17>(arr),
                FixedBoolArray::V31(arr) => check_from_array::<31>(arr),
                FixedBoolArray::V32(arr) => check_from_array::<32>(arr),
                FixedBoolArray::V33(arr) => check_from_array::<33>(arr),
                FixedBoolArray::V63(arr) => check_from_array::<63>(arr),
                FixedBoolArray::V64(arr) => check_from_array::<64>(arr),
                FixedBoolArray::V65(arr) => check_from_array::<65>(arr),
                FixedBoolArray::V127(arr) => check_from_array::<127>(arr),
                FixedBoolArray::V128(arr) => check_from_array::<128>(arr),
                FixedBoolArray::V129(arr) => check_from_array::<129>(arr),
                FixedBoolArray::V255(arr) => check_from_array::<255>(arr),
                FixedBoolArray::V256(arr) => check_from_array::<256>(arr),
                FixedBoolArray::V257(arr) => check_from_array::<257>(arr),
            },

            FuzzInput::FromRefArrayBool(case) => match case {
                FixedBoolArray::V0(arr) => check_from_array::<0>(arr),
                FixedBoolArray::V1(arr) => check_from_array::<1>(arr),
                FixedBoolArray::V2(arr) => check_from_array::<2>(arr),
                FixedBoolArray::V7(arr) => check_from_array::<7>(arr),
                FixedBoolArray::V8(arr) => check_from_array::<8>(arr),
                FixedBoolArray::V9(arr) => check_from_array::<9>(arr),
                FixedBoolArray::V15(arr) => check_from_array::<15>(arr),
                FixedBoolArray::V16(arr) => check_from_array::<16>(arr),
                FixedBoolArray::V17(arr) => check_from_array::<17>(arr),
                FixedBoolArray::V31(arr) => check_from_array::<31>(arr),
                FixedBoolArray::V32(arr) => check_from_array::<32>(arr),
                FixedBoolArray::V33(arr) => check_from_array::<33>(arr),
                FixedBoolArray::V63(arr) => check_from_array::<63>(arr),
                FixedBoolArray::V64(arr) => check_from_array::<64>(arr),
                FixedBoolArray::V65(arr) => check_from_array::<65>(arr),
                FixedBoolArray::V127(arr) => check_from_array::<127>(arr),
                FixedBoolArray::V128(arr) => check_from_array::<128>(arr),
                FixedBoolArray::V129(arr) => check_from_array::<129>(arr),
                FixedBoolArray::V255(arr) => check_from_array::<255>(arr),
                FixedBoolArray::V256(arr) => check_from_array::<256>(arr),
                FixedBoolArray::V257(arr) => check_from_array::<257>(arr),
            },

            FuzzInput::ToVecBool(bools) => {
                let v = BitMap::from(&bools);
                let converted: Vec<bool> = v.into();
                assert_eq!(converted.len(), bools.len());
                assert_eq!(converted, bools);
            }

            FuzzInput::Debug(bools) => {
                let v = BitMap::from(&bools);
                let debug_str = format!("{v:?}");
                assert!(debug_str.starts_with("BitMap["));
                assert!(debug_str.ends_with("]"));
            }

            FuzzInput::Index(bools, bit) => {
                let v = BitMap::from(&bools);
                if bit < v.len() {
                    assert_eq!(v[bit], v.get(bit));
                }
            }

            FuzzInput::BitAndOp(bools1, bools2) => {
                if bools1.len() != bools2.len() {
                    return;
                }
                let v1 = BitMap::from(&bools1);
                let v2 = BitMap::from(&bools2);
                let result = &v1 & &v2;
                assert_eq!(result.len(), v1.len());

                for i in 0..result.len() as usize {
                    let expected = bools1[i] && bools2[i];
                    assert_eq!(result.get(i as u64), expected);
                }
            }

            FuzzInput::BitOrOp(bools1, bools2) => {
                if bools1.len() != bools2.len() {
                    return;
                }
                let v1 = BitMap::from(&bools1);
                let v2 = BitMap::from(&bools2);
                let result = &v1 | &v2;
                assert_eq!(result.len(), v1.len());

                for i in 0..result.len() as usize {
                    let expected = bools1[i] || bools2[i];
                    assert_eq!(result.get(i as u64), expected);
                }
            }

            FuzzInput::BitXorOp(bools1, bools2) => {
                if bools1.len() != bools2.len() {
                    return;
                }
                let v1 = BitMap::from(&bools1);
                let v2 = BitMap::from(&bools2);
                let result = &v1 ^ &v2;
                assert_eq!(result.len(), v1.len());

                for i in 0..result.len() as usize {
                    let expected = bools1[i] ^ bools2[i];
                    assert_eq!(result.get(i as u64), expected);
                }
            }

            FuzzInput::Codec(bools) => {
                let v = BitMap::from(&bools[..bools.len().min(MAX_SIZE)]);

                let encoded_size = v.encode_size();
                assert!(encoded_size > 0);

                let mut buf = Vec::new();
                v.write(&mut buf);
                assert!(!buf.is_empty());

                let mut cursor = bytes::Bytes::from(buf);
                assert!(matches!(
                    BitMap::read_cfg(&mut cursor.clone(), &(v.len() + 1..).into()),
                    Err(Error::InvalidLength(len)) if len == v.len() as usize
                ));

                let decoded = BitMap::read_cfg(&mut cursor, &(v.len()..=MAX_SIZE as u64).into())
                    .expect("roundtrip at lower bound must decode");
                assert_eq!(decoded.len(), v.len());
                for i in 0..decoded.len() {
                    assert_eq!(decoded.get(i), v.get(i));
                }
            }

            FuzzInput::IteratorOps(bools) => {
                let v = BitMap::from(&bools);
                let iter = v.iter();

                let (lower, upper) = iter.size_hint();
                assert_eq!(lower as u64, v.len());
                assert_eq!(upper, Some(v.len() as usize));

                let collected: Vec<bool> = iter.collect();
                assert_eq!(collected.len(), bools.len());
                assert_eq!(collected, bools);

                let mut iter2 = v.iter();
                for (i, expected) in bools.iter().enumerate() {
                    if let Some(actual) = iter2.next() {
                        assert_eq!(actual, *expected);

                        let (remaining_lower, remaining_upper) = iter2.size_hint();
                        assert_eq!(remaining_lower, bools.len() - i - 1);
                        assert_eq!(remaining_upper, Some(bools.len() - i - 1));
                    }
                }
                assert_eq!(iter2.next(), None);
            }

            FuzzInput::ExtendTo(bools, new_len) => {
                let new_len = new_len.min(MAX_SIZE as u64);
                if new_len < bools.len() as u64 {
                    return;
                }
                let mut v = BitMap::from(&bools);
                v.extend_to(new_len);
                assert_eq!(v.len(), new_len);
                // Newly added bits are zero.
                for i in bools.len() as u64..new_len {
                    assert!(!v.get(i));
                }
                let mut model = bools.clone();
                model.resize(new_len as usize, false);
                assert_eq!(v, BitMap::from(&model));
            }

            FuzzInput::Truncate(bools, new_len) => {
                let mut v = BitMap::from(&bools);
                if new_len > v.len() {
                    return;
                }
                v.truncate(new_len);
                assert_eq!(v.len(), new_len);
                // Surviving bits unchanged.
                for i in 0..new_len {
                    assert_eq!(v.get(i), bools[i as usize]);
                }
                let model: Vec<bool> = bools.iter().take(new_len as usize).copied().collect();
                assert_eq!(v, BitMap::from(&model));
            }

            FuzzInput::PushChunk(bools, chunk) => {
                let mut v = BitMap::from(&bools);
                if v.len() % BitMap::CHUNK_SIZE_BITS != 0 {
                    return;
                }
                let old_len = v.len();
                v.push_chunk(&chunk);
                assert_eq!(v.len(), old_len + BitMap::CHUNK_SIZE_BITS);
                for (byte_idx, byte) in chunk.iter().enumerate() {
                    for bit_idx in 0..8 {
                        let global = old_len + (byte_idx as u64) * 8 + (bit_idx as u64);
                        let expected = (byte >> bit_idx) & 1 == 1;
                        assert_eq!(v.get(global), expected);
                    }
                }
            }

            FuzzInput::OnesIter(bools) => {
                let v = BitMap::from(&bools);
                let from_iter: Vec<u64> = v.ones_iter().collect();
                let oracle: Vec<u64> = bools
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &b)| if b { Some(i as u64) } else { None })
                    .collect();
                assert_eq!(from_iter, oracle);
            }

            FuzzInput::IsUnset(bools, lo, hi) => {
                let v = BitMap::from(&bools);
                if hi > v.len() || lo > hi {
                    return;
                }
                let oracle = bools[lo as usize..hi as usize].iter().all(|&b| !b);
                assert_eq!(v.is_unset(lo..hi), oracle);
            }

            FuzzInput::Readable(bools, bit) => {
                let v = BitMap::from(&bools);

                // `len`/`is_empty` must agree with the model.
                assert_eq!(Readable::len(&v), bools.len() as u64);
                assert_eq!(Readable::is_empty(&v), bools.is_empty());

                // A plain bitmap has nothing pruned.
                assert_eq!(v.pruned_chunks(), 0);
                assert_eq!(v.pruned_bits(), 0);

                // `complete_chunks` counts only fully-filled chunks.
                let expected_complete = bools.len() as u64 / BitMap::CHUNK_SIZE_BITS;
                assert_eq!(v.complete_chunks() as u64, expected_complete);

                // `get_bit` and `get_chunk` must mirror the inherent accessors.
                if bit < Readable::len(&v) {
                    assert_eq!(Readable::get_bit(&v, bit), v.get(bit));
                }
                if !v.is_empty() {
                    // Each bit recovered from the fetched chunk must match `get`.
                    let chunk_count = v.complete_chunks();
                    if chunk_count > 0 {
                        let chunk_idx = (bit % chunk_count as u64) as usize;
                        let chunk = Readable::get_chunk(&v, chunk_idx);
                        let base = chunk_idx as u64 * BitMap::CHUNK_SIZE_BITS;
                        for offset in 0..BitMap::CHUNK_SIZE_BITS {
                            let global = base + offset;
                            let byte = (offset / 8) as usize;
                            let from_chunk = (chunk[byte] >> (offset % 8)) & 1 == 1;
                            assert_eq!(from_chunk, v.get(global));
                        }
                    }

                    // `last_chunk` reports the trailing chunk and its valid bit count.
                    let (_, bits_in_last) = Readable::last_chunk(&v);
                    assert!((1..=BitMap::CHUNK_SIZE_BITS).contains(&bits_in_last));
                }
            }

            FuzzInput::ArbitraryBitMap(v) => {
                // Round-trip through the bit iterator to confirm internal consistency.
                let model: Vec<bool> = v.clone().into();
                assert_eq!(model.len() as u64, v.len());
                assert_eq!(BitMap::from(&model), v);
                assert_eq!(v.count_ones() + v.count_zeros(), v.len());
            }

            FuzzInput::Atomic(len, threads, bits) => check_atomic(len.into(), threads, bits),
        }
    }
}

fn check_atomic(len: u64, threads: u8, bits: Vec<u64>) {
    let bits: Vec<u64> = if len == 0 {
        Vec::new()
    } else {
        bits.into_iter().map(|bit| bit % len).collect()
    };
    let mut model = vec![false; len as usize];
    for &bit in &bits {
        model[bit as usize] = true;
    }

    // Threads take interleaved bits, so they race on the same words.
    let atomic = Atomic::zeroes(len);
    let threads = usize::from(threads % MAX_ATOMIC_THREADS) + 1;
    let atomic = if threads == 1 {
        bits.iter().for_each(|&bit| atomic.set(bit));
        atomic
    } else {
        set_concurrently(atomic, bits, threads)
    };

    let bitmap = atomic.into_bitmap();
    assert_eq!(bitmap, BitMap::from(&model));
    let ones = model.iter().filter(|&&bit| bit).count() as u64;
    assert_eq!(bitmap.count_ones(), ones);
}

/// A job of a setter thread: set every `step`-th bit of the input's bits, from index `stripe`.
struct Job {
    input: Arc<(Atomic, Vec<u64>)>,
    stripe: usize,
    step: usize,
}

/// The setter threads of [FuzzInput::Atomic]. The first input that needs them starts them and
/// every later input reuses them, so a process starts at most [MAX_ATOMIC_THREADS] setter threads
/// whatever the number of inputs it runs.
struct Setters {
    /// The job channel of each setter thread.
    jobs: [SyncSender<Job>; MAX_ATOMIC_THREADS as usize],
    /// Where the setter threads report each finished job.
    done: Receiver<thread::Result<()>>,
}

thread_local! {
    /// Whether the current thread is a setter thread.
    static SETTER: Cell<bool> = const { Cell::new(false) };
}

static SETTERS: LazyLock<Mutex<Setters>> = LazyLock::new(|| {
    // libFuzzer's panic hook aborts the process. When several setters panic at once, a second
    // abort can end the process before the first writes the crash input. So a setter's panic only
    // prints and unwinds into its job, and the fuzzing thread panics once for all of them.
    let hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        if SETTER.get() {
            eprintln!("setter thread {info}");
        } else {
            hook(info);
        }
    }));
    let (report, done) = sync_channel(MAX_ATOMIC_THREADS.into());
    let jobs = core::array::from_fn(|_| {
        let (jobs, inbox) = sync_channel(1);
        let report = report.clone();
        thread::spawn(move || {
            SETTER.set(true);
            run_jobs(&inbox, &report);
        });
        jobs
    });
    Mutex::new(Setters { jobs, done })
});

/// Runs the jobs that reach a setter thread. The thread lets go of a job's input before it
/// reports the job, so it holds nothing of an input between inputs.
fn run_jobs(inbox: &Receiver<Job>, report: &SyncSender<thread::Result<()>>) {
    for Job {
        input,
        stripe,
        step,
    } in inbox
    {
        let result = panic::catch_unwind(|| {
            let (atomic, bits) = &*input;
            for &bit in bits.iter().skip(stripe).step_by(step) {
                atomic.set(bit);
            }
        });
        drop(input);
        if report.send(result).is_err() {
            return;
        }
    }
}

/// Sets `bits` from `threads` setter threads, each taking every `threads`-th bit, and returns
/// `atomic` once every thread has reported its job.
fn set_concurrently(atomic: Atomic, bits: Vec<u64>, threads: usize) -> Atomic {
    let input = Arc::new((atomic, bits));
    let result = {
        let setters = SETTERS.lock();
        for (stripe, jobs) in setters.jobs[..threads].iter().enumerate() {
            let job = Job {
                input: Arc::clone(&input),
                stripe,
                step: threads,
            };
            jobs.send(job).expect("setter thread exited");
        }
        // Each report orders the relaxed sets of its job before the conversion to a bitmap.
        let mut result = Ok(());
        for _ in 0..threads {
            let report = setters.done.recv().expect("setter thread exited");
            result = result.and(report);
        }
        result
    };
    result.expect("setter thread panicked");
    let (atomic, _) = Arc::into_inner(input).expect("setter thread kept the input");
    atomic
}

#[derive(Arbitrary, Debug)]
struct Plan {
    first: FuzzInput,
    rest: Vec<FuzzInput>,
}

fuzz_target!(|plan: Plan| {
    let mut ops = Vec::with_capacity(1 + plan.rest.len());
    ops.push(plan.first);
    ops.extend(plan.rest);
    fuzz(ops);
});
