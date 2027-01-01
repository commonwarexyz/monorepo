//! Private differential checks shared by native instruction profiles.

use crate::Simd;
#[cfg(not(miri))]
use crate::{ArmV9, ClMul, Neon, Operation, X86V4C};
#[cfg(not(miri))]
use arbitrary::Unstructured;

#[cfg(not(miri))]
fn bytes<S: Simd>(simd: S, value: S::U8) -> [u8; 66] {
    let mut output = [0xa5; 66];
    simd.u8_store(value, &mut output[1..]);
    output
}

#[cfg(not(miri))]
fn shorts<S: Simd>(simd: S, value: S::U16) -> [u16; 34] {
    let mut output = [0xa5a5; 34];
    simd.u16_store(value, &mut output[1..]);
    output
}

#[cfg(not(miri))]
fn words<S: Simd>(simd: S, value: S::U32) -> [u32; 18] {
    let mut output = [0xa5a5_a5a5; 18];
    simd.u32_store(value, &mut output[1..]);
    output
}

pub fn longs<S: Simd>(simd: S, value: S::U64) -> [u64; 10] {
    let mut output = [0xa5a5_a5a5_a5a5_a5a5; 10];
    simd.u64_store(value, &mut output[1..]);
    output
}

#[cfg(not(miri))]
pub fn common<N: Simd, E: Simd>(n: N, e: E, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    assert_eq!(N::U8_LANES, E::U8_LANES);
    assert_eq!(N::U16_LANES, E::U16_LANES);
    assert_eq!(N::U32_LANES, E::U32_LANES);
    assert_eq!(N::U64_LANES, E::U64_LANES);
    let a: [u32; 4] = u.arbitrary()?;
    let b: [u32; 4] = u.arbitrary()?;
    let input: [u8; 18] = u.arbitrary()?;
    let na = n.u32x4_load(&a);
    let nb = n.u32x4_load(&b);
    let ea = e.u32x4_load(&a);
    let eb = e.u32x4_load(&b);
    fn fixed<S: Simd>(simd: S, value: S::U32x4) -> [u32; 4] {
        let mut output = [0; 4];
        simd.u32x4_store(value, &mut output);
        output
    }
    assert_eq!(fixed(n, na), fixed(e, ea));
    assert_eq!(fixed(n, n.u32x4_add(na, nb)), fixed(e, e.u32x4_add(ea, eb)));
    assert_eq!(
        fixed(n, n.u32x4_load_be(&input[1..])),
        fixed(e, e.u32x4_load_be(&input[1..]))
    );
    assert_eq!(
        fixed(n, n.u32x4_load_be2(&input[1..])),
        fixed(e, e.u32x4_load_be2(&input[1..]))
    );
    let mut native = input;
    let mut emulated = input;
    n.u32x4_store_be(na, &mut native[1..]);
    e.u32x4_store_be(ea, &mut emulated[1..]);
    assert_eq!(native, emulated);
    assert_eq!(
        fixed(n, n.u32x4_load_le(&input[1..])),
        fixed(e, e.u32x4_load_le(&input[1..]))
    );
    let mut native_le = input;
    let mut emulated_le = input;
    n.u32x4_store_le(na, &mut native_le[1..]);
    e.u32x4_store_le(ea, &mut emulated_le[1..]);
    assert_eq!(native_le, emulated_le);
    assert_eq!(fixed(n, n.u32x4_xor(na, nb)), fixed(e, e.u32x4_xor(ea, eb)));
    assert_eq!(
        fixed(n, n.u32x4_zip_lo(na, nb)),
        fixed(e, e.u32x4_zip_lo(ea, eb))
    );
    assert_eq!(
        fixed(n, n.u32x4_zip_hi(na, nb)),
        fixed(e, e.u32x4_zip_hi(ea, eb))
    );
    assert_eq!(
        fixed(n, n.u32x4_zip64_lo(na, nb)),
        fixed(e, e.u32x4_zip64_lo(ea, eb))
    );
    assert_eq!(
        fixed(n, n.u32x4_zip64_hi(na, nb)),
        fixed(e, e.u32x4_zip64_hi(ea, eb))
    );
    macro_rules! rot4 {
        ($($k:literal),*) => { $(
            assert_eq!(fixed(n, n.u32x4_rotate_right::<$k>(na)), fixed(e, e.u32x4_rotate_right::<$k>(ea)));
        )* };
    }
    rot4!(0, 1, 7, 8, 12, 16, 24, 31);
    macro_rules! align {
        ($($offset:literal),*) => { $(
            assert_eq!(fixed(n, n.u32x4_align::<$offset>(na, nb)), fixed(e, e.u32x4_align::<$offset>(ea, eb)));
        )* };
    }
    align!(0, 1, 2, 3, 4);
    macro_rules! blend {
        ($($mask:literal),*) => { $(
            assert_eq!(fixed(n, n.u32x4_blend::<$mask>(na, nb)), fixed(e, e.u32x4_blend::<$mask>(ea, eb)));
        )* };
    }
    blend!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    macro_rules! shuffle {
        ($($mask:literal),*) => { $(
            assert_eq!(fixed(n, n.u32x4_shuffle::<$mask>(na)), fixed(e, e.u32x4_shuffle::<$mask>(ea)));
        )* };
    }
    shuffle!(0, 14, 27, 0x88, 0xD6, 0xDD, 0xFA, 177, 255);
    assert_eq!(
        fixed(n, n.u32x4_unzip_lo(na, nb)),
        fixed(e, e.u32x4_unzip_lo(ea, eb))
    );
    assert_eq!(
        fixed(n, n.u32x4_unzip_hi(na, nb)),
        fixed(e, e.u32x4_unzip_hi(ea, eb))
    );
    let a: [u8; 65] = u.arbitrary()?;
    let b: [u8; 65] = u.arbitrary()?;
    let na = n.u8_load(&a[1..]);
    let nb = n.u8_load(&b[1..]);
    let ea = e.u8_load(&a[1..]);
    let eb = e.u8_load(&b[1..]);
    macro_rules! byte {
        ($method:ident $(::<$imm:literal>)? ($($arg:expr),*); ($($earg:expr),*)) => {
            assert_eq!(bytes(n, n.$method $(::<$imm>)? ($($arg),*)), bytes(e, e.$method $(::<$imm>)? ($($earg),*)));
        };
    }
    assert_eq!(bytes(n, na), bytes(e, ea));
    byte!(u8_splat(a[0]); (a[0]));
    byte!(u8_xor(na, nb); (ea, eb));
    byte!(u8_and(na, nb); (ea, eb));
    let table: [u8; 16] = u.arbitrary()?;
    let nt = n.u8_table_load(&table);
    let et = e.u8_table_load(&table);
    byte!(u8_table_lookup(nt, na); (et, ea));

    // Indices below 32 fall on both sides of the 16-entry table boundary.
    byte!(u8_table_lookup(nt, n.u8_and(na, n.u8_splat(0x1f))); (et, e.u8_and(ea, e.u8_splat(0x1f))));
    byte!(u8_or(na, nb); (ea, eb));
    byte!(u8_add(na, nb); (ea, eb));
    byte!(u8_sub(na, nb); (ea, eb));
    byte!(u8_add_saturating(na, nb); (ea, eb));
    byte!(u8_sub_saturating(na, nb); (ea, eb));
    byte!(u8_min(na, nb); (ea, eb));
    byte!(u8_max(na, nb); (ea, eb));
    byte!(u8_eq(na, nb); (ea, eb));
    byte!(u8_gt(na, nb); (ea, eb));
    byte!(u8_gt(nb, na); (eb, ea));

    // Lanes that match a with probability one half.
    let mixed: [u8; 65] = core::array::from_fn(|i| if b[i] & 1 == 0 { a[i] } else { b[i] });
    let nm = n.u8_load(&mixed[1..]);
    let em = e.u8_load(&mixed[1..]);
    byte!(u8_eq(na, nm); (ea, em));
    byte!(u8_gt(na, nm); (ea, em));
    byte!(u8_zip_lo(na, nb); (ea, eb));
    byte!(u8_zip_hi(na, nb); (ea, eb));
    byte!(u8_unzip_even(na, nb); (ea, eb));
    byte!(u8_unzip_odd(na, nb); (ea, eb));
    for (nv, ev) in [
        (na, ea),
        (n.u8_eq(na, nm), e.u8_eq(ea, em)),
        (n.u8_and(na, nm), e.u8_and(ea, em)),
        (n.u8_splat(0), e.u8_splat(0)),
        (n.u8_splat(a[0]), e.u8_splat(a[0])),
    ] {
        assert_eq!(n.u8_movemask(nv), e.u8_movemask(ev));
        assert_eq!(n.u8_any(nv), e.u8_any(ev));
        assert_eq!(n.u8_all(nv), e.u8_all(ev));
    }
    byte!(u8_shl::<0>(na); (ea));
    byte!(u8_shl::<1>(na); (ea));
    byte!(u8_shl::<7>(na); (ea));
    byte!(u8_shr::<0>(na); (ea));
    byte!(u8_shr::<1>(na); (ea));
    byte!(u8_shr::<7>(na); (ea));
    assert_eq!(n.u8_xor_fold(na), e.u8_xor_fold(ea));
    let len = u.int_in_range(0..=N::U8_LANES)?;
    byte!(u8_load_partial(&a[1..1 + len]); (&a[1..1 + len]));
    let mut native_output = [0xa5; 66];
    let mut emulated_output = native_output;
    n.u8_store_partial(na, &mut native_output[1..1 + len]);
    e.u8_store_partial(ea, &mut emulated_output[1..1 + len]);
    assert_eq!(native_output, emulated_output);
    let a: [u16; 33] = u.arbitrary()?;
    let b: [u16; 33] = u.arbitrary()?;
    let na = n.u16_load(&a[1..]);
    let nb = n.u16_load(&b[1..]);
    let ea = e.u16_load(&a[1..]);
    let eb = e.u16_load(&b[1..]);
    macro_rules! short {
        ($method:ident $(::<$imm:literal>)? ($($arg:expr),*); ($($earg:expr),*)) => {
            assert_eq!(shorts(n, n.$method $(::<$imm>)? ($($arg),*)), shorts(e, e.$method $(::<$imm>)? ($($earg),*)));
        };
    }
    assert_eq!(shorts(n, na), shorts(e, ea));
    short!(u16_splat(a[0]); (a[0]));
    short!(u16_add(na, nb); (ea, eb));
    short!(u16_sub(na, nb); (ea, eb));
    short!(u16_mul(na, nb); (ea, eb));
    short!(u16_mul_high(na, nb); (ea, eb));
    short!(u16_min(na, nb); (ea, eb));
    short!(u16_and(na, nb); (ea, eb));
    short!(u16_xor(na, nb); (ea, eb));
    short!(u16_shl::<0>(na); (ea));
    short!(u16_shl::<1>(na); (ea));
    short!(u16_shl::<15>(na); (ea));
    short!(u16_shr::<0>(na); (ea));
    short!(u16_shr::<1>(na); (ea));
    short!(u16_shr::<15>(na); (ea));
    assert_eq!(
        words(n, n.u16_mul_add_pairs(na, nb)),
        words(e, e.u16_mul_add_pairs(ea, eb))
    );

    // Lanes hold 0x8000 in both operands with probability one quarter, so whole pairs of
    // them reach the sum 2^31.
    let a: [u16; 33] = core::array::from_fn(|i| if b[i] & 3 == 0 { 0x8000 } else { a[i] });
    let b: [u16; 33] = core::array::from_fn(|i| if b[i] & 3 == 0 { 0x8000 } else { b[i] });
    let (na, nb) = (n.u16_load(&a[1..]), n.u16_load(&b[1..]));
    let (ea, eb) = (e.u16_load(&a[1..]), e.u16_load(&b[1..]));
    short!(u16_mul_high(na, nb); (ea, eb));
    assert_eq!(
        words(n, n.u16_mul_add_pairs(na, nb)),
        words(e, e.u16_mul_add_pairs(ea, eb))
    );
    let a: [u32; 17] = u.arbitrary()?;
    let b: [u32; 17] = u.arbitrary()?;
    let mask: [u32; 16] = u.arbitrary()?;
    let na = n.u32_load(&a[1..]);
    let nb = n.u32_load(&b[1..]);
    let ea = e.u32_load(&a[1..]);
    let eb = e.u32_load(&b[1..]);
    macro_rules! check {
        ($method:ident $(::<$imm:literal>)? ($($arg:expr),*); ($($earg:expr),*)) => {
            assert_eq!(words(n, n.$method $(::<$imm>)? ($($arg),*)), words(e, e.$method $(::<$imm>)? ($($earg),*)));
        };
    }
    assert_eq!(words(n, na), words(e, ea));
    check!(u32_splat(a[0]); (a[0]));
    check!(u32_add(na, nb); (ea, eb));
    check!(u32_sub(na, nb); (ea, eb));
    check!(u32_and(na, nb); (ea, eb));
    check!(u32_or(na, nb); (ea, eb));
    check!(u32_xor(na, nb); (ea, eb));
    check!(u32_select(n.u32_load(&mask), na, nb); (e.u32_load(&mask), ea, eb));
    check!(u32_mul(na, nb); (ea, eb));
    check!(u32_min(na, nb); (ea, eb));
    check!(u32_max(na, nb); (ea, eb));
    assert_eq!(
        longs(n, n.u32_mul_even(na, nb)),
        longs(e, e.u32_mul_even(ea, eb))
    );
    assert_eq!(
        longs(n, n.u32_mul_odd(na, nb)),
        longs(e, e.u32_mul_odd(ea, eb))
    );
    check!(u32_shl::<0>(na); (ea));
    check!(u32_shl::<1>(na); (ea));
    check!(u32_shl::<31>(na); (ea));
    check!(u32_shr::<0>(na); (ea));
    check!(u32_shr::<1>(na); (ea));
    check!(u32_shr::<31>(na); (ea));
    check!(u32_rotate_right::<0>(na); (ea));
    check!(u32_rotate_right::<1>(na); (ea));
    check!(u32_rotate_right::<31>(na); (ea));
    let indices: [u32; 16] = u.arbitrary()?;
    check!(u32_permute(na, n.u32_load(&indices)); (ea, e.u32_load(&indices)));
    check!(u32_permute2(na, nb, n.u32_load(&indices)); (ea, eb, e.u32_load(&indices)));
    let indices = indices.map(|i| i % (2 * N::U32_LANES as u32));
    check!(u32_permute(na, n.u32_load(&indices)); (ea, e.u32_load(&indices)));
    check!(u32_permute2(na, nb, n.u32_load(&indices)); (ea, eb, e.u32_load(&indices)));
    let a: [u64; 9] = u.arbitrary()?;
    let crc = a[0] as u32;
    let word = a[1];
    assert_eq!(n.clmul_u64(a[0], word), e.clmul_u64(a[0], word));
    assert_eq!(n.clmul_u32(crc, word as u32), e.clmul_u32(crc, word as u32));
    assert_eq!(n.crc32c_u8(crc, word as u8), e.crc32c_u8(crc, word as u8));
    assert_eq!(
        n.crc32c_u16(crc, word as u16),
        e.crc32c_u16(crc, word as u16)
    );
    assert_eq!(
        n.crc32c_u32(crc, word as u32),
        e.crc32c_u32(crc, word as u32)
    );
    assert_eq!(n.crc32c_u64(crc, word), e.crc32c_u64(crc, word));
    let b: [u64; 9] = u.arbitrary()?;
    let mask: [u64; 8] = u.arbitrary()?;
    let na = n.u64_load(&a[1..]);
    let nb = n.u64_load(&b[1..]);
    let ea = e.u64_load(&a[1..]);
    let eb = e.u64_load(&b[1..]);
    macro_rules! check {
        ($method:ident $(::<$imm:literal>)? ($($arg:expr),*); ($($earg:expr),*)) => {
            assert_eq!(longs(n, n.$method $(::<$imm>)? ($($arg),*)), longs(e, e.$method $(::<$imm>)? ($($earg),*)));
        };
    }
    assert_eq!(longs(n, na), longs(e, ea));
    check!(u64_splat(a[0]); (a[0]));
    check!(u64_add(na, nb); (ea, eb));
    check!(u64_sub(na, nb); (ea, eb));
    check!(u64_and(na, nb); (ea, eb));
    check!(u64_or(na, nb); (ea, eb));
    check!(u64_xor(na, nb); (ea, eb));
    let c: [u64; 9] = u.arbitrary()?;
    let nc = n.u64_load(&c[1..]);
    let ec = e.u64_load(&c[1..]);
    check!(u64_andnot(na, nb); (ea, eb));
    check!(u64_xor3(na, nb, nc); (ea, eb, ec));
    macro_rules! rotations { ($($rotation:literal),*) => { $(
        check!(u64_rotate_left::<$rotation>(na); (ea));
        check!(u64_rotate_right::<$rotation>(na); (ea));
    )* }; }
    rotations!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
    );
    check!(u64_select(n.u64_load(&mask), na, nb); (e.u64_load(&mask), ea, eb));
    check!(u64_shl::<0>(na); (ea));
    check!(u64_shl::<1>(na); (ea));
    check!(u64_shl::<63>(na); (ea));
    check!(u64_shr::<0>(na); (ea));
    check!(u64_shr::<1>(na); (ea));
    check!(u64_shr::<63>(na); (ea));
    let shifts: [u64; 8] = core::array::from_fn(|i| match i {
        0 => b[i] & 63,
        1 => 0,
        2 => 63,
        3 => 64,
        4 => 128,
        5 => 256,
        6 => u64::MAX,
        _ => b[i],
    });
    check!(u64_shl_var(na, n.u64_load(&shifts)); (ea, e.u64_load(&shifts)));
    check!(u64_shr_var(na, n.u64_load(&shifts)); (ea, e.u64_load(&shifts)));
    check!(u64_shl_var(na, nb); (ea, eb));
    check!(u64_shr_var(na, nb); (ea, eb));
    macro_rules! lanes { ($($lane:literal),*) => { $(
        if $lane < N::U64_LANES {
            assert_eq!(n.u64_extract::<$lane>(na), e.u64_extract::<$lane>(ea));
            check!(u64_insert::<$lane>(na, b[0]); (ea, b[0]));
        }
    )* }; }
    lanes!(0, 1, 2, 3, 4, 5, 6, 7);
    let raw: [u8; 64] = u.arbitrary()?;
    let raw_shorts: [u16; 32] = u.arbitrary()?;
    let raw_le: [u8; 65] = u.arbitrary()?;
    assert_eq!(
        words(n, n.u32_load_le(&raw_le[1..])),
        words(e, e.u32_load_le(&raw_le[1..]))
    );
    let mut native_u32_le = raw_le;
    let mut emulated_u32_le = raw_le;
    n.u32_store_le(n.u32_load_le(&raw_le[1..]), &mut native_u32_le[1..]);
    e.u32_store_le(e.u32_load_le(&raw_le[1..]), &mut emulated_u32_le[1..]);
    assert_eq!(native_u32_le, emulated_u32_le);
    let raw_words: [u32; 16] = u.arbitrary()?;
    let raw_longs: [u64; 8] = u.arbitrary()?;
    let nr = n.u8_load(&raw);
    let er = e.u8_load(&raw);
    let ns = n.u16_load(&raw_shorts);
    let es = e.u16_load(&raw_shorts);
    let nw = n.u32_load(&raw_words);
    let ew = e.u32_load(&raw_words);
    let nl = n.u64_load(&raw_longs);
    let el = e.u64_load(&raw_longs);
    assert_eq!(shorts(n, n.u8_as_u16(nr)), shorts(e, e.u8_as_u16(er)));
    assert_eq!(bytes(n, n.u16_as_u8(ns)), bytes(e, e.u16_as_u8(es)));
    assert_eq!(words(n, n.u16_as_u32(ns)), words(e, e.u16_as_u32(es)));
    assert_eq!(shorts(n, n.u32_as_u16(nw)), shorts(e, e.u32_as_u16(ew)));
    assert_eq!(words(n, n.u8_as_u32(nr)), words(e, e.u8_as_u32(er)));
    assert_eq!(longs(n, n.u8_as_u64(nr)), longs(e, e.u8_as_u64(er)));
    assert_eq!(bytes(n, n.u32_as_u8(nw)), bytes(e, e.u32_as_u8(ew)));
    assert_eq!(longs(n, n.u32_as_u64(nw)), longs(e, e.u32_as_u64(ew)));
    assert_eq!(bytes(n, n.u64_as_u8(nl)), bytes(e, e.u64_as_u8(el)));
    assert_eq!(words(n, n.u64_as_u32(nl)), words(e, e.u64_as_u32(el)));
    assert_eq!(bytes(n, n.u16_as_u8(n.u8_as_u16(nr))), bytes(n, nr));
    assert_eq!(shorts(n, n.u32_as_u16(n.u16_as_u32(ns))), shorts(n, ns));
    assert_eq!(bytes(n, n.u32_as_u8(n.u8_as_u32(nr))), bytes(n, nr));
    assert_eq!(bytes(n, n.u64_as_u8(n.u8_as_u64(nr))), bytes(n, nr));
    assert_eq!(words(n, n.u64_as_u32(n.u32_as_u64(nw))), words(n, nw));
    assert_eq!(longs(n, n.u32_as_u64(n.u64_as_u32(nl))), longs(n, nl));
    Ok(())
}

#[cfg(not(miri))]
fn clmul<N: ClMul, E: ClMul>(n: N, e: E, a: &[u64], b: &[u64]) {
    let (na, nb) = (n.u64_load(a), n.u64_load(b));
    let (ea, eb) = (e.u64_load(a), e.u64_load(b));
    macro_rules! check {
        ($a:literal, $b:literal) => {
            assert_eq!(
                longs(n, n.u64_clmul::<$a, $b>(na, nb)),
                longs(e, e.u64_clmul::<$a, $b>(ea, eb)),
            );
        };
    }
    check!(0, 0);
    check!(1, 0);
    check!(0, 1);
    check!(1, 1);
}

#[cfg(not(miri))]
fn halves<S: Neon>(simd: S, value: S::U32Half) -> [u64; 10] {
    longs(simd, simd.u32_widen_mul(value, simd.u32_half_splat(1)))
}

#[cfg(not(miri))]
pub fn neon<N: Neon, E: Neon>(n: N, e: E, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    let a: [u8; 16] = u.arbitrary()?;
    let b: [u8; 16] = u.arbitrary()?;
    let na = n.u8_load(&a);
    let nb = n.u8_load(&b);
    let ea = e.u8_load(&a);
    let eb = e.u8_load(&b);
    assert_eq!(
        bytes(n, n.u8_table_lookup(n.u8_table(na), nb)),
        bytes(e, e.u8_table_lookup(e.u8_table(ea), eb))
    );
    let nl = n.u8_clmul_lo(na, nb);
    let nh = n.u8_clmul_hi(na, nb);
    let el = e.u8_clmul_lo(ea, eb);
    let eh = e.u8_clmul_hi(ea, eb);
    assert_eq!(shorts(n, nl), shorts(e, el));
    assert_eq!(shorts(n, nh), shorts(e, eh));
    assert_eq!(
        bytes(n, n.u16_narrow_pair(nl, nh)),
        bytes(e, e.u16_narrow_pair(el, eh))
    );
    let a: [u16; 8] = u.arbitrary()?;
    let b: [u16; 8] = u.arbitrary()?;

    // Both halves accumulate into the same four lanes.
    let acc: [u32; 4] = u.arbitrary()?;
    let (na, nb) = (n.u16_load(&a), n.u16_load(&b));
    let (ea, eb) = (e.u16_load(&a), e.u16_load(&b));
    assert_eq!(
        words(n, n.u16_widen_madd_lo(n.u32_load(&acc), na, nb)),
        words(e, e.u16_widen_madd_lo(e.u32_load(&acc), ea, eb))
    );
    assert_eq!(
        words(n, n.u16_widen_madd_hi(n.u32_load(&acc), na, nb)),
        words(e, e.u16_widen_madd_hi(e.u32_load(&acc), ea, eb))
    );

    // One lane in four holds the saturating pair 0x8000 * 0x8000.
    let a: [u16; 8] = core::array::from_fn(|i| if b[i] & 3 == 0 { 0x8000 } else { a[i] });
    let b: [u16; 8] = core::array::from_fn(|i| if b[i] & 3 == 0 { 0x8000 } else { b[i] });
    assert_eq!(
        shorts(n, n.u16_doubling_mul_high(n.u16_load(&a), n.u16_load(&b))),
        shorts(e, e.u16_doubling_mul_high(e.u16_load(&a), e.u16_load(&b)))
    );
    let a: [u64; 2] = u.arbitrary()?;
    let b: [u64; 2] = u.arbitrary()?;
    clmul(n, e, &a, &b);
    assert_eq!(
        longs(n, n.u64_eq(n.u64_load(&a), n.u64_load(&b))),
        longs(e, e.u64_eq(e.u64_load(&a), e.u64_load(&b)))
    );
    assert_eq!(
        longs(n, n.u64_ext(n.u64_load(&a), n.u64_load(&b))),
        longs(e, e.u64_ext(e.u64_load(&a), e.u64_load(&b))),
    );
    macro_rules! rotations { ($($rotation:literal),*) => { $(
        assert_eq!(
            n.xor_rotated_u64::<$rotation>(a[0], b[1]),
            e.xor_rotated_u64::<$rotation>(a[0], b[1]),
        );
        assert_eq!(
            n.andnot_rotated_u64::<$rotation>(a[0], b[1]),
            e.andnot_rotated_u64::<$rotation>(a[0], b[1]),
        );
    )* }; }
    rotations!(0, 1, 7, 16, 31, 32, 33, 47, 63);
    let acc: [u64; 2] = u.arbitrary()?;
    let na = n.u64_narrow(n.u64_load(&a));
    let nb = n.u64_narrow(n.u64_load(&b));
    let ea = e.u64_narrow(e.u64_load(&a));
    let eb = e.u64_narrow(e.u64_load(&b));
    assert_eq!(halves(n, na), halves(e, ea));
    assert_eq!(
        halves(n, n.u32_half_splat(a[0] as u32)),
        halves(e, e.u32_half_splat(a[0] as u32))
    );
    assert_eq!(
        halves(n, n.u32_half_add(na, nb)),
        halves(e, e.u32_half_add(ea, eb))
    );
    assert_eq!(
        halves(n, n.u32_half_shl::<0>(na)),
        halves(e, e.u32_half_shl::<0>(ea))
    );
    assert_eq!(
        halves(n, n.u32_half_shl::<1>(na)),
        halves(e, e.u32_half_shl::<1>(ea))
    );
    assert_eq!(
        halves(n, n.u32_half_shl::<31>(na)),
        halves(e, e.u32_half_shl::<31>(ea))
    );
    assert_eq!(
        longs(n, n.u32_widen_mul(na, nb)),
        longs(e, e.u32_widen_mul(ea, eb))
    );
    assert_eq!(
        longs(n, n.u32_widen_madd(n.u64_load(&acc), na, nb)),
        longs(e, e.u32_widen_madd(e.u64_load(&acc), ea, eb))
    );

    // One draw in four gives lane 0 of both inputs the most negative number, the one pair whose
    // product saturates.
    let mut a: [u32; 4] = u.arbitrary()?;
    let mut b: [u32; 4] = u.arbitrary()?;
    if u.ratio(1, 4)? {
        a[0] = 1 << 31;
        b[0] = 1 << 31;
    }
    assert_eq!(
        words(n, n.u32_eq(n.u32_load(&a), n.u32_load(&b))),
        words(e, e.u32_eq(e.u32_load(&a), e.u32_load(&b)))
    );
    assert_eq!(
        words(n, n.u32_doubling_mul_high(n.u32_load(&a), n.u32_load(&b))),
        words(e, e.u32_doubling_mul_high(e.u32_load(&a), e.u32_load(&b)))
    );
    let a: [u32; 4] = u.arbitrary()?;
    let b: [u32; 4] = u.arbitrary()?;
    let c: [u32; 4] = u.arbitrary()?;
    let (na, nb) = (n.u32_load(&a), n.u32_load(&b));
    let (ea, eb) = (e.u32_load(&a), e.u32_load(&b));
    assert_eq!(
        longs(n, n.u32_widen_madd_lo(n.u64_load(&acc), na, nb)),
        longs(e, e.u32_widen_madd_lo(e.u64_load(&acc), ea, eb))
    );
    assert_eq!(
        longs(n, n.u32_widen_madd_hi(n.u64_load(&acc), na, nb)),
        longs(e, e.u32_widen_madd_hi(e.u64_load(&acc), ea, eb))
    );

    let na = n.u32x4_load(&a);
    let nb = n.u32x4_load(&b);
    let nc = n.u32x4_load(&c);
    let ea = e.u32x4_load(&a);
    let eb = e.u32x4_load(&b);
    let ec = e.u32x4_load(&c);
    fn fixed<S: Simd>(simd: S, value: S::U32x4) -> [u32; 4] {
        let mut output = [0; 4];
        simd.u32x4_store(value, &mut output);
        output
    }
    assert_eq!(
        fixed(n, n.sha256_h(na, nb, nc)),
        fixed(e, e.sha256_h(ea, eb, ec))
    );
    assert_eq!(
        fixed(n, n.sha256_h2(na, nb, nc)),
        fixed(e, e.sha256_h2(ea, eb, ec))
    );
    assert_eq!(
        fixed(n, n.sha256_su0(na, nb)),
        fixed(e, e.sha256_su0(ea, eb))
    );
    assert_eq!(
        fixed(n, n.sha256_su1(na, nb, nc)),
        fixed(e, e.sha256_su1(ea, eb, ec))
    );

    let s: [u8; 16] = u.arbitrary()?;
    let k: [u8; 16] = u.arbitrary()?;
    assert_eq!(
        bytes(n, n.aes_enc(n.u8_load(&s), n.u8_load(&k))),
        bytes(e, e.aes_enc(e.u8_load(&s), e.u8_load(&k)))
    );
    assert_eq!(
        bytes(n, n.aes_mix_columns(n.u8_load(&s))),
        bytes(e, e.aes_mix_columns(e.u8_load(&s)))
    );

    Ok(())
}

#[cfg(not(miri))]
fn words128<S: X86V4C>(simd: S, value: S::U32x4) -> [u32; 6] {
    let mut output = [0xa5a5_a5a5; 6];
    simd.u32x4_store(value, &mut output[1..]);
    output
}

#[cfg(not(miri))]
pub fn x86_v4c<N: X86V4C, E: X86V4C>(
    n: N,
    e: E,
    u: &mut Unstructured<'_>,
) -> arbitrary::Result<()> {
    let input: [u8; 66] = u.arbitrary()?;
    assert_eq!(
        words(n, n.u32_load_be(&input[1..])),
        words(e, e.u32_load_be(&input[1..]))
    );
    let a: [u8; 64] = u.arbitrary()?;
    let b: [u8; 64] = u.arbitrary()?;
    assert_eq!(
        bytes(n, n.u8_gf_mul(n.u8_load(&a), n.u8_load(&b))),
        bytes(e, e.u8_gf_mul(e.u8_load(&a), e.u8_load(&b)))
    );
    assert_eq!(
        bytes(
            n,
            n.u8_gf_affine::<0x63>(n.u8_load(&a), n.u8_as_u64(n.u8_load(&b)))
        ),
        bytes(
            e,
            e.u8_gf_affine::<0x63>(e.u8_load(&a), e.u8_as_u64(e.u8_load(&b)))
        )
    );
    assert_eq!(
        bytes(n, n.u8_shuffle128(n.u8_load(&a), n.u8_load(&b))),
        bytes(e, e.u8_shuffle128(e.u8_load(&a), e.u8_load(&b)))
    );
    let a: [u32; 5] = u.arbitrary()?;
    let b: [u32; 5] = u.arbitrary()?;
    let k: [u32; 5] = u.arbitrary()?;
    let na = n.u32x4_load(&a[1..]);
    let nb = n.u32x4_load(&b[1..]);
    let nk = n.u32x4_load(&k[1..]);
    let ea = e.u32x4_load(&a[1..]);
    let eb = e.u32x4_load(&b[1..]);
    let ek = e.u32x4_load(&k[1..]);
    macro_rules! narrow {
        ($method:ident($($arg:expr),*); ($($earg:expr),*)) => {
            assert_eq!(words128(n, n.$method($($arg),*)), words128(e, e.$method($($earg),*)));
        };
    }
    assert_eq!(words128(n, na), words128(e, ea));
    narrow!(u32x4_add(na, nb); (ea, eb));
    macro_rules! rotations { ($($r:literal),*) => { $(
        assert_eq!(words128(n, n.u32x4_rotate_left64::<$r>(na)), words128(e, e.u32x4_rotate_left64::<$r>(ea)));
    )* }; }
    rotations!(0, 1, 17, 31, 32, 33, 47, 63);
    macro_rules! masks { ($($m:literal),*) => { $(
        assert_eq!(words128(n, n.u32x4_ternary::<$m>(na, nb, nk)), words128(e, e.u32x4_ternary::<$m>(ea, eb, ek)));
    )* }; }
    masks!(0, 255, 0x96, 0xd2, 0xca, 0xe8);
    narrow!(sha256_rounds2(na, nb, nk); (ea, eb, ek));
    narrow!(sha256_msg1(na, nb); (ea, eb));
    narrow!(sha256_msg2(na, nb); (ea, eb));
    let a: [u64; 8] = u.arbitrary()?;
    let b: [u64; 8] = u.arbitrary()?;
    clmul(n, e, &a, &b);
    let acc: [u64; 8] = u.arbitrary()?;
    assert_eq!(
        longs(
            n,
            n.u64_madd52lo(n.u64_load(&acc), n.u64_load(&a), n.u64_load(&b))
        ),
        longs(
            e,
            e.u64_madd52lo(e.u64_load(&acc), e.u64_load(&a), e.u64_load(&b))
        )
    );
    assert_eq!(
        longs(
            n,
            n.u64_madd52hi(n.u64_load(&acc), n.u64_load(&a), n.u64_load(&b))
        ),
        longs(
            e,
            e.u64_madd52hi(e.u64_load(&acc), e.u64_load(&a), e.u64_load(&b))
        )
    );
    let a: [u32; 16] = u.arbitrary()?;
    let b: [u32; 16] = u.arbitrary()?;
    let na = n.u32_load(&a);
    let nb = n.u32_load(&b);
    let ea = e.u32_load(&a);
    let eb = e.u32_load(&b);
    assert_eq!(n.u32_eq_mask(na, nb), e.u32_eq_mask(ea, eb));
    assert_eq!(
        words(n, n.u32_shuffle128::<0>(na)),
        words(e, e.u32_shuffle128::<0>(ea))
    );
    assert_eq!(
        words(n, n.u32_shuffle128::<27>(na)),
        words(e, e.u32_shuffle128::<27>(ea))
    );
    assert_eq!(
        words(n, n.u32_shuffle128::<177>(na)),
        words(e, e.u32_shuffle128::<177>(ea))
    );
    assert_eq!(
        words(n, n.u32_shuffle128::<255>(na)),
        words(e, e.u32_shuffle128::<255>(ea))
    );
    assert_eq!(
        words(n, n.u32_shuffle2_128::<0>(na, nb)),
        words(e, e.u32_shuffle2_128::<0>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_shuffle2_128::<27>(na, nb)),
        words(e, e.u32_shuffle2_128::<27>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_shuffle2_128::<177>(na, nb)),
        words(e, e.u32_shuffle2_128::<177>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_shuffle2_128::<255>(na, nb)),
        words(e, e.u32_shuffle2_128::<255>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_blend128::<0>(na, nb)),
        words(e, e.u32_blend128::<0>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_blend128::<5>(na, nb)),
        words(e, e.u32_blend128::<5>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_blend128::<10>(na, nb)),
        words(e, e.u32_blend128::<10>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_blend128::<15>(na, nb)),
        words(e, e.u32_blend128::<15>(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_unpacklo32(na, nb)),
        words(e, e.u32_unpacklo32(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_unpackhi32(na, nb)),
        words(e, e.u32_unpackhi32(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_unpacklo64(na, nb)),
        words(e, e.u32_unpacklo64(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_unpackhi64(na, nb)),
        words(e, e.u32_unpackhi64(ea, eb))
    );
    assert_eq!(
        words(n, n.u32_compress(na, nb)),
        words(e, e.u32_compress(ea, eb))
    );
    let q: [u32; 4] = u.arbitrary()?;
    assert_eq!(
        words(n, n.u32_broadcast_u32x4(n.u32x4_load(&q))),
        words(e, e.u32_broadcast_u32x4(e.u32x4_load(&q)))
    );
    let c: [u32; 16] = u.arbitrary()?;
    let nc = n.u32_load(&c);
    let ec = e.u32_load(&c);
    macro_rules! ternary { ($($m:literal),*) => { $(
        assert_eq!(words(n, n.u32_ternary::<$m>(na, nb, nc)), words(e, e.u32_ternary::<$m>(ea, eb, ec)));
    )* }; }
    ternary!(0, 255, 0x96, 0xca, 0xe8, 0xf0, 0xcc, 0xaa);
    {
        let a: [u64; 8] = u.arbitrary()?;
        let b: [u64; 8] = u.arbitrary()?;
        let c: [u64; 8] = u.arbitrary()?;
        let (na, nb, nc) = (n.u64_load(&a), n.u64_load(&b), n.u64_load(&c));
        let (ea, eb, ec) = (e.u64_load(&a), e.u64_load(&b), e.u64_load(&c));
        assert_eq!(n.u64_eq_mask(na, nb), e.u64_eq_mask(ea, eb));
        macro_rules! ternary64 { ($($m:literal),*) => { $(
            assert_eq!(longs(n, n.u64_ternary::<$m>(na, nb, nc)), longs(e, e.u64_ternary::<$m>(ea, eb, ec)));
        )* }; }
        ternary64!(0, 255, 0x96, 0xca, 0xe8, 0xf0, 0xcc, 0xaa, 0xd2, 0x1e, 0x01);
    }
    macro_rules! groups { ($($m:literal),*) => { $(
        assert_eq!(words(n, n.u32_shuffle_groups::<$m>(na, nb)), words(e, e.u32_shuffle_groups::<$m>(ea, eb)));
    )* }; }
    groups!(0, 255, 0x44, 0xee, 0x88, 0xdd);
    {
        let st: [u8; 64] = u.arbitrary()?;
        let rk: [u8; 64] = u.arbitrary()?;
        let (nst, nrk) = (n.u8_load(&st), n.u8_load(&rk));
        let (est, erk) = (e.u8_load(&st), e.u8_load(&rk));
        assert_eq!(
            bytes(n, n.aes_enc_round(nst, nrk)),
            bytes(e, e.aes_enc_round(est, erk))
        );
        assert_eq!(
            bytes(n, n.aes_enc_last(nst, nrk)),
            bytes(e, e.aes_enc_last(est, erk))
        );
    }
    {
        let mut lz: [u64; 8] = u.arbitrary()?;
        lz[0] = 0;
        lz[1] = 1;
        lz[2] = 1u64 << 63;
        assert_eq!(
            longs(n, n.u64_leading_zeros(n.u64_load(&lz))),
            longs(e, e.u64_leading_zeros(e.u64_load(&lz)))
        );
    }
    {
        // Live vectors derived before zero_upper must survive intact across VZEROUPPER.
        struct CheckZeroUpper {
            w0: [u32; 16],
            w1: [u32; 16],
            l0: [u64; 8],
            l1: [u64; 8],
            q0: [u32; 4],
            q1: [u32; 4],
        }
        impl<S: Simd> Operation<S> for &CheckZeroUpper {
            type Output = ([u32; 16], [u64; 8], [u32; 4]);

            fn portable(self, _simd: S) -> Self::Output {
                unreachable!("only executed on X86V4C profiles")
            }

            #[inline(always)]
            fn x86_v4c(self, simd: S) -> Self::Output
            where
                S: X86V4C,
            {
                let vw = simd.u32_rotate_right::<7>(
                    simd.u32_add(simd.u32_load(&self.w0), simd.u32_load(&self.w1)),
                );
                let vl = simd.u64_xor(simd.u64_load(&self.l0), simd.u64_load(&self.l1));
                let vq = simd.u32x4_add(simd.u32x4_load(&self.q0), simd.u32x4_load(&self.q1));
                simd.zero_upper();
                let mut out_w = [0u32; 16];
                let mut out_l = [0u64; 8];
                let mut out_q = [0u32; 4];
                simd.u32_store(simd.u32_xor(vw, simd.u32_load(&self.w1)), &mut out_w);
                simd.u64_store(simd.u64_add(vl, simd.u64_load(&self.l0)), &mut out_l);
                simd.u32x4_store(simd.u32x4_xor(vq, simd.u32x4_load(&self.q1)), &mut out_q);
                (out_w, out_l, out_q)
            }
        }
        let op = CheckZeroUpper {
            w0: u.arbitrary()?,
            w1: u.arbitrary()?,
            l0: u.arbitrary()?,
            l1: u.arbitrary()?,
            q0: u.arbitrary()?,
            q1: u.arbitrary()?,
        };
        assert_eq!(n.execute(&op), e.execute(&op));
    }
    Ok(())
}

#[cfg(not(miri))]
pub fn arm_v9<N: ArmV9, E: ArmV9>(n: N, e: E, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    let a: [u32; 4] = u.arbitrary()?;
    let b: [u32; 4] = u.arbitrary()?;
    let na = n.u32_load(&a);
    let nb = n.u32_load(&b);
    let ea = e.u32_load(&a);
    let eb = e.u32_load(&b);
    macro_rules! rotations { ($($rotation:literal),*) => { $(
        assert_eq!(
            words(n, n.u32_xor_rotate_right::<$rotation>(na, nb)),
            words(e, e.u32_xor_rotate_right::<$rotation>(ea, eb)),
        );
    )* }; }
    rotations!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31
    );
    fn fixed4<S: Simd>(simd: S, value: S::U32x4) -> [u32; 4] {
        let mut out = [0u32; 4];
        simd.u32x4_store(value, &mut out);
        out
    }
    let na4 = n.u32x4_load(&a);
    let nb4 = n.u32x4_load(&b);
    let ea4 = e.u32x4_load(&a);
    let eb4 = e.u32x4_load(&b);
    macro_rules! rotations4 { ($($rotation:literal),*) => { $(
        assert_eq!(
            fixed4(n, n.u32x4_xor_rotate_right::<$rotation>(na4, nb4)),
            fixed4(e, e.u32x4_xor_rotate_right::<$rotation>(ea4, eb4)),
        );
    )* }; }
    rotations4!(0, 1, 7, 8, 12, 16, 24, 31);
    let a: [u64; 2] = u.arbitrary()?;
    let b: [u64; 2] = u.arbitrary()?;
    let c: [u64; 2] = u.arbitrary()?;
    let (na, nb, nc) = (n.u64_load(&a), n.u64_load(&b), n.u64_load(&c));
    let (ea, eb, ec) = (e.u64_load(&a), e.u64_load(&b), e.u64_load(&c));

    // Check both halves of the hash and schedule updates on independent operands.
    assert_eq!(
        longs(n, n.sha512_h(na, nb, nc)),
        longs(e, e.sha512_h(ea, eb, ec))
    );
    assert_eq!(
        longs(n, n.sha512_h2(na, nb, nc)),
        longs(e, e.sha512_h2(ea, eb, ec))
    );
    assert_eq!(
        longs(n, n.sha512_su0(na, nb)),
        longs(e, e.sha512_su0(ea, eb))
    );
    assert_eq!(
        longs(n, n.sha512_su1(na, nb, nc)),
        longs(e, e.sha512_su1(ea, eb, ec))
    );

    macro_rules! rotations64 { ($($rotation:literal),*) => { $(
        assert_eq!(
            longs(n, n.u64_xor_rotate_right::<$rotation>(na, nb)),
            longs(e, e.u64_xor_rotate_right::<$rotation>(ea, eb)),
        );
    )* }; }
    rotations64!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
    );
    assert_eq!(
        longs(n, n.u64_bcax(na, nb, nc)),
        longs(e, e.u64_bcax(ea, eb, ec))
    );
    assert_eq!(
        longs(n, n.u64_xor3(na, nb, nc)),
        longs(e, e.u64_xor3(ea, eb, ec))
    );
    assert_eq!(
        longs(n, n.u64_leading_zeros(na)),
        longs(e, e.u64_leading_zeros(ea))
    );
    let edge = [0u64, 1u64 << 63];
    assert_eq!(
        longs(n, n.u64_leading_zeros(n.u64_load(&edge))),
        longs(e, e.u64_leading_zeros(e.u64_load(&edge)))
    );

    // Destructive instructions must preserve their Rust source values.
    assert_eq!(longs(n, na), longs(e, ea));
    assert_eq!(longs(n, nb), longs(e, eb));
    assert_eq!(longs(n, nc), longs(e, ec));
    Ok(())
}

#[cfg(all(
    test,
    not(miri),
    any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "wasm32", target_feature = "simd128"),
    )
))]
mod tests {
    use super::{bytes, longs, shorts, words};
    use crate::Simd;
    #[cfg(panic = "unwind")]
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn memory_contracts<S: Simd>(simd: S) {
        #[cfg(panic = "unwind")]
        {
            for len in 0..S::U8_LANES {
                let mut output = [0xa5; 66];
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u8_load(&output[1..1 + len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        simd.u8_store(simd.u8_splat(0), &mut output[1..1 + len]);
                    }))
                    .is_err()
                );
                assert_eq!(output, [0xa5; 66]);
            }
            for len in 0..S::U16_LANES {
                let mut output = [0xa5a5; 34];
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u16_load(&output[1..1 + len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        simd.u16_store(simd.u16_splat(0), &mut output[1..1 + len]);
                    }))
                    .is_err()
                );
                assert_eq!(output, [0xa5a5; 34]);
            }
            for len in 0..S::U32_LANES {
                let mut output = [0xa5a5_a5a5; 18];
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u32_load(&output[1..1 + len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        simd.u32_store(simd.u32_splat(0), &mut output[1..1 + len]);
                    }))
                    .is_err()
                );
                assert_eq!(output, [0xa5a5_a5a5; 18]);
            }
            for len in 0..S::U64_LANES {
                let mut output = [0xa5a5_a5a5_a5a5_a5a5; 10];
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u64_load(&output[1..1 + len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        simd.u64_store(simd.u64_splat(0), &mut output[1..1 + len]);
                    }))
                    .is_err()
                );
                assert_eq!(output, [0xa5a5_a5a5_a5a5_a5a5; 10]);
            }
        }

        let input: [u8; 66] = core::array::from_fn(|i| (i as u8).wrapping_mul(73));
        let value = simd.u8_load(&input[1..]);
        for len in 0..=S::U8_LANES {
            let mut expected = [0xa5; 66];
            expected[1..1 + S::U8_LANES].fill(0);
            expected[1..1 + len].copy_from_slice(&input[1..1 + len]);
            assert_eq!(
                bytes(simd, simd.u8_load_partial(&input[1..1 + len])),
                expected
            );
            let mut output = [0xa5; 66];
            simd.u8_store_partial(value, &mut output[1..1 + len]);
            expected[1 + len..1 + S::U8_LANES].fill(0xa5);
            assert_eq!(output, expected);
        }
        #[cfg(panic = "unwind")]
        for len in [S::U8_LANES + 1, 65] {
            let mut output = [0xa5; 66];
            assert!(
                catch_unwind(AssertUnwindSafe(
                    || simd.u8_load_partial(&output[1..1 + len])
                ))
                .is_err()
            );
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    simd.u8_store_partial(value, &mut output[1..1 + len]);
                }))
                .is_err()
            );
            assert_eq!(output, [0xa5; 66]);
        }
    }

    /// Loads and stores every partial length at every start offset within a vector.
    fn partial_contracts<S: Simd>(simd: S) {
        let lanes = S::U8_LANES;
        let source: [u8; 64] = core::array::from_fn(|i| (i as u8 + 1).wrapping_mul(0x1d) ^ 0x80);
        let source = &source[..lanes];
        let value = simd.u8_load(source);
        for start in 0..lanes {
            for len in 0..=lanes {
                // Nonzero sentinels expose any write outside the slice and any outside byte
                // that reaches a loaded lane.
                let mut memory = [0xa5u8; 192];
                memory[start..start + len].copy_from_slice(&source[..len]);
                let loaded = simd.u8_load_partial(&memory[start..start + len]);
                let mut expected = [0xa5; 66];
                expected[1..1 + lanes].fill(0);
                expected[1..1 + len].copy_from_slice(&source[..len]);
                assert_eq!(
                    bytes(simd, loaded),
                    expected,
                    "load start={start} len={len}"
                );

                let mut stored = [0xa5u8; 192];
                simd.u8_store_partial(value, &mut stored[start..start + len]);
                let mut expected = [0xa5u8; 192];
                expected[start..start + len].copy_from_slice(&source[..len]);
                assert_eq!(stored, expected, "store start={start} len={len}");
            }
        }
    }

    fn permutation_contracts<S: Simd>(simd: S) {
        let a: [u32; 16] = core::array::from_fn(|i| 0xa000_0000 + i as u32);
        let b: [u32; 16] = core::array::from_fn(|i| 0xb000_0000 + i as u32);
        let av = simd.u32_load(&a);
        let bv = simd.u32_load(&b);
        let lanes = S::U32_LANES as u32;
        for source in 0..2 * S::U32_LANES {
            for offset in [0, 1, 0x1000, u32::MAX / lanes] {
                let mut indices = [0xa5a5_a5a5u32; 16];
                let mut expected = [0xa5a5_a5a5; 18];
                for i in 0..S::U32_LANES {
                    indices[i] = (((source + i) % S::U32_LANES) as u32)
                        .wrapping_add(offset.wrapping_mul(lanes));
                    expected[i + 1] = a[(indices[i] % lanes) as usize];
                }
                assert_eq!(
                    words(simd, simd.u32_permute(av, simd.u32_load(&indices))),
                    expected
                );
                for i in 0..S::U32_LANES {
                    indices[i] = (((source + i) % (2 * S::U32_LANES)) as u32)
                        .wrapping_add(offset.wrapping_mul(2 * lanes));
                    let index = (indices[i] % (2 * lanes)) as usize;
                    expected[i + 1] = if index < S::U32_LANES {
                        a[index]
                    } else {
                        b[index - S::U32_LANES]
                    };
                }
                assert_eq!(
                    words(simd, simd.u32_permute2(av, bv, simd.u32_load(&indices))),
                    expected
                );
            }
            let mut indices = [0; 16];
            let mut expected = [0xa5a5_a5a5; 18];
            for i in 0..S::U32_LANES {
                indices[i] = u32::MAX - ((source + i) % (2 * S::U32_LANES)) as u32;
                expected[i + 1] = a[(indices[i] % lanes) as usize];
            }
            assert_eq!(
                words(simd, simd.u32_permute(av, simd.u32_load(&indices))),
                expected
            );
            for i in 0..S::U32_LANES {
                let index = (indices[i] % (2 * lanes)) as usize;
                expected[i + 1] = if index < S::U32_LANES {
                    a[index]
                } else {
                    b[index - S::U32_LANES]
                };
            }
            assert_eq!(
                words(simd, simd.u32_permute2(av, bv, simd.u32_load(&indices))),
                expected
            );
        }
    }

    fn register_contracts<S: Simd>(simd: S) {
        let input: [u8; 64] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(73).wrapping_add(0x81));
        let value = simd.u8_load(&input);
        macro_rules! byte_shifts { ($($n:literal),*) => { $(
            let mut expected = [0xa5; 66];
            for i in 0..S::U8_LANES { expected[i + 1] = input[i] << $n; }
            assert_eq!(bytes(simd, simd.u8_shl::<$n>(value)), expected);
            for i in 0..S::U8_LANES { expected[i + 1] = input[i] >> $n; }
            assert_eq!(bytes(simd, simd.u8_shr::<$n>(value)), expected);
        )* }; }
        byte_shifts!(0, 1, 2, 3, 4, 5, 6, 7);
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u8_shl::<8>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u8_shr::<8>(value))).is_err());
        }

        let input: [u16; 32] = core::array::from_fn(|i| 0xfedcu16.rotate_left(i as u32));
        let value = simd.u16_load(&input);
        macro_rules! short_shifts { ($($n:literal),*) => { $(
            let mut expected = [0xa5a5; 34];
            for i in 0..S::U16_LANES { expected[i + 1] = input[i] << $n; }
            assert_eq!(shorts(simd, simd.u16_shl::<$n>(value)), expected);
            for i in 0..S::U16_LANES { expected[i + 1] = input[i] >> $n; }
            assert_eq!(shorts(simd, simd.u16_shr::<$n>(value)), expected);
        )* }; }
        short_shifts!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u16_shl::<16>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u16_shr::<16>(value))).is_err());
        }

        let input: [u32; 16] = core::array::from_fn(|i| 0xfedc_ba98u32.rotate_left(i as u32));
        let value = simd.u32_load(&input);
        macro_rules! word_shifts { ($($n:literal),*) => { $(
            let mut expected = [0xa5a5_a5a5; 18];
            for i in 0..S::U32_LANES { expected[i + 1] = input[i] << $n; }
            assert_eq!(words(simd, simd.u32_shl::<$n>(value)), expected);
            for i in 0..S::U32_LANES { expected[i + 1] = input[i] >> $n; }
            assert_eq!(words(simd, simd.u32_shr::<$n>(value)), expected);
            for i in 0..S::U32_LANES { expected[i + 1] = input[i].rotate_right($n); }
            assert_eq!(words(simd, simd.u32_rotate_right::<$n>(value)), expected);
        )* }; }
        word_shifts!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31
        );
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_shl::<32>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_shr::<32>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_rotate_right::<32>(value))).is_err());
        }

        let input: [u64; 8] =
            core::array::from_fn(|i| 0xfedc_ba98_7654_3210u64.rotate_left(i as u32 * 7));
        let value = simd.u64_load(&input);
        macro_rules! long_shifts { ($($n:literal),*) => { $(
            let mut expected = [0xa5a5_a5a5_a5a5_a5a5; 10];
            for i in 0..S::U64_LANES { expected[i + 1] = input[i] << $n; }
            assert_eq!(longs(simd, simd.u64_shl::<$n>(value)), expected);
            for i in 0..S::U64_LANES { expected[i + 1] = input[i] >> $n; }
            assert_eq!(longs(simd, simd.u64_shr::<$n>(value)), expected);
        )* }; }
        long_shifts!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
            46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
        );
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_shl::<64>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_shr::<64>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_rotate_left::<64>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_rotate_right::<64>(value))).is_err());
        }
        macro_rules! lanes { ($($n:literal),*) => { $(
            if $n < S::U64_LANES {
                assert_eq!(simd.u64_extract::<$n>(value), input[$n]);
                let mut expected = [0xa5a5_a5a5_a5a5_a5a5; 10];
                expected[1..1 + S::U64_LANES].copy_from_slice(&input[..S::U64_LANES]);
                expected[$n + 1] = !input[$n];
                assert_eq!(longs(simd, simd.u64_insert::<$n>(value, !input[$n])), expected);
            } else {
                #[cfg(panic = "unwind")]
                {
                    assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_extract::<$n>(value))).is_err());
                    assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_insert::<$n>(value, 0))).is_err());
                }
            }
        )* }; }
        lanes!(0, 1, 2, 3, 4, 5, 6, 7);
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_extract::<8>(value))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_insert::<8>(value, 0))).is_err());
        }

        // Casts against positional oracles.
        let input: [u8; 64] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0x9d));
        let value = simd.u8_load(&input);
        let mut expected = [0xa5a5_a5a5; 18];
        for i in 0..S::U32_LANES {
            expected[i + 1] = (0..4).map(|j| u32::from(input[4 * i + j]) << (8 * j)).sum();
        }
        let as_words = simd.u8_as_u32(value);
        assert_eq!(words(simd, as_words), expected);
        let mut expected_shorts = [0xa5a5; 34];
        for i in 0..S::U16_LANES {
            expected_shorts[i + 1] = (0..2).map(|j| u16::from(input[2 * i + j]) << (8 * j)).sum();
        }
        let as_shorts = simd.u8_as_u16(value);
        assert_eq!(shorts(simd, as_shorts), expected_shorts);
        assert_eq!(words(simd, simd.u16_as_u32(as_shorts)), expected);
        assert_eq!(shorts(simd, simd.u32_as_u16(as_words)), expected_shorts);
        let mut expected_longs = [0xa5a5_a5a5_a5a5_a5a5; 10];
        for i in 0..S::U64_LANES {
            expected_longs[i + 1] = (0..8).map(|j| u64::from(input[8 * i + j]) << (8 * j)).sum();
        }
        let as_longs = simd.u8_as_u64(value);
        assert_eq!(longs(simd, as_longs), expected_longs);
        assert_eq!(longs(simd, simd.u32_as_u64(as_words)), expected_longs);
        assert_eq!(words(simd, simd.u64_as_u32(as_longs)), expected);
        let mut expected_bytes = [0xa5; 66];
        expected_bytes[1..1 + S::U8_LANES].copy_from_slice(&input[..S::U8_LANES]);
        assert_eq!(bytes(simd, simd.u16_as_u8(as_shorts)), expected_bytes);
        assert_eq!(bytes(simd, simd.u32_as_u8(as_words)), expected_bytes);
        assert_eq!(bytes(simd, simd.u64_as_u8(as_longs)), expected_bytes);
    }

    #[test]
    fn native_register_contracts() {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(simd) = crate::native::NativeX86V4C::new() {
                register_contracts(simd);
            }
            if let Some(simd) = crate::native::NativeX86V3::new() {
                register_contracts(simd);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(simd) = crate::native::NativeNeon::new() {
                register_contracts(simd);
            }
            if let Some(simd) = crate::native::NativeArmV9::new() {
                register_contracts(simd);
            }
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        register_contracts(crate::native::NativeWasmSimd128::new());
    }

    #[test]
    fn native_input_contracts() {
        fn check<S: Simd>(simd: S) {
            memory_contracts(simd);
            partial_contracts(simd);
            permutation_contracts(simd);
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(simd) = crate::native::NativeX86V4C::new() {
                check(simd);
            }
            if let Some(simd) = crate::native::NativeX86V3::new() {
                check(simd);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(simd) = crate::native::NativeNeon::new() {
                check(simd);
            }
            if let Some(simd) = crate::native::NativeArmV9::new() {
                check(simd);
            }
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        check(crate::native::NativeWasmSimd128::new());
    }
}
