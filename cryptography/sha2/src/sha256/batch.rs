//! Single-threaded hashing of independent messages.

use super::{
    IV, check_length,
    compress::{batch_block, batch_padding},
    message::equal,
};
use crate::batch::for_each_group;
use commonware_simd::{
    Neon, Operation, Simd, X86V4C, dispatch,
    emulated::EmulatedScalar,
    transpose::{store_transpose_16x8, transpose_16x16},
};

/// Hashes each input independently, preserving order. Inputs may overlap or differ in length.
///
/// # Panics
///
/// Panics if the number of destinations differs from the number of inputs.
#[inline]
pub fn hash_many<M: AsRef<[u8]>>(inputs: &[M], out: &mut [[u8; 32]]) {
    for_each_group::<16, _>(inputs, out, hash_group);
}

/// Hash one nonempty group of at most 16 equal-length messages.
/// Both the strided and general callers supply one output per message.
#[inline]
pub(crate) fn hash_group(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    dispatch(Group { inputs, out });
}

/// Smallest equal-length batch for which [hash_many] uses the AVX-512 kernel on x86-v4c.
pub(crate) const fn x86_v4c_min_width(len: usize) -> usize {
    // The transpose costs more than SHA-NI pairs for short runs. The crossover
    // is later for one-block inputs and parents with a fixed second block.
    if len <= 64 { 11 } else { 9 }
}

struct Group<'a> {
    inputs: &'a [&'a [u8]],
    out: &'a mut [[u8; 32]],
}

impl<S: Simd> Operation<S> for Group<'_> {
    type Output = ();

    #[inline(never)]
    fn portable(self, _: S) {
        for (&message, dst) in self.inputs.iter().zip(self.out) {
            *dst = equal::<_, 1>(EmulatedScalar, [message])[0];
        }
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        if self.inputs.len() >= x86_v4c_min_width(self.inputs[0].len()) {
            wide(simd, self.inputs, self.out);
        } else {
            simd.zero_upper();
            narrow(simd, self.inputs, self.out);
        }
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        // Four streams share the round constants. Pairs handle the remainder.
        let (quads, tail) = self.inputs.as_chunks::<4>();
        let (dst, rest) = self.out.as_chunks_mut::<4>();
        for (quad, dst) in quads.iter().zip(dst) {
            *dst = equal::<_, 4>(simd, *quad);
        }
        narrow(simd, tail, rest);
    }
}

/// Interleave two SHA instruction streams, then take an odd tail on its own.
#[inline(always)]
fn narrow<S: Simd>(simd: S, messages: &[&[u8]], out: &mut [[u8; 32]]) {
    let (pairs, tail) = messages.as_chunks::<2>();
    let (dst, last) = out.as_chunks_mut::<2>();
    for (pair, dst) in pairs.iter().zip(dst) {
        *dst = equal::<_, 2>(simd, *pair);
    }
    if let [input] = tail {
        last[0] = equal::<_, 1>(simd, [input])[0];
    }
}

// Keep the transpose frame out of SHA-NI pairs. The out-of-line call
// must re-enter the AVX-512 scope before it can use the wide registers.
#[inline(never)]
fn wide<S: X86V4C>(simd: S, messages: &[&[u8]], out: &mut [[u8; 32]]) {
    simd.execute(
        #[inline(always)]
        move |simd| wide_in_scope(simd, messages, out),
    )
}

/// Place one equal-length message in each lane, repeating a valid input for the unused lanes.
#[inline(always)]
fn wide_in_scope<S: X86V4C>(simd: S, messages: &[&[u8]], out: &mut [[u8; 32]]) {
    // Fill every lane with a valid input, including lanes whose output is discarded.
    let mut inputs = [messages[0]; 16];
    inputs[..messages.len()].copy_from_slice(messages);
    let len = inputs[0].len();
    check_length(len as u64);
    let mut state = [simd.u32_splat(0); 8];
    for (dst, &w) in state.iter_mut().zip(&IV) {
        *dst = simd.u32_splat(w);
    }

    // Expand each row inline to keep every load in the AVX-512 target-feature scope.
    macro_rules! rows {
        ($m:ident => $body:expr) => {{
            [
                {
                    let $m = inputs[0];
                    $body
                },
                {
                    let $m = inputs[1];
                    $body
                },
                {
                    let $m = inputs[2];
                    $body
                },
                {
                    let $m = inputs[3];
                    $body
                },
                {
                    let $m = inputs[4];
                    $body
                },
                {
                    let $m = inputs[5];
                    $body
                },
                {
                    let $m = inputs[6];
                    $body
                },
                {
                    let $m = inputs[7];
                    $body
                },
                {
                    let $m = inputs[8];
                    $body
                },
                {
                    let $m = inputs[9];
                    $body
                },
                {
                    let $m = inputs[10];
                    $body
                },
                {
                    let $m = inputs[11];
                    $body
                },
                {
                    let $m = inputs[12];
                    $body
                },
                {
                    let $m = inputs[13];
                    $body
                },
                {
                    let $m = inputs[14];
                    $body
                },
                {
                    let $m = inputs[15];
                    $body
                },
            ]
        }};
    }
    let mask =
        simd.u8_load([[3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12]; 4].as_flattened());

    // Load a row per input and transpose once per block.
    let full = len / 64;
    for i in 0..full {
        let rows = rows!(m => simd.u32_load_be(&m[i * 64..]));
        state = batch_block(simd, &state, transpose_16x16(simd, rows));
    }

    // Masked loads zero the bytes beyond the input before the delimiter is added.
    let rem = len % 64;
    let mut tail = [simd.u32_splat(0); 16];
    if rem == 0 {
        tail[0] = simd.u32_splat(0x8000_0000);
    } else {
        let mut pad = [0; 64];
        pad[rem] = 0x80;
        let pad = simd.u8_load(&pad);
        let rows = rows!(m => {
            let data = simd.u8_load_partial(&m[full * 64..]);
            simd.u8_as_u32(simd.u8_shuffle128(simd.u8_or(data, pad), mask))
        });
        tail = transpose_16x16(simd, rows);
        if rem >= 56 {
            state = batch_block(simd, &state, tail);
            tail = [simd.u32_splat(0); 16];
        }
    }
    tail[14] = simd.u32_splat(((len as u64) >> 29) as u32);
    tail[15] = simd.u32_splat((len as u32) << 3);
    state = if len == 64 {
        batch_padding(simd, &state)
    } else {
        batch_block(simd, &state, tail)
    };

    // Convert digest words to big-endian bytes before storing in message order.
    let swapped = state.map(
        #[inline(always)]
        |w| simd.u8_as_u32(simd.u8_shuffle128(simd.u32_as_u8(w), mask)),
    );
    if out.len() == 16 {
        store_transpose_16x8(simd, &swapped, out.as_flattened_mut());
    } else {
        let mut all = [[0; 32]; 16];
        store_transpose_16x8(simd, &swapped, all.as_flattened_mut());
        out.copy_from_slice(&all[..out.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::hash;
    use commonware_simd::check_consistent;
    use core::array;

    struct Check<'a>(&'a [&'a [u8]]);

    impl<S: Simd> Operation<S> for Check<'_> {
        type Output = Vec<[u8; 32]>;

        fn portable(self, simd: S) -> Self::Output {
            let mut out = vec![[0; 32]; self.0.len()];
            for_each_group::<16, _>(self.0, &mut out, |inputs, out| {
                simd.execute(Group { inputs, out })
            });
            out
        }
    }

    fn check(messages: &[&[u8]]) {
        // Compare the entire output, including the final partial group.
        let expected: Vec<[u8; 32]> = messages.iter().map(|m| hash(m)).collect();
        assert_eq!(check_consistent(|| Check(messages)), expected);
        let mut out = vec![[0xa5; 32]; messages.len()];
        hash_many(messages, &mut out);
        assert_eq!(out, expected);
    }

    #[test]
    fn equal_runs_and_partial_groups() {
        // Different offsets in one buffer cover aliased and unaligned messages.
        let data: [u8; 544] = array::from_fn(|i| (i % 251) as u8);
        for len in [
            0, 1, 31, 32, 36, 40, 55, 56, 63, 64, 65, 72, 73, 105, 119, 120, 128, 255, 511,
        ] {
            let refs: [&[u8]; 33] = array::from_fn(|i| &data[i..i + len]);
            for count in [
                0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 15, 16, 17, 31, 32, 33,
            ] {
                check(&refs[..count]);
            }
        }

        // Unequal lengths split runs before, across and after a sixteen-message boundary.
        let mut refs = [&data[1..73]; 33];
        for i in [0, 7, 15, 16, 25, 32] {
            refs[i] = &data[..i];
        }
        check(&refs);
    }

    #[test]
    #[should_panic(expected = "each message requires one digest")]
    fn output_count_must_match() {
        hash_many(&[b"abc"], &mut []);
    }
}
