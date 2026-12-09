//! Expansion of seeds into the matrix, the private vectors, the masks, and the challenges of
//! ML-DSA (FIPS 204, Section 7.3).
//!
//! The matrix and the vectors each expand one SHAKE stream per polynomial, and the streams run
//! side by side in a [Batch].

use super::{
    encode,
    field::Q,
    keccak::{Batch, SHAKE128, SHAKE256, STREAMS, Shake},
    params::Parameters,
    poly::{N, Poly},
};
use commonware_simd::Simd;
use zeroize::Zeroizing;

/// Length in bytes of the whole blocks of SHAKE256 that hold the 576 or 640 bytes of an encoded
/// mask polynomial.
pub const MASK_BYTES: usize = 5 * SHAKE256;

/// Appends to `coefficients`, up to its end, the numbers below `q` among the 23-bit numbers
/// that `bytes` holds three bytes apart, and returns how many it appended (the loop of FIPS
/// 204, Algorithm 30).
///
/// The coefficient after the last one appended may change.
fn reject_uniform(bytes: &[u8], coefficients: &mut [u32]) -> usize {
    let mut accepted = 0;
    for bytes in bytes.as_chunks::<3>().0 {
        if accepted == coefficients.len() {
            break;
        }

        // Write every candidate and step past the ones to keep, which costs less than a
        // branch on a comparison that the processor cannot predict.
        let candidate = u32::from_le_bytes([bytes[0], bytes[1], bytes[2] & 0x7f, 0]);
        coefficients[accepted] = candidate;
        accepted += usize::from(candidate < Q);
    }
    accepted
}

/// Appends to `coefficients`, up to its end, the residues of the numbers between `-eta` and
/// `eta` that the half bytes of `bytes` encode, and returns how many it appended (the loop of
/// FIPS 204, Algorithm 31).
///
/// The coefficient after the last one appended may change. The time taken depends on how many
/// half bytes encode a number, as in other implementations, and not on the numbers.
fn reject_bounded<P: Parameters>(bytes: &[u8], coefficients: &mut [u32]) -> usize {
    let mut accepted = 0;
    for byte in bytes {
        for half_byte in [u32::from(byte & 15), u32::from(byte >> 4)] {
            if accepted == coefficients.len() {
                return accepted;
            }

            // A half byte below the limit encodes `eta` minus a number below `2 * eta + 1`
            // (FIPS 204, Algorithm 15). The multiplication divides by five without a
            // division, whose time could depend on the half byte.
            let (limit, number) = if P::ETA == 2 {
                (15, half_byte - ((half_byte * 205) >> 10) * 5)
            } else {
                (9, half_byte)
            };
            let signed = P::ETA.wrapping_sub(number);
            coefficients[accepted] = signed.wrapping_add(Q & (signed >> 31).wrapping_neg());
            accepted += usize::from(half_byte < limit);
        }
    }
    accepted
}

/// Fills each of at most [STREAMS] polynomials from its own stream of `batch`, with whatever
/// `reject` keeps of each block.
///
/// `blocks` receives the output of the streams, which is as secret as their seed.
fn fill<S: Simd, const RATE: usize>(
    simd: S,
    mut batch: Batch<RATE>,
    polys: &mut [Poly],
    blocks: &mut [[u8; RATE]],
    reject: impl Fn(&[u8], &mut [u32]) -> usize,
) {
    let mut filled = [0; STREAMS];
    while filled[..polys.len()].iter().any(|&filled| filled < N) {
        batch.squeeze(simd, blocks, 0);
        for ((poly, block), filled) in polys.iter_mut().zip(&*blocks).zip(&mut filled) {
            *filled += reject(block, &mut poly.0[*filled..]);
        }
    }
}

/// Expands `rho` into the matrix `A`, in the domain of the NTT (FIPS 204, Algorithm 32).
///
/// `rows` holds the rows of the matrix. Every value is below `q`.
pub fn expand_a<S: Simd, const L: usize>(simd: S, rho: &[u8; 32], rows: &mut [[Poly; L]]) {
    let polys = rows.as_flattened_mut();
    let mut blocks = [[0; SHAKE128]; STREAMS];
    for (batch, polys) in polys.chunks_mut(STREAMS).enumerate() {
        // The stream of the polynomial in row `r` and column `s` absorbs `s` and then `r`.
        let mut suffixes = [[0; 2]; STREAMS];
        for (stream, suffix) in suffixes.iter_mut().enumerate() {
            let index = batch * STREAMS + stream;
            *suffix = [(index % L) as u8, (index / L) as u8];
        }
        let batch = Batch::<SHAKE128>::new(rho, &suffixes[..polys.len()]);
        fill(simd, batch, polys, &mut blocks, reject_uniform);
    }
}

/// Expands `seed` into the private vectors `s1` and `s2`, whose coefficients are residues of
/// numbers between `-eta` and `eta` (FIPS 204, Algorithm 33).
pub fn expand_s<S: Simd, P: Parameters>(
    simd: S,
    seed: &[u8; 64],
    s1: &mut [Poly],
    s2: &mut [Poly],
) {
    // The streams count through `s1` and then through `s2`.
    let mut blocks = Zeroizing::new(vec![0; STREAMS * SHAKE256]);
    let (blocks, _) = blocks.as_chunks_mut::<SHAKE256>();
    let mut index = 0u16;
    for polys in s1.chunks_mut(STREAMS).chain(s2.chunks_mut(STREAMS)) {
        let mut suffixes = [[0; 2]; STREAMS];
        for suffix in &mut suffixes[..polys.len()] {
            *suffix = index.to_le_bytes();
            index += 1;
        }
        let batch = Batch::<SHAKE256>::new(seed, &suffixes[..polys.len()]);
        fill(simd, batch, polys, blocks, reject_bounded::<P>);
    }
}

/// Expands `seed` and the counter `kappa` into the mask `y`, whose coefficients are residues
/// of numbers above `-gamma1` and at most `gamma1` (FIPS 204, Algorithm 34).
///
/// `encoded` receives the encoding of each polynomial, which is as secret as the mask. A caller
/// that draws several masks passes the same buffers and zeroizes them once.
///
/// # Panics
///
/// Panics if `y` holds more than [STREAMS] polynomials or more than `encoded` holds buffers.
pub fn expand_mask<S: Simd, P: Parameters>(
    simd: S,
    seed: &[u8; 64],
    kappa: u16,
    y: &mut [Poly],
    encoded: &mut [[u8; MASK_BYTES]],
) {
    let mut suffixes = [[0; 2]; STREAMS];
    let suffixes = &mut suffixes[..y.len()];
    for (suffix, index) in suffixes.iter_mut().zip(kappa..) {
        *suffix = index.to_le_bytes();
    }
    let mut batch = Batch::<SHAKE256>::new(seed, suffixes);
    for offset in (0..MASK_BYTES).step_by(SHAKE256) {
        batch.squeeze(simd, encoded, offset);
    }
    let len = N * P::Z_BITS as usize / 8;
    for (poly, encoded) in y.iter_mut().zip(&*encoded) {
        encode::unpack_signed(&encoded[..len], P::GAMMA1, P::Z_BITS, poly);
    }
}

/// Expands the challenge hash `c~` into a polynomial with `tau` coefficients of `1` or `-1` and
/// the rest zero (FIPS 204, Algorithm 29).
pub fn sample_in_ball<S: Simd, P: Parameters>(simd: S, challenge: &[u8]) -> Poly {
    let mut shake = Shake::<SHAKE256>::new();
    shake.absorb(simd, challenge);
    let mut squeeze = shake.finish();

    // The first eight bytes give the signs, and each byte after them is a candidate position.
    let mut block = [0; SHAKE256];
    squeeze.squeeze(simd, &mut block);
    let (signs, _) = block.split_first_chunk().expect("a block holds the signs");
    let mut signs = u64::from_le_bytes(*signs);
    let mut read = signs.to_le_bytes().len();
    let mut c = Poly::ZERO;
    for i in N - P::TAU..N {
        // Pick a position at most `i`, move its coefficient to `i`, and put the next sign
        // there, which leaves each choice of `tau` positions as likely as any other.
        let position = loop {
            if read == block.len() {
                squeeze.squeeze(simd, &mut block);
                read = 0;
            }
            let candidate = usize::from(block[read]);
            read += 1;
            if candidate <= i {
                break candidate;
            }
        };
        c.0[i] = c.0[position];
        c.0[position] = if signs & 1 == 1 { Q - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks of the expansions against the algorithms of FIPS 204 on one stream of the `sha3`
    //! crate each.

    use super::*;
    use crate::{
        MlDsa44, MlDsa65, MlDsa87,
        native::backends::{self, Kernel},
    };
    use arbitrary::{Arbitrary, Unstructured};
    use core::marker::PhantomData;
    use sha3::{
        Shake128, Shake256,
        digest::{ExtendableOutput as _, Update as _, XofReader},
    };

    /// Returns the output of SHAKE256 of the concatenation of `parts`.
    fn h(parts: &[&[u8]]) -> impl XofReader + use<> {
        let mut shake = Shake256::default();
        for part in parts {
            shake.update(part);
        }
        shake.finalize_xof()
    }

    /// Reads one byte of `reader`.
    fn byte(reader: &mut impl XofReader) -> u8 {
        let mut byte = [0];
        reader.read(&mut byte);
        byte[0]
    }

    /// FIPS 204, Algorithm 32, with Algorithm 30 for each polynomial.
    fn reference_expand_a(rho: &[u8; 32], k: usize, l: usize) -> Vec<Vec<Poly>> {
        let mut rows = vec![vec![Poly::ZERO; l]; k];
        for (r, row) in rows.iter_mut().enumerate() {
            for (s, poly) in row.iter_mut().enumerate() {
                let mut shake = Shake128::default();
                shake.update(rho);
                shake.update(&[s as u8, r as u8]);
                let mut reader = shake.finalize_xof();
                let mut j = 0;
                while j < N {
                    let mut bytes = [0; 3];
                    reader.read(&mut bytes);
                    let z = u32::from_le_bytes([bytes[0], bytes[1], bytes[2] & 127, 0]);
                    if z < Q {
                        poly.0[j] = z;
                        j += 1;
                    }
                }
            }
        }
        rows
    }

    /// FIPS 204, Algorithm 31, on the seed of Algorithm 33 for the polynomial `index`.
    fn reference_bounded<P: Parameters>(seed: &[u8; 64], index: u16) -> Poly {
        let mut reader = h(&[seed, &index.to_le_bytes()]);
        let mut poly = Poly::ZERO;
        let mut j = 0;
        while j < N {
            let z = byte(&mut reader);
            for half_byte in [i64::from(z & 15), i64::from(z >> 4)] {
                // Algorithm 15.
                let signed = match P::ETA {
                    2 if half_byte < 15 => 2 - half_byte % 5,
                    4 if half_byte < 9 => 4 - half_byte,
                    _ => continue,
                };
                if j < N {
                    poly.0[j] = signed.rem_euclid(i64::from(Q)) as u32;
                    j += 1;
                }
            }
        }
        poly
    }

    /// FIPS 204, Algorithm 34, with the bits of Algorithm 19 read one at a time.
    fn reference_expand_mask<P: Parameters>(seed: &[u8; 64], kappa: u16, l: usize) -> Vec<Poly> {
        (0..l as u16)
            .map(|r| {
                let mut bytes = vec![0; N * P::Z_BITS as usize / 8];
                h(&[seed, &(kappa + r).to_le_bytes()]).read(&mut bytes);
                let mut poly = Poly::ZERO;
                for (i, coefficient) in poly.0.iter_mut().enumerate() {
                    let packed = (0..P::Z_BITS as usize).fold(0, |packed, bit| {
                        let index = i * P::Z_BITS as usize + bit;
                        packed | i64::from((bytes[index / 8] >> (index % 8)) & 1) << bit
                    });
                    *coefficient = (i64::from(P::GAMMA1) - packed).rem_euclid(i64::from(Q)) as u32;
                }
                poly
            })
            .collect()
    }

    /// FIPS 204, Algorithm 29.
    fn reference_sample_in_ball<P: Parameters>(challenge: &[u8]) -> Poly {
        let mut reader = h(&[challenge]);
        let mut signs = [0; 8];
        reader.read(&mut signs);
        let mut c = Poly::ZERO;
        for i in N - P::TAU..N {
            let mut j = byte(&mut reader);
            while usize::from(j) > i {
                j = byte(&mut reader);
            }
            let bit = i + P::TAU - N;
            c.0[i] = c.0[usize::from(j)];
            c.0[usize::from(j)] = if (signs[bit / 8] >> (bit % 8)) & 1 == 1 {
                Q - 1
            } else {
                1
            };
        }
        c
    }

    /// Runs every expansion for the parameter set `P`, whose matrix has `K` rows of `L`
    /// polynomials.
    #[derive(Debug)]
    struct Expand<P, const K: usize, const L: usize> {
        rho: [u8; 32],
        seed: [u8; 64],
        kappa: u16,
        challenge: Vec<u8>,
        parameters: PhantomData<P>,
    }

    /// The output of each expansion, in the order of this module.
    #[derive(Debug, PartialEq)]
    struct Expanded {
        a: Vec<Vec<Poly>>,
        s1: Vec<Poly>,
        s2: Vec<Poly>,
        y: Vec<Poly>,
        c: Poly,
    }

    impl<P: Parameters, const K: usize, const L: usize> Kernel for Expand<P, K, L> {
        type Output = Expanded;

        fn run<S: Simd>(&self, simd: S) -> Expanded {
            let mut a = vec![[Poly::ZERO; L]; K];
            expand_a(simd, &self.rho, &mut a);
            let mut s1 = vec![Poly::ZERO; L];
            let mut s2 = vec![Poly::ZERO; K];
            expand_s::<S, P>(simd, &self.seed, &mut s1, &mut s2);
            let mut y = vec![Poly::ZERO; L];
            let mut encoded = [[0; MASK_BYTES]; L];
            expand_mask::<S, P>(simd, &self.seed, self.kappa, &mut y, &mut encoded);
            Expanded {
                a: a.into_iter().map(Vec::from).collect(),
                s1,
                s2,
                y,
                c: sample_in_ball::<S, P>(simd, &self.challenge),
            }
        }
    }

    impl<P: Parameters, const K: usize, const L: usize> Expand<P, K, L> {
        /// Draws seeds, a counter that a signature can reach, and a challenge hash.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            Ok(Self {
                rho: u.arbitrary()?,
                seed: u.arbitrary()?,
                kappa: u.int_in_range(0..=u16::MAX - L as u16)?,
                challenge: u.bytes(P::CHALLENGE)?.to_vec(),
                parameters: PhantomData,
            })
        }

        /// Checks every expansion on every backend against FIPS 204.
        fn check(self) {
            let expanded = backends::run(&self);
            let s = |range: core::ops::Range<usize>| {
                range
                    .map(|index| reference_bounded::<P>(&self.seed, index as u16))
                    .collect::<Vec<_>>()
            };
            let expected = Expanded {
                a: reference_expand_a(&self.rho, K, L),
                s1: s(0..L),
                s2: s(L..L + K),
                y: reference_expand_mask::<P>(&self.seed, self.kappa, L),
                c: reference_sample_in_ball::<P>(&self.challenge),
            };
            assert_eq!(expanded, expected);
        }
    }

    /// A check of the expansions on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check every expansion of ML-DSA-44 against FIPS 204.
        MlDsa44,
        /// Check every expansion of ML-DSA-65 against FIPS 204.
        MlDsa65,
        /// Check every expansion of ML-DSA-87 against FIPS 204.
        MlDsa87,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::MlDsa44 => Expand::<MlDsa44, 4, 4>::arbitrary(u)?.check(),
                Self::MlDsa65 => Expand::<MlDsa65, 6, 5>::arbitrary(u)?.check(),
                Self::MlDsa87 => Expand::<MlDsa87, 8, 7>::arbitrary(u)?.check(),
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;

        /// Checks [reject_uniform] on the candidates around `q`, which a stream holds too
        /// rarely for the other checks to meet: it keeps `q - 1`, drops `q`, ignores the top
        /// bit of the third byte, and stops when the coefficients are full.
        #[test]
        fn reject_uniform_at_q() {
            let candidates = [Q - 1, Q, (Q - 1) | 1 << 23, Q | 1 << 23, 0xff_ffff, 0, 1];
            let bytes = candidates.map(|candidate| {
                let [low, middle, high, _] = candidate.to_le_bytes();
                [low, middle, high]
            });
            let mut coefficients = [u32::MAX; 4];
            let accepted = reject_uniform(bytes.as_flattened(), &mut coefficients[..3]);
            assert_eq!(accepted, 3);
            assert_eq!(coefficients, [Q - 1, Q - 1, 0, u32::MAX]);

            // A rejected candidate may be written, but is not counted.
            let accepted = reject_uniform(&bytes[1], &mut coefficients);
            assert_eq!(accepted, 0);
        }

        #[test]
        fn minifuzz_ml_dsa_44() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlDsa44.run(u));
        }

        #[test]
        fn minifuzz_ml_dsa_65() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlDsa65.run(u));
        }

        #[test]
        fn minifuzz_ml_dsa_87() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(64)
                .test(|u| Plan::MlDsa87.run(u));
        }
    }
}
