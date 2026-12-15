use commonware_simd::{ArmV9, Operation, Simd};

/// Number of 64-bit words of a Keccak state.
pub const WORDS: usize = 25;

/// The constants that the iota step adds in each round (`RC` of FIPS 202, Algorithm 6).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The operations on words that a round is made of.
///
/// [Vectors] applies each to the same word of several states at once, and [Registers] to a word
/// of one state.
trait Words: Copy {
    /// The same word of every state that a round permutes.
    type Word: Copy;

    /// Returns `value` as the word of every state.
    fn constant(self, value: u64) -> Self::Word;

    /// Returns `a ^ b`.
    fn xor(self, a: Self::Word, b: Self::Word) -> Self::Word;

    /// Returns `a ^ b ^ c`.
    fn xor3(self, a: Self::Word, b: Self::Word, c: Self::Word) -> Self::Word;

    /// Returns `a & !b`.
    fn andnot(self, a: Self::Word, b: Self::Word) -> Self::Word;

    /// Returns `a` rotated left by `N` bits.
    fn rotate_left<const N: u32>(self, a: Self::Word) -> Self::Word;

    /// Returns `a ^ b` rotated left by `LEFT` bits, which is `RIGHT = (64 - LEFT) % 64` bits to
    /// the right.
    #[inline(always)]
    fn xor_rotate_left<const LEFT: u32, const RIGHT: u32>(
        self,
        a: Self::Word,
        b: Self::Word,
    ) -> Self::Word {
        self.rotate_left::<LEFT>(self.xor(a, b))
    }
}

/// Words of as many states as a vector of the backend `S` has lanes.
#[derive(Clone, Copy)]
struct Vectors<S>(S);

impl<S: Simd> Words for Vectors<S> {
    type Word = S::U64;

    #[inline(always)]
    fn constant(self, value: u64) -> S::U64 {
        self.0.u64_splat(value)
    }

    #[inline(always)]
    fn xor(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_xor(a, b)
    }

    #[inline(always)]
    fn xor3(self, a: S::U64, b: S::U64, c: S::U64) -> S::U64 {
        self.0.u64_xor3(a, b, c)
    }

    #[inline(always)]
    fn andnot(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_andnot(a, b)
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: S::U64) -> S::U64 {
        self.0.u64_rotate_left::<N>(a)
    }
}

/// Words of one state, in 64-bit registers.
#[derive(Clone, Copy)]
struct Registers;

impl Words for Registers {
    type Word = u64;

    #[inline(always)]
    fn constant(self, value: u64) -> u64 {
        value
    }

    #[inline(always)]
    fn xor(self, a: u64, b: u64) -> u64 {
        a ^ b
    }

    #[inline(always)]
    fn xor3(self, a: u64, b: u64, c: u64) -> u64 {
        a ^ b ^ c
    }

    #[inline(always)]
    fn andnot(self, a: u64, b: u64) -> u64 {
        a & !b
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: u64) -> u64 {
        a.rotate_left(N)
    }
}

/// Words of as many states as a vector of an Armv9 backend `S` has lanes, rotated by XAR.
///
/// XAR, BCAX, and EOR3 each replace several instructions, but Neoverse V2 issues them to one
/// pipeline only, where it issues the plain logical instructions to four. Only the rotations of rho
/// use XAR, which replaces an exclusive or and the two shifts of a rotation. The other operations
/// stay plain, so the four pipelines share them.
#[derive(Clone, Copy)]
struct Xar<S>(S);

impl<S: ArmV9> Words for Xar<S> {
    type Word = S::U64;

    #[inline(always)]
    fn constant(self, value: u64) -> S::U64 {
        self.0.u64_splat(value)
    }

    #[inline(always)]
    fn xor(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_xor(a, b)
    }

    #[inline(always)]
    fn xor3(self, a: S::U64, b: S::U64, c: S::U64) -> S::U64 {
        self.0.u64_xor(self.0.u64_xor(a, b), c)
    }

    #[inline(always)]
    fn andnot(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_andnot(a, b)
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: S::U64) -> S::U64 {
        self.0.u64_rotate_left::<N>(a)
    }

    #[inline(always)]
    fn xor_rotate_left<const LEFT: u32, const RIGHT: u32>(self, a: S::U64, b: S::U64) -> S::U64 {
        self.0.u64_xor_rotate_right::<RIGHT>(a, b)
    }
}

/// Pairs each vector word with the corresponding word of one scalar state.
///
/// A round on these words interleaves the vector instructions of one with the integer instructions
/// of the other. The two kinds run on separate pipelines, so the extra state costs less than a
/// permutation of its own.
#[derive(Clone, Copy)]
struct Hybrid<W>(W);

impl<W: Words> Words for Hybrid<W> {
    type Word = (W::Word, u64);

    #[inline(always)]
    fn constant(self, value: u64) -> Self::Word {
        (self.0.constant(value), value)
    }

    #[inline(always)]
    fn xor(self, a: Self::Word, b: Self::Word) -> Self::Word {
        (self.0.xor(a.0, b.0), a.1 ^ b.1)
    }

    #[inline(always)]
    fn xor3(self, a: Self::Word, b: Self::Word, c: Self::Word) -> Self::Word {
        (self.0.xor3(a.0, b.0, c.0), a.1 ^ b.1 ^ c.1)
    }

    #[inline(always)]
    fn andnot(self, a: Self::Word, b: Self::Word) -> Self::Word {
        (self.0.andnot(a.0, b.0), a.1 & !b.1)
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: Self::Word) -> Self::Word {
        (self.0.rotate_left::<N>(a.0), a.1.rotate_left(N))
    }

    #[inline(always)]
    fn xor_rotate_left<const LEFT: u32, const RIGHT: u32>(
        self,
        a: Self::Word,
        b: Self::Word,
    ) -> Self::Word {
        (
            self.0.xor_rotate_left::<LEFT, RIGHT>(a.0, b.0),
            (a.1 ^ b.1).rotate_left(LEFT),
        )
    }
}

/// One round of `Keccak-f[1600]` (FIPS 202, Section 3.3).
#[inline(always)]
fn round<W: Words>(words: W, a: &mut [W::Word; WORDS], constant: u64) {
    // Theta adds to each word the parities of two neighboring columns.
    let mut c = [a[0]; 5];
    for x in 0..5 {
        let low = words.xor3(a[x], a[x + 5], a[x + 10]);
        c[x] = words.xor3(low, a[x + 15], a[x + 20]);
    }

    // Each parity can leave its register after the second sum that reads it. This order keeps the
    // state and both sets of sums within the 32 registers of AVX-512.
    let mut d = c;
    for x in [0, 2, 4, 1, 3] {
        d[x] = words.xor(c[(x + 4) % 5], words.rotate_left::<1>(c[(x + 1) % 5]));
    }

    // Rho and pi rotate each word by its offset and move it to word `(y, 2x + 3y)`.
    let mut b = *a;
    macro_rules! rho_pi {
        ($($from:literal => $to:literal, $offset:literal;)*) => {$(
            b[$to] = words.xor_rotate_left::<$offset, { (64 - $offset) % 64 }>(a[$from], d[$from % 5]);
        )*};
    }
    rho_pi! {
        0 => 0, 0; 1 => 10, 1; 2 => 20, 62; 3 => 5, 28; 4 => 15, 27;
        5 => 16, 36; 6 => 1, 44; 7 => 11, 6; 8 => 21, 55; 9 => 6, 20;
        10 => 7, 3; 11 => 17, 10; 12 => 2, 43; 13 => 12, 25; 14 => 22, 39;
        15 => 23, 41; 16 => 8, 45; 17 => 18, 15; 18 => 3, 21; 19 => 13, 8;
        20 => 14, 18; 21 => 24, 2; 22 => 9, 61; 23 => 19, 56; 24 => 4, 14;
    }

    // Chi updates each row with `a[x] = b[x] ^ (!b[x + 1] & b[x + 2])`.
    for row in (0..WORDS).step_by(5) {
        for x in 0..5 {
            let unmasked = words.andnot(b[row + (x + 2) % 5], b[row + (x + 1) % 5]);
            a[row + x] = words.xor(b[row + x], unmasked);
        }
    }

    // Iota adds the round constant to word `(0, 0)`.
    a[0] = words.xor(a[0], words.constant(constant));
}

/// Applies all 24 rounds in order.
#[inline(always)]
fn rounds<W: Words>(words: W, a: &mut [W::Word; WORDS]) {
    for constant in ROUND_CONSTANTS {
        round(words, a, constant);
    }
}

/// Permutes one state in place.
#[inline]
pub fn permute(state: &mut [u64; WORDS]) {
    rounds(Registers, state);
}

/// Permutes one independent state per SIMD lane in the caller's backend.
///
/// Each vector holds the same word of all states. See the [crate] for the layout.
#[inline(always)]
pub fn permute_many<S: Simd>(simd: S, vectors: &mut [S::U64; WORDS]) {
    simd.execute(PermuteMany(vectors));
}

struct PermuteMany<'a, S: Simd>(&'a mut [S::U64; WORDS]);

impl<S: Simd> Operation<S> for PermuteMany<'_, S> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        rounds(Vectors(simd), self.0);
    }

    // Keep both Armv9 kernels outside the SVE2 feature scope. Otherwise LLVM can
    // fuse the plain logical operations into EOR3 and BCAX, which compete with XAR.
    #[inline(never)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        rounds(Xar(simd), self.0);
    }
}

/// Permutes the states in `vectors` and one more independent state in `registers`.
///
/// On Armv9 the integer and vector pipelines can advance the states concurrently.
/// The vector layout matches [permute_many].
#[inline(never)]
pub fn permute_hybrid<S: ArmV9>(
    simd: S,
    vectors: &mut [S::U64; WORDS],
    registers: &mut [u64; WORDS],
) {
    // Pair corresponding words so each round can overlap the two pipelines.
    let mut a = core::array::from_fn(|i| (vectors[i], registers[i]));
    rounds(Hybrid(Xar(simd)), &mut a);

    // Restore the caller's two state layouts.
    for ((word, vector), register) in a.into_iter().zip(vectors).zip(registers) {
        (*vector, *register) = word;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{check_consistent, dispatch, test_dispatch};
    use core::array;

    #[test]
    fn keccak_f1600_zero_state() {
        // XKCP's KeccakF-1600-IntermediateValues.txt gives all 25 words.
        let mut state = [0; WORDS];
        permute(&mut state);
        assert_eq!(
            state,
            [
                0xf125_8f79_40e1_dde7,
                0x84d5_ccf9_33c0_478a,
                0xd598_261e_a65a_a9ee,
                0xbd15_4730_6f80_494d,
                0x8b28_4e05_6253_d057,
                0xff97_a42d_7f8e_6fd4,
                0x90fe_e5a0_a446_47c4,
                0x8c5b_da0c_d619_2e76,
                0xad30_a6f7_1b19_059c,
                0x3093_5ab7_d08f_fc64,
                0xeb5a_a93f_2317_d635,
                0xa9a6_e626_0d71_2103,
                0x81a5_7c16_dbcf_555f,
                0x43b8_31cd_0347_c826,
                0x01f2_2f1a_11a5_569f,
                0x05e5_635a_21d9_ae61,
                0x64be_fef2_8cc9_70f2,
                0x6136_7095_7bc4_6611,
                0xb87c_5a55_4fd0_0ecb,
                0x8c3e_e88a_1ccf_32c8,
                0x940c_7922_ae3a_2614,
                0x1841_f924_a2c5_09e4,
                0x16f5_3526_e704_65c2,
                0x75f6_44e9_7f30_a13b,
                0xeaf1_ff7b_5cec_a249,
            ]
        );
    }

    const STATES: usize = 8;

    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Batch {
        words: [[u64; STATES]; WORDS],
        extra: [u64; WORDS],
    }

    impl Batch {
        fn vectors<S: Simd>(&mut self, simd: S, start: usize) {
            for first in (start..STATES).step_by(S::U64_LANES) {
                let mut a = self.words.map(|row| simd.u64_load(&row[first..]));
                permute_many(simd, &mut a);
                for (row, word) in self.words.iter_mut().zip(a) {
                    simd.u64_store(word, &mut row[first..]);
                }
            }
        }
    }

    impl<S: Simd> Operation<S> for Batch {
        type Output = Self;

        fn portable(mut self, simd: S) -> Self {
            self.vectors(simd, 0);
            permute(&mut self.extra);
            self
        }

        fn arm_v9(mut self, simd: S) -> Self
        where
            S: ArmV9,
        {
            // The first group shares its rounds with the extra state.
            let mut a = self.words.map(|row| simd.u64_load(&row));
            permute_hybrid(simd, &mut a, &mut self.extra);
            for (row, word) in self.words.iter_mut().zip(a) {
                simd.u64_store(word, row);
            }

            // Exercise the vector-only tail in the same operation.
            self.vectors(simd, S::U64_LANES);
            self
        }
    }

    #[test]
    fn independent_states_match_scalar_on_all_profiles() {
        // Give every word of every state a distinct input.
        let word = |i: usize| (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let batch = Batch {
            words: array::from_fn(|i| array::from_fn(|j| word(i + j * WORDS))),
            extra: array::from_fn(|i| word(i + STATES * WORDS)),
        };

        // Compare the native path and all emulated profiles with single-state permutations.
        let mut expected = batch;
        for lane in 0..STATES {
            let mut state = batch.words.map(|row| row[lane]);
            permute(&mut state);
            for (row, value) in expected.words.iter_mut().zip(state) {
                row[lane] = value;
            }
        }
        permute(&mut expected.extra);
        check_consistent(|| batch);
        assert_eq!(test_dispatch(batch), expected);
        assert_eq!(dispatch(batch), expected);
    }
}
