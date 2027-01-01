use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C};

/// Number of 64-bit words of a Keccak state.
pub const WORDS: usize = 25;

/// Round constants for the iota step of `Keccak-f[1600]` (FIPS 202, Algorithm 6).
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

/// Word operations shared by all 24 rounds. [Registers] represents one state, and [Vectors]
/// represents one independent state per SIMD lane.
trait Words: Copy {
    /// The same word of every state that a round permutes.
    type Word: Copy;

    /// Returns `value` as the word of every state.
    fn constant(self, value: u64) -> Self::Word;

    /// Adjusts the rotation of the scalar word. Vector lanes always use canonical order.
    #[inline(always)]
    fn align(self, value: Self::Word, _rotation: u32) -> Self::Word {
        value
    }

    /// Returns `a ^ b`.
    fn xor(self, a: Self::Word, b: Self::Word) -> Self::Word;

    /// Returns `a ^ b ^ c`.
    fn xor3(self, a: Self::Word, b: Self::Word, c: Self::Word) -> Self::Word;

    /// Returns `a & !b`.
    fn andnot(self, a: Self::Word, b: Self::Word) -> Self::Word;

    // Keep scalar words in their rotated layouts while combining a row.
    #[inline(always)]
    fn chi(self, b: &[Self::Word; WORDS], i: usize, j: usize, k: usize) -> Self::Word {
        let unmasked = self.andnot(b[k], self.align(b[j], adjustment(j, k)));
        self.xor(b[i], self.align(unmasked, adjustment(k, i)))
    }

    /// Returns `a` rotated left by `N` bits.
    fn rotate_left<const N: u32>(self, a: Self::Word) -> Self::Word;

    /// Applies theta and rho to vector lanes. The scalar rotation is part of the next alignment.
    #[inline(always)]
    fn rho<const LEFT: u32, const RIGHT: u32, const ROW: usize>(
        self,
        a: Self::Word,
        b: Self::Word,
    ) -> Self::Word {
        self.rotate_left::<LEFT>(self.xor(a, b))
    }
}

/// The same word from each state in a SIMD group.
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

/// One or two states use the 64-bit lanes of a 128-bit AVX-512VL register.
#[derive(Clone, Copy)]
struct Narrow<S>(S);

impl<S: X86V4C> Words for Narrow<S> {
    type Word = S::U32x4;

    #[inline(always)]
    fn constant(self, a: u64) -> Self::Word {
        self.0
            .u32x4_load(&[a as u32, (a >> 32) as u32, a as u32, (a >> 32) as u32])
    }

    #[inline(always)]
    fn xor(self, a: Self::Word, b: Self::Word) -> Self::Word {
        self.0.u32x4_xor(a, b)
    }

    #[inline(always)]
    fn xor3(self, a: Self::Word, b: Self::Word, c: Self::Word) -> Self::Word {
        self.0.u32x4_ternary::<0x96>(a, b, c)
    }

    #[inline(always)]
    fn andnot(self, a: Self::Word, b: Self::Word) -> Self::Word {
        self.0.u32x4_ternary::<0x30>(a, b, b)
    }

    #[inline(always)]
    fn chi(self, b: &[Self::Word; WORDS], i: usize, j: usize, k: usize) -> Self::Word {
        self.0.u32x4_ternary::<0xd2>(b[i], b[j], b[k])
    }

    #[inline(always)]
    fn rotate_left<const N: u32>(self, a: Self::Word) -> Self::Word {
        self.0.u32x4_rotate_left64::<N>(a)
    }
}

#[inline(always)]
pub(super) fn permute_narrow<S: X86V4C>(
    simd: S,
    first: &mut [u64; WORDS],
    mut second: Option<&mut [u64; WORDS]>,
) {
    // Put corresponding words of both states in the same register.
    let words = Narrow(simd);
    let mut a = [words.constant(0); WORDS];
    for (i, vector) in a.iter_mut().enumerate() {
        let lo = first[i];
        let hi = second.as_ref().map_or(0, |s| s[i]);
        *vector = simd.u32x4_load(&[lo as u32, (lo >> 32) as u32, hi as u32, (hi >> 32) as u32]);
    }
    rounds(words, &mut a);

    // Return only the active lanes.
    for (i, vector) in a.into_iter().enumerate() {
        let mut v = [0; 4];
        simd.u32x4_store(vector, &mut v);
        first[i] = u64::from(v[0]) | u64::from(v[1]) << 32;
        if let Some(s) = &mut second {
            s[i] = u64::from(v[2]) | u64::from(v[3]) << 32;
        }
    }
}

/// Words of one state, in 64-bit registers.
#[derive(Clone, Copy)]
struct Registers;

impl Words for Registers {
    type Word = u64;

    #[inline(always)]
    fn align(self, value: u64, rotation: u32) -> u64 {
        value.rotate_left(rotation)
    }

    #[inline(always)]
    fn rho<const LEFT: u32, const RIGHT: u32, const ROW: usize>(self, a: u64, b: u64) -> u64 {
        a ^ b
    }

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

/// Armv9 vector words with a combined XOR and rotation for most rho steps.
///
/// XAR, BCAX and EOR3 can compete for one execution pipeline. Two-input logic and ordinary shifts
/// let other pipelines share the work.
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
    fn rho<const LEFT: u32, const RIGHT: u32, const ROW: usize>(
        self,
        a: S::U64,
        b: S::U64,
    ) -> S::U64 {
        // One destination row covers one word from each input column. Use plain
        // shifts for that row to spread rotations across the vector pipelines.
        if ROW == 1 {
            self.rotate_left::<LEFT>(self.xor(a, b))
        } else {
            self.0.u64_xor_rotate_right::<RIGHT>(a, b)
        }
    }
}

/// Pairs each vector word with the corresponding word of one scalar state. Each round can overlap
/// independent work on the vector and integer pipelines.
#[derive(Clone, Copy)]
struct Hybrid<W>(W);

impl<W: Words> Words for Hybrid<W> {
    type Word = (W::Word, u64);

    #[inline(always)]
    fn align(self, value: Self::Word, rotation: u32) -> Self::Word {
        (value.0, value.1.rotate_left(rotation))
    }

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
    fn rho<const LEFT: u32, const RIGHT: u32, const ROW: usize>(
        self,
        a: Self::Word,
        b: Self::Word,
    ) -> Self::Word {
        (self.0.rho::<LEFT, RIGHT, ROW>(a.0, b.0), a.1 ^ b.1)
    }
}

/// Destination and left rotation for each source word (FIPS 202, Algorithms 2 and 3).
const RHO_PI: [(usize, u32); WORDS] = {
    let mut moves = [(0, 0); WORDS];
    let (mut x, mut y) = (1, 0);
    let mut t = 0;
    while t < WORDS - 1 {
        let from = x + 5 * y;
        (x, y) = (y, (2 * x + 3 * y) % 5);
        moves[from] = (x + 5 * y, ((t + 1) * (t + 2) / 2 % 64) as u32);
        t += 1;
    }
    moves
};

/// On AArch64, EOR and BIC can rotate one operand. Keep scalar words rotated across
/// rounds so that these instructions absorb the rotations when combining words.
///
/// ```text
/// register[i] = logical[i].rotate_right(SHIFT[i])
/// i --rho(r)--> j      SHIFT[j] = (SHIFT[i] + r) mod 64
/// ```
///
/// On AArch64 only the last move back to word 1 needs an explicit scalar rotation.
/// Word 0 stays fixed, so iota uses the round constant as written.
const SHIFT: [u32; WORDS] = {
    let mut shift = [0; WORDS];
    if cfg!(target_arch = "aarch64") {
        let mut i = 1;
        while RHO_PI[i].0 != 1 {
            let (j, rotation) = RHO_PI[i];
            shift[j] = (shift[i] + rotation) % 64;
            i = j;
        }
    }
    shift
};

#[inline(always)]
const fn adjustment(from: usize, to: usize) -> u32 {
    (SHIFT[from] + 64 - SHIFT[to]) % 64
}

// Chi uses the next two words in the same row. Constant indices allow immediate
// rotations and keep the compiler from copying the state for a runtime row loop.
macro_rules! chi_rows {
    ($i:ident, $j:ident, $k:ident, $body:block) => {
        chi_rows!($i, $j, $k, $body,
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24
        );
    };
    ($i:ident, $j:ident, $k:ident, $body:block, $($word:literal),*) => { $({
        const $i: usize = $word;
        const $j: usize = ($i / 5) * 5 + ($i + 1) % 5;
        const $k: usize = ($i / 5) * 5 + ($i + 2) % 5;
        $body
    })* };
}

/// One round of `Keccak-f[1600]` (FIPS 202, Section 3.3).
#[inline(always)]
fn round<W: Words, const TERNARY: bool>(words: W, a: &mut [W::Word; WORDS], constant: u64) {
    // Keep each column parity aligned with the first word in that column.
    let mut c = [a[0]; 5];
    for x in 0..5 {
        let column = |i| words.align(a[i], adjustment(i, x));
        let low = words.xor3(a[x], column(x + 5), column(x + 10));
        c[x] = words.xor3(low, column(x + 15), column(x + 20));
    }

    // AVX-512 can combine the source and both parities in one ternary
    // instruction. Keep the other layouts aligned to the preceding column.
    let d = if TERNARY {
        c.map(|v| words.rotate_left::<1>(v))
    } else {
        let mut d = c;
        for x in [0, 2, 4, 1, 3] {
            let prev = (x + 4) % 5;
            let next = (x + 1) % 5;
            let aligned = words.align(c[next], adjustment(next, prev));
            d[x] = words.xor(c[prev], words.rotate_left::<1>(aligned));
        }

        d
    };

    // Rho and pi move each word to (y, 2x + 3y) modulo 5. The macro keeps
    // each vector rotation immediate. The scalar shift includes the change
    // of register layout between the source and destination.
    let mut b = *a;
    macro_rules! rho_pi {
        ($($from:literal),*) => {$({
            const TO: usize = RHO_PI[$from].0;
            const ROT: u32 = RHO_PI[$from].1;
            let word = if TERNARY {
                let corrected = words.xor3(a[$from], c[($from + 4) % 5], d[($from + 1) % 5]);
                words.rotate_left::<ROT>(corrected)
            } else {
                let parity = words.align(d[$from % 5], adjustment(($from + 4) % 5, $from));
                words.rho::<ROT, { (64 - ROT) % 64 }, { TO / 5 }>(a[$from], parity)
            };
            b[TO] = words.align(word, (adjustment($from, TO) + ROT) % 64);
        })*};
    }
    if TERNARY {
        // Finish the inputs of each chi row together to shorten the lives
        // of its temporary vectors.
        rho_pi!(
            0, 6, 12, 18, 24, 3, 9, 10, 16, 22, 1, 7, 13, 19, 20, 4, 5, 11, 17, 23, 2, 8, 14, 15,
            21
        );
    } else {
        rho_pi!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24
        );
    }

    // Chi updates each row with `a[x] = b[x] ^ (!b[x + 1] & b[x + 2])`.
    chi_rows!(I, J, K, {
        a[I] = words.chi(&b, I, J, K);
    });

    // Iota XORs the round constant into word `(0, 0)`.
    a[0] = words.xor(a[0], words.constant(constant));
}

/// Runs all 24 rounds in pairs when the state needs no entry or exit rotations.
#[inline(always)]
fn round_pairs<W: Words>(words: W, state: &mut [W::Word; WORDS]) {
    let mut a = *state;
    for &[first, second] in ROUND_CONSTANTS.as_chunks::<2>().0 {
        round::<_, false>(words, &mut a, first);
        round::<_, false>(words, &mut a, second);
    }
    *state = a;
}

/// Applies all 24 rounds in order.
#[inline(always)]
fn rounds<W: Words>(words: W, a: &mut [W::Word; WORDS]) {
    // Enter the register layout once for the whole permutation.
    for (word, shift) in a.iter_mut().zip(SHIFT) {
        *word = words.align(*word, (64 - shift) % 64);
    }

    // All rounds use the same layout.
    for constant in ROUND_CONSTANTS {
        round::<_, false>(words, a, constant);
    }

    // Undo each scalar rotation before returning the state.
    for (word, shift) in a.iter_mut().zip(SHIFT) {
        *word = words.align(*word, shift);
    }
}

/// Keeps the scalar state rotated between blocks. With no input,
/// permute once for padding or squeezing.
///
/// ```text
/// state ^ first block -> rotate -> rounds -> restore state
///                                     ^  |
///                                     |  v
///                               ^ next rotated block
/// ```
#[inline(never)]
pub(super) fn arm_blocks<S: Neon, const RATE: usize>(
    simd: S,
    lanes: &mut [u64; WORDS],
    blocks: &[[u8; RATE]],
) {
    const { assert!(RATE.is_multiple_of(8) && RATE <= 8 * WORDS) };

    // Combine the first block with the canonical state before rotating the lanes.
    let mut blocks = blocks.iter();
    if let Some(block) = blocks.next() {
        for (word, bytes) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
            *word ^= u64::from_le_bytes(*bytes);
        }
    }
    for (word, shift) in lanes.iter_mut().zip(SHIFT) {
        *word = word.rotate_right(shift);
    }

    // Each additional block enters the rotated state directly.
    loop {
        for &[first, second] in ROUND_CONSTANTS.as_chunks::<2>().0 {
            arm_round(simd, lanes, first);
            arm_round(simd, lanes, second);
        }

        let Some(block) = blocks.next() else {
            break;
        };
        let data = block.as_chunks::<8>().0;
        macro_rules! absorb {
            ($($i:literal),*) => { $(
                if $i < RATE / 8 {
                    lanes[$i] = simd.xor_rotated_u64::<{ SHIFT[$i] }>(
                        lanes[$i], u64::from_le_bytes(data[$i]),
                    );
                }
            )* };
        }
        absorb!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24
        );
    }

    // Return the canonical state for partial input and output.
    for (word, shift) in lanes.iter_mut().zip(SHIFT) {
        *word = word.rotate_left(shift);
    }
}

/// EOR and BIC rotate their second operand to the right. Each rotation
/// below is an immediate, including the change of layout between lanes.
#[inline(always)]
fn arm_round<S: Neon>(simd: S, a: &mut [u64; WORDS], constant: u64) {
    const fn right(from: usize, to: usize) -> u32 {
        adjustment(to, from)
    }

    // Compute two independent parities, then align both to the column's first word.
    let mut c = [0; 5];
    macro_rules! parity {
        ($($x:literal),*) => { $({
            let top = simd.xor_rotated_u64::<{ right($x + 5, $x) }>(a[$x], a[$x + 5]);
            let top = simd.xor_rotated_u64::<{ right($x + 10, $x) }>(top, a[$x + 10]);
            let bottom = simd.xor_rotated_u64::<{ right($x + 20, $x + 15) }>(
                a[$x + 15], a[$x + 20],
            );
            c[$x] = simd.xor_rotated_u64::<{ right($x + 15, $x) }>(top, bottom);
        })* };
    }
    parity!(0, 1, 2, 3, 4);

    // Each correction includes the one-bit left rotation of the next parity.
    let mut d = c;
    macro_rules! correct {
        ($($x:literal),*) => { $({
            const PREV: usize = ($x + 4) % 5;
            const NEXT: usize = ($x + 1) % 5;
            d[$x] = simd.xor_rotated_u64::<{ (right(NEXT, PREV) + 63) % 64 }>(c[PREV], c[NEXT]);
        })* };
    }
    correct!(0, 2, 4, 1, 3);

    // Visit rho and pi in destination row order so chi can reuse each row's registers.
    let mut b = [0; WORDS];
    macro_rules! rho_pi {
        ($($i:literal),*) => { $({
            const TO: usize = RHO_PI[$i].0;
            const ROT: u32 = (adjustment($i, TO) + RHO_PI[$i].1) % 64;
            b[TO] = simd.xor_rotated_u64::<{ right(($i + 4) % 5, $i) }>(
                a[$i], d[$i % 5],
            ).rotate_left(ROT);
        })* };
    }
    rho_pi!(
        0, 6, 12, 18, 24, 3, 9, 10, 16, 22, 1, 7, 13, 19, 20, 4, 5, 11, 17, 23, 2, 8, 14, 15, 21
    );

    // Chi combines words in the orientation of the destination.
    chi_rows!(I, J, K, {
        let mask = simd.andnot_rotated_u64::<{ right(J, K) }>(b[K], b[J]);
        a[I] = simd.xor_rotated_u64::<{ right(K, I) }>(b[I], mask);
    });

    // Word zero keeps its canonical orientation for iota.
    a[0] ^= constant;
}

/// Permutes one state in place.
#[inline]
pub fn permute(state: &mut [u64; WORDS]) {
    if cfg!(target_arch = "wasm32") {
        round_pairs(Registers, state);
    } else {
        rounds(Registers, state);
    }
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

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        let words = Vectors(simd);
        for constant in ROUND_CONSTANTS {
            round::<_, true>(words, self.0, constant);
        }
    }

    #[inline(always)]
    fn wasm(self, simd: S) {
        round_pairs(Vectors(simd), self.0);
    }

    // Keep the rounds outside the SVE2 dispatch function. Inlining can let LLVM combine plain logic
    // into EOR3 and BCAX operations that compete with XAR.
    #[inline(never)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        rounds(Xar(simd), self.0);
    }
}

/// Permutes three adjacent states in columns `FIRST..FIRST + 3`. Each row holds the same word of
/// every state. All other columns are unchanged.
#[inline(never)]
pub fn permute_three<const FIRST: usize, S: ArmV9, const N: usize>(
    simd: S,
    rows: &mut [[u64; N]; WORDS],
) {
    const { assert!(S::U64_LANES == 2 && N >= 3 && FIRST <= N - 3) };

    // Keep the vector pair and the third state together throughout the rounds.
    let mut a = [(simd.u64_splat(0), 0u64); WORDS];
    for (slot, row) in a.iter_mut().zip(rows.iter()) {
        *slot = (simd.u64_load(&row[FIRST..]), row[FIRST + 2]);
    }
    rounds(Hybrid(Xar(simd)), &mut a);

    // Leave any other streams untouched.
    for ((vector, word), row) in a.into_iter().zip(rows) {
        simd.u64_store(vector, &mut row[FIRST..]);
        row[FIRST + 2] = word;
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
    let mut a = [(simd.u64_splat(0), 0u64); WORDS];
    for ((slot, &vector), &register) in a.iter_mut().zip(vectors.iter()).zip(registers.iter()) {
        *slot = (vector, register);
    }
    rounds(Hybrid(Xar(simd)), &mut a);

    // Restore the caller's two state layouts.
    for ((word, vector), register) in a.into_iter().zip(vectors).zip(registers) {
        (*vector, *register) = word;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{check_consistent, dispatch};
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

    /// Number of states in the cross-profile test matrix.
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
            // Three adjacent states can start in the middle of a batch.
            let mut expected = self.words;
            for lane in 3..6 {
                let mut state = expected.map(|row| row[lane]);
                permute(&mut state);
                for (row, word) in expected.iter_mut().zip(state) {
                    row[lane] = word;
                }
            }
            let mut actual = self.words;
            permute_three::<3, _, _>(simd, &mut actual);
            assert_eq!(actual, expected);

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
        assert_eq!(check_consistent(|| batch), expected);
        assert_eq!(dispatch(batch), expected);
    }
}
