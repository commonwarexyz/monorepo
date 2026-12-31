//! SHA-3 and SHAKE computations that share permutations.
//!
//! A [Stream] advances one hash at a time. Matrix and noise polynomials have independent inputs, so
//! [run] can start another stream as soon as a state becomes free.
//!
//! On Armv9, [run] fills three slots. A full group advances two states in a vector and one in
//! integer registers. A long digest can share successive permutations with different short streams.
//! Other backends can use all eight slots of [States].
use super::{
    keccak::{SHA3, SHA3_256, SHAKE, SHAKE256, STATES, States},
    poly::Poly,
    sample::{Matrix, Noise},
};
use commonware_cryptography::secret::WipeOnDrop;
use commonware_simd::{ArmV9, Operation, Simd};

/// A SHA-3 or SHAKE computation that hashes the concatenation of two byte strings and writes the
/// first bytes of the output, at most a block of them.
pub struct Digest<'a> {
    /// Rate in bytes of the function.
    rate: usize,

    /// The byte of the function that holds its domain separation bits and the first bit of the
    /// padding: [SHA3] or [SHAKE].
    end: u8,

    /// The two parts of the input.
    input: [&'a [u8]; 2],

    /// Number of bytes of the input that the state has absorbed.
    absorbed: usize,

    /// Whether the state has absorbed the last block of the input, with its padding.
    padded: bool,

    /// Where the digest writes the first bytes of its output.
    output: &'a mut [u8],
}

impl Digest<'_> {
    /// Adds the next block of the input to state `state`, and pads the block if it is the last.
    fn absorb(&mut self, states: &mut States, state: usize) {
        // The next bytes come from the first part until it ends, and then from the second.
        let [first, second] = self.input;
        let rest = match self.absorbed.checked_sub(first.len()) {
            None => [&first[self.absorbed..], second],
            Some(position) => [&[], &second[position..]],
        };
        let mut filled = 0;
        for part in rest {
            let bytes = &part[..part.len().min(self.rate - filled)];
            states.add_bytes(state, filled, bytes);
            filled += bytes.len();
        }
        self.absorbed += filled;

        // A block that the input does not fill is the last. An input that ends where a block ends
        // leaves the padding to one more block.
        if filled < self.rate {
            states.pad(state, filled, self.rate, self.end);
            self.padded = true;
        }
    }
}

/// One computation that [run] gives a state to.
pub enum Stream<'a> {
    /// A hash of an input of any length.
    Digest(Digest<'a>),
    /// The expansion of one polynomial of the matrix.
    Matrix(Matrix<'a>),
    /// The expansion of one polynomial of the noise.
    Noise(Noise<'a>),
}

impl<'a> Stream<'a> {
    /// Returns the stream that writes SHA3-256 of `first || second` to `output` (the function
    /// `H` of FIPS 203).
    pub const fn sha3_256(first: &'a [u8], second: &'a [u8], output: &'a mut [u8; 32]) -> Self {
        Self::digest(SHA3_256, SHA3, [first, second], output)
    }

    /// Returns the stream that writes 32 bytes of SHAKE256 of `first || second` to `output` (the
    /// function `J` of FIPS 203).
    pub const fn shake256(first: &'a [u8], second: &'a [u8], output: &'a mut [u8; 32]) -> Self {
        Self::digest(SHAKE256, SHAKE, [first, second], output)
    }

    /// Returns the stream that hashes `input` with the function of rate `rate` whose input ends
    /// with `end`.
    const fn digest(rate: usize, end: u8, input: [&'a [u8]; 2], output: &'a mut [u8]) -> Self {
        assert!(output.len() <= rate);
        Self::Digest(Digest {
            rate,
            end,
            input,
            absorbed: 0,
            padded: false,
            output,
        })
    }

    /// Returns the stream that expands the polynomial of the matrix in row `row` and column
    /// `column` from `rho` (FIPS 203, Algorithm 7 on the input of Algorithm 13, line 5).
    pub const fn matrix(rho: &'a [u8; 32], row: u8, column: u8, poly: &'a mut Poly) -> Self {
        Self::Matrix(Matrix::new(rho, row, column, poly))
    }

    /// Returns the stream that expands a polynomial with coefficients between `-eta` and `eta`
    /// from the bytes of `PRF(seed, nonce)` (FIPS 203, Algorithm 8 on the output of the function
    /// `PRF` of Section 4.1). `eta` is 2 or 3.
    pub const fn noise(seed: &'a [u8; 32], nonce: u8, eta: usize, poly: &'a mut Poly) -> Self {
        Self::Noise(Noise::new(seed, nonce, eta, poly))
    }

    /// Replaces the old state with the first input block of this stream.
    fn start(&mut self, states: &mut States, state: usize) {
        match self {
            Self::Digest(digest) => {
                states.clear(state);
                digest.absorb(states, state)
            }
            Self::Matrix(matrix) => matrix.start(states, state),
            Self::Noise(noise) => noise.start(states, state),
        }
    }

    /// Continues the stream after a permutation of state `state`, and returns whether the stream
    /// has ended.
    ///
    /// A digest adds its next block of input, or reads its output once the state has permuted
    /// the block that holds the padding. The other streams read a block of output.
    #[inline(always)]
    fn step<S: Simd>(&mut self, simd: S, states: &mut States, state: usize) -> bool {
        match self {
            Self::Digest(digest) => {
                if digest.padded {
                    states.read_bytes(state, digest.output);
                    true
                } else {
                    digest.absorb(states, state);
                    false
                }
            }
            Self::Matrix(matrix) => matrix.step(simd, states, state),
            Self::Noise(noise) => noise.step(simd, states, state),
        }
    }
}

/// Starts streams with public inputs in input order. Supply the longest streams first so they can
/// overlap the shorter ones.
pub fn run<'a, S: Simd>(simd: S, streams: impl IntoIterator<Item = Stream<'a>>) {
    simd.execute(Run(streams.into_iter()));
}

/// Works like [run] and zeroizes the states on return and unwind. Use it if any stream has a secret
/// input.
pub fn run_secret<'a, S: Simd>(simd: S, streams: impl IntoIterator<Item = Stream<'a>>) {
    run_secret_with(simd, &mut States::new(), streams);
}

/// Works like [run_secret] in `states`, which it zeroizes on return and unwind.
fn run_secret_with<'a, S: Simd>(
    simd: S,
    states: &mut States,
    streams: impl IntoIterator<Item = Stream<'a>>,
) {
    simd.execute(RunSecret {
        states,
        streams: streams.into_iter(),
    });
}

struct Run<I>(I);

impl<'a, S: Simd, I: Iterator<Item = Stream<'a>>> Operation<S> for Run<I> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        schedule::<S, STATES>(simd, &mut States::new(), self.0);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        schedule::<S, 3>(simd, &mut States::new(), self.0);
    }
}

struct RunSecret<'s, I> {
    states: &'s mut States,
    streams: I,
}

impl<'a, S: Simd, I: Iterator<Item = Stream<'a>>> Operation<S> for RunSecret<'_, I> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        schedule::<S, STATES>(simd, &mut WipeOnDrop::new(self.states), self.streams);
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        schedule::<S, 3>(simd, &mut WipeOnDrop::new(self.states), self.streams);
    }
}

// Keep the stream loop in the selected backend's target-feature scope.
#[inline(always)]
fn schedule<'a, S: Simd, const WIDTH: usize>(
    simd: S,
    states: &mut States,
    mut streams: impl Iterator<Item = Stream<'a>>,
) {
    const { assert!(WIDTH > 0 && WIDTH <= STATES) };
    let mut running: [Option<Stream<'a>>; WIDTH] = [const { None }; WIDTH];
    loop {
        // Start a waiting stream in every state that is free.
        let mut active = 0;
        for (state, slot) in running.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = streams.next();
                if let Some(stream) = slot {
                    stream.start(states, state);
                }
            }
            active |= u8::from(slot.is_some()) << state;
        }
        if active == 0 {
            return;
        }
        states.permute(simd, active);

        // Continue every stream in one kernel, so that streams of the same kind share the vector
        // constants that the kernel loads.
        simd.execute(
            #[inline(always)]
            |simd: S| {
                for (state, slot) in running.iter_mut().enumerate() {
                    if let Some(stream) = slot
                        && stream.step(simd, states, state)
                    {
                        *slot = None;
                    }
                }
            },
        );
    }
}

#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz {
    //! Checks that streams of every kind, more of them than there are states, each give what
    //! their own reference computation gives.

    use super::*;
    use crate::native::{
        keccak::fuzz::{FUNCTIONS, length, reference},
        sample::fuzz::{reference_matrix, reference_noise},
    };
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_simd::{Operation, check_dispatch};

    /// The inputs of one stream.
    #[derive(Debug)]
    enum Input {
        /// A digest of `len` bytes of two parts, by the function of the given rate and end.
        Digest {
            rate: usize,
            end: u8,
            parts: [Vec<u8>; 2],
            len: usize,
        },
        /// A polynomial of the matrix.
        Matrix { rho: [u8; 32], row: u8, column: u8 },
        /// A polynomial of noise.
        Noise {
            seed: [u8; 32],
            nonce: u8,
            eta: usize,
        },
    }

    /// What one stream writes.
    #[derive(Debug, PartialEq, Eq)]
    enum Output {
        Digest(Vec<u8>),
        Poly(Box<Poly>),
    }

    impl Input {
        /// Draws a stream of any kind. [length] draws the length of the input of a digest, and
        /// the input splits into its two parts at any byte.
        fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
            Ok(match u.int_in_range(0..=3)? {
                0 => Self::Matrix {
                    rho: u.arbitrary()?,
                    row: u.arbitrary()?,
                    column: u.arbitrary()?,
                },
                1 => Self::Noise {
                    seed: u.arbitrary()?,
                    nonce: u.arbitrary()?,
                    eta: u.int_in_range(2..=3)?,
                },
                _ => {
                    let (rate, end) = *u.choose(&FUNCTIONS)?;

                    // A SHA-3 function gives no more bytes than its digest holds, which is half
                    // of what its rate leaves of the state.
                    let limit = if end == SHA3 { (200 - rate) / 2 } else { rate };
                    let len = u.int_in_range(0..=limit)?;
                    let total = length(u, rate)?;
                    let split = u.int_in_range(0..=total)?;
                    let (first, second) = u.bytes(total)?.split_at(split);
                    Self::Digest {
                        rate,
                        end,
                        parts: [first.to_vec(), second.to_vec()],
                        len,
                    }
                }
            })
        }

        /// Returns what the stream must write.
        fn expected(&self) -> Output {
            match self {
                Self::Digest {
                    rate,
                    end,
                    parts,
                    len,
                } => Output::Digest(reference(*rate, *end, &parts.concat(), *len)),
                Self::Matrix { rho, row, column } => {
                    Output::Poly(Box::new(reference_matrix(rho, *row, *column)))
                }
                Self::Noise { seed, nonce, eta } => {
                    Output::Poly(Box::new(reference_noise(seed, *nonce, *eta)))
                }
            }
        }
    }

    /// Runs streams side by side.
    struct Streams(Vec<Input>);

    impl<S: Simd> Operation<S> for &Streams {
        type Output = Vec<Output>;

        fn portable(self, simd: S) -> Vec<Output> {
            let mut outputs: Vec<Output> = self
                .0
                .iter()
                .map(|input| match input {
                    Input::Digest { len, .. } => Output::Digest(vec![0; *len]),
                    _ => Output::Poly(Box::new(Poly::ZERO)),
                })
                .collect();
            run(
                simd,
                self.0
                    .iter()
                    .zip(&mut outputs)
                    .map(|(input, output)| match (input, output) {
                        (
                            Input::Digest {
                                rate, end, parts, ..
                            },
                            Output::Digest(output),
                        ) => Stream::digest(*rate, *end, [&parts[0], &parts[1]], output),
                        (Input::Matrix { rho, row, column }, Output::Poly(poly)) => {
                            Stream::matrix(rho, *row, *column, poly)
                        }
                        (Input::Noise { seed, nonce, eta }, Output::Poly(poly)) => {
                            Stream::noise(seed, *nonce, *eta, poly)
                        }
                        _ => unreachable!("an output must be of the kind of its input"),
                    }),
            );
            outputs
        }
    }

    /// A check of [run] on every backend.
    #[derive(Debug, Arbitrary)]
    pub enum Plan {
        /// Check up to 24 streams of any kind, in any order, each against its own reference.
        Streams,
    }

    impl Plan {
        /// Runs the check on inputs drawn from `u`.
        pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
            match self {
                Self::Streams => {
                    let streams = (0..u.int_in_range(0..=24)?)
                        .map(|_| Input::arbitrary(u))
                        .collect::<arbitrary::Result<Vec<_>>>()?;
                    let expected: Vec<Output> = streams.iter().map(Input::expected).collect();
                    assert_eq!(check_dispatch(&Streams(streams)), expected);
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use commonware_invariants::minifuzz;
        use std::{
            iter::{from_fn, once},
            panic::{AssertUnwindSafe, catch_unwind},
        };

        /// Runs one stream of noise, and a panic in place of a second stream if `panics`. Returns
        /// whether the states are zero in the end.
        struct SecretStream {
            panics: bool,
        }

        impl<S: Simd> Operation<S> for &SecretStream {
            type Output = bool;

            fn portable(self, simd: S) -> bool {
                let mut states = States::new();
                let mut poly = Poly::ZERO;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let noise = Stream::noise(&[7; 32], 0, 3, &mut poly);
                    let rest = from_fn(|| {
                        assert!(!self.panics);
                        None
                    });
                    run_secret_with(simd, &mut states, once(noise).chain(rest));
                }));
                assert_eq!(result.is_err(), self.panics);
                assert_eq!(poly == reference_noise(&[7; 32], 0, 3), !self.panics);
                states.is_zero()
            }
        }

        #[test]
        fn secret_streams_zeroize_their_states() {
            for panics in [false, true] {
                assert!(check_dispatch(&SecretStream { panics }));
            }
        }

        #[test]
        fn minifuzz_streams() {
            minifuzz::Builder::default()
                .with_seed(0)
                .with_search_limit(256)
                .test(|u| Plan::Streams.run(u));
        }
    }
}
