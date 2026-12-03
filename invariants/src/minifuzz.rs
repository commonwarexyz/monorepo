//! Simple fuzzing harness for in-module tests.
//!
//! # Examples
//!
//! Basic usage:
//!
//! ```ignore
//! minifuzz::test(|u| {
//!     let x: u32 = u.arbitrary()?;
//!     let y: u32 = u.arbitrary()?;
//!     assert!(x.checked_add(y).is_some() || x > 1000);
//!     Ok(())
//! });
//! ```
//!
//! On failure, the output includes the input of the failing case, like `MINIFUZZ_INPUT = 0x...`.
//! Use `with_input` to run that case again, or set the `MINIFUZZ_INPUT` environment variable to
//! do so without editing the test:
//!
//! ```ignore
//! Builder::default()
//!     .with_input("0x2a00ff")
//!     .test(|u| {
//!         // same test body
//!         Ok(())
//!     });
//! ```
//!
//! An input is the bytes that the case read, so it outlives any change to how samples are drawn,
//! and it can be kept as a regression test. An input that is too long to print is written to a
//! file, and the path of the file takes the place of the hex.
//!
//! A test that keeps state from one case to the next does not fail on the input alone. For
//! those, the output also includes a hex token like `MINIFUZZ_BRANCH = 0x...`. Use
//! `with_reproduce` to replay the cases that led to the failure:
//!
//! ```ignore
//! Builder::default()
//!     .with_reproduce("0x000000000000002a0000002a00000040")
//!     .test(|u| {
//!         // same test body
//!         Ok(())
//!     });
//! ```
//!
//! Use `with_search_limit` or `with_search_time` to control how long the fuzzer runs.
//!
//! A test that sets a seed and a limit runs the same cases every time. To run others without
//! editing the test, set the `MINIFUZZ_SEED` environment variable to a seed to use in place of
//! the one that the test sets, or to `random`, and set `MINIFUZZ_SCALE` to a number to multiply
//! the limit by.
//!
//! # Why minifuzz?
//!
//! Minifuzz's goal is to both make it easier to write property tests, and to make
//! fuzz tests less burdensome to write. Fuzz tests, using an external fuzzer, require creating a binary
//! target, which is a lot more ceremony than just a unit test. A unit test, on the other hand,
//! is less extensive than a fuzz or property test.
//!
//! When using fuzzing in Rust, you have control over how random bytes are turned
//! into inputs, so they effectively act more like property tests. This module provides
//! a simple fuzzer, intended for unit tests. Unlike an actual fuzzer, this harness
//! does not use coverage information, and is not going to run for as long, so it will
//! naturally find fewer bugs. However, it can find many bugs pretty quickly,
//! and can usually do a much better job than a unit test.
//!
//! In places where you'd normally write a unit test, you should additionally consider
//! using minifuzz to cover more ground than that particular edge case, or test
//! more examples of that kind of edge case.
//!
//! Instead of considering particular examples you want to test, it's useful to
//! consider the *invariants* you want your code to satisfy. This both helps in
//! understanding and implementing your code, but also in more effectively testing
//! it.
//!
//! # How samples are drawn
//!
//! A test reads its input from a sample of bytes, and what a search finds follows from how those
//! bytes are chosen:
//!
//! - The first case gets a long sample. After that, a sample is as long as the most that a case
//!   has read. A case reads zeros past the end of its sample, so one that reads to the end is run
//!   again on the same sample, extended. A test that always reads to the end, taking the length
//!   of its input as its size, gets lengths spread over orders of magnitude instead.
//! - Every sample is drawn afresh, and half are left random. The others are edited to hold what
//!   random bytes seldom do: runs of zero bits and of one bits, which put values at the ends of
//!   their range, runs of odd bytes, which make collections long, and copies of one stretch onto
//!   another, which make values equal.
//! - The first 8 bytes of a sample are not random. They step through their range from one
//!   sample to the next, so that the first choices a test makes, such as which operation to run,
//!   have each been made within a few times as many cases as there are choices.
//!
//! A sample is made without knowing the ranges that its bytes will be read into. A value drawn
//! with `int_in_range` therefore takes the lowest value of its range often, but the highest
//! often only if the range spans a power of two.
//! [`Draw::int`](crate::draw::Draw::int) takes both often.

use arbitrary::Unstructured;
use commonware_formatting::{from_hex, hex};
use rand::rngs::SysRng;
use rand_chacha::ChaCha8Rng;
use rand_core::{Rng as _, SeedableRng, UnwrapErr};
use std::{
    cell::Cell,
    hash::{DefaultHasher, Hash as _, Hasher as _},
    num::Saturating,
    panic::{AssertUnwindSafe, UnwindSafe, catch_unwind},
    time::{Duration, Instant},
};

enum Error {
    NoDisplay,
    String(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDisplay => write!(f, "<not displayable>"),
            Self::String(s) => write!(f, "{}", s),
        }
    }
}

fn try_catch<T>(f: impl FnOnce() -> T + UnwindSafe) -> Result<T, Error> {
    catch_unwind(f).map_err(|e| {
        e.downcast_ref::<String>()
            .map(|s| Error::String(s.to_string()))
            .or_else(|| {
                e.downcast_ref::<&'static str>()
                    .map(|s| Error::String((*s).to_string()))
            })
            .unwrap_or(Error::NoDisplay)
    })
}

/// One independent run of samples: branch `index` of a seed draws `index + 1` samples, of `len`
/// bytes each if that is known to be as much as a case reads.
#[derive(Copy, Clone)]
struct Branch {
    seed: u64,
    index: u32,
    len: u32,
}

impl Branch {
    const fn new(seed: u64) -> Self {
        Self {
            seed,
            index: 0,
            len: 0,
        }
    }

    fn try_from_hex(s: &str) -> Option<Self> {
        let bytes: [u8; 16] = from_hex(s)?.try_into().ok()?;
        let (seed, rest) = bytes.split_first_chunk()?;
        let (index, len) = rest.split_first_chunk()?;
        Some(Self {
            seed: u64::from_be_bytes(*seed),
            index: u32::from_be_bytes(*index),
            len: u32::from_be_bytes(len.try_into().ok()?),
        })
    }

    fn from_hex(s: &str) -> Self {
        Self::try_from_hex(s).expect("invalid MINIFUZZ_BRANCH hex format (expected 32 hex chars)")
    }

    fn next(self, len: usize) -> Self {
        Self {
            seed: self.seed,
            index: self.index.saturating_add(1),
            len: len.try_into().unwrap_or(u32::MAX),
        }
    }

    /// Every branch of every seed draws from its own stream.
    fn rng(self) -> ChaCha8Rng {
        let mut rng = ChaCha8Rng::seed_from_u64(self.seed);
        rng.set_stream(self.index.into());
        rng
    }

    /// A stream that all the branches of a seed share.
    fn shared_rng(self) -> ChaCha8Rng {
        let mut rng = ChaCha8Rng::seed_from_u64(self.seed);
        rng.set_stream(u64::MAX);
        rng
    }

    /// The number of samples that the branches before this one draw.
    const fn start(self) -> u64 {
        let index = self.index as u64;
        index * (index + 1) / 2
    }
}

impl std::fmt::Display for Branch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{:016x}{:08x}{:08x}", self.seed, self.index, self.len)
    }
}

/// Reads an environment variable.
///
/// The tests of this module measure what a search finds with a given seed and limit, so none of
/// the variables reach them.
fn env(name: &str) -> Option<String> {
    if cfg!(test) {
        return None;
    }
    std::env::var(name).ok()
}

const ENV_VAR: &str = "MINIFUZZ_BRANCH";

fn branch_from_env() -> Option<Branch> {
    env(ENV_VAR).and_then(|s| Branch::try_from_hex(&s))
}

const SEED_ENV_VAR: &str = "MINIFUZZ_SEED";

/// Reads the seed that takes the place of the one a test sets: a number, in hex after `0x`, or
/// `random` for one that differs from run to run.
fn parse_seed(s: &str) -> u64 {
    let s = s.trim();
    if s == "random" {
        return UnwrapErr(SysRng).next_u64();
    }
    s.strip_prefix("0x")
        .map_or_else(|| s.parse(), |hex| u64::from_str_radix(hex, 16))
        .unwrap_or_else(|_| panic!("invalid {SEED_ENV_VAR} (expected a number or `random`): {s}"))
}

const SCALE_ENV_VAR: &str = "MINIFUZZ_SCALE";

/// Reads the number that the case limit of a test is multiplied by.
fn parse_scale(s: &str) -> u64 {
    s.trim()
        .parse()
        .unwrap_or_else(|_| panic!("invalid {SCALE_ENV_VAR} (expected a number): {s}"))
}

const INPUT_ENV_VAR: &str = "MINIFUZZ_INPUT";

/// An input longer than this is written to a file instead of being printed.
const MAX_PRINTED_INPUT: usize = 512;

/// The bytes that a case reads, to run it again on its own.
struct Input(Vec<u8>);

impl Input {
    /// Reads an input from hex after `0x`, or else from the file at a path.
    fn parse(s: &str) -> Self {
        let s = s.trim();
        let bytes = if s.starts_with("0x") {
            from_hex(s).unwrap_or_else(|| panic!("invalid {INPUT_ENV_VAR} hex: {s}"))
        } else {
            std::fs::read(s).unwrap_or_else(|e| panic!("unreadable {INPUT_ENV_VAR} file {s}: {e}"))
        };
        Self(bytes)
    }

    fn from_env() -> Option<Self> {
        env(INPUT_ENV_VAR).map(|s| Self::parse(&s))
    }

    /// Writes the bytes to a file named after them, and returns its path.
    fn save(&self) -> Option<String> {
        let mut hasher = DefaultHasher::new();
        self.0.hash(&mut hasher);
        let path = std::env::temp_dir().join(format!("minifuzz-{:016x}", hasher.finish()));
        std::fs::write(&path, &self.0).ok()?;
        Some(path.to_str()?.to_string())
    }

    /// What [`Self::parse`] reads the input back from. A long input is written to a file.
    fn token(&self) -> String {
        if self.0.len() > MAX_PRINTED_INPUT
            && let Some(path) = self.save()
        {
            return path;
        }
        format!("0x{}", hex(&self.0))
    }
}

/// The part of a sample that a case left unread.
#[derive(Copy, Clone)]
struct Unread {
    start: usize,
    end: usize,
}

impl Unread {
    const fn len(self) -> usize {
        self.end - self.start
    }

    /// The bytes that are enough to run the case again.
    ///
    /// A case reads zeros past the end of its sample, so what it read from the front is enough,
    /// unless it also read from the back, as a length is. Where its back is then matters.
    fn input(self, sample: &[u8]) -> Input {
        let read = if self.end == sample.len() {
            &sample[..self.start]
        } else {
            sample
        };
        Input(read.to_vec())
    }
}

/// Hands a sample to a case, and notes what is left of it when the case ends, however it ends.
struct Reader<'a, 'b> {
    u: Unstructured<'a>,
    sample: &'a [u8],
    unread: &'b Cell<Unread>,
}

impl Drop for Reader<'_, '_> {
    fn drop(&mut self) {
        let rest = self.u.peek_bytes(self.u.len()).unwrap_or_default();
        let start = (rest.as_ptr() as usize).wrapping_sub(self.sample.as_ptr() as usize);
        // A case that swapped its sample for other data has read all that matters of it.
        let unread = match start.checked_add(rest.len()) {
            Some(end) if end <= self.sample.len() => Unread { start, end },
            _ => Unread {
                start: self.sample.len(),
                end: self.sample.len(),
            },
        };
        self.unread.set(unread);
    }
}

/// Runs a case on a sample: how it ended, unless it panicked, and what it left unread.
fn run(
    s: &mut impl FnMut(&mut Unstructured<'_>) -> Result<(), arbitrary::Error>,
    sample: &[u8],
) -> (Result<Result<(), arbitrary::Error>, Error>, Unread) {
    let unread = Cell::new(Unread {
        start: 0,
        end: sample.len(),
    });
    let result = try_catch(AssertUnwindSafe(|| {
        let mut reader = Reader {
            u: Unstructured::new(sample),
            sample,
            unread: &unread,
        };
        s(&mut reader.u)
    }));
    (result, unread.get())
}

const DIVISOR: usize = 1000;
const ADD_BYTES_COEFFS: [Saturating<usize>; 3] =
    [Saturating(100), Saturating(1000), Saturating(8000)];

/// The words that open a sample, where a test makes its first choices, such as which operation
/// to run. Each steps by its own irrational fraction of its range from one sample to the next,
/// the golden ratio and the square root of three, which covers the choices evenly where random
/// words would leave some out for a long time.
const HEAD_STEPS: [u32; 2] = [0x9E37_79B9, 0xBB67_AE85];
const HEAD_BYTES: usize = 4 * HEAD_STEPS.len();

/// Samples grow past this size only when a case reports that it ran out of data.
const MAX_BUF_SIZE: usize = 1 << 13;

/// One sample in this many is saturated from end to end, its head included.
const SATURATED: u64 = 8;

struct Sampler {
    rng: ChaCha8Rng,
    buf: Vec<u8>,
    count: i64,
    /// Whether this is the first sample of a search, when nothing is known of how much a case
    /// reads.
    first: bool,
    /// The length to extend the last sample to, if its case ran out of data. The case is run
    /// again on the same sample, with more to read.
    retry: Option<usize>,
    /// One more than the most that a case has read of a sample it did not finish, or 0 if every
    /// case has finished its sample. A case reads zeros past the end of its sample, so finishing
    /// one reveals nothing about how much it wanted.
    enough: usize,
    /// What the last case read.
    last: Vec<u8>,
    /// The words that open the next sample.
    head: [u32; 2],
    /// The number of samples drawn before the next one, in this branch and the ones before it.
    drawn: u64,
    /// Whether the last sample was saturated from end to end.
    saturated: bool,
}

impl Sampler {
    fn new_with_buf(branch: Branch, mut buf: Vec<u8>) -> Self {
        buf.clear();
        // The head carries on from where the branch before this one left it. It does not step
        // for a sample that is saturated over it.
        let drawn = branch.start();
        let steps = (drawn - drawn / SATURATED) as u32;
        let mut shared = branch.shared_rng();
        let head = HEAD_STEPS.map(|step| shared.next_u32().wrapping_add(step.wrapping_mul(steps)));
        Self {
            rng: branch.rng(),
            buf,
            count: branch.index.into(),
            first: branch.index == 0,
            retry: None,
            enough: branch.len as usize,
            last: Vec::new(),
            head,
            drawn,
            saturated: false,
        }
    }

    /// Opens the sample with the head.
    fn write_head(&mut self) {
        for (bytes, word) in self.buf.chunks_mut(4).zip(self.head) {
            bytes.copy_from_slice(&word.to_le_bytes()[..bytes.len()]);
        }
    }

    fn step_head(&mut self) {
        for (word, step) in self.head.iter_mut().zip(HEAD_STEPS) {
            *word = word.wrapping_add(step);
        }
    }

    /// Records how much of the last sample its case left unread.
    fn set_remaining(&mut self, remaining: usize) {
        let used = self.buf.len() - remaining;
        self.last.clear();
        self.last.extend_from_slice(&self.buf[..used]);
        if remaining > 0 {
            self.enough = self.enough.max(used + 1);
        } else if self.enough > 0 && self.buf.len() < MAX_BUF_SIZE {
            self.retry = Some(MAX_BUF_SIZE);
        }
    }

    /// Records that the last case failed for want of data.
    fn set_starved(&mut self) {
        self.retry = Some(if self.buf.len() < MAX_BUF_SIZE {
            MAX_BUF_SIZE
        } else {
            let size = Saturating(self.buf.len());
            let more = ADD_BYTES_COEFFS[0] * size * size
                + ADD_BYTES_COEFFS[1] * size
                + ADD_BYTES_COEFFS[2];
            self.buf.len() + more.0 / DIVISOR
        });
    }

    fn new(branch: Branch) -> Self {
        Self::new_with_buf(branch, Vec::with_capacity(1 << 16))
    }

    fn switch(&mut self, branch: Branch) {
        let buf = std::mem::take(&mut self.buf);
        *self = Self::new_with_buf(branch, buf)
    }

    /// Picks a stretch of the sample past its head, of a length spread evenly over orders of
    /// magnitude. It is empty if the sample has nothing past its head.
    fn stretch(&mut self) -> std::ops::Range<usize> {
        let Some(body) = self.buf.len().checked_sub(HEAD_BYTES + 1) else {
            return 0..0;
        };
        let max = (body + 1) >> (self.rng.next_u32() % ((body + 1).ilog2() + 1));
        let len = 1 + self.rng.next_u32() as usize % max;
        let start = HEAD_BYTES + self.rng.next_u32() as usize % (body + 2 - len);
        start..start + len
    }

    /// Copies onto a stretch from elsewhere in the sample, so that values that the two cover are
    /// equal. They are only if they line up, which they do if the copy moves them by a multiple
    /// of their size: it moves them by a multiple of a power of two.
    fn copy(&mut self, stretch: std::ops::Range<usize>) {
        let unit = 1 << (self.rng.next_u32() % 6);
        let first = stretch.start % unit;
        let Some(room) = self.buf.len().checked_sub(first + stretch.len()) else {
            return;
        };
        // Every place a multiple of the unit away, but for the stretch itself.
        let places = room / unit;
        if places == 0 {
            return;
        }
        let mut place = self.rng.next_u32() as usize % places;
        if first + place * unit >= stretch.start {
            place += 1;
        }
        let start = first + place * unit;
        self.buf
            .copy_within(start..start + stretch.len(), stretch.start);
    }

    /// Breaks a stretch into runs, and sets the bits of each run all to zero, all to one, or
    /// leaves them. A value that a run covers is the least or the most of its range, and a value
    /// that a run ends in is close to one of them.
    ///
    /// Half as often, a run has only the lowest bit of each of its bytes set, which is the bit
    /// that a yes or no is read from. Whatever asks whether to go on is told to, as in a run of
    /// ones, but the values in between still differ.
    fn saturate(&mut self, mut stretch: std::ops::Range<usize>) {
        if stretch.is_empty() {
            return;
        }
        // Runs are of any length up to twice that of the stretch, so that some cover all of it.
        let longest = 1 << (self.rng.next_u32() % (stretch.len().ilog2() + 2));
        // A run that the bytes before the stretch end in goes on into it.
        let mut kind = match stretch.start.checked_sub(1).map(|before| self.buf[before]) {
            Some(0x00) => 0,
            Some(0xFF) => 2,
            _ => self.rng.next_u32() % 6,
        };
        while !stretch.is_empty() {
            let run = 1 + self.rng.next_u32() as usize % longest;
            let run = stretch.start..stretch.end.min(stretch.start + run);
            stretch.start = run.end;
            match kind {
                0 | 1 => self.buf[run].fill(0x00),
                2 | 3 => self.buf[run].fill(0xFF),
                4 => self.buf[run].iter_mut().for_each(|byte| *byte |= 1),
                _ => {}
            }
            kind = self.rng.next_u32() % 6;
        }
    }

    /// The reason this isn't in an impl Iterator is because of lifetimes.
    fn next(&mut self) -> Option<&[u8]> {
        // A retry belongs to the sample it extends, so it does not count as one of the branch's.
        if let Some(len) = self.retry.take() {
            let kept = self.buf.len();
            self.buf.resize(len, 0);
            self.rng.fill_bytes(&mut self.buf[kept..]);
            // More of a saturated sample is saturated too. That is how a collection that goes on
            // for as long as its bytes say gets long.
            if self.saturated {
                self.saturate(kept..len);
            }
            return Some(self.buf.as_slice());
        }

        if self.count < 0 {
            return None;
        }
        self.count -= 1;

        let len = if self.enough > 0 {
            self.enough
        } else if std::mem::take(&mut self.first) {
            MAX_BUF_SIZE
        } else {
            // A test that reads whatever it is given takes the length as its size. Nothing says
            // which sizes matter, so spread them evenly over orders of magnitude, from 8 bytes up.
            let max = MAX_BUF_SIZE >> (self.rng.next_u32() % (MAX_BUF_SIZE.ilog2() - 2));
            self.rng.next_u32() as usize % (max + 1)
        };
        self.buf.resize(len, 0);
        self.rng.fill_bytes(&mut self.buf);
        self.write_head();
        // Half of the samples stay random. The others are edited, four times on average, to hold
        // what random bytes seldom do.
        if self.rng.next_u32() % 2 == 1 {
            loop {
                let stretch = self.stretch();
                if self.rng.next_u32() % 2 == 1 {
                    self.copy(stretch);
                } else {
                    self.saturate(stretch);
                }
                if self.rng.next_u32().is_multiple_of(4) {
                    break;
                }
            }
        }
        // The edits leave the head alone, so that it covers the first choices of a test. For
        // those to take the values at the ends of their range too, some samples are saturated
        // from end to end. They come at fixed places, so that the head can step past them.
        self.saturated = self.drawn % SATURATED == SATURATED - 1;
        if self.saturated {
            self.saturate(0..self.buf.len());
        } else {
            self.step_head();
        }
        self.drawn += 1;
        // A sample that starts with all that the last case read would repeat that case.
        while !self.last.is_empty() && self.buf.starts_with(&self.last) {
            self.rng.fill_bytes(&mut self.buf);
        }

        Some(self.buf.as_slice())
    }
}

enum SearchBound {
    Limit(u64),
    Time(Duration),
}

/// Configures and runs a fuzz test.
pub struct Builder {
    search_bound: SearchBound,
    min_iterations: u64,
    seed: Option<u64>,
    reproduce: Option<Branch>,
    input: Option<Input>,
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            search_bound: SearchBound::Time(Duration::from_secs(10)),
            min_iterations: 100,
            seed: None,
            reproduce: None,
            input: None,
        }
    }
}

impl Builder {
    /// Sets the RNG seed for deterministic fuzzing.
    ///
    /// The `MINIFUZZ_SEED` environment variable takes the place of this seed.
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Limits the fuzzer to run a fixed number of test cases.
    ///
    /// The `MINIFUZZ_SCALE` environment variable multiplies this limit.
    pub const fn with_search_limit(mut self, search_limit: u64) -> Self {
        if self.min_iterations > search_limit {
            self.min_iterations = search_limit;
        }
        self.search_bound = SearchBound::Limit(search_limit);
        self
    }

    /// Limits the fuzzer to run for a fixed duration.
    pub const fn with_search_time(mut self, duration: Duration) -> Self {
        self.search_bound = SearchBound::Time(duration);
        self
    }

    /// Sets the minimum number of iterations to run, even if the time limit is reached.
    pub const fn with_min_iterations(mut self, min_iterations: u64) -> Self {
        self.min_iterations = min_iterations;
        self
    }

    /// Reproduces a failure from its hex token (the `MINIFUZZ_BRANCH = ...` output).
    pub fn with_reproduce(mut self, hex: &str) -> Self {
        self.reproduce = Some(Branch::from_hex(hex));
        self
    }

    /// Runs only the case that reads this input (the `MINIFUZZ_INPUT = ...` output): hex after
    /// `0x`, or else the path of a file that holds the bytes.
    pub fn with_input(mut self, input: &str) -> Self {
        self.input = Some(Input::parse(input));
        self
    }

    /// Runs the fuzz test. Panics if a failure is found.
    pub fn test(
        self,
        mut s: impl FnMut(&mut arbitrary::Unstructured<'_>) -> Result<(), arbitrary::Error>,
    ) {
        if let Some(input) = self.input.or_else(Input::from_env) {
            let token = input.token();
            match run(&mut s, &input.0).0 {
                Err(e) => panic!("failure ({INPUT_ENV_VAR} = {token}):\n{e}"),
                Ok(Err(
                    e @ (arbitrary::Error::NotEnoughData | arbitrary::Error::IncorrectFormat),
                )) => eprintln!("input rejected: {e}"),
                Ok(Err(e)) => {
                    panic!("failure ({INPUT_ENV_VAR} = {token}) (while sampling):\n{e}")
                }
                Ok(Ok(())) => eprintln!("input passed"),
            }
            return;
        }
        let seed = env(SEED_ENV_VAR).map(|s| parse_seed(&s)).or(self.seed);
        let mut branch = match (self.reproduce, seed) {
            (Some(b), _) => b,
            (None, Some(seed)) => Branch::new(seed),
            (None, None) => {
                branch_from_env().unwrap_or_else(|| Branch::new(UnwrapErr(SysRng).next_u64()))
            }
        };
        let scale = env(SCALE_ENV_VAR).map_or(1, |s| parse_scale(&s));
        let mut sampler = Sampler::new(branch);
        let mut tries: u64 = 0;
        let deadline = match self.search_bound {
            SearchBound::Time(d) => Some(Instant::now() + d),
            SearchBound::Limit(_) => None,
        };
        let limit = match self.search_bound {
            SearchBound::Limit(l) => l.saturating_mul(scale),
            SearchBound::Time(_) => u64::MAX,
        };
        // A running case cannot be interrupted, so a deadline checked only
        // after a case completes can overshoot the budget by the duration of
        // one case. To keep the search time an approximate upper bound, stop
        // before starting a case that is unlikely to finish in the remaining
        // budget, using the longest case seen so far as the estimate. A case
        // that sets a new record can still overshoot.
        let mut longest_case = Duration::ZERO;
        'search: loop {
            while let Some(sample) = sampler.next() {
                let past_min = tries >= self.min_iterations;
                let past_limit =
                    tries >= limit || deadline.is_some_and(|d| Instant::now() + longest_case >= d);
                if past_min && past_limit {
                    break 'search;
                }
                let started = Instant::now();
                let (result, unread) = run(&mut s, sample);
                longest_case = longest_case.max(started.elapsed());
                match result {
                    Err(e) => {
                        let input = unread.input(sample).token();
                        panic!("failure ({INPUT_ENV_VAR} = {input}, {ENV_VAR} = {branch}):\n{e}")
                    }
                    Ok(Err(arbitrary::Error::NotEnoughData)) => {
                        sampler.set_starved();
                    }
                    Ok(Err(arbitrary::Error::IncorrectFormat)) => {
                        sampler.set_remaining(unread.len());
                    }
                    Ok(Err(e)) => {
                        let input = unread.input(sample).token();
                        panic!(
                            "failure ({INPUT_ENV_VAR} = {input}, {ENV_VAR} = {branch}) (while sampling):\n{e}"
                        )
                    }
                    Ok(Ok(())) => {
                        sampler.set_remaining(unread.len());
                        tries += 1;
                    }
                }
            }
            branch = branch.next(sampler.enough);
            sampler.switch(branch);
        }
        eprintln!("failed to find, final: {}", branch);
    }
}

/// Runs a fuzz test with default settings. See [`Builder`] for configuration options.
pub fn test(s: impl FnMut(&mut arbitrary::Unstructured<'_>) -> Result<(), arbitrary::Error>) {
    Builder::default().test(s)
}

#[cfg(test)]
mod tests {
    use crate::draw::Draw as _;
    use arbitrary::{Arbitrary, Unstructured};
    use rstest::rstest;
    use std::{
        collections::{HashSet, VecDeque},
        hash::Hash,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    const SEEDS: u64 = 32;

    /// Counts the seeds, out of [SEEDS], whose search makes `property` fail within `limit` cases.
    fn found(limit: u64, property: impl Fn(&mut Unstructured<'_>) -> arbitrary::Result<()>) -> u64 {
        (0..SEEDS)
            .filter(|&seed| {
                catch_unwind(AssertUnwindSafe(|| {
                    super::Builder::default()
                        .with_search_limit(limit)
                        .with_seed(seed)
                        .test(&property)
                }))
                .is_err()
            })
            .count() as u64
    }

    #[derive(Debug)]
    enum Plan {
        Leaf(u8),
        Branch(bool, Box<Self>),
    }

    impl Plan {
        fn generate(u: &mut Unstructured<'_>, depth: usize) -> arbitrary::Result<Self> {
            if depth == 0 {
                Ok(Self::Leaf(u.arbitrary()?))
            } else {
                let b: bool = u.arbitrary()?;
                let child = Self::generate(u, depth - 1)?;
                Ok(Self::Branch(b, Box::new(child)))
            }
        }

        fn follow_path(&self, path: &mut impl Iterator<Item = bool>) -> Option<u8> {
            match self {
                Self::Leaf(v) => Some(*v),
                Self::Branch(b, child) => {
                    if *b == path.next()? {
                        child.follow_path(path)
                    } else {
                        None
                    }
                }
            }
        }
    }

    #[rstest]
    #[should_panic]
    fn search_haystack(#[values(0, 1, 2, 4, 6, 8, 10)] depth: usize) {
        super::Builder::default()
            .with_search_limit(1_000_000)
            .with_seed(0)
            .test(|u| {
                let plan = Plan::generate(u, depth)?;
                let mut path = [true, false].into_iter().cycle();
                if let Some(leaf) = plan.follow_path(&mut path) {
                    assert_ne!(leaf, 77);
                }
                Ok(())
            });
    }

    /// A ring buffer whose head wraps one step late, checked against a model.
    ///
    /// Almost any long and varied run of pushes and pops fails, so random data finds this in a
    /// case or two: what is measured is how soon a test that draws a lot is given real data.
    #[rstest]
    fn search_ring(#[values(4, 16, 64)] capacity: usize) {
        let found = found(16, |u| {
            let (mut ring, mut head, mut len) = (vec![0u8; capacity], 0, 0);
            let mut model = VecDeque::new();
            for _ in 0..u.int_in_range(0..=8 * capacity)? {
                if u.arbitrary()? {
                    let value = u.arbitrary()?;
                    if len < capacity {
                        ring[(head + len) % capacity] = value;
                        len += 1;
                        model.push_back(value);
                    }
                } else {
                    let popped = (len > 0).then(|| {
                        let value = ring[head % capacity];
                        head = if head == capacity { 0 } else { head + 1 };
                        len -= 1;
                        value
                    });
                    assert_eq!(popped, model.pop_front());
                }
            }
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A vector that must not be too long, drawn as vectors usually are, an item at a time for as
    /// long as another byte says to go on.
    ///
    /// Random data makes it `len` long once in `2^len` cases: what is measured is whether a case
    /// that reads past the end of its sample is run again with more to read.
    #[rstest]
    fn search_vector(#[values(3, 6)] len: usize) {
        let found = found(1024, |u| {
            assert!(u.arbitrary::<Vec<u64>>()?.len() < len);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A set of keys with room for only so many, which leaves out whichever come after.
    ///
    /// The keys are drawn as a vector usually is, so random data draws 17 of them about once in
    /// 2^17 cases: what is measured is whether the items of a long collection differ from one
    /// another.
    #[rstest]
    fn search_set(#[values(4, 16)] room: usize) {
        let found = found(1024, |u| {
            let keys: Vec<u64> = u.arbitrary()?;
            let mut set = Vec::new();
            for key in &keys {
                if !set.contains(key) && set.len() < room {
                    set.push(*key);
                }
            }
            assert_eq!(set.len(), keys.iter().collect::<HashSet<_>>().len());
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A sum over a vector, taken a few items at a time, that drops a last item left on its own
    /// after two full steps or more.
    ///
    /// The vector is drawn as vectors usually are, so random data makes it long enough for a step
    /// of 8 about once in 2^17 cases: what is measured is how long the collections that a test
    /// draws get.
    #[rstest]
    fn search_sum(#[values(2, 4, 8)] step: usize) {
        let found = found(1024, |u| {
            let items: Vec<u32> = u.arbitrary()?;
            let steps = items.chunks_exact(step);
            let rest = steps.remainder();
            let mut sum: u64 = steps.flatten().map(|&item| u64::from(item)).sum();
            if items.len() < 2 * step || rest.len() != 1 {
                sum += rest.iter().map(|&item| u64::from(item)).sum::<u64>();
            }
            assert_eq!(sum, items.iter().map(|&item| u64::from(item)).sum());
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A set of intervals that merges those that overlap, but not those that only touch.
    ///
    /// It fails only when one interval ends where another starts, and random ends of 16 bits or
    /// more all but never agree: what is measured is how often two of the values that a test
    /// draws are equal.
    #[test]
    fn search_intervals() {
        fn intervals<T: for<'a> Arbitrary<'a> + Ord + Copy>(
            u: &mut Unstructured<'_>,
        ) -> arbitrary::Result<()> {
            let mut set: Vec<(T, T)> = Vec::new();
            for _ in 0..u.int_in_range(1..=8)? {
                let (a, b): (T, T) = u.arbitrary()?;
                let (mut start, mut end) = (a.min(b), a.max(b));
                if start == end {
                    continue;
                }
                set.retain(|&(s, e)| {
                    let apart = s >= end || start >= e;
                    if !apart {
                        start = start.min(s);
                        end = end.max(e);
                    }
                    apart
                });
                set.push((start, end));
                set.sort();
            }
            assert!(set.windows(2).all(|pair| pair[0].1 < pair[1].0));
            Ok(())
        }
        let found = [
            found(1024, intervals::<u8>),
            found(1024, intervals::<u16>),
            found(1024, intervals::<u32>),
            found(1024, intervals::<u64>),
        ];
        assert!(
            found.iter().all(|&found| found >= SEEDS * 3 / 4),
            "found with {found:?} of {SEEDS} seeds"
        );
    }

    /// An addition of four limbs that drops the carry out of adding the carry in.
    ///
    /// It fails only when two limbs sum to the most a limb holds while a carry comes in, which
    /// random limbs of 16 bits or more all but never do: what is measured is how often the values
    /// that a test draws sit at the ends of their range.
    #[test]
    fn search_carry() {
        fn carry<T: for<'a> Arbitrary<'a> + Into<u128> + Copy>(
            u: &mut Unstructured<'_>,
        ) -> arbitrary::Result<()> {
            let bits = 8 * size_of::<T>();
            let (a, b): ([T; 4], [T; 4]) = u.arbitrary()?;
            let sum = |lossy| {
                let mut carry = 0;
                std::array::from_fn::<u128, 4, _>(|i| {
                    let sum = a[i].into() + b[i].into();
                    let limb = sum + carry;
                    carry = if lossy { sum } else { limb } >> bits;
                    limb & ((1 << bits) - 1)
                })
            };
            assert_eq!(sum(true), sum(false));
            Ok(())
        }
        let found = [
            found(1024, carry::<u8>),
            found(1024, carry::<u16>),
            found(1024, carry::<u32>),
            found(1024, carry::<u64>),
        ];
        assert!(
            found.iter().all(|&found| found >= SEEDS * 3 / 4),
            "found with {found:?} of {SEEDS} seeds"
        );
    }

    /// A value that must not be the highest of its range, which does not span a power of two.
    ///
    /// No run of bits makes `int_in_range` draw 65000 of `0..=65000`, and random bytes do once
    /// in 65001 cases: what is measured is how often a value is the highest of its range.
    #[test]
    fn search_range_top() {
        let found = found(64, |u| {
            let _operation = u.int(0..=2u8)?;
            assert_ne!(u.int(0..=65000u32)?, 65000);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A signed value that must have an absolute value, which the lowest does not.
    ///
    /// What is measured is how often a value is the lowest of its range.
    #[test]
    fn search_signed_min() {
        let found = found(64, |u| {
            for _ in 0..4 {
                assert!(u.int(i64::MIN..=i64::MAX)?.checked_abs().is_some());
            }
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A length that must not be one of the sizes at which code goes another way.
    ///
    /// Random data draws 119 of `0..=1024` once in 1025 cases: what is measured is how soon a
    /// value is one that its test says matters.
    #[test]
    fn search_marks() {
        let found = found(16, |u| {
            let _operation = u.choice(3)?;
            assert_ne!(u.int_at(0..=1024usize, &[55, 64, 72, 119, 120])?, 119);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A buffer that must not be read at its last position when it is as long as it gets.
    ///
    /// Random data makes the buffer that long about once in 10 cases and reads the last
    /// position about as often: what is measured is whether two values that depend on each
    /// other are both at an end.
    #[test]
    fn search_last_index() {
        let found = found(64, |u| {
            let len = u.int(1..=1000usize)?;
            let at = u.index(len)?;
            assert_ne!((len, at), (1000, 999));
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A buffer that must not be split to leave one item in its second part.
    #[test]
    fn search_split() {
        let found = found(16, |u| {
            let len = u.int(2..=1000usize)?;
            assert_ne!(u.split(len)? + 1, len);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A map that marks a removed key instead of forgetting it, and still finds it afterwards.
    ///
    /// It fails once a key is put in, removed and looked up, and random keys never recur: what
    /// is measured is whether the keys of a sequence of operations do.
    #[test]
    fn search_recurring_keys() {
        let found = found(64, |u| {
            let mut keys: Vec<[u8; 32]> = Vec::new();
            let mut map: Vec<([u8; 32], bool)> = Vec::new();
            let mut model = HashSet::new();
            for _ in 0..u.int(0..=16usize)? {
                let key = u.recur(&keys, |u| u.arbitrary())?;
                keys.push(key);
                let entry = map.iter_mut().find(|entry| entry.0 == key);
                match u.choice(3)? {
                    0 => {
                        match entry {
                            Some(entry) => entry.1 = false,
                            None => map.push((key, false)),
                        }
                        model.insert(key);
                    }
                    1 => {
                        if let Some(entry) = entry {
                            entry.1 = true;
                        }
                        model.remove(&key);
                    }
                    _ => assert_eq!(entry.is_some(), model.contains(&key)),
                }
            }
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A checksum that must not be fooled: it is the same for any message whose bytes are all
    /// the same as for the empty one.
    #[test]
    fn search_shaped_bytes() {
        let found = found(16, |u| {
            let message = u.shaped_bytes(32)?;
            let checksum = message
                .windows(2)
                .fold(0u8, |sum, pair| sum | (pair[0] ^ pair[1]));
            assert!(checksum != 0 || message[0] == 0 || message[0] == u8::MAX);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// A batch of which all items but one must not be the same.
    #[test]
    fn search_items() {
        let found = found(16, |u| {
            let batch = u.items(8, |u| u.arbitrary::<u64>())?;
            let same = batch.iter().filter(|&&item| item == batch[0]).count();
            assert!(same != 1 && same != 7);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    #[derive(Arbitrary, Debug, PartialEq)]
    struct Angle(u32);

    impl crate::draw::Landmarks for Angle {
        fn landmarks() -> Vec<Self> {
            (0..8).map(|eighth| Self(eighth << 29)).collect()
        }
    }

    /// An angle that must not be three quarters of a turn, which is one of its landmarks.
    #[test]
    fn search_special() {
        let found = found(16, |u| {
            assert_ne!(u.special::<Angle>()?, Angle(6 << 29));
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// One byte of those a test draws has to take one value: the first of a kilobyte, one in the
    /// middle, or the last.
    ///
    /// Random data finds this within 1024 cases 49 times in 50: what is measured is whether what a
    /// case reads varies from case to case all the way to its end.
    #[rstest]
    fn search_needle(#[values(0, 512, 1023)] offset: usize) {
        let found = found(1024, |u| {
            assert_ne!(u.bytes(1024)?[offset], 42);
            Ok(())
        });
        assert!(
            found >= SEEDS * 3 / 4,
            "found with {found} of {SEEDS} seeds"
        );
    }

    /// The operations of a plan, chosen alone or behind another choice, all have to be run.
    ///
    /// Random data takes about `n ln n` cases to have made each of `n` choices, and many more
    /// with one seed or another: what is measured is how evenly the first choices that a test
    /// makes are covered.
    #[test]
    fn covers_choices() {
        #[derive(Arbitrary, PartialEq, Eq, Hash)]
        enum Operation {
            A,
            B,
            C,
            D,
            E,
            F,
            G,
        }
        #[derive(Arbitrary, PartialEq, Eq, Hash)]
        enum Plan {
            A(Operation),
            B(Operation),
            C(Operation),
            D(Operation),
            E(Operation),
        }
        fn seen<T: for<'a> Arbitrary<'a> + Eq + Hash>(seed: u64, limit: u64) -> usize {
            let mut seen = HashSet::new();
            super::Builder::default()
                .with_search_limit(limit)
                .with_seed(seed)
                .test(|u| {
                    seen.insert(u.arbitrary::<T>()?);
                    Ok(())
                });
            seen.len()
        }
        for seed in 0..SEEDS {
            assert_eq!(seen::<Operation>(seed, 3 * 7), 7);
            assert_eq!(seen::<Plan>(seed, 4 * 35), 35);
        }
    }

    /// What a failure says to tell where it can be found again, under a name.
    fn token<'a>(failure: &'a str, name: &str) -> &'a str {
        let (_, rest) = failure.split_once(name).unwrap();
        let rest = rest.strip_prefix(" = ").unwrap();
        rest.split([',', ')']).next().unwrap()
    }

    /// What a search for `property` fails with.
    fn failure(
        builder: super::Builder,
        property: impl Fn(&mut Unstructured<'_>) -> arbitrary::Result<()>,
    ) -> String {
        let panic = catch_unwind(AssertUnwindSafe(|| {
            builder.with_search_limit(10_000).test(&property)
        }))
        .unwrap_err();
        *panic.downcast::<String>().unwrap()
    }

    /// Finds a failure of `property`, and requires the input it reports to fail in the same way
    /// when run on its own. Returns that input.
    fn replays(property: impl Fn(&mut Unstructured<'_>) -> arbitrary::Result<()>) -> Vec<u8> {
        let found = failure(super::Builder::default().with_seed(0), &property);
        let input = token(&found, "MINIFUZZ_INPUT");
        let replayed = failure(super::Builder::default().with_input(input), &property);
        assert_eq!(
            replayed.split_once('\n').unwrap().1,
            found.split_once('\n').unwrap().1
        );
        let bytes = super::Input::parse(input).0;
        if !input.starts_with("0x") {
            std::fs::remove_file(input).unwrap();
        }
        bytes
    }

    #[test]
    fn replay_input() {
        let input = replays(|u| {
            let (a, b): (u8, u16) = u.arbitrary()?;
            assert!(u16::from(a) > b, "{a} {b}");
            Ok(())
        });
        assert_eq!(input.len(), 3);
    }

    /// A case that draws more items than its sample holds reads zeros for the rest.
    #[test]
    fn replay_input_read_past_its_end() {
        replays(|u| {
            let items: Vec<u64> = u.arbitrary()?;
            assert!(items.len() < 6, "{items:?}");
            Ok(())
        });
    }

    /// A length is read from the back of a sample, so where the back is matters to the case.
    #[test]
    fn replay_input_read_from_the_back() {
        replays(|u| {
            let bytes: &[u8] = u.arbitrary()?;
            assert!(bytes.len() < 64, "{bytes:?}");
            Ok(())
        });
    }

    #[test]
    fn replay_input_too_long_to_print() {
        let input = replays(|u| {
            let bytes = u.bytes(1024)?;
            assert_ne!(bytes[1023], 42, "{bytes:?}");
            Ok(())
        });
        assert_eq!(input.len(), 1024);
    }

    #[test]
    fn replay_input_that_passes() {
        let mut calls = 0;
        super::Builder::default().with_input("0x2a").test(|u| {
            calls += 1;
            assert_eq!(u.arbitrary::<u8>()?, 42);
            Ok(())
        });
        assert_eq!(calls, 1);
    }

    #[test]
    fn parse_seed() {
        assert_eq!(super::parse_seed("42"), 42);
        assert_eq!(super::parse_seed(" 0x2a\n"), 42);
        assert_eq!(super::parse_seed("0xffffffffffffffff"), u64::MAX);
        assert_ne!(super::parse_seed("random"), super::parse_seed("random"));
    }

    #[test]
    #[should_panic(expected = "invalid MINIFUZZ_SEED")]
    fn parse_seed_invalid() {
        super::parse_seed("seed");
    }

    #[test]
    fn parse_scale() {
        assert_eq!(super::parse_scale("8"), 8);
    }

    #[test]
    #[should_panic(expected = "invalid MINIFUZZ_SCALE")]
    fn parse_scale_invalid() {
        super::parse_scale("0.5");
    }

    #[test]
    fn reproduce_failure() {
        let property = |u: &mut Unstructured<'_>| {
            let v: u8 = u.arbitrary()?;
            assert_ne!(v, 42);
            Ok(())
        };
        let found = failure(super::Builder::default().with_seed(0), property);
        let branch = token(&found, "MINIFUZZ_BRANCH");
        assert_eq!(
            failure(super::Builder::default().with_reproduce(branch), property),
            found
        );
    }

    #[test]
    #[should_panic(expected = "<not displayable>")]
    fn panic_non_displayable() {
        struct NonDisplayable;
        super::Builder::default()
            .with_search_limit(1)
            .with_seed(0)
            .test(|_u| {
                std::panic::panic_any(NonDisplayable);
            });
    }

    #[test]
    fn search_limit_reduces_min_iterations() {
        let mut calls = 0u64;
        super::Builder::default()
            .with_min_iterations(1000)
            .with_search_limit(1)
            .with_seed(0)
            .test(|_u| {
                calls += 1;
                Ok(())
            });
        assert_eq!(calls, 1);
    }

    #[test]
    fn incorrect_format_does_not_count_as_try() {
        let mut calls = 0u64;
        super::Builder::default()
            .with_search_limit(1)
            .with_seed(0)
            .test(|_u| {
                calls += 1;
                if calls == 1 {
                    Err(arbitrary::Error::IncorrectFormat)
                } else {
                    Ok(())
                }
            });
        assert_eq!(calls, 2);
    }

    #[test]
    #[should_panic(expected = "MINIFUZZ_BRANCH = 0x")]
    fn min_iterations_overrides_search_time() {
        super::Builder::default()
            .with_search_time(std::time::Duration::ZERO)
            .with_min_iterations(1000)
            .with_seed(0)
            .test(|u| {
                let v: u8 = u.arbitrary()?;
                assert_ne!(v, 42);
                Ok(())
            });
    }
}
