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
//! On failure, the output includes a hex token like `MINIFUZZ_BRANCH = 0x...`.
//! Use `with_reproduce` to replay that exact failure:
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

use arbitrary::Unstructured;
use commonware_formatting::from_hex;
use rand::rngs::SysRng;
use rand_chacha::ChaCha8Rng;
use rand_core::{Rng as _, SeedableRng, UnwrapErr};
use std::{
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

const ENV_VAR: &str = "MINIFUZZ_BRANCH";

fn branch_from_env() -> Option<Branch> {
    std::env::var(ENV_VAR)
        .ok()
        .and_then(|s| Branch::try_from_hex(&s))
}

use std::num::Saturating;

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
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            search_bound: SearchBound::Time(Duration::from_secs(10)),
            min_iterations: 100,
            seed: None,
            reproduce: None,
        }
    }
}

impl Builder {
    /// Sets the RNG seed for deterministic fuzzing.
    pub const fn with_seed(self, seed: u64) -> Self {
        Self {
            seed: Some(seed),
            ..self
        }
    }

    /// Limits the fuzzer to run a fixed number of test cases.
    pub const fn with_search_limit(self, search_limit: u64) -> Self {
        let min_iterations = if self.min_iterations > search_limit {
            search_limit
        } else {
            self.min_iterations
        };
        Self {
            search_bound: SearchBound::Limit(search_limit),
            min_iterations,
            ..self
        }
    }

    /// Limits the fuzzer to run for a fixed duration.
    pub const fn with_search_time(self, duration: Duration) -> Self {
        Self {
            search_bound: SearchBound::Time(duration),
            ..self
        }
    }

    /// Sets the minimum number of iterations to run, even if the time limit is reached.
    pub const fn with_min_iterations(self, min_iterations: u64) -> Self {
        Self {
            min_iterations,
            ..self
        }
    }

    /// Reproduces a failure from its hex token (the `MINIFUZZ_BRANCH = ...` output).
    pub fn with_reproduce(self, hex: &str) -> Self {
        Self {
            reproduce: Some(Branch::from_hex(hex)),
            ..self
        }
    }

    /// Runs the fuzz test. Panics if a failure is found.
    pub fn test(
        self,
        mut s: impl FnMut(&mut arbitrary::Unstructured<'_>) -> Result<(), arbitrary::Error>,
    ) {
        let mut branch = match (self.reproduce, self.seed) {
            (Some(b), _) => b,
            (None, Some(seed)) => Branch::new(seed),
            (None, None) => {
                branch_from_env().unwrap_or_else(|| Branch::new(UnwrapErr(SysRng).next_u64()))
            }
        };
        let mut sampler = Sampler::new(branch);
        let mut tries: u64 = 0;
        let deadline = match self.search_bound {
            SearchBound::Time(d) => Some(Instant::now() + d),
            SearchBound::Limit(_) => None,
        };
        let limit = match self.search_bound {
            SearchBound::Limit(l) => l,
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
                let result = try_catch(AssertUnwindSafe(|| {
                    let mut u = Unstructured::new(sample);
                    let res = s(&mut u);
                    (res, u.len())
                }));
                longest_case = longest_case.max(started.elapsed());
                match result {
                    Err(e) => {
                        panic!("failure ({ENV_VAR} = {branch}):\n{e}")
                    }
                    Ok((Err(arbitrary::Error::NotEnoughData), _)) => {
                        sampler.set_starved();
                    }
                    Ok((Err(arbitrary::Error::IncorrectFormat), remaining)) => {
                        sampler.set_remaining(remaining);
                    }
                    Ok((Err(e), _)) => {
                        panic!("failure ({ENV_VAR} = {branch}) (while sampling):\n{e}")
                    }
                    Ok((Ok(()), remaining)) => {
                        sampler.set_remaining(remaining);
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

    #[test]
    fn reproduce_failure() {
        let failure = |builder: super::Builder| {
            let panic = catch_unwind(|| {
                builder.with_search_limit(10_000).test(|u| {
                    let v: u8 = u.arbitrary()?;
                    assert_ne!(v, 42);
                    Ok(())
                })
            })
            .unwrap_err();
            *panic.downcast::<String>().unwrap()
        };
        let found = failure(super::Builder::default().with_seed(0));
        let (_, token) = found.split_once("MINIFUZZ_BRANCH = ").unwrap();
        let (token, _) = token.split_once(')').unwrap();
        assert_eq!(
            failure(super::Builder::default().with_reproduce(token)),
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
