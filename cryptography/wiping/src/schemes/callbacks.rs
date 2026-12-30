//! Generators and buffers that a caller passes to a scheme, and the stack that a call leaves them.
//!
//! A scrub covers a callback only down to where the scrub ends:
//!
//! ```text
//!     high   call
//!            frames of the scheme      above and inside the scrub
//!            callback starts here  --+
//!            its frames              |  must be at least the documented allowance
//!     low    scrub ends here       --+
//! ```
//!
//! A [Site] measures both ends. It then runs the call with a callback that leaves secrets all the
//! way down to the end of the scrub, and with one that goes a little further.

use crate::scan::{PASSES, Public, Secret, Setup, Stack, WINDOW, below, stack};
use bytes::{Buf, BufMut, buf::UninitSlice};
use commonware_cryptography::secret::GENERATOR_STACK;
use rand_core::{Infallible, TryCryptoRng, TryRng};
use std::{
    hint::black_box,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};
use zeroize::optimization_barrier;

/// Implements the traits of a generator whose method `fill` produces the output.
macro_rules! generator {
    ($generator:ty) => {
        impl TryRng for $generator {
            type Error = Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                rand_core::utils::next_word_via_fill(self)
            }

            fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                rand_core::utils::next_word_via_fill(self)
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
                self.fill(dest);
                Ok(())
            }
        }

        impl TryCryptoRng for $generator {}
    };
}

/// A random number generator that returns the secret, over and over.
pub struct Replay<'a>(&'a Secret, usize);

impl<'a> Replay<'a> {
    pub const fn new(secret: &'a Secret) -> Self {
        Self(secret, 0)
    }

    /// Leaves a copy of the secret on the stack, as a generator that computes its output does.
    #[inline(never)]
    fn fill(&mut self, dest: &mut [u8]) {
        let output = *self.0;
        optimization_barrier(&output);
        for byte in dest {
            *byte = output[self.1 % output.len()];
            self.1 += 1;
        }
    }
}

generator!(Replay<'_>);

/// A buffer that leaves a copy of what it receives on the stack, as one that encrypts does.
pub struct Copies<'a>(pub &'a mut [u8]);

// SAFETY: every method forwards to the slice.
unsafe impl BufMut for Copies<'_> {
    fn remaining_mut(&self) -> usize {
        self.0.remaining_mut()
    }

    unsafe fn advance_mut(&mut self, count: usize) {
        // SAFETY: the caller upholds the same contract.
        unsafe { self.0.advance_mut(count) }
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        self.0.chunk_mut()
    }

    #[inline(never)]
    fn put_slice(&mut self, bytes: &[u8]) {
        let copy: [u8; 32] = bytes.try_into().unwrap();
        optimization_barrier(&copy);
        self.0.put_slice(&copy);
    }
}

/// Which callback leaves secrets on the stack, and how the call goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    /// None does. The call succeeds.
    Nothing,
    /// The method that produces or takes bytes. The call then ends at once, before later work
    /// overwrites the copies.
    Method,
    /// The destructor of a generator, after the call succeeded.
    Destructor,
    /// The destructor of a generator whose method unwound.
    DestructorAfterUnwind,
    /// The destructor of a generator, which then unwinds itself.
    DestructorUnwinds,
}

/// Where a call runs its callbacks, relative to a frame that every call of a [Site] shares.
#[derive(Default)]
struct Probe {
    /// Address of the shared frame.
    base: AtomicUsize,
    /// How far below the base the lowest callback starts.
    start: AtomicUsize,
    /// How far below the base a callback leaves secrets.
    end: AtomicUsize,
}

/// What a callback works on. A case keeps it alive for as long as the call runs.
pub struct State {
    secret: Secret,
    action: Action,
    probe: Arc<Probe>,
}

/// Returns an address in the frame of the caller.
#[inline(always)]
fn here() -> usize {
    let local = 0u8;
    optimization_barrier(&local);
    &raw const local as usize
}

/// Overwrites the stack with copies of `secret`, from this frame down to the address `end`.
fn paint(secret: &Secret, end: usize) {
    /// `AREA` must reach past the end of the scrub. Its lower part stays as it is.
    #[inline(never)]
    fn copies<const AREA: usize>(secret: &Secret, end: usize) {
        let mut area = MaybeUninit::<[u8; AREA]>::uninit();
        let start = area.as_mut_ptr().cast::<u8>();
        assert!((start as usize) <= end && end < start as usize + AREA);
        for at in end - start as usize..AREA {
            // SAFETY: the offset is inside the area.
            unsafe { start.add(at).write(secret[at % secret.len()]) };
        }
        optimization_barrier(&area);
    }

    if here() - end < 192 << 10 {
        copies::<{ 192 << 10 }>(secret, end);
    } else {
        copies::<{ 704 << 10 }>(secret, end);
    }
}

impl State {
    /// Runs at the start of every callback.
    #[inline(always)]
    fn enter(&self) {
        let start = self.probe.base.load(Relaxed) - here();
        self.probe.start.fetch_max(start, Relaxed);
    }

    /// Leaves copies of `secret` if one of `actions` is in effect, and returns whether it is.
    #[inline(always)]
    fn leave(&self, actions: &[Action], secret: &Secret) -> bool {
        let leaves = actions.contains(&self.action);
        if leaves {
            let probe = &self.probe;
            paint(secret, probe.base.load(Relaxed) - probe.end.load(Relaxed));
        }
        leaves
    }
}

/// A random number generator that keeps the block of output that it computed last.
pub struct Generator {
    state: *const State,
    block: Secret,
}

impl Generator {
    pub const fn new(state: &State) -> Self {
        Self {
            state,
            block: [0; 64],
        }
    }

    #[inline(never)]
    fn fill(&mut self, dest: &mut [u8]) {
        // SAFETY: the case keeps the state alive for as long as the call runs.
        let state = unsafe { &*self.state };
        state.enter();
        self.block = state.secret;
        dest.copy_from_slice(&self.block[..dest.len()]);
        let leaves = state.leave(&[Action::Method], &self.block);

        // A panic hook would run on the scanned stack, so unwind without one.
        if leaves || state.action == Action::DestructorAfterUnwind {
            resume_unwind(Box::new(()));
        }
    }
}

generator!(Generator);

impl Drop for Generator {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the case keeps the state alive for as long as the call runs.
        let state = unsafe { &*self.state };
        state.enter();
        let actions = [
            Action::Destructor,
            Action::DestructorAfterUnwind,
            Action::DestructorUnwinds,
        ];
        state.leave(&actions, &self.block);

        // A generator can clear its own storage and still leave copies on the stack.
        if actions.contains(&state.action) {
            self.block = [0; 64];
            optimization_barrier(&self.block);
        }
        if state.action == Action::DestructorUnwinds {
            resume_unwind(Box::new(()));
        }
    }
}

/// A buffer that receives bytes.
pub struct Sink<'a> {
    pub state: &'a State,
    pub bytes: &'a mut [u8],
}

// SAFETY: every method forwards to the slice.
unsafe impl BufMut for Sink<'_> {
    #[inline(never)]
    fn remaining_mut(&self) -> usize {
        self.state.enter();
        self.bytes.remaining_mut()
    }

    unsafe fn advance_mut(&mut self, count: usize) {
        // SAFETY: the caller upholds the same contract.
        unsafe { self.bytes.advance_mut(count) }
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        self.bytes.chunk_mut()
    }

    #[inline(never)]
    fn put_slice(&mut self, bytes: &[u8]) {
        self.state.enter();
        self.bytes.put_slice(bytes);
        self.state.leave(&[Action::Method], &self.state.secret);
    }
}

/// A buffer that returns the secret.
pub struct Source<'a> {
    pub state: &'a State,
    pub read: usize,
}

impl Buf for Source<'_> {
    /// Reports an empty buffer after it left copies, so that decoding fails before other work.
    #[inline(never)]
    fn remaining(&self) -> usize {
        self.state.enter();
        if self.state.leave(&[Action::Method], &self.state.secret) {
            0
        } else {
            self.state.secret.len() - self.read
        }
    }

    #[inline(never)]
    fn chunk(&self) -> &[u8] {
        self.state.enter();
        &self.state.secret[self.read..]
    }

    #[inline(never)]
    fn advance(&mut self, count: usize) {
        self.state.enter();
        self.read += count;
    }
}

impl commonware_codec::Buf for Source<'_> {}

/// Prepares a call for a secret and a [State] that its callbacks use.
type Prepare = Arc<dyn Fn(&Secret, State) -> Box<dyn FnMut()> + Send + Sync>;

/// A call that uses a callback.
pub struct Site {
    subject: &'static str,
    call: &'static str,
    /// Stack that the call promises to its callback.
    allowance: usize,
    /// Whether the callback is a generator, which the call owns.
    owns: bool,
    prepare: Prepare,
    public: Arc<Public>,
}

impl Site {
    /// Creates a call on a state of type `T`.
    pub fn new<T: 'static, O: 'static>(
        subject: &'static str,
        call: &'static str,
        allowance: usize,
        setup: fn(&Secret) -> T,
        operation: fn(&mut T, &State) -> O,
        public: Arc<Public>,
    ) -> Self {
        let owns = allowance == GENERATOR_STACK;
        let prepare: Prepare = Arc::new(move |secret, state| {
            let mut on = Box::new(setup(secret));
            let state = Box::new(state);
            let unwinds = match state.action {
                Action::Nothing | Action::Destructor => false,
                Action::Method => owns,
                Action::DestructorAfterUnwind | Action::DestructorUnwinds => true,
            };
            Box::new(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    // The frames that run after an unwind reuse this room first.
                    below::<{ 4 << 10 }, _>(|| {
                        state.probe.base.store(here(), Relaxed);
                        black_box(&mut operation(&mut on, &state));
                    });
                }));
                assert_eq!(result.is_err(), unwinds);
            })
        });
        Self {
            subject,
            call,
            allowance,
            owns,
            prepare,
            public,
        }
    }

    /// Runs the call for every secret.
    fn run(&self, passes: usize, action: Action, probe: &Arc<Probe>) -> Stack {
        let (prepare, probe) = (self.prepare.clone(), probe.clone());
        let setup: Setup = Box::new(move |secret| {
            let state = State {
                secret: *secret,
                action,
                probe: probe.clone(),
            };
            prepare(secret, state)
        });
        stack(passes, &setup, WINDOW, Some(&self.public))
    }

    /// Checks that a callback has its allowance, that nothing it leaves above the end of the scrub
    /// remains, and that the end is where this measured it. Returns what is wrong.
    pub fn check(&self) -> Vec<String> {
        let name = format!("{} {}", self.subject, self.call);
        let probe = Arc::new(Probe::default());

        // The scrub reaches further down than anything else in a call that succeeds.
        let found = self.run(1, Action::Nothing, &probe);
        let end = found.least - (found.top - probe.base.load(Relaxed));
        let start = probe.start.load(Relaxed);
        println!(
            "{name}: the scrub clears {} bytes below a callback, which may use {}",
            end - start,
            self.allowance
        );
        let mut failures = Vec::new();
        if start + self.allowance > end {
            failures.push(format!(
                "{name}: the scrub ends {} bytes above the allowance",
                start + self.allowance - end
            ));
        }

        let actions = if self.owns {
            &[
                Action::Nothing,
                Action::Method,
                Action::Destructor,
                Action::DestructorAfterUnwind,
                Action::DestructorUnwinds,
            ][..]
        } else {
            &[Action::Method]
        };
        for &action in actions {
            probe.end.store(end, Relaxed);
            let bytes = self.run(PASSES, action, &probe).residue.len();
            if bytes > 0 {
                failures.push(format!("{name}: {action:?} leaves {bytes} secret bytes"));
            }

            // Without this, a wrong measurement could make the check above pass.
            probe.end.store(end + BEYOND, Relaxed);
            if action != Action::Nothing
                && self.run(PASSES, action, &probe).residue.len() < BEYOND / 2
            {
                failures.push(format!("{name}: {action:?} leaves nothing below the scrub"));
            }
        }
        failures
    }
}

/// How far below the scrub a callback leaves secrets to show where the scrub ends.
const BEYOND: usize = size_of::<Secret>();
