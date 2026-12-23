//! Compares what an operation leaves in memory for different secrets.

use std::{fs::File, io, os::unix::fs::FileExt as _, sync::mpsc, thread};
use zeroize::optimization_barrier;

/// The secret of one run.
pub type Secret = [u8; 64];

/// Prepares one call for a secret. The stack scan covers only the call.
pub type Setup = Box<dyn Fn(&Secret) -> Box<dyn FnMut()> + Sync>;

/// Number of secrets that a scan compares.
const SECRETS: usize = 8;

/// Number of passes over the secrets before a check reports a byte.
///
/// Every pass uses another order, so an address that varies between runs does not look like a
/// function of the secret.
pub const PASSES: usize = 6;

/// Bytes of stack that a scan reads below the call.
const WINDOW: usize = 256 << 10;

/// Stack between the call and the frames that the thread uses after it.
const MARGIN: usize = 64 << 10;

/// Marks stack that the call did not touch.
const UNTOUCHED: u8 = 0xa5;

/// Returns secret number `index`, whose bytes do not repeat from one secret to the next.
fn secret(index: usize) -> Secret {
    let mut bytes = stream(index as u64 + 1);
    std::array::from_fn(|_| bytes.next().unwrap())
}

/// Returns a stream of bytes that depends on `seed` and has no short period.
///
/// With a repeating message, a value such as the difference of two blocks would be zero for every
/// secret.
pub fn stream(seed: u64) -> impl Iterator<Item = u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
    })
}

/// Returns the positions whose byte depends on the secret.
///
/// `run` returns what one call leaves behind. A byte depends on the secret if it differs between
/// secrets and every one of `passes` passes gives the same byte for the same secret.
pub fn differing(passes: usize, mut run: impl FnMut(&Secret) -> Vec<u8>) -> Vec<usize> {
    let mut pass = |number: usize| {
        let mut order: [usize; SECRETS] = std::array::from_fn(|index| index);
        order.sort_by_key(|index| secret(SECRETS * (number + 1) + index));
        let mut runs = [const { Vec::new() }; SECRETS];
        for index in order {
            runs[index] = run(&secret(index));
        }
        runs
    };
    let bytes = |runs: &[Vec<u8>; SECRETS], at: usize| {
        std::array::from_fn::<_, SECRETS, _>(|index| runs[index].get(at).copied())
    };

    // The first call can initialize state that later calls only read.
    pass(0);

    // Start with every byte that varies, then drop those that another pass does not repeat.
    let first = pass(0);
    let len = first.iter().map(Vec::len).max().unwrap();
    let mut positions: Vec<_> = (0..len)
        .filter(|&at| bytes(&first, at) != [bytes(&first, at)[0]; SECRETS])
        .collect();
    for number in 1..passes {
        if positions.is_empty() {
            break;
        }
        let runs = pass(number);
        positions.retain(|&at| bytes(&runs, at) == bytes(&first, at));
    }
    positions
}

/// Reads memory of this process through the kernel.
///
/// Dead stack and freed blocks hold no Rust value, so a reference to them would not be sound.
pub fn read(address: usize, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    File::open("/proc/self/mem")?.read_exact_at(&mut bytes, address as u64)?;
    Ok(bytes)
}

/// What a call left on its stack.
#[derive(Clone, Debug)]
pub struct Stack {
    /// How far below the call each byte that depends on the secret lies.
    pub residue: Vec<usize>,
    /// How far below the call the deepest touched byte lies, in the run that touched the least.
    pub least: usize,
    /// How far below the call the deepest touched byte lies, in the run that touched the most.
    pub most: usize,
}

/// Scans the stack below a call.
///
/// ```text
///     high   call        returns before the scan
///            margin      keeps the later frames of the thread off the window
///     top -> operation   its frames, then its scrub
///     low    untouched
/// ```
///
/// One thread makes every call, so that the same frame has the same address each time. It waits while
/// this thread reads its stack.
pub fn stack(passes: usize, setup: &Setup) -> Stack {
    let (mut least, mut most) = (WINDOW, 0);
    let residue = thread::scope(|scope| {
        let (start, secrets) = mpsc::channel::<Secret>();
        let (called, tops) = mpsc::channel();
        let (finish, finished) = mpsc::channel::<()>();
        thread::Builder::new()
            .stack_size(WINDOW + (2 << 20))
            .spawn_scoped(scope, move || {
                for secret in secrets {
                    let mut operation = setup(&secret);
                    called.send(call(&mut *operation)).unwrap();
                    finished.recv().unwrap();
                }
            })
            .unwrap();
        differing(passes, |secret| {
            start.send(*secret).unwrap();
            let window = read(tops.recv().unwrap() - WINDOW, WINDOW).unwrap();
            finish.send(()).unwrap();
            let deepest = window.iter().position(|&byte| byte != UNTOUCHED);
            let depth = deepest.map_or(0, |at| WINDOW - at);
            least = least.min(depth);
            most = most.max(depth);
            window
        })
    });
    Stack {
        residue: residue.into_iter().map(|at| WINDOW - at).collect(),
        least,
        most,
    }
}

/// Runs `operation` on a marked stack and returns the address that its frames lie below.
#[inline(never)]
fn call(operation: &mut dyn FnMut()) -> usize {
    let margin = [0u8; MARGIN];
    optimization_barrier(&margin);
    mark();
    operation();
    optimization_barrier(&margin);
    margin.as_ptr() as usize
}

/// Overwrites the stack below the caller, where the next call places its frames.
#[inline(never)]
fn mark() {
    let area = [UNTOUCHED; WINDOW + MARGIN];
    optimization_barrier(&area);
}
