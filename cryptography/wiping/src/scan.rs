//! Compares what an operation leaves in memory for different secrets.

use commonware_cryptography::secret::mocks::without_scrub;
use std::{fs::File, io, os::unix::fs::FileExt as _, sync::mpsc, thread};
use zeroize::optimization_barrier;

/// The secret of one run.
pub type Secret = [u8; 64];

/// Prepares one call for a secret. The stack scan covers only the call.
pub type Setup = Box<dyn Fn(&Secret) -> Box<dyn FnMut()> + Sync>;

/// Number of secrets that a scan compares.
const SECRETS: usize = 8;

/// Number of passes over the secrets before a scan reports a byte.
///
/// Every pass uses another order, so an address that varies between runs does not look like a
/// function of the secret.
const PASSES: usize = 6;

/// Bytes of stack that a scan reads below the call.
const WINDOW: usize = 256 << 10;

/// Stack between the call and the frames that the thread uses after it.
const MARGIN: usize = 64 << 10;

/// Marks stack that the call did not touch.
const UNTOUCHED: u8 = 0xa5;

/// Returns secret number `index`, whose bytes do not repeat from one secret to the next.
fn secret(index: usize) -> Secret {
    let mut state = (index as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    std::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
    })
}

/// Returns the positions whose byte depends on the secret, and what the first secret left behind.
///
/// `run` returns what one call leaves behind. A byte depends on the secret if it differs between
/// secrets and every pass gives the same byte for the same secret.
pub fn differing(run: impl Fn(&Secret) -> Vec<u8>) -> (Vec<usize>, Vec<u8>) {
    let pass = |number: usize| {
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
    run(&secret(0));

    // Start with every byte that varies, then drop those that another pass does not repeat.
    let mut first = pass(0);
    let len = first.iter().map(Vec::len).max().unwrap();
    let mut positions: Vec<_> = (0..len)
        .filter(|&at| bytes(&first, at) != [bytes(&first, at)[0]; SECRETS])
        .collect();
    for number in 1..PASSES {
        if positions.is_empty() {
            break;
        }
        let runs = pass(number);
        positions.retain(|&at| bytes(&runs, at) == bytes(&first, at));
    }
    (positions, std::mem::take(&mut first[0]))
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
    /// How far below the call the deepest touched byte lies.
    pub depth: usize,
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
/// this thread reads its stack. With `scrub` unset, the operation does not clear its stack, which
/// shows what the scrub has to cover.
pub fn stack(setup: &Setup, scrub: bool) -> Stack {
    let (positions, window) = thread::scope(|scope| {
        let (start, secrets) = mpsc::channel::<Secret>();
        let (called, tops) = mpsc::channel();
        let (finish, finished) = mpsc::channel::<()>();
        thread::Builder::new()
            .stack_size(WINDOW + (2 << 20))
            .spawn_scoped(scope, move || {
                for secret in secrets {
                    let mut operation = setup(&secret);
                    let top = if scrub {
                        call(&mut *operation)
                    } else {
                        without_scrub(|| call(&mut *operation))
                    };
                    called.send(top).unwrap();
                    finished.recv().unwrap();
                }
            })
            .unwrap();
        differing(|secret| {
            start.send(*secret).unwrap();
            let window = read(tops.recv().unwrap() - WINDOW, WINDOW).unwrap();
            finish.send(()).unwrap();
            window
        })
    });
    Stack {
        residue: positions.into_iter().map(|at| WINDOW - at).collect(),
        depth: window
            .iter()
            .position(|&byte| byte != UNTOUCHED)
            .map_or(0, |at| WINDOW - at),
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
