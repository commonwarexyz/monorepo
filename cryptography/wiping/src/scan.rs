//! Compares what an operation leaves in memory for different secrets.

use std::{
    collections::HashSet,
    fs::File,
    io,
    os::unix::fs::FileExt as _,
    sync::{Arc, OnceLock, mpsc},
    thread,
};
use zeroize::optimization_barrier;

/// The secret of one run.
pub type Secret = [u8; 64];

/// Prepares one call for a secret. The stack scan covers only the call.
pub type Setup = Box<dyn Fn(&Secret) -> Box<dyn FnMut()> + Sync>;

/// Number of secrets that a scan compares.
pub const SECRETS: usize = 8;

/// Number of passes over the secrets before a check reports a byte.
///
/// Every pass uses another order, so an address that varies between runs does not look like a
/// function of the secret.
pub const PASSES: usize = 6;

/// Bytes that a comparison of runs skips at once if they are all the same.
const BLOCK: usize = 4 << 10;

/// Largest number of bytes that a scan can read below the call.
pub const WINDOW: usize = 1 << 20;

/// Stack between the call and the frames that the thread uses after it.
const MARGIN: usize = 64 << 10;

/// Marks stack that the call did not touch.
pub const UNTOUCHED: u8 = 0xa5;

/// Returns secret number `index`, whose bytes do not repeat from one secret to the next.
pub fn secret(index: usize) -> Secret {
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

/// The public values that depend on a secret.
pub struct Public {
    values: fn(&Secret) -> Vec<Vec<u8>>,
    /// Every byte of the values, as it reads for each secret.
    bytes: OnceLock<HashSet<Column>>,
}

/// What one position holds for each secret.
type Column = [Option<u8>; SECRETS];

impl Public {
    pub fn new(values: fn(&Secret) -> Vec<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            values,
            bytes: OnceLock::new(),
        })
    }

    /// Returns whether a position holds the same byte of a public value for every secret. A byte
    /// that is not public has no more than a negligible chance to match.
    fn covers(&self, column: &Column) -> bool {
        let bytes = self.bytes.get_or_init(|| {
            let values: Vec<_> = (0..SECRETS)
                .map(|index| (self.values)(&secret(index)).concat())
                .collect();
            (0..values[0].len())
                .map(|at| std::array::from_fn(|index| values[index].get(at).copied()))
                .collect()
        });
        bytes.contains(column)
    }
}

/// Returns the bytes of the block at `start`, which a short run may not reach.
fn block(run: &[u8], start: usize) -> &[u8] {
    &run[start.min(run.len())..(start + BLOCK).min(run.len())]
}

/// Returns the positions whose byte depends on the secret.
///
/// `run` returns what one call leaves behind. A byte depends on the secret if it differs between
/// secrets and every one of `passes` passes gives the same byte for the same secret. The result has
/// no position that holds part of a `public` value.
pub fn differing(
    passes: usize,
    public: Option<&Public>,
    mut run: impl FnMut(&Secret) -> Vec<u8>,
) -> Vec<usize> {
    let mut pass = |number: usize| {
        let mut order: [usize; SECRETS] = std::array::from_fn(|index| index);
        order.sort_by_key(|index| secret(SECRETS * (number + 1) + index));
        let mut runs = [const { Vec::new() }; SECRETS];
        for index in order {
            runs[index] = run(&secret(index));
        }
        runs
    };
    let bytes = |runs: &[Vec<u8>; SECRETS], at: usize| -> Column {
        std::array::from_fn(|index| runs[index].get(at).copied())
    };

    // The first call can initialize state that later calls only read.
    pass(0);

    // Start with every byte that varies, then drop those that another pass does not repeat.
    let first = pass(0);
    let len = first.iter().map(Vec::len).max().unwrap();
    let varies = |start: &usize| {
        first
            .iter()
            .any(|run| block(run, *start) != block(&first[0], *start))
    };
    let mut positions: Vec<_> = (0..len)
        .step_by(BLOCK)
        .filter(varies)
        .flat_map(|start| start..len.min(start + BLOCK))
        .filter(|&at| bytes(&first, at) != [bytes(&first, at)[0]; SECRETS])
        .collect();
    for number in 1..passes {
        if positions.is_empty() {
            break;
        }
        let runs = pass(number);
        positions.retain(|&at| bytes(&runs, at) == bytes(&first, at));
    }
    if let Some(public) = public {
        positions.retain(|&at| !public.covers(&bytes(&first, at)));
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
    /// Address of the call, which is the same for every secret.
    pub top: usize,
}

/// Scans the `window` bytes of stack below a call.
///
/// ```text
///     high   call        returns before the scan
///            margin      keeps the later frames of the thread off the window
///     top -> operation   its frames, then its scrub
///     low    untouched
/// ```
///
/// One thread makes every call, so that the same frame has the same address each time. It waits
/// while this thread reads its stack.
///
/// The residue has no `public` value.
///
/// # Panics
///
/// Panics if `window` is larger than [WINDOW] or the call touches the end of it.
pub fn stack(passes: usize, setup: &Setup, window: usize, public: Option<&Public>) -> Stack {
    assert!(window <= WINDOW);
    let (mut least, mut most, mut top) = (window, 0, 0);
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
        differing(passes, public, |secret| {
            start.send(*secret).unwrap();
            top = tops.recv().unwrap();
            let bytes = read(top - window, window).unwrap();
            finish.send(()).unwrap();
            let deepest = bytes.iter().position(|&byte| byte != UNTOUCHED);
            let depth = deepest.map_or(0, |at| window - at);
            assert!(depth < window, "the call reaches the end of the window");
            least = least.min(depth);
            most = most.max(depth);
            bytes
        })
    });
    Stack {
        residue: residue.into_iter().map(|at| window - at).collect(),
        least,
        most,
        top,
    }
}

/// Runs `operation` on the stack of this thread and returns the `window` bytes below it.
pub fn watched(window: usize, operation: &mut dyn FnMut()) -> Vec<u8> {
    // The frames of the read fit above the window.
    read(call(operation) - window, window).unwrap()
}

/// Runs `operation` below `DEPTH` bytes of other stack.
#[inline(never)]
pub fn below<const DEPTH: usize, R>(operation: impl FnOnce() -> R) -> R {
    let other = [0u8; DEPTH];
    optimization_barrier(&other);
    let result = operation();
    optimization_barrier(&other);
    result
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
pub fn mark() {
    let area = [UNTOUCHED; WINDOW + MARGIN];
    optimization_barrier(&area);
}
