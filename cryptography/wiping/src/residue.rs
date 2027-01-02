//! Finds the bytes of freed blocks that depend on a secret.

use crate::recorder::{FILL, STACK, freed, read};
use commonware_utils::{TestRng, sync::Mutex};
use rand_core::Rng as _;
use std::{
    array,
    collections::{BTreeSet, HashSet},
    fs,
    hash::Hash,
    hint::black_box,
    panic::{catch_unwind, resume_unwind},
    sync::{
        LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};
#[cfg(all(target_arch = "x86_64", target_env = "gnu"))]
use std::{os::unix::thread::JoinHandleExt as _, sync::mpsc, thread};
use zeroize::Zeroizing;

/// Number of secrets that a check compares.
pub const SECRETS: usize = 8;

/// Number of passes over the secrets.
///
/// Every pass takes the secrets in another order, so a value that varies between runs does not look
/// like a function of the secret.
const PASSES: usize = 6;

/// Number of different bytes that a public position needs before it excuses anything.
///
/// A flag that is secret can equal a flag that is public for all eight secrets by chance.
const PUBLIC_VALUES: usize = 5;

/// Length of the parts in which [residue_in_noise] compares values.
const PART: usize = 4;

/// Size of an aligned word that can hold an address.
const WORD: usize = 2 * PART;

/// Number of low bits in which the addresses of one region of memory differ. Their upper bits are equal
/// or differ by one, because a region can lie on both sides of a boundary.
const REGION: u32 = 40;

/// Bound of the numbers that count as small. It is empirical, and above every one that the cases showed.
const SMALL: usize = 1 << 26;

/// The secret of one run. A case draws every secret value from it.
pub type Seed = TestRng;

/// The blocks of each secret.
type Blocks = [Vec<Vec<u8>>; SECRETS];

/// What one position holds for each secret, or [None] where the secret has no such position.
type Column = [Option<u8>; SECRETS];

/// Returns the bytes of the values that are public although they depend on the secret.
///
/// A list may only hold encodings that the protocol publishes and what follows from them alone.
pub type Public = fn(Seed) -> Vec<Vec<u8>>;

/// The list of a case that makes nothing public.
pub fn nothing(_: Seed) -> Vec<Vec<u8>> {
    Vec::new()
}

/// A freed block that holds part of a secret.
#[derive(Debug, PartialEq, Eq)]
pub struct Residue {
    /// Size of the block.
    pub size: usize,
    /// Number of its bytes that depend on the secret.
    pub bytes: usize,
}

/// Why a check cannot tell which bytes depend on the secret.
///
/// `block` counts the blocks that a run frees, from zero.
#[derive(Debug, PartialEq, Eq)]
pub enum Inconclusive {
    /// Runs with the same secret free blocks of other sizes.
    Sizes { block: usize },
    /// Runs with the same secret leave different bytes in a block.
    Contents { block: usize, size: usize },
}

/// Takes one block that holds exactly the value out of `blocks`.
fn take_out(blocks: &mut Vec<Vec<u8>>, value: &[u8]) {
    let block = blocks.iter().position(|block| *block == value);
    blocks.remove(block.expect("the case must free every published value"));
}

/// Runs the case once for each secret, in an order that depends on `number`, and takes out the
/// blocks that hold the `published` values of that secret.
fn pass(number: usize, published: &Blocks, run: &(impl Fn(Seed) + Sync)) -> Blocks {
    let mut rng = TestRng::new(number as u64);
    let mut order: [usize; SECRETS] = array::from_fn(|index| index);
    order.sort_by_cached_key(|_| rng.next_u64());
    let mut runs = [const { Vec::new() }; SECRETS];
    for index in order {
        let mut blocks = freed(|| run(TestRng::new(index as u64)));
        for value in &published[index] {
            take_out(&mut blocks, value);
        }
        runs[index] = blocks;
    }
    runs
}

/// Returns the size of a block for each secret.
fn sizes(runs: &Blocks, block: usize) -> [Option<usize>; SECRETS] {
    array::from_fn(|index| runs[index].get(block).map(Vec::len))
}

fn column(runs: &Blocks, block: usize, at: usize) -> Column {
    array::from_fn(|index| runs[index].get(block)?.get(at).copied())
}

/// Returns whether a position that every pass agrees on depends on the secret.
///
/// If a secret does not reach the position, the other bytes can depend on the secret without a
/// difference between them. They count unless they are wiped or were never written.
fn depends(column: Column) -> bool {
    let mut bytes = column.into_iter().flatten();
    let first = bytes.next();
    bytes.any(|byte| Some(byte) != first)
        || (column.contains(&None) && first.is_some_and(|byte| byte != 0 && byte != FILL))
}

/// Runs every pass, and checks that all of them free blocks of the same sizes.
fn passes(
    published: Public,
    run: &(impl Fn(Seed) + Sync),
) -> Result<[Blocks; PASSES], Inconclusive> {
    let published = array::from_fn(|index| published(TestRng::new(index as u64)));

    // The first runs can initialize state that later ones only read.
    pass(0, &published, run);
    let passes: [Blocks; PASSES] = array::from_fn(|number| pass(number, &published, run));
    let shifted = (0..count(&passes)).find(|&block| {
        let mut passes = passes.iter();
        let first = sizes(passes.next().unwrap(), block);
        passes.any(|pass| sizes(pass, block) != first)
    });
    shifted.map_or(Ok(passes), |block| Err(Inconclusive::Sizes { block }))
}

/// Returns the largest number of blocks that a run frees.
fn count(passes: &[Blocks; PASSES]) -> usize {
    passes.iter().flatten().map(Vec::len).max().unwrap()
}

/// Returns what `read` gives for each position of the public values, by secret. The positions with
/// fewer than [PUBLIC_VALUES] different results are left out.
fn columns<T: Copy + Eq + Hash>(
    values: &Blocks,
    read: impl Fn(&[u8], usize) -> Option<T>,
) -> HashSet<[Option<T>; SECRETS]> {
    (0..values.iter().map(Vec::len).max().unwrap())
        .flat_map(|value| {
            (0..)
                .map(move |at| (value, at))
                .take_while(move |&(value, at)| {
                    values
                        .iter()
                        .any(|values| values.get(value).is_some_and(|value| at < value.len()))
                })
        })
        .map(|(value, at)| array::from_fn(|index| read(values[index].get(value)?, at)))
        .filter(|column: &[Option<T>; SECRETS]| {
            column.iter().flatten().collect::<HashSet<_>>().len() >= PUBLIC_VALUES
        })
        .collect()
}

/// Returns the blocks that `run` frees and that hold part of the secret.
///
/// All passes must free the same blocks with the same bytes, where [freed] has replaced addresses.
/// A position then means the same in each of them, and a byte that differs between secrets holds
/// part of the secret.
///
/// ```text
///                 secret 0       secret 1
///     pass 0      [00 7f]        [00 31]
///     pass 1      [00 7f]        [00 31]           the second byte holds part of it
///
///     pass 0      [00 7f]        [00 31]
///     pass 1      [aa] [00 7f]   [aa] [00 31]      inconclusive
/// ```
///
/// A byte does not count if a position of a `public` value equals it for every secret and has at
/// least [PUBLIC_VALUES] different values.
pub fn residue(
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Result<Vec<Residue>, Inconclusive> {
    residue_beside(nothing, public, run)
}

/// Works like [residue] for a case that frees each of the `published` values once.
///
/// Such a value can have bytes that `public` does not excuse, because they take too few values. For
/// each value, this takes out one block that holds exactly the value. A second copy, spare capacity
/// or a further field still counts.
///
/// # Panics
///
/// Panics if no block holds a value.
pub fn residue_beside(
    published: Public,
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Result<Vec<Residue>, Inconclusive> {
    let passes = passes(published, &run)?;
    let [first, others @ ..] = &passes;

    let values: Blocks = array::from_fn(|index| public(TestRng::new(index as u64)));
    let public = columns(&values, |values, at| values.get(at).copied());

    let mut found = Vec::new();
    for block in 0..count(&passes) {
        let size = sizes(first, block).into_iter().flatten().max().unwrap();
        if others
            .iter()
            .flat_map(|pass| pass.iter().zip(first))
            .any(|(run, first)| run.get(block) != first.get(block))
        {
            return Err(Inconclusive::Contents { block, size });
        }

        let bytes = (0..size)
            .map(|at| column(first, block, at))
            .filter(|&column| depends(column) && !public.contains(&column))
            .count();
        if bytes > 0 {
            found.push(Residue { size, bytes });
        }
    }
    Ok(found)
}

/// Works like [residue] for an operation with two secrets that takes too long for many runs. A byte
/// counts if any run differs from the first one. Each of the two secrets takes the given number of
/// values, which must be at least two:
///
/// ```text
///     run        0     1     2     3     4    ...
///     secret     a0    a1    a0    a2    a3         a byte that depends on it differs in run 1
///     other      b0    b0    b1    b2    b3         a byte that depends on it differs in run 2
/// ```
///
/// `run` returns the value that it publishes, and what it leaves in use. One block that holds
/// exactly the value does not count. What is left in use is dropped after the run. It is not
/// checked, and the next run gets the same memory.
///
/// This sees less than [residue]:
///
/// - A byte that is the same for all values of a secret does not count. With two values, this finds
///   a whole copy and can miss a flag or a path.
/// - No run is repeated. A leak that only some runs show can go unseen, and a byte that changes for
///   another reason than the secret counts.
/// - No other public value is excused.
///
/// # Panics
///
/// Panics if no block holds the published value.
pub fn residue_in_few_runs<T: Send>(
    secrets: u64,
    run: impl Fn(Seed, Seed) -> (Vec<u8>, T) + Sync,
) -> Result<Vec<Residue>, Inconclusive> {
    let seeds = [[0, 0], [1, 0], [0, 1]].into_iter();
    let mut runs = seeds
        .chain((2..secrets).map(|index| [index; 2]))
        .map(|[secret, other]| {
            // No value of one secret is a value of the other one.
            let (secret, other) = (TestRng::new(secret), TestRng::new(secrets + other));
            let mut result = None;
            let mut blocks = freed(|| result = Some(run(secret, other)));
            let (value, _in_use) = result.expect("the run is complete");
            take_out(&mut blocks, &value);
            blocks
        });
    let first = runs.next().unwrap();
    let others: Vec<_> = runs.collect();

    let size = |blocks: &[Vec<u8>], block: usize| blocks.get(block).map(Vec::len);
    for other in &others {
        let mut blocks = 0..first.len().max(other.len());
        if let Some(block) = blocks.find(|&block| size(&first, block) != size(other, block)) {
            return Err(Inconclusive::Sizes { block });
        }
    }

    let found = first.iter().enumerate().map(|(block, first)| Residue {
        size: first.len(),
        bytes: (0..first.len())
            .filter(|&at| others.iter().any(|other| other[block][at] != first[at]))
            .count(),
    });
    Ok(found.filter(|residue| residue.bytes > 0).collect())
}

/// Returns the part of a block or value that starts at a position.
fn part(bytes: &[u8], at: usize) -> Option<[u8; PART]> {
    bytes.get(at..)?.first_chunk().copied()
}

/// Why [residue_in_noise] skips a word.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    /// Each value is an address, a small number or the stack guard of the process.
    Address,
    /// One half of each other value is public or never changes. Holds the values.
    Half(BTreeSet<String>),
}

/// A word that [residue_in_noise] does not check.
#[derive(Debug, PartialEq, Eq)]
pub struct Skipped {
    /// Size of the block.
    pub size: usize,
    /// Position of the word in the block.
    pub offset: usize,
    /// Why the check skips it.
    pub kind: Kind,
}

/// What [residue_in_noise] found.
#[derive(Debug, PartialEq, Eq)]
pub struct Noisy {
    /// The blocks that hold part of the secret.
    pub found: Vec<Residue>,
    /// The words that were not checked.
    pub skipped: Vec<Skipped>,
}

/// Works like [residue] for a case that frees blocks with parts that nothing wrote.
///
/// A future has a place for each of its states, and an enum has the size of its largest variant. A
/// move to the heap also copies what the stack held in the unused rest. That can be an address or
/// part of one, and which one it is depends on earlier runs. The check skips such a word:
///
/// ```text
///     the same in all runs with one secret            compared byte by byte
///     every value is plain                            skipped, Kind::Address
///     one half has one value in all runs of the       skipped, Kind::Half
///       case, or every value is plain or has a
///       half that is public for its own secret
///     anything else                                   inconclusive
/// ```
///
/// See [plain] for what counts as plain.
///
/// What a skipped word holds is not checked. The check finds regressions in the owners of a secret. It
/// does not show that the skipped words hold no secret, and bytes that are laid out for it can carry a
/// whole key through them. One word can hide a number below [SMALL], six bytes beside the upper bytes
/// of an address, or four bytes beside the other half. A case therefore bounds the number of skipped
/// words.
///
/// Four bytes in a row of a compared word do not count if a position of a public value has them for
/// every secret, and if they have at least [PUBLIC_VALUES] different values. Single bytes of a public
/// point can have fewer. A part that is public at another position counts, because the choice of the
/// position can be the secret. Four bytes that are missing for one of the secrets, or that change
/// between runs with one secret, excuse nothing.
pub fn residue_in_noise(
    public: impl Fn(Seed) -> Vec<Vec<u8>>,
    run: impl Fn(Seed) + Sync,
) -> Result<Noisy, Inconclusive> {
    let passes = passes(nothing, &run)?;
    let first = &passes[0];
    let values: Blocks = array::from_fn(|index| public(TestRng::new(index as u64)));
    let bytes = columns(&values, |value, at| value.get(at).copied());
    let parts = columns(&values, part);
    let known: [HashSet<_>; SECRETS] = values.each_ref().map(|values| {
        values
            .iter()
            .flat_map(|value| value.windows(PART))
            .collect()
    });

    let secret = |block: usize, at: usize| {
        let column = column(first, block, at);
        let mut starts = at.saturating_sub(PART - 1)..=at;
        depends(column)
            && !bytes.contains(&column)
            && !starts.any(|start| {
                // They can reach into a word that changes.
                let [column, others @ ..] = passes
                    .each_ref()
                    .map(|pass| array::from_fn(|index| part(pass[index].get(block)?, start)));
                others.iter().all(|other| *other == column)
                    && column.iter().all(Option::is_some)
                    && parts.contains(&column)
            })
    };
    let mut noisy = Noisy {
        found: Vec::new(),
        skipped: Vec::new(),
    };
    for block in 0..count(&passes) {
        let size = sizes(first, block).into_iter().flatten().max().unwrap();
        let mut bytes = 0;
        for start in (0..size).step_by(WORD) {
            let words = passes.each_ref().map(|pass| {
                pass.each_ref().map(|blocks| {
                    let block = blocks.get(block).map_or(&[][..], Vec::as_slice);
                    &block[start.min(block.len())..(start + WORD).min(block.len())]
                })
            });
            if words.iter().all(|word| *word == words[0]) {
                let word = start..size.min(start + WORD);
                bytes += word.filter(|&at| secret(block, at)).count();
                continue;
            }
            let kind = if words.iter().flatten().all(|word| plain(word)) {
                Kind::Address
            } else if half_is_known(&words, &known) {
                Kind::Half(words.iter().flatten().map(|word| hex(word)).collect())
            } else {
                // The values tell an address of a new form from a leak. Only a failed test shows them.
                let values = words.map(|pass| pass.map(hex));
                eprintln!("the word at {start} of block {block}, by pass and secret: {values:?}");
                return Err(Inconclusive::Contents { block, size });
            };
            noisy.skipped.push(Skipped {
                size,
                offset: start,
                kind,
            });
        }
        if bytes > 0 {
            noisy.found.push(Residue { size, bytes });
        }
    }
    Ok(noisy)
}

/// Returns a word as the number that it holds, in hex.
fn hex(word: &[u8]) -> String {
    word.iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The stack guard of the process, a random number that code from a C compiler puts into its frames.
///
/// glibc takes it from the random bytes that the kernel gives to each process, and clears the byte at
/// the lowest address. It does so on every architecture. Other C libraries derive it in another way,
/// so there the guard is not known.
static STACK_GUARD: LazyLock<Option<usize>> = LazyLock::new(|| {
    /// Type of the entry with the address of the random bytes, `AT_RANDOM` in `getauxval(3)`.
    const RANDOM: usize = 25;

    if !cfg!(target_env = "gnu") {
        return None;
    }
    let entries = fs::read("/proc/self/auxv").unwrap();
    let mut words = entries
        .as_chunks()
        .0
        .iter()
        .copied()
        .map(usize::from_ne_bytes);
    while words.next()? != RANDOM {
        words.next()?;
    }
    let mut guard: [u8; WORD] = read(words.next()?, WORD).unwrap().try_into().unwrap();
    guard[0] = 0;
    Some(usize::from_ne_bytes(guard))
});

/// Returns whether a word is an address, a number below [SMALL] or the [STACK_GUARD].
fn plain(word: &[u8]) -> bool {
    // The binary, the heap and the stack each have their own region.
    static BINARY: u8 = 0;
    let known = [
        (&raw const BINARY).addr(),
        (&raw const *Box::new(0u8)).addr(),
        (&raw const word).addr(),
    ];
    word.try_into()
        .is_ok_and(|word| is_plain(usize::from_ne_bytes(word), &known, *STACK_GUARD))
}

/// Works like [plain] for a process with these addresses and this stack guard. Only the upper bits of
/// an address are compared. It can take these forms, and the guard only one:
///
/// ```text
///     00007f5a6c004b40    as it is
///     00007f026c004b40    with a tag in place of its fifth byte
///     007f5a6c004b4001    behind the tag of an enum
///     02007f5a6c004b40    before such a tag
///     00000007f5a6c004    without its low 12 bits, as glibc stores the end of a list of free blocks
///     aaaaaaaaaaaaae9b    as a distance that the recorder marked
///
///     9b8374bc6d8fa200    the guard as it is, all eight bytes
/// ```
fn is_plain(word: usize, known: &[usize], guard: Option<usize>) -> bool {
    Some(word) == guard
        || word.cast_signed().unsigned_abs() < SMALL
        || word ^ usize::from_ne_bytes([FILL; WORD]) <= STACK
        || [
            word >> REGION,
            word >> 8 >> REGION,
            word << 8 >> 8 >> REGION,
            word >> (REGION - 12),
        ]
        .iter()
        .any(|region| {
            let mut known = known.iter();
            known.any(|address| (address >> REGION).abs_diff(*region) <= 1)
        })
}

/// Returns whether one half of a word is the same in all runs, or each value of the word is [plain] or
/// has a half in the public values of its secret.
///
/// It is not enough that the runs of one pass share a half. A run can leave its key to the runs after
/// it, and the key then shows up under other secrets.
fn half_is_known(words: &[[&[u8]; SECRETS]; PASSES], known: &[HashSet<&[u8]>; SECRETS]) -> bool {
    let fixed = (0..WORD / PART).any(|at| {
        let first = part(words[0][0], at * PART);
        let mut words = words.iter().flatten();
        first.is_some() && words.all(|word| part(word, at * PART) == first)
    });
    fixed
        || words.iter().all(|pass| {
            pass.iter().zip(known).all(|(word, known)| {
                plain(word) || word.chunks(PART).any(|half| known.contains(half))
            })
        })
}

/// Returns 64 secret bytes.
pub fn bytes(mut seed: Seed) -> Zeroizing<[u8; 64]> {
    let mut bytes = Zeroizing::new([0; 64]);
    seed.fill_bytes(&mut bytes[..]);
    bytes
}

/// Few runs show a freed copy of either secret, a second block that holds the published value, and a
/// size that depends on a secret.
#[test]
fn few_runs_find_a_freed_copy() {
    type Secret = Zeroizing<[u8; 64]>;

    fn found(
        secrets: u64,
        run: impl Fn(Secret, Secret) + Sync,
    ) -> Result<Vec<Residue>, Inconclusive> {
        residue_in_few_runs(secrets, |secret, other| {
            let (secret, other) = (bytes(secret), bytes(other));
            let public: Vec<u8> = secret.iter().map(|byte| !byte).collect();
            drop(black_box(public.clone()));
            run(secret, other);
            (public, ())
        })
    }
    for secrets in [2, 8] {
        // Some bytes of two values can be equal.
        let copy = |first: u64| {
            let values = (first..first + secrets).map(|seed| bytes(TestRng::new(seed)));
            let values: Vec<_> = values.collect();
            let differs = |at: &usize| values.iter().any(|value| value[*at] != values[0][*at]);
            let bytes = (0..64).filter(differs).count();
            assert!(bytes > 60);
            one(64, bytes)
        };
        assert_eq!(found(secrets, |_, _| ()), Ok(vec![]));
        let secret = found(secrets, |secret, _| drop(black_box(secret.to_vec())));
        assert_eq!(secret, copy(0));
        let other = found(secrets, |_, other| drop(black_box(other.to_vec())));
        assert_eq!(other, copy(secrets));
        let published = found(secrets, |secret, _| {
            drop(black_box(secret.map(|byte| !byte).to_vec()));
        });
        assert_eq!(published, copy(0));

        for index in [0, 1] {
            let sizes = found(secrets, |secret, other| {
                let size = 1 + usize::from([secret, other][index][0]);
                drop(black_box(vec![0u8; size]));
            });
            assert_eq!(sizes, Err(Inconclusive::Sizes { block: 0 }));
        }
    }
}

/// The freed flag would be the same if both secrets changed at once.
#[test]
fn few_runs_change_one_secret_at_a_time() {
    let found = residue_in_few_runs(2, |secret, other| {
        let changed = [(secret, 0), (other, 2)]
            .map(|(seed, first)| *bytes(seed) != *bytes(TestRng::new(first)));
        drop(black_box(vec![u8::from(changed[0] != changed[1])]));
        drop(black_box(vec![7u8; 2]));
        (vec![7; 2], ())
    });
    assert_eq!(found, one(1, 1));
}

/// Only the last of eight values sets the flag, so two values miss it.
#[test]
fn more_values_find_a_rare_flag() {
    let found = |secrets| {
        residue_in_few_runs(secrets, |secret, _| {
            let rare = index(&bytes(secret)) == 7;
            drop(black_box(vec![u8::from(rare)]));
            drop(black_box(vec![7u8; 2]));
            (vec![7; 2], ())
        })
    };
    assert_eq!(found(2), Ok(vec![]));
    assert_eq!(found(8), one(1, 1));
}

/// What a run leaves in use holds a secret, which does not count. It is dropped before the next run,
/// which then gets the same memory.
#[test]
fn few_runs_drop_what_they_leave_in_use() {
    struct InUse<'a>(Vec<u8>, &'a AtomicUsize);

    impl Drop for InUse<'_> {
        fn drop(&mut self) {
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    let drops = AtomicUsize::new(0);
    // The list must not grow in a run, because its block would stay in use.
    let addresses = Mutex::new(Vec::with_capacity(9));
    let found = residue_in_few_runs(8, |secret, _| {
        let in_use = InUse(bytes(secret).to_vec(), &drops);
        let mut addresses = addresses.lock();
        assert_eq!(drops.load(Ordering::Relaxed), addresses.len());
        addresses.push(in_use.0.as_ptr().addr());
        drop(black_box(vec![7u8]));
        (vec![7], in_use)
    });
    assert_eq!(found, Ok(vec![]));
    assert_eq!(drops.into_inner(), 9);
    let addresses = addresses.into_inner();
    assert_eq!(addresses, [addresses[0]; 9]);
}

/// Checks what [residue] says about a case, and that [residue_in_noise] says the same.
fn check(public: Public, expected: Result<Vec<Residue>, Inconclusive>, run: impl Fn(Seed) + Sync) {
    assert_eq!(residue(public, &run), expected);
    let expected = expected.map(|found| Noisy {
        found,
        skipped: vec![],
    });
    assert_eq!(residue_in_noise(public, &run), expected);
}

/// Returns the result of a case with one block that holds a secret.
fn one(size: usize, bytes: usize) -> Result<Vec<Residue>, Inconclusive> {
    Ok(vec![Residue { size, bytes }])
}

#[test]
fn check_finds_a_freed_copy() {
    check(nothing, one(64, 64), |seed| {
        black_box(bytes(seed).to_vec());
    });
}

/// Growing a vector leaves its first block behind, even if the vector is cleared at the end.
#[test]
fn check_finds_a_moved_block() {
    check(nothing, one(64, 64), |seed| {
        let mut copy = Zeroizing::new(Vec::with_capacity(64));
        copy.extend_from_slice(&bytes(seed)[..]);
        copy.reserve_exact(4096);
        black_box(&copy);
    });
}

#[test]
fn check_skips_public_values() {
    fn public(seed: Seed) -> Vec<Vec<u8>> {
        vec![bytes(seed)[..32].to_vec()]
    }
    check(public, one(64, 32), |seed| {
        black_box(bytes(seed).to_vec());
    });
}

/// Only one block is excused, and only if it holds nothing else.
#[test]
fn check_finds_what_is_freed_beside_a_published_value() {
    fn value(seed: Seed) -> Vec<Vec<u8>> {
        vec![bytes(seed)[..32].to_vec()]
    }

    let found = residue_beside(value, nothing, |seed| {
        black_box(value(seed));
    });
    assert_eq!(found, Ok(vec![]));

    let found = residue_beside(value, nothing, |seed| {
        let secret = bytes(seed);
        black_box([secret[..32].to_vec(), secret[..32].to_vec()]);
        black_box(secret[..33].to_vec());
    });
    let copies = [32, 33].map(|size| Residue { size, bytes: size });
    assert_eq!(found, Ok(copies.into()));
}

#[test]
#[should_panic(expected = "the case must free every published value")]
fn check_needs_the_published_value() {
    let _ = residue_beside(|seed| vec![bytes(seed).to_vec()], nothing, |_| {});
}

/// The public flag has the same value as the secret one for every secret.
#[test]
fn check_finds_a_flag_that_equals_a_public_one() {
    fn flag(seed: Seed) -> Vec<Vec<u8>> {
        vec![vec![bytes(seed)[0] & 1]]
    }
    check(flag, one(1, 1), |seed| {
        black_box(flag(seed).remove(0));
    });
}

/// Four bytes that have two values excuse nothing, although the zeros are public too.
#[test]
fn check_finds_a_flag_with_the_zeros_beside_it() {
    fn flags(seed: Seed) -> Vec<Vec<u8>> {
        vec![[bytes(seed)[0] & 1, 0, 0, 0].repeat(8)]
    }
    check(flags, one(32, 8), |seed| {
        black_box(flags(seed).remove(0));
    });
}

/// Returns the number of a secret.
fn index(secret: &[u8; 64]) -> usize {
    (0..SECRETS)
        .position(|index| *secret == *bytes(TestRng::new(index as u64)))
        .unwrap()
}

/// Returns the number of earlier passes of a case that counts its runs in `runs`.
fn earlier_passes(runs: &AtomicUsize) -> usize {
    runs.fetch_add(1, Ordering::Relaxed) / SECRETS
}

/// Leaks the secret behind a block that only every other pass frees.
pub fn leak_behind_a_shifted_free(runs: &AtomicUsize, seed: Seed) {
    if earlier_passes(runs).is_multiple_of(2) {
        black_box(vec![0u8]);
    }
    black_box(bytes(seed).to_vec());
}

/// The position of the leak differs between passes, so none of its bytes looks stable.
#[test]
fn check_rejects_a_shifted_free() {
    let runs = AtomicUsize::new(0);
    check(nothing, Err(Inconclusive::Sizes { block: 0 }), |seed| {
        leak_behind_a_shifted_free(&runs, seed);
    });
}

/// Blocks of one size can trade places without a change of the sizes.
#[test]
fn check_rejects_another_order() {
    let runs = AtomicUsize::new(0);
    let expected = Err(Inconclusive::Contents { block: 0, size: 32 });
    check(nothing, expected, |seed| {
        let secret = bytes(seed);
        let mut halves = [secret[..32].to_vec(), secret[32..].to_vec()];
        halves.rotate_left(earlier_passes(&runs) % 2);
        black_box(halves);
    });
}

/// Every position holds zero in some passes, so none of them holds the key in all passes.
#[test]
fn check_rejects_a_key_that_trades_places_with_zeros() {
    let runs = AtomicUsize::new(0);
    let expected = Err(Inconclusive::Contents { block: 0, size: 32 });
    check(nothing, expected, |seed| {
        let mut blocks = [bytes(seed)[..32].to_vec(), vec![0; 32]];
        blocks.rotate_left(earlier_passes(&runs) % 2);
        black_box(blocks);
    });
}

/// The words of a key count wherever they are.
#[test]
fn check_finds_the_parts_of_a_key() {
    check(nothing, one(16, 16), |seed| {
        black_box(bytes(seed)[..16].to_vec());
    });
    check(nothing, one(64, 8), |seed| {
        let mut block = vec![0; 64];
        block[24..32].copy_from_slice(&bytes(seed)[..8]);
        black_box(block);
    });
    check(nothing, one(64, 32), |seed| {
        let mut block = vec![0; 64];
        for (at, word) in bytes(seed)[..32].as_chunks::<8>().0.iter().enumerate() {
            block[16 * at..][..8].copy_from_slice(word);
        }
        black_box(block);
    });
}

/// A length can depend on the secret while no byte does.
#[test]
fn check_skips_zeros_of_any_length() {
    check(nothing, Ok(vec![]), |seed| {
        black_box(vec![0u8; 1 + usize::from(bytes(seed)[0])]);
    });
}

/// No other secret has bytes to compare with.
#[test]
fn check_finds_a_block_of_one_secret() {
    check(nothing, one(64, 64), |seed| {
        let secret = bytes(seed);
        if *secret == *bytes(TestRng::new(1)) {
            black_box(secret.to_vec());
        }
    });
}

/// One secret has an address that changes, and the others have a word that depends on them.
#[test]
fn check_rejects_a_secret_behind_a_changing_address() {
    static VALUES: [u64; 2] = [1, 2];
    let runs = AtomicUsize::new(0);
    let expected = Err(Inconclusive::Contents { block: 0, size: 8 });
    check(nothing, expected, |seed| {
        let secret = bytes(seed);
        let address = (&raw const VALUES[earlier_passes(&runs) % 2]).addr();
        let word = if *secret == *bytes(TestRng::new(0)) {
            address
        } else {
            1 << 32 | usize::from(secret[0])
        };
        black_box(vec![word]);
    });
}

/// An address of one secret must not hide what the others have in its place.
#[test]
fn check_finds_a_secret_in_place_of_an_address() {
    check(nothing, one(8, 8), |seed| {
        let secret = bytes(seed);
        let target = Box::new(0u8);
        let word = if *secret == *bytes(TestRng::new(0)) {
            (&raw const *target).addr()
        } else {
            1 << 32 | usize::from(secret[0])
        };
        black_box(vec![word]);
    });
}

/// The secret decides where in a block an address points.
#[test]
fn check_finds_an_address_that_the_secret_chooses() {
    check(nothing, one(8, 1), |seed| {
        let secret = bytes(seed);
        let table = vec![0u8; 512];
        black_box(vec![&raw const table[256 + usize::from(secret[0])]]);
        drop(black_box(table));
    });
}

/// A secret byte takes the place of the last byte of an address. The word still points into the
/// block, and the rest of it changes between runs or not.
#[test]
fn check_does_not_pass_a_secret_in_part_of_an_address() {
    let run = |seed: Seed| {
        let secret = bytes(seed);
        let table = vec![0u8; 512];
        let middle = (&raw const table[256]).addr();
        black_box(vec![middle & !0xff | usize::from(secret[0])]);
        drop(black_box(table));
    };
    assert_ne!(residue(nothing, run), Ok(vec![]));
    let clean = Noisy {
        found: vec![],
        skipped: vec![],
    };
    assert_ne!(residue_in_noise(nothing, run), Ok(clean));
}

/// The block of an exception holds an address on the stack.
#[test]
fn check_accepts_an_unwinding_case() {
    check(nothing, Ok(vec![]), |_| {
        assert!(catch_unwind(|| resume_unwind(Box::new(()))).is_err());
    });
}

/// Each word has an address in half of the passes. The secret beside it still counts, and a secret
/// byte inside it does not.
#[test]
fn noise_leaves_out_words_with_an_address() {
    static VALUES: [u8; 256] = [0; 256];
    let runs = AtomicUsize::new(0);
    let words = |seed: Seed, inside: bool| {
        let secret = bytes(seed);
        let at = if inside { secret[8] } else { 0 };
        let address = (&raw const VALUES[usize::from(at)]).addr();
        let word = [address, 0][earlier_passes(&runs) % 2];
        black_box(vec![
            usize::from_ne_bytes(secret[..8].try_into().unwrap()),
            word,
        ]);
    };
    let expected = Ok(Noisy {
        found: vec![Residue { size: 16, bytes: 8 }],
        skipped: vec![Skipped {
            size: 16,
            offset: 8,
            kind: Kind::Address,
        }],
    });
    for inside in [false, true] {
        assert_eq!(
            residue_in_noise(nothing, |seed| words(seed, inside)),
            expected
        );
        let strict = residue(nothing, |seed| words(seed, inside));
        assert_eq!(strict, Err(Inconclusive::Contents { block: 0, size: 16 }));
    }
}

/// A word that a run holds or not counts, unless half of it is something else.
#[test]
fn noise_rejects_a_word_that_comes_and_goes() {
    let find = |secrets: usize| {
        let runs = AtomicUsize::new(0);
        residue_in_noise(nothing, |seed| {
            let mut word = vec![0; 8];
            if earlier_passes(&runs).is_multiple_of(2) {
                word[..secrets].copy_from_slice(&bytes(seed)[..secrets]);
            }
            black_box(word);
        })
    };
    assert_eq!(find(8), Err(Inconclusive::Contents { block: 0, size: 8 }));
    let [skipped] = &find(4).unwrap().skipped[..] else {
        panic!("the check must skip one word");
    };
    let Kind::Half(values) = &skipped.kind else {
        panic!("{skipped:?}");
    };
    assert_eq!((skipped.size, skipped.offset), (8, 0));
    assert_eq!(values.len(), SECRETS + 1);
    assert!(values.iter().all(|value| value.starts_with("00000000")));
}

#[test]
fn plain_words_are_addresses_and_small_numbers() {
    let plain = |word: usize| plain(&word.to_ne_bytes());
    let address = (&raw const *Box::new(0u8)).addr();
    let fill = usize::from_ne_bytes([FILL; WORD]);
    for word in [
        0,
        SMALL - 1,
        usize::MAX,
        address,
        address << 8 | 1,
        2 << 56 | address,
        address >> 12,
        fill ^ STACK,
    ] {
        assert!(plain(word), "{word:x}");
    }
    for word in [
        SMALL,
        1 << 56 | address << 8,
        1 << 48 | address,
        1 << 52 | address >> 12,
        fill ^ (STACK + 1),
        0x0123_4567_89ab_cdef,
    ] {
        assert!(!plain(word), "{word:x}");
    }
}

/// The addresses of a region can lie on both sides of a boundary of their upper bits.
#[test]
fn addresses_of_a_region_can_have_other_upper_bits() {
    let known = [0x7f00_0400_0030];
    for word in [
        0x7eff_b800_0030,
        0x7e02_b800_0030,
        0x7eff_b800_0030 << 8 | 1,
        2 << 56 | 0x7eff_b800_0030,
        0x7eff_b800_0030 >> 12,
    ] {
        assert!(is_plain(word, &known, None), "{word:x}");
    }
    for word in [0x7dff_b800_0030, 0x8100_0400_0030] {
        assert!(!is_plain(word, &known, None), "{word:x}");
    }
}

/// No other number counts, and no part of the guard.
#[test]
fn only_the_whole_stack_guard_is_plain() {
    let known = [0x5615_0400_0030, 0x7f00_0400_0030];
    let guard = 0x9b83_74bc_6d8f_a200;
    let is_plain = |word| is_plain(word, &known, Some(guard));
    assert!(is_plain(guard));
    for bit in 0..usize::BITS {
        assert!(!is_plain(guard ^ 1 << bit), "{bit}");
    }
    for word in [
        guard >> 8,
        guard << 8 | 1,
        guard >> 12,
        guard >> 32,
        guard << 32,
    ] {
        assert!(!is_plain(word), "{word:x}");
    }
}

/// On x86-64, the handle of a thread is the address of its control block. glibc keeps the guard there,
/// 40 bytes from the start.
#[cfg(all(target_arch = "x86_64", target_env = "gnu"))]
#[test]
fn stack_guard_is_the_one_of_the_process() {
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = thread::spawn(move || stopped.recv());
    let guard = read(thread.as_pthread_t() as usize + 40, WORD).unwrap();
    drop(stop);
    assert!(thread.join().unwrap().is_err());
    assert_eq!(STACK_GUARD.unwrap().to_ne_bytes(), guard[..]);
}

/// A key whose lowest byte is zero looks like a guard, and is none.
#[cfg(target_env = "gnu")]
#[test]
fn noise_skips_the_stack_guard_and_no_key_like_it() {
    let runs = AtomicUsize::new(0);
    let word = |value: usize| {
        black_box(vec![[value, 0][earlier_passes(&runs) % 2]]);
    };
    let guard = STACK_GUARD.unwrap();
    let skipped = Skipped {
        size: 8,
        offset: 0,
        kind: Kind::Address,
    };
    let noisy = Noisy {
        found: vec![],
        skipped: vec![skipped],
    };
    let changes = Inconclusive::Contents { block: 0, size: 8 };
    assert_eq!(residue_in_noise(nothing, |_| word(guard)), Ok(noisy));
    assert_eq!(residue(nothing, |_| word(guard)), Err(changes));

    let key = |seed: Seed| usize::from_ne_bytes(*bytes(seed).first_chunk().unwrap());
    let found = residue_in_noise(nothing, |seed| word(key(seed) & !0xff));
    assert_eq!(found, Err(Inconclusive::Contents { block: 0, size: 8 }));
}

/// Each run frees the key of the run before it. The order of the runs differs between passes, so a key
/// shows up under several secrets.
#[test]
fn noise_rejects_the_key_of_an_earlier_run() {
    static LAST: Mutex<[u8; 32]> = Mutex::new([0; 32]);
    let found = residue_in_noise(nothing, |seed| {
        let mut last = LAST.lock();
        black_box(last.to_vec());
        last.copy_from_slice(&bytes(seed)[..32]);
    });
    assert!(found.is_err(), "{found:?}");
}

/// Every run frees the key of the first run of its pass, or zeros in every other pass.
#[test]
fn noise_rejects_a_key_that_a_whole_pass_shares() {
    for cleared in [usize::MAX, 2] {
        static FIRST: Mutex<[u8; 32]> = Mutex::new([0; 32]);
        let runs = AtomicUsize::new(0);
        let found = residue_in_noise(nothing, |seed| {
            let run = runs.fetch_add(1, Ordering::Relaxed);
            let mut first = FIRST.lock();
            if run.is_multiple_of(SECRETS) {
                first.copy_from_slice(&bytes(seed)[..32]);
                if (run / SECRETS + 1).is_multiple_of(cleared) {
                    first.fill(0);
                }
            }
            black_box(first.to_vec());
        });
        assert!(found.is_err(), "{found:?}");
    }
}

/// Each word has four bytes that only another secret makes public, which one depends on the pass.
#[test]
fn noise_rejects_a_half_that_another_secret_makes_public() {
    fn public(seed: Seed) -> Vec<Vec<u8>> {
        vec![bytes(seed)[32..36].to_vec()]
    }
    let runs = AtomicUsize::new(0);
    let found = residue_in_noise(public, |seed| {
        let secret = bytes(seed);
        let other = (index(&secret) + 1 + earlier_passes(&runs)) % SECRETS;
        let other = public(TestRng::new(other as u64));
        black_box([&secret[..4], &other[0]].concat());
    });
    assert!(found.is_err(), "{found:?}");
}

/// Every secret shares half of each word with another one, and no two have the same word.
#[test]
fn noise_rejects_a_key_with_halves_that_secrets_share() {
    const LOW: [u8; SECRETS] = [0, 0, 1, 1, 2, 3, 4, 5];
    const HIGH: [u8; SECRETS] = [0, 1, 2, 3, 4, 4, 5, 5];
    let runs = AtomicUsize::new(0);
    let found = residue_in_noise(nothing, |seed| {
        let index = index(&bytes(seed));
        let key = [LOW, HIGH].map(|values| {
            // Both values follow from the secret alone.
            let value = u64::from(values[index]);
            TestRng::new(1 << 32 | value).next_u32().to_ne_bytes()
        });
        let mut block = vec![0; 32];
        if earlier_passes(&runs).is_multiple_of(2) {
            for word in block.as_chunks_mut::<8>().0 {
                word[..4].copy_from_slice(&key[0]);
                word[4..].copy_from_slice(&key[1]);
            }
        }
        black_box(block);
    });
    assert!(found.is_err(), "{found:?}");
}

/// All secrets have one public table, and each run frees the entry that the secret selects.
#[test]
fn check_finds_the_choice_of_a_public_entry() {
    fn table(_: Seed) -> Vec<Vec<u8>> {
        vec![(0x11..0x19).flat_map(|entry| [entry; 8]).collect()]
    }
    check(table, one(8, 8), |seed| {
        let start = 8 * index(&bytes(seed));
        black_box(table(TestRng::new(0))[0][start..][..8].to_vec());
    });
}

/// Most secrets have four public bytes in the block, and the others have a single secret one.
#[test]
fn check_finds_short_secrets_among_public_values() {
    fn pattern(seed: Seed) -> Vec<Vec<u8>> {
        vec![bytes(seed)[..4].to_vec()]
    }
    check(pattern, one(4, 4), |seed| {
        let secret = bytes(seed);
        let part = if index(&secret) < 5 { 0..4 } else { 32..33 };
        black_box(secret[part].to_vec());
    });
}

/// The secrets with a single byte in the block have no public value, and no four bytes to compare. The
/// other bytes of the block are public.
#[test]
fn check_finds_short_secrets_beside_missing_public_values() {
    fn pattern(seed: Seed) -> Vec<Vec<u8>> {
        let secret = bytes(seed);
        let values = (index(&secret) < 5).then(|| secret[..4].to_vec());
        values.into_iter().collect()
    }
    check(pattern, one(4, 1), |seed| {
        let secret = bytes(seed);
        let part = if index(&secret) < 5 { 0..4 } else { 32..33 };
        black_box(secret[part].to_vec());
    });
}

/// Four bytes that reach from a secret flag into a word that changes are public in some passes only.
#[test]
fn noise_finds_a_flag_beside_a_skipped_word() {
    fn public(seed: Seed) -> Vec<Vec<u8>> {
        let index = index(&bytes(seed)) as u8;
        vec![vec![index & 1, index, 0, 0]]
    }
    for first in [0, 1] {
        let runs = AtomicUsize::new(0);
        let found = residue_in_noise(public, |seed| {
            let index = index(&bytes(seed)) as u8;
            let mut block = vec![0; 16];
            block[7] = index & 1;
            if (earlier_passes(&runs) + first) % 2 == 1 {
                block[8] = index;
            }
            black_box(block);
        });
        let expected = Noisy {
            found: vec![Residue { size: 16, bytes: 1 }],
            skipped: vec![Skipped {
                size: 16,
                offset: 8,
                kind: Kind::Address,
            }],
        };
        assert_eq!(found, Ok(expected), "{first}");
    }
}

/// The top byte of a coordinate can have few values. It is public with the bytes beside it.
#[test]
fn noise_excuses_a_public_byte_with_few_values() {
    fn coordinate(seed: Seed) -> Vec<Vec<u8>> {
        let mut value = bytes(seed)[..8].to_vec();
        value[7] &= 1;
        vec![value]
    }
    let run = |seed| {
        black_box(coordinate(seed).remove(0));
    };
    assert_eq!(residue(coordinate, run), one(8, 1));
    let expected = Noisy {
        found: vec![],
        skipped: vec![],
    };
    assert_eq!(residue_in_noise(coordinate, run), Ok(expected));
}
