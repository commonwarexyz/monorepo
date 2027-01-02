// aux-build:zeroize.rs
// aux-build:commonware_cryptography.rs
// aux-build:dependency.rs

extern crate commonware_cryptography;
extern crate dependency;
extern crate zeroize;

use commonware_cryptography::{Point, PublicKey, Secret, Verifier, WipeOnDrop};
use dependency::SigningKey;
use std::{ops::Deref, rc::Rc, sync::Arc};
use zeroize::Zeroizing;

const ZERO: [u8; 32] = [0; 32];
static BLANK: [u8; 32] = [0; 32];

/// The same names in this crate are no guards.
mod other {
    pub struct Secret<T>(pub T);

    impl<T> Secret<T> {
        pub fn new(value: T) -> Self {
            Self(value)
        }

        pub fn expose<R>(&self, f: impl FnOnce(&T) -> R) -> R {
            f(&self.0)
        }
    }

    pub struct Zeroizing<T>(pub T);

    impl<T> Zeroizing<T> {
        pub fn new(value: T) -> Self {
            Self(value)
        }
    }

    pub struct WipeOnDrop<'a, T>(pub &'a mut T);
}

#[derive(Clone, Copy)]
enum Version {
    V1,
    V2,
}

#[derive(Clone, Copy)]
enum Loaded {
    Empty,
    Full([u8; 32]),
}

#[derive(Clone, Copy)]
struct Pair(Word, [u8; 32]);

#[derive(Clone, Copy)]
struct Word(u64);

impl Word {
    const ZERO: Self = Self(0);

    fn zero() -> Self {
        Self(0)
    }

    fn read(pointer: *const u8) -> Self {
        Self(pointer as u64)
    }

    fn sized(length: usize) -> Self {
        Self(length as u64)
    }

    fn twice(self) -> Self {
        Self(self.0 * 2)
    }

    fn add(self, _: &[u8; 2], other: [u8; 32]) -> Self {
        Self(self.0 + other[0] as u64)
    }

    fn hash(&self, _: &[u8]) -> Self {
        *self
    }
}

struct State {
    key: [u8; 32],
    version: Version,
    table: Vec<u8>,
}

struct Scratch {
    state: [u64; 8],
    block: [u8; 64],
    used: usize,
    version: Version,
    blocks: [[u8; 32]; 2],
}

struct Bytes([u8; 32]);

fn guarded(seed: [u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut guard = Zeroizing::new([0; 32]);
    guard.copy_from_slice(&seed);
    guard
}

fn derive(key: &[u8]) -> [u8; 32] {
    [key[0]; 32]
}

fn table(key: &[u8]) -> Vec<u8> {
    vec![key[0]]
}

fn wrap(table: Vec<u8>) -> [u8; 32] {
    derive(&table)
}

fn digest(state: [u64; 8]) -> u64 {
    state[0]
}

fn take<T>(_: T) {}

fn borrow<T: ?Sized>(_: &T) {}

// Values that are moved into a guard.

fn moved_from_variables(seed: [u8; 32], word: Word, pair: (u8, [u8; 32])) {
    take(Secret::new(seed)); //~ ERROR
    take(Zeroizing::new(seed)); //~ ERROR
    take(Zeroizing::from(seed)); //~ ERROR
    take(guarded(seed)); //~ ERROR
    let _: Zeroizing<[u8; 32]> = seed.into(); //~ ERROR
    take(Secret::new(word)); //~ ERROR
    take(Secret::new(pair.1)); //~ ERROR
    take(Secret::new([0, seed[1]])); // words
    take(Secret::new([ZERO, seed])); //~ ERROR
    take(Secret::new((0, seed))); //~ ERROR
    take(Secret::new([seed; 2])); //~ ERROR
    take(Secret::new(Bytes(seed))); //~ ERROR
    take(Secret::new(Loaded::Full(seed))); //~ ERROR
    take(Secret::new(Loaded::Empty)); // a constant
    take(Secret::new({ seed })); //~ ERROR
}

fn moved_from_calls(key: &[u8], word: Word) {
    take(Zeroizing::new(derive(key))); //~ ERROR
    take(Secret::new(word.twice())); //~ ERROR
    take(Secret::new(Word::ZERO.hash(key))); //~ ERROR
    take(Secret::new(Point([1; 4]))); // constants
    take(Secret::new(Some(derive(key)))); //~ ERROR
    take(Secret::new(Word(Word::ZERO.hash(key).0))); // a word
    take(Zeroizing::new(SigningKey::from_slice(&[0; 32]))); // constants
    take(Zeroizing::new(SigningKey::from_slice(&derive(key)))); //~ ERROR
    take(Secret::new(Word::sized(table(key).len()))); // a word
}

fn moved_from_fields(key: [u8; 32], state: State, table: Vec<u8>, version: Version) {
    //~v ERROR
    take(Secret::new(State {
        key,
        version,
        table,
    }));
    //~v ERROR
    take(Secret::new(State {
        version: Version::V2,
        ..state
    }));
}

/// A guard around a dependency's type that borrows nothing can use [WipeOnDrop] instead.
fn moved_dependency(key: SigningKey) {
    take(Zeroizing::new(key)); //~ ERROR
}

/// The type of a field decides, so a call cannot hide a secret in an argument.
fn moved_through_arguments(table: Vec<u8>, key: SigningKey, public: PublicKey) {
    take(Secret::new(wrap(table))); //~ ERROR
    take(Secret::new(wrap_key(key))); //~ ERROR
    take(Secret::new(wrap_public(public))); //~ ERROR
    take(Secret::new(Word::ZERO.add(&[1u8; 2], [0; 32]))); // constants
    take(Zeroizing::new((SigningKey::from_slice(&[0; 32]), 0))); // constants
}

/// A callee that is no path cannot hide a secret either, and nor can a raw pointer.
fn moved_through_callbacks(key: &[u8], callbacks: (fn(&[u8]) -> [u8; 32],), pointer: *const u8) {
    take(Secret::new((callbacks.0)(key))); //~ ERROR
    take(Secret::new((callbacks.0)(&[0]))); // constants
    take(Secret::new(Word::read(pointer))); //~ ERROR
    let boxed: Box<dyn Fn(u8) -> [u8; 32]> = Box::new(|byte| [byte; 32]);
    take(Secret::new(boxed(0))); //~ ERROR
    take(Zeroizing::new(pointer)); // a pointer
}

/// Types of the standard library hold their contents inline.
fn moved_standard_types(
    cell: std::cell::Cell<[u8; 32]>,
    cow: std::borrow::Cow<'static, [u8; 32]>,
    mutex: std::sync::Mutex<[u8; 32]>,
) {
    take(Secret::new(cell)); //~ ERROR
    take(Secret::new(cow)); //~ ERROR
    take(Secret::new(mutex)); //~ ERROR
}

fn wrap_key(_: SigningKey) -> Word {
    Word::ZERO
}

fn wrap_public(_: PublicKey) -> Word {
    Word::ZERO
}

/// Only a dependency's type is exempt, not one of this workspace.
fn moved_workspace(point: Point) {
    take(Secret::new(point)); //~ ERROR
}

// Values that are built in place, or that move no secret bytes.

fn blank(length: usize, version: Version, table: Vec<u8>) {
    let mut key = Zeroizing::new([0u8; 32]);
    key[0] = 1;
    take(Secret::new([0u8; 32]));
    take(Secret::new(ZERO));
    take(Secret::new(BLANK));
    take(Secret::new(Word::ZERO));
    take(Secret::new(Word::zero()));
    take(Secret::new(Word::sized(length)));
    take(Secret::new(Word::ZERO.twice()));
    take(Secret::new(Word::default_of::<Word>()));
    take(Secret::new(([0u8; 32], [[1u8; 2], [2; 2]])));
    take(Secret::new(const { [0u8; 32] }));
    take(Secret::new(None::<[u8; 32]>));
    take(Secret::new(State {
        key: [0; 32],
        version,
        table,
    }));
    take(Secret::new(Scratch {
        used: length + 1,
        ..blank_scratch()
    }));
}

fn blank_scratch() -> Scratch {
    Scratch {
        state: [0; 8],
        block: [0; 64],
        used: 0,
        version: Version::V1,
        blocks: [[0; 32]; 2],
    }
}

trait DefaultOf {
    fn default_of<T: From<Word>>() -> T {
        T::from(Word::ZERO)
    }
}

impl DefaultOf for Word {}

fn pointers<'a>(
    text: String,
    table: Vec<u8>,
    boxed: Box<[u8; 32]>,
    shared: (Arc<[u8; 32]>, Rc<[u8; 32]>),
    borrowed: &'a [u8; 32],
    secret: Secret<[u8; 32]>,
    buffer: Zeroizing<Vec<u8>>,
    scratch: WipeOnDrop<'a, Word>,
) {
    take(Zeroizing::new(scratch));
    take(Zeroizing::new(text));
    take(Zeroizing::new(table));
    take(Zeroizing::new(boxed));
    take(Zeroizing::new(shared.0));
    take(Zeroizing::new(shared.1));
    take(Zeroizing::new(borrowed));
    take(Zeroizing::new(secret));
    take(Zeroizing::new(buffer));
    take(Zeroizing::new(vec![0u8; borrowed.len()]));
}

/// A guard that holds its value inline is no pointer.
fn nested(buffer: Zeroizing<[u8; 32]>) {
    take(Zeroizing::new(buffer)); //~ ERROR
}

fn words(word: u64, flag: bool, version: Version) {
    take(Zeroizing::new(word));
    take(Zeroizing::new(flag));
    take(Zeroizing::new(version));
}

/// The type of a generic value is unknown, unless a bound says that it is public.
fn generic<T: Clone, K: Verifier + Copy>(value: &T, guard: &Zeroizing<(T, K)>, key: K)
where
    T: Copy,
{
    take(Secret::new(value.clone())); //~ ERROR
    take(Secret::new(key));
    take(guard.0); //~ ERROR
    take(guard.1);
}

fn dependency(key: SigningKey, bytes: &[u8; 32]) {
    take(Secret::new(key)); //~ ERROR
    take(Secret::new(SigningKey::from_slice(bytes))); //~ ERROR
    take(Secret::new(Signer(SigningKey::from_slice(bytes)))); //~ ERROR
}

// Exceptions are marked on a function or a statement.

#[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]
fn excepted_function(key: SigningKey, seed: &Zeroizing<[u8; 32]>) {
    take(Secret::new(key));
    take(**seed);
}

fn excepted_statement(key: SigningKey, seed: &Zeroizing<[u8; 32]>) {
    #[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]
    let key = Secret::new(key);
    #[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]
    let copy = **seed;
    take((key, copy));
    let _copy = **seed; //~ ERROR
}

macro_rules! guard {
    ($value:expr) => {
        Secret::new($value) //~ ERROR
    };
}

fn moved_by_macros(seed: [u8; 32]) {
    take(guard!(seed));
}

/// A type of this workspace around one of a dependency.
struct Signer(SigningKey);

/// The public key of `Keys` may move, because it verifies signatures.
struct Keys {
    seed: Secret<[u8; 32]>,
    public: PublicKey,
}

fn public(seed: Secret<[u8; 32]>, public: PublicKey, local: &Zeroizing<Checker<'_>>) {
    let keys = Secret::new(Keys { seed, public });
    take(keys.expose(|keys| keys.public));
    take(**local);
}

#[derive(Clone, Copy)]
struct Checker<'a>(&'a [u8; 32], [u8; 32]);

impl Verifier for Checker<'_> {}

fn borrowed(key: &[u8]) {
    let mut derived = derive(key);
    let derived = WipeOnDrop::new(&mut derived);
    borrow(&*derived);
}

fn not_a_guard(seed: [u8; 32], mut word: Word) {
    take(other::Secret::new(seed));
    take(other::Zeroizing::new(seed));
    take(Bytes(seed));
    let other = other::WipeOnDrop(&mut word);
    take(*other.0);
    let other = other::Secret(&seed);
    take(*other.0);
}

// Places that are copied out of a guard.

fn copied_from_guards(
    seed: Zeroizing<[u8; 32]>,
    mut scratch: WipeOnDrop<'_, Scratch>,
    pair: &Zeroizing<Pair>,
) {
    take(*seed); //~ ERROR
    take((*seed)); //~ ERROR
    let _copy = *seed; //~ ERROR
    take(scratch.state); //~ ERROR
    take(scratch.blocks[1]); //~ ERROR
    take((&*scratch).block); //~ ERROR
    take(pair.1); //~ ERROR
    take(pair.0); //~ ERROR
    //~v ERROR
    for byte in *seed {
        take(byte);
    }
    scratch.used = 1;
}

fn copied_through_references(scratch: &mut Scratch, seed: &Zeroizing<Option<[u8; 32]>>) {
    let mut scratch = WipeOnDrop::new(scratch);
    let Scratch { state, used, .. } = &mut *scratch;
    take(*used);
    digest(*state); //~ ERROR
    let block = &scratch.block;
    let again = block;
    take(*again); //~ ERROR
    if let Some(seed) = &**seed {
        take(*seed); //~ ERROR
    }
    match &**seed {
        Some(seed) => take(*seed), //~ ERROR
        None => {}
    }
    let guard = &scratch;
    take(guard.state); //~ ERROR
}

fn copied_from_closures(mut secret: Secret<[u8; 32]>, state: &Secret<Scratch>) {
    take(secret.expose(|secret| *secret)); //~ ERROR
    secret.expose_mut(|secret| take(*secret)); //~ ERROR
    state.expose(|state| digest(state.state)); //~ ERROR
    state.expose(|Scratch { block, .. }| take(*block)); //~ ERROR
    state.expose(|state| take(state.used));
    state.expose(|state| take(state.version));
}

// Uses of a guard that copy nothing out of it.

fn read_in_place(
    seed: Zeroizing<[u8; 32]>,
    other: &[u8; 32],
    mut scratch: WipeOnDrop<'_, Scratch>,
    words: &Zeroizing<[u64; 4]>,
    version: &Zeroizing<Version>,
    boxes: Zeroizing<(Vec<u8>,)>,
    callbacks: &[Word; 2],
) {
    borrow(&*seed);
    borrow(&seed[..]);
    take(seed[0]);
    take(words[1]);
    take(**version);
    let _equal = *seed == *other;
    let _length = seed.len();
    scratch.state.reverse();
    scratch.block[0] = 7;
    let [first, ..] = *seed;
    take(first);
    borrow(&boxes.0);
    take(seed);
    callbacks.iter().for_each(|word| take(*word));
    Some(callbacks).map(|words| take(*words));
}

fn copied_into_guards(
    seed: &Zeroizing<[u8; 32]>,
    target: &mut Zeroizing<[u8; 32]>,
    secret: &mut Secret<[u8; 32]>,
    output: &mut [u8; 32],
    outputs: &mut [[u8; 32]; 2],
) {
    **target = **seed;
    secret.expose_mut(|secret| *secret = **seed);

    // The caller owns what it lends, so it guards it.
    *output = **seed;
    outputs[1] = **seed;

    let mut plain = [0; 32];
    take(plain);
    plain = **seed; //~ ERROR
    let mut table = vec![plain];
    table[0] = **seed; //~ ERROR
    let mut bytes = Bytes(plain);
    bytes.0 = **seed; //~ ERROR
    take(bytes);
    let mut guarded = Zeroizing::new([0; 32]);
    *guarded = **seed;
}

/// The copy is reported once, as a move.
fn copied_into_new_guard(seed: &Zeroizing<[u8; 32]>) {
    take(Secret::new(**seed)); //~ ERROR
}

/// A plain reference is no guard.
fn plain_references(seed: &[u8; 32], scratch: &Scratch) {
    let reader = |seed: &[u8; 32]| take(*seed);
    reader(seed);
    take(*seed);
    digest(scratch.state);
    let block = &scratch.block;
    take(*block);
    let values = Some(seed);
    if let Some(seed) = values {
        take(*seed);
    }
    match values {
        Some(seed) => take(*seed),
        None => {}
    }
    for seed in [seed] {
        take(*seed);
    }
    let late;
    late = seed;
    take(*late);
    let either;
    if seed[0] == 0 {
        either = seed;
    } else {
        either = &ZERO;
    }
    take(*either);
}

/// A scheme that verifies certificates can hold the key of a signer.
struct Scheme([u8; 32]);

impl commonware_cryptography::certificate::Verifier for Scheme {}

impl commonware_cryptography::Signer for Scheme {}

fn moved_scheme(scheme: Scheme, seed: Option<[u8; 32]>) {
    take(Secret::new(scheme)); //~ ERROR
    take(seed.map(Zeroizing::new)); //~ ERROR
}

// Functions that are passed on.

fn moved_by_paths(seed: Option<[u8; 32]>, table: Option<Vec<u8>>, word: Option<u64>) {
    take(seed.map(Secret::new)); //~ ERROR
    take(seed.map(guarded)); //~ ERROR
    take(seed.map(Into::<Zeroizing<_>>::into)); //~ ERROR
    take(seed.map(Bytes));
    take(seed.map(other::Secret::new));
    take(seed.map(wrapped));
    take(table.map(Zeroizing::new)); // a pointer
    take(word.map(Zeroizing::new)); // a word
    let _constant = ZERO;
}

fn wrapped(seed: [u8; 32]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(seed.to_vec())
}

fn copied_by_patterns(
    seed: &Zeroizing<Option<[u8; 32]>>,
    secret: &Secret<[u8; 32]>,
    scratch: WipeOnDrop<'_, Scratch>,
) {
    //~v ERROR
    if let Some(copy) = **seed {
        take(copy);
    }
    secret.expose(|&copy| take(copy)); //~ ERROR
    let Scratch { state, .. } = *scratch; //~ ERROR
    take(state);

    // Both fields are in one report.
    let Scratch { state, block, .. } = *scratch; //~ ERROR
    take((state, block));
    match **seed {
        Some(copy) => take(copy), //~ ERROR
        None => {}
    }
    let &copy = &scratch.state; //~ ERROR
    take(copy);
    let inner = &*scratch;
    let &Scratch { block, .. } = inner; //~ ERROR
    take(block);
}

fn read_by_patterns(
    seed: &Zeroizing<Option<[u8; 32]>>,
    secret: &Secret<[u8; 32]>,
    scratch: WipeOnDrop<'_, Scratch>,
    keys: &Zeroizing<(PublicKey, u8)>,
    plain: &[[u8; 32]],
) {
    let Scratch { used, version, .. } = *scratch; // words
    take((used, version));
    if let Some(ref seed) = **seed {
        borrow(seed);
    }
    let (public, _) = **keys;
    take(public);
    secret.expose(|key| borrow(key));
    plain.iter().for_each(|&copy| take(copy));
    for &copy in plain {
        take(copy);
    }
    let &[first, ..] = plain else { return };
    take(first);
}

fn copied_by_receivers(seed: Zeroizing<[u8; 32]>, secret: &Secret<[u8; 32]>) {
    take(seed.map(|byte| byte)); //~ ERROR
    secret.expose(|key| take(key.map(|byte| byte))); //~ ERROR
    let borrowed = &*seed;
    take(borrowed.map(|byte| byte)); //~ ERROR
}

fn read_by_receivers(
    seed: &Zeroizing<[u8; 32]>,
    word: &Zeroizing<u64>,
    plain: &[u8; 32],
    boxed: Box<[u8; 32]>,
) {
    take(seed.iter().count());
    take(seed.first());
    take(word.count_ones());
    take(plain.map(|byte| byte));
    take(boxed.map(|byte| byte));
}

fn copied_by_paths(secret: &Secret<[u8; 32]>, seed: &Zeroizing<[u8; 32]>) {
    take(Secret::expose(&secret, |key| *key)); //~ ERROR
    let mut raw = [0u8; 32];
    let dst = &mut raw;
    *dst = **seed; //~ ERROR
    take(raw);
    let other = other::Secret(raw);
    take(other.expose(|key| *key));
    take(lend(&secret, &raw, |raw| *raw));
}

/// A closure of another function gets no secret.
fn lend<R>(_: &Secret<[u8; 32]>, raw: &[u8; 32], f: impl FnOnce(&[u8; 32]) -> R) -> R {
    f(raw)
}

/// The reference gets its place later, or has no name.
fn copied_through_late_aliases(seed: &Zeroizing<[u8; 32]>, output: &mut [u8; 32]) {
    let mut raw = [0u8; 32];
    let dst;
    dst = &mut raw;
    *dst = **seed; //~ ERROR
    *(&mut raw) = **seed; //~ ERROR
    take(raw);
    let src;
    src = &**seed;
    take(*src); //~ ERROR

    let dst;
    dst = output;
    *dst = **seed;
    *(&mut *dst) = **seed;
}

/// An output belongs to the caller if each place that the reference can point to does.
fn copied_through_branches(
    seed: &Zeroizing<[u8; 32]>,
    (output, other): (&mut [u8; 32], &mut [u8; 32]),
    first: bool,
) {
    let mut raw = [0u8; 32];
    let assigned;
    if first {
        assigned = &mut *output;
    } else {
        assigned = &mut raw;
    }
    *assigned = **seed; //~ ERROR
    let initialized = if first { &mut *output } else { &mut raw };
    *initialized = **seed; //~ ERROR
    *(if first { &mut *output } else { &mut raw }) = **seed; //~ ERROR
    let mut moved = &mut *output;
    moved[0] = 0;
    moved = &mut raw;
    *moved = **seed; //~ ERROR
    take(raw);

    let assigned;
    if first {
        assigned = &mut *output;
    } else {
        assigned = &mut *other;
    }
    *assigned = **seed;
    let initialized = if first { &mut *output } else { &mut *other };
    *initialized = **seed;
    let guarded = if first {
        &mut *output
    } else {
        return;
    };
    *guarded = **seed;
    let mut moved = &mut *output;
    moved[0] = 0;
    moved = &mut *other;
    *moved = **seed;
}

/// A read copies out of a guard if one place that the reference can point to is in one.
fn read_through_branches(seed: &Zeroizing<[u8; 32]>, plain: &[u8; 32], first: bool) {
    let assigned;
    if first {
        assigned = &**seed;
    } else {
        assigned = &ZERO;
    }
    take(*assigned); //~ ERROR
    let initialized = if first { &ZERO } else { &**seed };
    take(*initialized); //~ ERROR
    take(*(if first { &ZERO } else { &**seed })); //~ ERROR
    let &copy = if first { &ZERO } else { &**seed }; //~ ERROR
    take(copy);
    let &copy = if first { &ZERO } else { plain };
    take(copy);
    let nested = if first {
        plain
    } else if plain[0] == 0 {
        let inner = &**seed;
        inner
    } else {
        plain
    };
    take(*nested); //~ ERROR
    let mut moved = plain;
    take(moved[0]);
    moved = &**seed;
    take(*moved); //~ ERROR

    let initialized = if first { &ZERO } else { plain };
    take(*initialized);
    let mut moved = plain;
    take(moved[0]);
    moved = &ZERO;
    take(*moved);
    // Each of these comes from the other.
    let mut left = plain;
    let mut right = left;
    left = right;
    right = left;
    take((*left, *right));
}

/// A caller can lend an output inside another value.
fn copied_to_wrapped_outputs(
    seed: &Zeroizing<[u8; 32]>,
    optional: Option<&mut [u8; 32]>,
    pair: (&mut [u8; 32], u8),
    lent: &mut Bytes,
) {
    if let Some(output) = optional {
        *output = **seed;
    }
    let (output, _) = pair;
    *output = **seed;
    let Bytes(ref mut output) = *lent;
    *output = **seed;

    // This pattern borrows a local.
    let mut plain = Bytes([0; 32]);
    let Bytes(ref mut output) = plain;
    *output = **seed; //~ ERROR
    take(plain);
}

/// Forms that the lint does not see, although each leaves a copy that no guard covers.
fn missed(seed: &Zeroizing<[u8; 32]>, key: &[u8], plain: [u8; 32]) {
    let mut guard = Zeroizing::new([0; 32]);
    *guard = derive(key);
    *guard = plain;
    let mut raw = [0; 32];
    let wrapped = Some(&mut raw);
    if let Some(output) = wrapped {
        *output = **seed;
    }
    take(raw);
    take(*seed.deref());
    let pair = (&**seed, 0);
    take(*pair.0);
}

/// A function that returns a reference lends the place.
fn copied_to_lenders(seed: &Zeroizing<[u8; 32]>, outputs: &mut [[u8; 32]; 2]) {
    *outputs.first_mut().unwrap() = **seed;
    for output in outputs {
        *output = **seed;
    }
}

/// A closure that takes a guard moves it whole, and it still wipes its bytes.
fn moved_into_closures(seed: Zeroizing<[u8; 32]>, pair: Zeroizing<(u64, u8)>) {
    let first = move || seed[0];
    let word = move || pair.0;
    take((first(), word()));
}

struct Holder<'a> {
    output: &'a mut [[u8; 32]; 2],
    own: [u8; 32],
}

/// A reference leads back to the place that it was taken from.
fn copied_through_aliases(
    seed: &Zeroizing<[u8; 32]>,
    target: &mut Zeroizing<[u8; 32]>,
    lent: &mut Bytes,
    mut holder: Holder<'_>,
) {
    let mut plain = Bytes([0; 32]);
    let alias = &mut plain;
    alias.0 = **seed; //~ ERROR
    let first = &mut plain.0;
    let second = first;
    *second = **seed; //~ ERROR
    let Bytes(inner) = &mut plain;
    *inner = **seed; //~ ERROR
    holder.own = **seed; //~ ERROR

    holder.output[1] = **seed;
    let alias = &mut holder.output[0];
    *alias = **seed;
    let alias = &mut lent.0;
    *alias = **seed;
    let alias = &mut **target;
    *alias = **seed;
    let alias = &mut *target;
    **alias = **seed;
    let alias: &mut [u8; 32] = target;
    *alias = **seed;
}

impl Word {
    fn blank_like(&self) -> Secret<Self> {
        Secret::new(Word::ZERO)
    }
}

impl From<Word> for Secret<Word> {
    fn from(_: Word) -> Self {
        Secret::new(Word::ZERO)
    }
}

fn moved_receivers(word: Word, other: Word) {
    take(word.blank_like()); // a borrow
    take(Secret::new(word.blank_like())); // a pointer
    let _: Secret<Word> = other.into(); //~ ERROR
}

impl Word {
    fn guard(self) -> Secret<Self> {
        let mut secret = Secret::new(Word::ZERO);
        secret.expose_mut(|secret| secret.0 = self.0);
        secret
    }
}

/// The call copies the value out of the reference.
fn moved_borrowed_receivers(word: &Word) {
    take(word.guard()); //~ ERROR
}

fn main() {}
