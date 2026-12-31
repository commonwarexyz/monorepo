//! Checks that a secret value leaves no copy where it moves or when it drops.
//!
//! These cases work outside a scrub, so nothing clears what they leave on the stack.

use crate::{
    heap,
    scan::{self, PASSES, Public, Secret, Setup, WINDOW},
    schemes,
    stack::leave,
};
use commonware_cryptography::{
    self as cryptography,
    secret::{self, Stack, scrubbed},
    transcript::{self, Transcript, Version},
};
use commonware_cryptography_blake3 as blake3;
use commonware_cryptography_keccak as keccak;
use rand_core::{CryptoRng, Rng as _};
use std::{hint::black_box, sync::Arc};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing, optimization_barrier};

/// A case that moves or drops the owner of a secret.
pub struct Case {
    name: String,
    setup: Setup,
    public: Option<Arc<Public>>,
    /// Why the check of freed blocks skips the case.
    skips_heap: Option<&'static str>,
}

impl Case {
    /// Lists the public values that the owner holds.
    pub fn with_public(mut self, public: &Arc<Public>) -> Self {
        self.public = Some(public.clone());
        self
    }

    /// Checks only the stack.
    pub const fn without_heap(mut self, reason: &'static str) -> Self {
        self.skips_heap = Some(reason);
        self
    }
}

/// The cases that move an owner and those that drop one.
#[derive(Default)]
pub struct Cases {
    pub moves: Vec<Case>,
    pub drops: Vec<Case>,
}

impl Cases {
    fn all() -> Self {
        let mut all = library();
        for cases in [
            schemes::ml_kem::owners(),
            schemes::ml_dsa::owners(),
            schemes::wots_c::owners(),
        ] {
            all.moves.extend(cases.moves);
            all.drops.extend(cases.drops);
        }
        all
    }
}

/// Secret bytes that a case leaves on the stack and in freed blocks.
#[derive(Debug, PartialEq)]
struct Residue {
    name: String,
    stack: usize,
    heap: usize,
}

fn residue(case: Case) -> Residue {
    let public = case.public.as_deref();
    Residue {
        stack: scan::stack(PASSES, &case.setup, WINDOW, public)
            .residue
            .len(),
        heap: match case.skips_heap {
            Some(_) => 0,
            None => heap::residue(&case.setup, public),
        },
        name: case.name,
    }
}

/// Fails if a case leaves a byte of its secret on the stack or in a freed block.
fn assert_clean(cases: Vec<Case>) {
    let mut found: Vec<_> = cases.into_iter().map(residue).collect();
    found.retain(|found| found.stack + found.heap > 0);
    assert!(found.is_empty(), "{found:#?}");
}

/// A value next to the public state of its user.
#[expect(dead_code)]
struct Holder<T> {
    before: [u64; 3],
    value: T,
    after: u8,
}

/// Returns an owner from a function, passes it through another and moves it into a struct.
///
/// ```text
///     make -> frame of the case -> pass -> frame of the case -> holder
/// ```
///
/// The holder drops in its place, so only the copies that the moves made can remain.
pub fn moves<T: 'static, M: FnMut() -> T + 'static>(
    name: impl Into<String>,
    setup: impl Fn(&Secret) -> M + Sync + 'static,
) -> Case {
    #[inline(never)]
    const fn pass<T>(value: T) -> T {
        black_box(&value);
        value
    }

    Case {
        name: name.into(),
        setup: Box::new(move |secret| {
            let mut make = setup(secret);
            Box::new(move || {
                let returned = make();
                let passed = black_box(pass::<T> as fn(T) -> T)(returned);
                let holder = Holder {
                    before: [1; 3],
                    value: passed,
                    after: 1,
                };

                // This keeps the holder in memory and needs no stack. The compiler could place any
                // new local, such as an argument of [black_box], where a moved value was. It would
                // then overwrite the copy that the case looks for.
                optimization_barrier(&holder);
            })
        }),
        public: None,
        skips_heap: None,
    }
}

/// Drops the only owner of a secret in the place that holds it.
///
/// An assignment runs the destructor there, while [drop] would first move the owner.
pub fn drops<T: 'static>(
    name: impl Into<String>,
    setup: impl Fn(&Secret) -> T + Sync + 'static,
) -> Case {
    Case {
        name: name.into(),
        setup: Box::new(move |secret| {
            let mut owner = Some(setup(secret));
            Box::new(move || {
                black_box(&mut owner);
                owner = None;
                black_box(&mut owner);
            })
        }),
        public: None,
        skips_heap: None,
    }
}

/// Covers the frames that create a [secret::Secret].
const CREATE: Stack = Stack::bytes::<{ 4 << 10 }>();

fn wrap<T>(value: impl FnOnce() -> T) -> secret::Secret<T> {
    scrubbed(CREATE, |scrub| secret::Secret::new(scrub, value()))
}

/// Returns a transcript of the secret with an open packet.
fn transcript<H: transcript::Hasher>(secret: &Secret) -> Transcript<H> {
    let mut transcript = Transcript::new(b"wiping", Version::V1);
    transcript.commit(&secret[..]);
    transcript.append(&secret[..24]);
    transcript
}

/// Returns a noise stream after a read that leaves part of a block unread.
fn noise<H: transcript::Hasher>(transcript: &Transcript<H>) -> impl CryptoRng + use<H> {
    let mut noise = transcript.noise(b"label");
    let mut output = Zeroizing::new(vec![0; 24]);
    scrubbed(H::label_stack(0), |_| noise.fill_bytes(&mut output));
    noise
}

/// Adds the cases of one transcript hasher.
fn transcripts<H: transcript::Hasher>(cases: &mut Cases, hasher: &str) {
    cases.moves.extend([
        moves(format!("{hasher} transcript"), |secret| {
            let parent = Box::new(transcript::<H>(secret));
            move || parent.fork(b"label")
        }),
        moves(format!("{hasher} noise"), |secret| {
            let parent = Box::new(transcript::<H>(secret));
            move || noise(&parent)
        }),
    ]);
    cases.drops.extend([
        drops(format!("{hasher} transcript"), transcript::<H>),
        drops(format!("{hasher} noise"), |secret| {
            noise(&transcript::<H>(secret))
        }),
    ]);
}

/// Returns the cases of [secret::Secret] and of transcripts.
fn library() -> Cases {
    let mut cases = Cases {
        moves: vec![moves("secret", |secret| {
            let secret = Box::new(Zeroizing::new(*secret));
            move || wrap(|| **secret)
        })],
        drops: vec![drops("secret", |secret| wrap(|| *secret))],
    };
    transcripts::<blake3::Blake3>(&mut cases, "blake3");
    transcripts::<keccak::Sha3_256>(&mut cases, "sha3_256");
    transcripts::<keccak::Keccak256>(&mut cases, "keccak256");
    transcripts::<cryptography::Blake3>(&mut cases, "external blake3");
    transcripts::<cryptography::Sha3_256>(&mut cases, "external sha3_256");
    transcripts::<cryptography::Keccak256>(&mut cases, "external keccak256");
    cases
}

#[test]
fn moves_leave_no_secret() {
    assert_clean(Cases::all().moves);
}

#[test]
fn drops_leave_no_secret() {
    assert_clean(Cases::all().drops);
}

/// A value whose destructor copies the secret to the stack before it wipes itself.
struct Copies(Secret);

impl Drop for Copies {
    fn drop(&mut self) {
        leave::<1024>(&self.0);
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Copies {}

/// [secret::Secret] clears its storage but not the stack that a destructor used.
#[test]
fn check_finds_a_destructor_that_copies() {
    let found = residue(drops("copies", |secret| wrap(|| Copies(*secret))));
    assert!(found.stack >= size_of::<Secret>(), "{found:?}");
    assert_eq!(found.heap, 0, "{found:?}");
}

/// A move of the plain value must be visible, or the cases above would pass without a check.
#[test]
fn check_finds_a_moved_value() {
    let found = residue(moves("plain", |secret| {
        let secret = Box::new(Zeroizing::new(*secret));
        move || Zeroizing::new(**secret)
    }));
    assert!(found.stack >= size_of::<Secret>(), "{found:?}");
}
