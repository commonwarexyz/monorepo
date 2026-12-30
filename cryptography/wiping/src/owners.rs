//! Checks that a secret value leaves no copy where it moves or when it drops.
//!
//! These cases work outside a scrub, so nothing clears what they leave on the stack.

use crate::{
    heap,
    scan::{self, PASSES, Secret, Setup, WINDOW},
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
use std::hint::black_box;
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing, optimization_barrier};

/// A case that moves or drops the owner of a secret.
struct Case {
    name: String,
    setup: Setup,
}

/// Secret bytes that a case leaves on the stack and in freed blocks.
#[derive(Debug, PartialEq)]
struct Residue {
    name: String,
    stack: usize,
    heap: usize,
}

fn residue(Case { name, setup }: Case) -> Residue {
    Residue {
        name,
        stack: scan::stack(PASSES, &setup, WINDOW, None).residue.len(),
        heap: heap::residue(&setup, None),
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
fn moves<T: 'static, M: FnMut() -> T + 'static>(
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
    }
}

/// Drops the only owner of a secret in the place that holds it.
///
/// An assignment runs the destructor there, while [drop] would first move the owner.
fn drops<T: 'static>(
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

/// Returns the cases of one transcript hasher.
fn transcripts<H: transcript::Hasher>(hasher: &str) -> (Vec<Case>, Vec<Case>) {
    (
        vec![
            moves(format!("{hasher} transcript"), |secret| {
                let parent = Box::new(transcript::<H>(secret));
                move || parent.fork(b"label")
            }),
            moves(format!("{hasher} noise"), |secret| {
                let parent = Box::new(transcript::<H>(secret));
                move || noise(&parent)
            }),
        ],
        vec![
            drops(format!("{hasher} transcript"), transcript::<H>),
            drops(format!("{hasher} noise"), |secret| {
                noise(&transcript::<H>(secret))
            }),
        ],
    )
}

/// Returns the cases that move an owner and those that drop one.
fn all() -> (Vec<Case>, Vec<Case>) {
    let mut moved = vec![moves("secret", |secret| {
        let secret = Box::new(Zeroizing::new(*secret));
        move || wrap(|| **secret)
    })];
    let mut dropped = vec![drops("secret", |secret| wrap(|| *secret))];
    for (moves, drops) in [
        transcripts::<blake3::Blake3>("blake3"),
        transcripts::<keccak::Sha3_256>("sha3_256"),
        transcripts::<keccak::Keccak256>("keccak256"),
        transcripts::<cryptography::Blake3>("external blake3"),
        transcripts::<cryptography::Sha3_256>("external sha3_256"),
        transcripts::<cryptography::Keccak256>("external keccak256"),
    ] {
        moved.extend(moves);
        dropped.extend(drops);
    }
    (moved, dropped)
}

#[test]
fn moves_leave_no_secret() {
    assert_clean(all().0);
}

#[test]
fn drops_leave_no_secret() {
    assert_clean(all().1);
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
