//! Hashers that change how a case runs and leave every digest as it is.

use commonware_cryptography::{
    Hasher, SecretHasher,
    secret::{Scrub, Stack},
    transcript,
};
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use std::panic::resume_unwind;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// What a [Wrap] changes. The value is part of the hasher state.
pub trait Change: Clone + Default + Zeroize + Send + Sync + 'static {
    /// Replaces the stack that the hasher asks a scrub to clear.
    fn stack(stack: Stack) -> Stack {
        stack
    }

    /// Runs after the hasher derived a state from a summary.
    fn derived(_hasher: &mut impl Zeroize) {}

    /// Runs after the hasher absorbed `bytes`.
    fn updated(&mut self, _bytes: &[u8]) {}
}

/// Clears no stack, which shows what the scrub of the wrapped hasher has to cover.
///
/// The compiler builds this call apart from the shipped one and can lay out its frames differently,
/// so the depth is an estimate.
#[derive(Clone, Default, Zeroize)]
pub struct Bare;

impl Change for Bare {
    fn stack(_: Stack) -> Stack {
        Stack::bytes::<0>()
    }
}

/// Unwinds out of every derivation. A panic hook would run on the scanned stack, so there is none.
#[derive(Clone, Default, Zeroize)]
pub struct Unwinds;

impl Change for Unwinds {
    fn derived(hasher: &mut impl Zeroize) {
        // A hasher clears its own state before it unwinds.
        hasher.zeroize();
        resume_unwind(Box::new(()));
    }
}

/// Keeps the last input on the heap, which only [Zeroize::zeroize] clears.
#[derive(Clone, Zeroize)]
pub struct OwnsHeap(Box<[u8; 64]>);

impl Default for OwnsHeap {
    fn default() -> Self {
        Self(Box::new([0; 64]))
    }
}

impl Change for OwnsHeap {
    fn updated(&mut self, bytes: &[u8]) {
        let len = bytes.len().min(self.0.len());
        self.0[..len].copy_from_slice(&bytes[..len]);
    }
}

/// The hasher `H` with the change `C`.
#[derive(Clone, Default, Zeroize)]
pub struct Wrap<H, C>(H, C);

impl<H: Hasher, C: Change> Hasher for Wrap<H, C> {
    type Digest = H::Digest;

    fn hash(parts: &[&[u8]]) -> Self::Digest {
        H::hash(parts)
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        H::hash_pair(left, right, strategy)
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self.1.updated(bytes);
        self
    }

    fn finalize(self) -> (Self, Self::Digest) {
        let (hasher, digest) = self.0.finalize();
        (Self(hasher, C::default()), digest)
    }
}

impl<H: SecretHasher, C: Change> SecretHasher for Wrap<H, C> {
    fn snapshot(&self, scrub: Scrub<'_>) -> Self::Digest {
        self.0.snapshot(scrub)
    }

    fn stack(len: usize) -> Stack {
        C::stack(H::stack(len))
    }
}

impl<H: transcript::Hasher, C: Change> transcript::Hasher for Wrap<H, C> {
    fn label_stack(len: usize) -> Stack {
        C::stack(H::label_stack(len))
    }

    fn derive(scrub: Scrub<'_>, tag: u8, parent: &[u8; 32]) -> Self {
        let mut hasher = H::derive(scrub, tag, parent);
        C::derived(&mut hasher);
        Self(hasher, C::default())
    }

    fn noise(
        scrub: Scrub<'_>,
        tag: u8,
        parent: &[u8; 32],
        label: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<H, C> {
        H::noise(scrub, tag, parent, label)
    }
}
