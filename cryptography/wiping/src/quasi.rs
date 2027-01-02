//! Checks one-time keys and epoch trees of Deterministic QUASI and Salted Sugar-QUASI.
//!
//! The working values of an operation live on the stack, where these cases do not see them. The
//! unit tests of the crate check those. Every case builds its trees on its own thread.

use crate::{
    handshake::{clear_stack, relocate},
    residue::Residue,
    wots::{Flat, LABEL, Layout, NAMESPACE, VOTES, Vote, check, encoded, found, prepared},
};
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_quasi::{
    HashFamily, Parameters, PreparedKey, Quasi, QuasiBlake3Q1, QuasiBlake3Q16, QuasiSha3Q1,
    QuasiSha3Q16, QuasiSha256Q1, QuasiSha256Q16, QuorumVariant, Sugar, SugarBlake3S3W512Compact,
    SugarBlake3S3W512K1Compact, SugarSha3S3W512K1Compact, SugarSha256S3W512K1Compact,
    consensus::{EpochConfig, EpochRoots, EpochTree, SlotSigner, VoteSignature},
    sugar,
};
use commonware_parallel::Sequential;
use commonware_utils::{NZUsize, ordered::Map};
use std::{hint::black_box, num::NonZeroU32};

const DIGEST: [u8; 32] = [0x5a; 32];

/// The keys of both schemes, which have types of their own.
trait OneTime: QuorumVariant {
    type Key;

    fn generate(seed: &[u8; 32], counter: u64) -> Self::Key;

    fn public_key(seed: &[u8; 32], counter: u64) -> Self::PublicKey;

    fn public_keys(seed: &[u8; 32], count: usize) -> Vec<Self::PublicKey>;

    fn sign(key: Self::Key) -> Self::Signature;

    fn sign_stateless(seed: &[u8; 32], counter: u64) -> Self::Signature;
}

/// Returns the symbols that a signature covers.
fn symbols<P: Parameters>() -> P::Symbols {
    let mut symbols = P::Symbols::default();
    symbols.as_mut().copy_from_slice(&DIGEST[..P::D]);
    symbols
}

impl<H: HashFamily, P: Parameters> OneTime for Quasi<H, P> {
    type Key = PreparedKey<Self>;

    fn generate(seed: &[u8; 32], counter: u64) -> Self::Key {
        PreparedKey::generate(seed, LABEL, counter)
    }

    fn public_key(seed: &[u8; 32], counter: u64) -> Self::PublicKey {
        PreparedKey::<Self>::public_key_only(seed, LABEL, counter)
    }

    fn public_keys(seed: &[u8; 32], count: usize) -> Vec<Self::PublicKey> {
        PreparedKey::<Self>::public_keys_batch(seed, LABEL, 0, count)
    }

    fn sign(key: Self::Key) -> Self::Signature {
        key.sign(&symbols::<P>())
    }

    fn sign_stateless(seed: &[u8; 32], counter: u64) -> Self::Signature {
        PreparedKey::<Self>::sign_stateless(seed, LABEL, counter, &symbols::<P>())
    }
}

impl<H: sugar::StretchFamily, P: sugar::Parameters> OneTime for Sugar<H, P> {
    type Key = sugar::PreparedKey<Self>;

    fn generate(seed: &[u8; 32], counter: u64) -> Self::Key {
        sugar::PreparedKey::generate(seed, LABEL, counter)
    }

    fn public_key(seed: &[u8; 32], counter: u64) -> Self::PublicKey {
        sugar::PreparedKey::<Self>::public_key_only(seed, LABEL, counter)
    }

    fn public_keys(seed: &[u8; 32], count: usize) -> Vec<Self::PublicKey> {
        sugar::PreparedKey::<Self>::public_keys_batch(seed, LABEL, 0, count)
    }

    fn sign(key: Self::Key) -> Self::Signature {
        key.sign(&DIGEST)
    }

    fn sign_stateless(seed: &[u8; 32], counter: u64) -> Self::Signature {
        sugar::PreparedKey::<Self>::sign_stateless(seed, LABEL, counter, &DIGEST)
    }
}

/// Returns the public keys at the first positions.
fn public_keys<V: OneTime>(seed: &[u8; 32], count: u64) -> Vec<Vec<u8>> {
    (0..count)
        .flat_map(|counter| encoded(&[V::public_key(seed, counter)]))
        .collect()
}

/// Signs with a key that has its table and with one that has none.
fn signatures<V: OneTime>(seed: &[u8; 32]) -> [V::Signature; 2] {
    let key = relocate(V::generate(seed, 0));
    [V::sign(key), V::sign_stateless(seed, 1)]
}

/// Checks a key that signs nothing, one that signs, what needs no table, and a batch of keys.
fn key<V: OneTime>() {
    check::<V, _>(
        |seed| public_keys::<V>(seed, 1),
        |seed| V::generate(seed, 0),
    );
    check::<V, _>(
        |seed| [public_keys::<V>(seed, 1), encoded(&signatures::<V>(seed))].concat(),
        |seed| (V::public_key(seed, 0), signatures::<V>(seed)),
    );
    check::<V, _>(
        |seed| public_keys::<V>(seed, 3),
        |seed| V::public_keys(seed, 3),
    );
}

#[test]
fn one_time_keys() {
    key::<QuasiBlake3Q1>();
    key::<QuasiBlake3Q16>();
    key::<QuasiSha256Q1>();
    key::<QuasiSha256Q16>();
    key::<QuasiSha3Q1>();
    key::<QuasiSha3Q16>();
}

#[test]
fn salted_one_time_keys() {
    key::<SugarBlake3S3W512Compact>();
    key::<SugarBlake3S3W512K1Compact>();
    key::<SugarSha256S3W512K1Compact>();
    key::<SugarSha3S3W512K1Compact>();
}

type Member<V, E> = SlotSigner<ed25519::PublicKey, V, E, Vec<u8>>;

/// Returns the identities of the smallest committee that is sound.
fn identities<V: QuorumVariant, E: EpochConfig>() -> Vec<ed25519::PublicKey> {
    let sound = |&n: &u32| V::supports_committee(NonZeroU32::new(n).unwrap(), NZUsize!(E::SLOTS));
    let size = (1..).find(sound).unwrap();
    (0..u64::from(size))
        .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
        .collect()
}

/// Signs in some slots of a tree. Only its owner has roots in the committee.
///
/// A signer has a place for an older subtree, and nothing writes it at first. It takes along what
/// the stack held, so the stack is cleared before the signer is made.
fn votes<V: QuorumVariant, E: EpochConfig>(
    identities: &[ed25519::PublicKey],
    tree: EpochTree<V, E>,
    slots: impl IntoIterator<Item = u32>,
) -> (Member<V, E>, Vec<VoteSignature<V, E>>) {
    let roots = (identities.iter().cloned())
        .enumerate()
        .map(|(index, identity)| (identity, (index == 0).then(|| tree.roots())));
    let committee = Map::try_from(roots.collect::<Vec<_>>()).unwrap();
    let tree = relocate(tree);
    clear_stack();
    let mut signer = Member::new(NAMESPACE, &committee, tree).unwrap();
    let mut votes = Vec::with_capacity(E::SLOTS);
    for slot in slots {
        votes.push(signer.sign(slot, Vote(slot)).unwrap());
    }
    (signer, votes)
}

/// Returns the public keys, the roots and the nodes of the first subtrees. The votes in all their
/// slots show them.
fn nodes<V: OneTime, E: EpochConfig>(
    identities: &[ed25519::PublicKey],
    seed: &[u8; 32],
    subtrees: usize,
) -> Vec<Vec<u8>> {
    let slots = (subtrees * E::SLOTS / E::NUM_ROOTS) as u32;
    let tree = EpochTree::<V, E>::build_prefix(seed, LABEL, NZUsize!(subtrees), &Sequential);
    let mut public = public_keys::<V>(seed, slots.into());
    public.extend(encoded(&[tree.roots()]));
    let (_, votes) = votes(identities, tree, 0..slots);
    public.extend(votes.iter().flat_map(|vote| encoded(vote.path.as_ref())));
    public
}

/// Checks trees that sign nothing and trees that sign in one or several subtrees.
fn tree<V: OneTime>() {
    let identities = identities::<V, Layout>();
    let nodes = |seed: &[u8; 32], subtrees| nodes::<V, Layout>(&identities, seed, subtrees);
    let all = |seed: &[u8; 32]| nodes(seed, Layout::NUM_ROOTS);
    check::<V, _>(all, |seed| EpochTree::<V, Layout>::build(seed, LABEL));

    // A restored tree computes only the first subtree. The caller has all roots.
    let roots = prepared(|seed| EpochTree::<V, Layout>::build(seed, LABEL).roots());
    check::<V, _>(
        |seed| [nodes(seed, 1), encoded(&[roots(seed)])].concat(),
        |seed| EpochTree::from_roots(seed, roots(seed)).unwrap(),
    );

    let votes = |seed: &[u8; 32]| {
        let tree = EpochTree::<V, Layout>::build(seed, LABEL);
        votes(&identities, tree, VOTES)
    };
    check::<V, _>(|seed| [all(seed), encoded(&votes(seed).1)].concat(), votes);
}

/// Checks trees in which each key is a root.
fn flat<V: OneTime>() {
    let identities = identities::<V, Flat>();
    let all = |seed: &[u8; 32]| nodes::<V, Flat>(&identities, seed, Flat::NUM_ROOTS);
    check::<V, _>(all, |seed| EpochTree::<V, Flat>::build(seed, LABEL));

    // Restoring compares root zero with the seed. The signer recovers the key of each later slot.
    let roots = |seed: &[u8; 32]| EpochTree::<V, Flat>::build(seed, LABEL).roots();
    let signed = |seed: &[u8; 32]| {
        let tree = EpochTree::from_roots(seed, roots(seed)).unwrap();
        votes(&identities, tree, [2, 0])
    };
    check::<V, _>(
        |seed| [all(seed), encoded(&signed(seed).1)].concat(),
        signed,
    );

    // The second root belongs to another seed, so the signer rejects its own signature.
    check::<V, _>(all, |seed| {
        let mut keys = roots(seed).roots().to_vec();
        keys[1] = roots(&[0; 32]).roots()[1].clone();
        let roots = EpochRoots::<V, Flat>::new(LABEL, keys);
        let tree = EpochTree::from_roots(seed, roots).unwrap();
        let (mut signer, votes) = votes(&identities, tree, []);
        assert!(signer.sign(1, Vote(1)).is_none());
        (signer, votes)
    });
}

#[test]
fn trees() {
    tree::<QuasiBlake3Q1>();
    tree::<QuasiBlake3Q16>();
    tree::<QuasiSha256Q16>();
    tree::<QuasiSha3Q16>();
    tree::<SugarBlake3S3W512K1Compact>();
}

#[test]
fn flat_trees() {
    flat::<QuasiBlake3Q1>();
    flat::<QuasiSha256Q16>();
    flat::<QuasiSha3Q16>();
    flat::<SugarBlake3S3W512K1Compact>();
}

/// The public key of a signature must not excuse its salt and its nodes.
#[test]
fn check_finds_salt_and_nodes() {
    fn sizes<V: OneTime>() -> [usize; 2] {
        let public = |seed: &[u8; 32]| public_keys::<V>(seed, 2);
        let found = found("signature", public, |seed| {
            drop(black_box(Box::new(signatures::<V>(seed)[1].clone())));
        });
        let [Residue { size, bytes }] = found[..] else {
            panic!("{found:?}");
        };
        [size, bytes]
    }

    // The 18 nodes, and the salt with eight nodes.
    assert_eq!(sizes::<QuasiBlake3Q16>(), [288; 2]);
    assert_eq!(sizes::<SugarBlake3S3W512K1Compact>(), [144; 2]);
}
