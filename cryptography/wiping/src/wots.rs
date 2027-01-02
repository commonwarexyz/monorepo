//! Checks one-time keys, chains and epoch trees of WOTS+C. The cases in `src/handshake.rs` cover a
//! connection that signs its records with a chain.
//!
//! The working values of an operation live on the stack, where these cases do not see them. The
//! unit tests of the crate check those. Every case builds its trees on its own thread.

use crate::{
    handshake::{clear_stack, dependent_within, on_clear_stack, relocate},
    residue::{Residue, SECRETS, Seed},
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{
    Signer as _,
    certificate::{StatefulSigner as _, Subject},
    ed25519,
    sha3_256::Digest,
};
use commonware_cryptography_wots_c::{
    ChainSigner, ChainedSignature, PreparedKey, Signature, TreeLayout, Variant, WotsCBlake3_256,
    WotsCBlake3W16, WotsCBlake3W256, WotsCSha3_256, WotsCSha3W16, WotsCSha3W256, WotsCSha256_256,
    WotsCSha256W16, WotsCSha256W256,
    consensus::{EpochConfig, EpochRoots, EpochTree, Generic, SlotSigner, VoteSignature},
};
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, NZUsize, ordered::Map};
use rand_core::Rng as _;
use std::{any::type_name, fmt::Debug, hint::black_box};
use zeroize::Zeroizing;

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";
const LABEL: [u8; 16] = [7; 16];

/// Draws the seed of a signer.
fn secret(mut seed: Seed) -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0; 32]);
    seed.fill_bytes(&mut *secret);
    secret
}

/// Returns the freed blocks that hold part of a seed.
///
/// A signer without a prepared key has a part that nothing wrote. A move takes along what the stack
/// held there, so a case runs on a stack without the generator of the seed. A case skips a
/// few words with addresses. Their number depends on the state of the heap.
///
/// The padding behind the tag of an enum can hold three bytes of an address. Each such word counts
/// twice, because [relocate] moves a value through two blocks:
///
/// ```text
///     01 | 0b 00 9c | 00 00 00 00    tag | padding | number
/// ```
fn found<T>(
    case: impl Debug,
    public: impl Fn(&[u8; 32]) -> Vec<Vec<u8>>,
    run: impl Fn(&[u8; 32]) -> T + Sync,
) -> Vec<Residue> {
    dependent_within(
        [4, 2],
        case,
        |seed| public(&secret(seed)),
        |seed| {
            let seed = secret(seed);
            on_clear_stack(|| drop(black_box(relocate(run(&seed)))));
        },
    )
}

/// Fails if a case leaves part of a seed in a freed block.
fn check<V: Variant, T>(
    public: impl Fn(&[u8; 32]) -> Vec<Vec<u8>>,
    run: impl Fn(&[u8; 32]) -> T + Sync,
) {
    let case = type_name::<V>();
    assert_eq!(found(case, public, run), [], "{case}");
}

/// Returns encodings.
fn encoded<'a, T: Encode + 'a>(values: impl IntoIterator<Item = &'a T>) -> Vec<Vec<u8>> {
    let values = values.into_iter();
    values.map(|value| value.encode().to_vec()).collect()
}

/// Returns the public keys at the first positions.
fn public_keys<V: Variant>(seed: &[u8; 32], count: u64) -> Vec<Vec<u8>> {
    (0..count)
        .flat_map(|counter| encoded(&[PreparedKey::<V>::public_key_only(seed, LABEL, counter)]))
        .collect()
}

/// Signs with a key that has its table and with one that has none.
fn signatures<V: Variant>(seed: &[u8; 32]) -> [Signature<V>; 2] {
    let key = relocate(PreparedKey::<V>::generate(seed, LABEL, 0));
    [
        key.sign(NAMESPACE, MESSAGE),
        PreparedKey::<V>::sign_stateless(seed, LABEL, 1, NAMESPACE, MESSAGE),
    ]
}

/// Checks a key that signs nothing, one that signs, and what needs no table.
fn key<V: Variant>() {
    check::<V, _>(
        |seed| public_keys::<V>(seed, 1),
        |seed| PreparedKey::<V>::generate(seed, LABEL, 0),
    );
    check::<V, _>(
        |seed| [public_keys::<V>(seed, 1), encoded(&signatures::<V>(seed))].concat(),
        |seed| {
            let public_key = PreparedKey::<V>::public_key_only(seed, LABEL, 0);
            (public_key, signatures::<V>(seed))
        },
    );
}

#[test]
fn one_time_keys() {
    key::<WotsCBlake3W16>();
    key::<WotsCBlake3W256>();
    key::<WotsCBlake3_256>();
    key::<WotsCSha256W16>();
    key::<WotsCSha256W256>();
    key::<WotsCSha256_256>();
    key::<WotsCSha3W16>();
    key::<WotsCSha3W256>();
    key::<WotsCSha3_256>();
}

/// Signs six messages. The next key is prepared by the signature that needs it, by a call of its
/// own, or by the signature before.
///
/// ```text
///     keys that signed or are in a signature     0 1 2 3 4 5 6
///     key that only the signer holds                           7
/// ```
fn signed<V: Variant>(seed: &[u8; 32]) -> (ChainSigner<V>, Vec<ChainedSignature<V>>) {
    let mut signer = relocate(ChainSigner::<V>::new(seed, LABEL));
    let mut signatures = Vec::with_capacity(6);
    for _ in 0..3 {
        signatures.push(signer.sign_deferred(NAMESPACE, MESSAGE).unwrap());
    }
    signer.prepare_next();
    let mut signer = relocate(signer);
    let parts = [MESSAGE; 2];
    signatures.push(signer.sign_deferred_parts(NAMESPACE, &parts).unwrap());
    for _ in 0..2 {
        signatures.push(signer.sign(NAMESPACE, MESSAGE).unwrap());
    }
    (signer, signatures)
}

/// Number of keys that the signer of [signed] generates.
const GENERATED: u64 = 8;

/// Checks a chain that signs nothing and one that signs several messages. Both hold a public key
/// that only a later signature carries.
fn chain<V: Variant>() {
    check::<V, _>(
        |seed| public_keys::<V>(seed, 2),
        |seed| ChainSigner::<V>::new(seed, LABEL),
    );
    check::<V, _>(
        |seed| {
            [
                public_keys::<V>(seed, GENERATED),
                encoded(&signed::<V>(seed).1),
            ]
            .concat()
        },
        signed::<V>,
    );
}

#[test]
fn chains() {
    chain::<WotsCBlake3W16>();
    chain::<WotsCBlake3W256>();
    chain::<WotsCBlake3_256>();
    chain::<WotsCSha256W16>();
    chain::<WotsCSha256W256>();
    chain::<WotsCSha3W16>();
    chain::<WotsCSha3W256>();
}

/// Four subtrees with four keys each.
type Layout = TreeLayout<4, 2>;

/// A vote for a slot.
#[derive(Clone, Debug)]
pub struct Vote(u32);

impl Subject for Vote {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::copy_from_slice(&self.0.to_be_bytes())
    }
}

/// Four keys, and each is a root.
type Flat = TreeLayout<4, 0>;

type Tree<V, E = Layout> = EpochTree<V, E>;
type Committee<V, E = Layout> = Map<ed25519::PublicKey, Option<EpochRoots<V, E>>>;
type Member<V, E = Layout> = SlotSigner<ed25519::PublicKey, V, E, Vec<u8>>;

/// Moves a tree, and returns it with a committee of one member that has it.
///
/// A signer has a place for an older subtree, and nothing writes it at first. It takes along what the
/// stack held, so the stack is cleared before the signer is made.
fn member<V: Variant, E: EpochConfig>(tree: Tree<V, E>) -> (Committee<V, E>, Tree<V, E>) {
    let identity = ed25519::PrivateKey::from_seed(0).public_key();
    let committee = Map::try_from([(identity, Some(tree.roots()))]).unwrap();
    let tree = relocate(tree);
    clear_stack();
    (committee, tree)
}

/// Signs in some slots of a tree.
fn votes<V: Variant, E: EpochConfig>(
    tree: Tree<V, E>,
    slots: impl IntoIterator<Item = u32>,
) -> (Member<V, E>, Vec<VoteSignature<V, E>>) {
    let (committee, tree) = member(tree);
    let mut signer = Member::new(NAMESPACE, &committee, tree).unwrap();
    let mut votes = Vec::with_capacity(E::SLOTS);
    for slot in slots {
        votes.push(signer.sign(slot, Vote(slot)).unwrap());
    }
    (signer, votes)
}

/// Returns the public keys, the roots and the nodes of the first subtrees. The votes in all their
/// slots show them.
fn nodes<V: Variant, E: EpochConfig>(seed: &[u8; 32], subtrees: usize) -> Vec<Vec<u8>> {
    let slots = (subtrees * E::SLOTS / E::NUM_ROOTS) as u32;
    let tree = Tree::<V, E>::build_prefix(seed, LABEL, NZUsize!(subtrees), &Sequential);
    let mut public = public_keys::<V>(seed, slots.into());
    public.extend(encoded(&[tree.roots()]));
    let (_, votes) = votes(tree, 0..slots);
    public.extend(votes.iter().flat_map(|vote| encoded(vote.path.as_ref())));
    public
}

/// Slots of three subtrees. The third vote goes back to the first subtree, and the last subtree has
/// no vote.
const VOTES: [u32; 5] = [0, 4, 1, 5, 9];

/// Makes a value for each seed before the runs. A case gets a copy of the one for its seed.
///
/// The place of a value in the list depends on the seed, and so does its address.
fn prepared<T: Clone>(make: impl Fn(&[u8; 32]) -> T) -> impl Fn(&[u8; 32]) -> T {
    let values: Vec<_> = (0..SECRETS as u64)
        .map(|index| {
            let seed = secret(Seed::new(index));
            let value = make(&seed);
            (seed, value)
        })
        .collect();
    move |seed| {
        let mut values = values.iter();
        let (_, value) = values.find(|(other, _)| **other == *seed).unwrap();
        let value = value.clone();
        clear_stack();
        value
    }
}

commonware_cryptography_wots_c::impl_certificate_wots_c!(Vote, Vec<u8>, N3f1);

/// Checks trees that sign nothing and trees that sign in one or several subtrees.
fn tree<V: Variant>() {
    let nodes = nodes::<V, Layout>;
    let all = |seed: &[u8; 32]| nodes(seed, Layout::NUM_ROOTS);
    check::<V, _>(all, |seed| Tree::<V>::build(seed, LABEL));
    check::<V, _>(all, |seed| {
        Tree::<V>::build_parallel(seed, LABEL, &Sequential)
    });
    check::<V, _>(
        |seed| nodes(seed, 2),
        |seed| Tree::<V>::build_prefix(seed, LABEL, NZUsize!(2), &Sequential),
    );

    // A restored tree computes only the first subtree. The caller has all roots.
    let roots = prepared(|seed| Tree::<V>::build(seed, LABEL).roots());
    let restored = |seed: &[u8; 32]| [nodes(seed, 1), encoded(&[roots(seed)])].concat();
    check::<V, _>(restored, |seed| {
        EpochTree::from_roots(seed, roots(seed)).unwrap()
    });
    check::<V, _>(restored, |seed| {
        EpochTree::from_roots_prefix(seed, roots(seed), NZUsize!(2)).unwrap()
    });

    // The roots belong to another seed.
    check::<V, _>(
        |seed| nodes(seed, 1),
        |seed| {
            let roots = Tree::<V>::build(&[0; 32], LABEL).roots();
            assert!(EpochTree::from_roots(seed, roots).is_none());
        },
    );

    // The signer prepares a part of the next subtree and does not use it.
    check::<V, _>(all, |seed| {
        let (committee, tree) = member(Tree::<V>::build(seed, LABEL));
        let signer = Generic::<_, _, _, Vec<u8>>::signer(NAMESPACE, committee, tree).unwrap();
        assert_eq!(signer.prepare_next_subtree(3), 3);
        signer
    });

    // The scheme of a protocol signs in the order of the slots.
    let signed = |seed: &[u8; 32]| {
        let (committee, tree) = member(Tree::<V>::build(seed, LABEL));
        let scheme = Scheme::signer(NAMESPACE, committee, tree).unwrap();
        let votes = [0, 1].map(|slot| scheme.sign_after::<Digest>(Vote(slot), 0).unwrap());
        (scheme, votes)
    };
    check::<V, _>(
        |seed| {
            let votes = signed(seed).1;
            let votes = votes.iter().map(|vote| vote.signature.get().unwrap());
            [all(seed), encoded(votes)].concat()
        },
        signed,
    );

    let votes = |seed: &[u8; 32]| votes(Tree::<V>::build(seed, LABEL), VOTES);
    check::<V, _>(|seed| [all(seed), encoded(&votes(seed).1)].concat(), votes);
}

/// Checks trees in which each key is a root.
fn flat<V: Variant>() {
    let all = |seed: &[u8; 32]| nodes::<V, Flat>(seed, Flat::NUM_ROOTS);
    check::<V, _>(all, |seed| Tree::<V, Flat>::build(seed, LABEL));
    check::<V, _>(
        |seed| nodes::<V, Flat>(seed, 2),
        |seed| Tree::<V, Flat>::build_prefix(seed, LABEL, NZUsize!(2), &Sequential),
    );

    // The signer of a restored tree recovers the key of each signature.
    let roots = |seed: &[u8; 32]| Tree::<V, Flat>::build(seed, LABEL).roots();
    let votes = |seed: &[u8; 32]| {
        let tree = EpochTree::from_roots(seed, roots(seed)).unwrap();
        votes(tree, [2, 0])
    };
    check::<V, _>(|seed| [all(seed), encoded(&votes(seed).1)].concat(), votes);

    // The second root belongs to another seed, so the signer rejects its own signature.
    check::<V, _>(all, |seed| {
        let mut keys = roots(seed).roots().to_vec();
        keys[1] = roots(&[0; 32]).roots()[1].clone();
        let tree = EpochTree::from_roots(seed, EpochRoots::<V, Flat>::new(LABEL, keys)).unwrap();
        let (committee, tree) = member(tree);
        let mut signer = Member::new(NAMESPACE, &committee, tree).unwrap();
        assert!(signer.sign(1, Vote(1)).is_none());
        signer
    });
}

#[test]
fn trees() {
    tree::<WotsCBlake3W16>();
    tree::<WotsCBlake3_256>();
    tree::<WotsCSha256W16>();
    tree::<WotsCSha3W16>();
}

#[test]
fn flat_trees() {
    flat::<WotsCBlake3W16>();
    flat::<WotsCBlake3_256>();
    flat::<WotsCSha256W16>();
    flat::<WotsCSha3W16>();
}

/// The public nodes of a tree must not excuse the nodes of a chain.
#[test]
fn check_of_a_tree_finds_chain_nodes() {
    type V = WotsCBlake3W16;
    let public = |seed: &[u8; 32]| nodes::<V, Layout>(seed, Layout::NUM_ROOTS);
    let found = found("nodes of a chain", public, |seed| {
        drop(black_box(Box::new(signatures::<V>(seed)[1].clone())));
    });
    let [Residue { size: 528, bytes }] = found[..] else {
        panic!("{found:?}");
    };
    // The salt ends with a counter of four bytes. Most are zero.
    assert!(bytes >= 524);
}

/// A list holds the keys that a case generates, and not the next one.
#[test]
fn check_finds_a_key_that_was_not_generated() {
    type V = WotsCBlake3W16;
    let key = |seed: &[u8; 32], counter| {
        let key = PreparedKey::<V>::public_key_only(seed, LABEL, counter);
        drop(black_box(Box::new(key)));
    };
    let expected = [Residue {
        size: 16,
        bytes: 16,
    }];
    let signed = |seed: &[u8; 32]| public_keys::<V>(seed, GENERATED);
    assert_eq!(
        found("last key", signed, |seed| key(seed, GENERATED - 1)),
        []
    );
    assert_eq!(
        found("next key", signed, |seed| key(seed, GENERATED)),
        expected
    );

    // The first subtree has four keys.
    let restored = |seed: &[u8; 32]| nodes::<V, Layout>(seed, 1);
    assert_eq!(found("last key", restored, |seed| key(seed, 3)), []);
    assert_eq!(found("next key", restored, |seed| key(seed, 4)), expected);
}
